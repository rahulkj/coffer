package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/credtype"
	"github.com/rahulkj/coffer/internal/paths"
)

// secretMeta is the listing shape: everything about a secret except its
// value. The type exists with no Value field on purpose — see cmdLs.
type secretMeta struct {
	Path      string `json:"path"`
	Type      string `json:"type"`
	Version   int    `json:"version"`
	Note      string `json:"note,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
	LeaseID   string `json:"lease_id,omitempty"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
	UpdatedBy string `json:"updated_by"`
}

type secretDoc struct {
	Path      string `json:"path"`
	Type      string `json:"type"`
	Value     string `json:"value"`
	Version   int    `json:"version"`
	Note      string `json:"note,omitempty"`
	KeyID     string `json:"key_id"`
	ExpiresAt string `json:"expires_at,omitempty"`
	LeaseID   string `json:"lease_id,omitempty"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
	UpdatedBy string `json:"updated_by"`
}

type secretVersionsDoc struct {
	Path     string      `json:"path" yaml:"path"`
	Versions []secretDoc `json:"versions" yaml:"versions"`
}

// ---------------------------------------------------------------------------
// set
// ---------------------------------------------------------------------------

// cmdSet saves a secret at a path.
//
// The value comes from exactly one of four places, and the command refuses
// more than one rather than choosing a precedence. Silently preferring --value
// over a piped stdin would mean `cat pwd | keyring set p --value stale` writes
// the stale value with no warning, and a secrets CLI that guesses which input
// it should use is a secrets CLI that will eventually write the wrong one.
//
// With no source at all and stdin on a terminal, the value is prompted for
// without echo. That is the safe default for a person: `keyring set p` at a
// terminal should never leave the value in the shell history the way
// `keyring set p --value hunter2` does, and the flag form exists for cases
// where the value is not sensitive enough to care.
func cmdSet(fs *flag.FlagSet, args []string) error {
	var (
		value    = fs.String("value", "", "the secret value (visible in `ps` and shell history — prefer stdin)")
		file     = fs.String("file", "", "read the value from a file instead of stdin")
		note     = fs.String("note", "", "free-text note stored alongside the value")
		yes      = fs.Bool("force", false, "overwrite without confirmation when the path exists")
		generate = fs.Bool("generate", false, "generate the value instead of reading one")
		length   = fs.Int("length", 0, "characters to generate, with --generate (default 24, minimum 12, maximum 1024)")
		alphabet = fs.String("alphabet", "", "character set for --generate: readable (default), alnum, hex, base64")
		symbols  = fs.Bool("symbols", false, "add punctuation to the generated character set")
		typ      = fs.String("type", "", "credential type: value, password, user, json, certificate, ssh, rsa, database, registry, s3, aws, gcp, azure, smtp, ldap, redis, kafka, oauth, webhook, credential")
		ttlFlag  = fs.String("ttl", "", "lease this secret for a duration (720h, 30d, 1y…): reads expire with 410; renew/revoke via `keyring leases`")
	)
	fs.StringVar(value, "v", "", "same as --value")
	fs.StringVar(file, "i", "", "same as --file (input file)")
	fs.StringVar(note, "n", "", "same as --note")
	fs.BoolVar(yes, "y", false, "same as --force (skip the prompt)")
	fs.IntVar(length, "L", 0, "same as --length")
	fs.StringVar(typ, "t", "", "same as --type")
	fields := newMultiFlag()
	fs.Var(fields, "field", "name=PATH, repeatable: with no --type, store PEM files as ONE JSON-object secret; with --type, name=VALUE is literal and name=@PATH reads a file")
	fs.Var(fields, "f", "same as --field")
	username := fs.String("username", "", "part of stored credentials, paired with --password")
	password := fs.String("password", "", "the password: paired with --username, or alone for a credential with no username")
	fs.StringVar(username, "u", "", "same as --username")
	fs.StringVar(password, "p", "", "same as --password")

	// The dedicated typed flags. They exist because `--field url=...` is
	// the general mechanism but a database credential is typed by a human
	// at a shell, and `--url`, `--username`, `--password` is what that
	// human expects to type.
	tf := newTypeFields()
	tf.register(fs)

	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring set <path> [--value V | --file F | --field name=path... | " +
			"--username U --password P | --password P | --generate | stdin]\n" +
			"       keyring set <path> --type database --url URL --username U --password P")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}
	var ttlSeconds *int64
	if *ttlFlag != "" {
		d, err := parseFiniteTTL(*ttlFlag, "--ttl")
		if err != nil {
			return err
		}
		secs := int64(d / time.Second)
		ttlSeconds = &secs
	}

	// Typed set is a different command shape: several fields are the point,
	// so the "exactly one source" rule below does not apply. Branch before
	// it rather than weakening the rule for the legacy form.
	if *typ != "" {
		return setTyped(path, *typ, tf, fields.specs, typedSetOptions{
			value: *value, file: *file, username: *username, password: *password,
			note: *note, force: *yes, generate: *generate,
			length: *length, alphabet: *alphabet, symbols: *symbols,
			ttlSeconds: ttlSeconds,
		})
	}
	for _, name := range tf.given() {
		return usagef("%s only applies with --type", name)
	}

	// Count the sources. More than one is a mistake in the invocation, not
	// a precedence question, and answering it by guessing would eventually
	// write a value nobody intended.
	sources := 0
	if *value != "" {
		sources++
	}
	if *file != "" {
		sources++
	}
	if fields.set {
		sources++
	}
	if *username != "" || *password != "" {
		sources++
	}
	if *generate {
		sources++
	}
	if sources > 1 {
		return usagef("--value, --file, --field, --username/--password and --generate are mutually exclusive — pick one")
	}
	// --password on its own is not an incomplete credential: it is the whole
	// shape of a secret that has no username. An API token, a webhook signing
	// key, a shared secret for something that authenticates by possession
	// alone — none of those has a username, and forcing each of them into
	// `{"username": "", "password": "..."}` would mean every consumer has to
	// unwrap a JSON object to reach the value, which is the sort of ceremony
	// that gets a token pasted into a URL by hand instead.
	//
	// The reverse is still refused. A username with no password is not a
	// credential, and storing it alone would be a secret whose only content is
	// something the store already knows from the path.
	if *username != "" && *password == "" {
		return usagef("--username on its own is not a credential — give --password too, " +
			"or store the username as part of a bundle with --field username=...")
	}
	// The shape flags only mean anything alongside --generate. Accepting
	// `--length 64` on its own would silently do nothing, and a flag that
	// quietly does nothing is worse than one that is refused.
	if !*generate {
		for name, given := range map[string]bool{"--length": *length != 0, "--alphabet": *alphabet != "", "--symbols": *symbols} {
			if given {
				return usagef("%s only applies with --generate", name)
			}
		}
	}

	var secret, source string
	switch {
	case fields.set:
		secret, err = bundleFields(fields.specs)
		source = "--field"
	case *username != "":
		blob, mErr := json.Marshal(map[string]string{"username": *username, "password": *password})
		if mErr != nil {
			return mErr
		}
		secret = string(blob)
		source = "--username --password"
	case *password != "":
		secret, source = *password, "--password"
	case *generate:
		opts, gErr := generationOptions(*length, *alphabet, *symbols)
		if gErr != nil {
			return gErr
		}
		secret, err = generateValueForSet(opts)
		source = "--generate"
	default:
		secret, source, err = readValue(*value, *file)
	}
	if err != nil {
		return err
	}
	if secret == "" {
		// An empty secret is refused rather than stored. `printf '' |
		// keyring set p` is almost always a command that failed to
		// produce anything, and the alternative — storing emptiness —
		// is indistinguishable later from a real empty value, and much
		// more likely to be an accident.
		return usagef("refusing to store an empty value (read from %s) — "+
			"if you really need an empty secret, store a single space", source)
	}

	cfg, client, err := authedClient()
	if err != nil {
		return err
	}

	// A blind PUT overwrites. For a secrets store that is a destructive
	// operation with no undo, so the current version is fetched first and
	// a confirmation is required unless --force.
	if !*yes {
		if existing, err := fetchSecret(client, path); err == nil {
			question := fmt.Sprintf("%q exists at version %d (updated %s by %s) — overwrite? [y/N] ",
				path, existing.Version, utcStamp(existing.UpdatedAt), existing.UpdatedBy)
			if err := confirmChange(question, "overwrite an existing secret"); err != nil {
				return err
			}
		} else if !isNotFound(err) {
			return err
		}
	}

	body := map[string]any{"value": secret}
	if *note != "" {
		body["note"] = *note
	}
	if ttlSeconds != nil {
		body["ttl_seconds"] = *ttlSeconds
	}
	raw, err := client.Put("/api/v1/secrets/"+escapePath(path), body)
	if err != nil {
		return explainSecretError(err, path, cfg.Server)
	}

	var saved secretDoc
	if err := json.Unmarshal(raw, &saved); err != nil {
		// The write succeeded; only the acknowledgement was malformed.
		// Reporting it as a failure would be wrong — the secret IS stored,
		// and a script that treats this as an error may retry and think
		// the retry is what saved it.
		out.Say("%s saved %s (version unknown — the server's acknowledgement was unreadable)",
			green("✓"), path)
		return nil
	}

	// The generated value goes to stdout, on the same grounds `get` writes
	// there: a secret is data, and stdout is the stream a caller can capture.
	// Everything else — the note, the version, the warning about `ps` — goes
	// to stderr, so `PASS=$(keyring set /tokens/api --generate)` captures the
	// password and nothing else.
	//
	// This is the one case where `set` prints a value, and it is deliberate:
	// a person who asked the tool to invent a credential is about to need it,
	// and `set`-then-`get` is two round trips for the same information.
	if *generate {
		out.Raw(secret)
		out.Say("%s saved %s %s", green("✓"), bold(path), dim(fmt.Sprintf("version %d", saved.Version)))
	} else {
		out.Say("%s saved %s %s", green("✓"), bold(path), dim(fmt.Sprintf("version %d", saved.Version)))
	}
	if ttlSeconds != nil && saved.LeaseID != "" {
		out.Say("  %s", dim("leased until "+utcStamp(saved.ExpiresAt)+" (lease "+saved.LeaseID+") — renew with `keyring leases renew "+saved.LeaseID+"`"))
	}
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

// ---------------------------------------------------------------------------
// typed set
// ---------------------------------------------------------------------------

// typeField is one dedicated flag that maps to a credential field.
type typeField struct {
	name string
	ptr  *string
	file bool
}

// typeFields holds the dedicated typed flags. They are registered even when
// --type is absent so the flag set accepts them and the command can say
// "only applies with --type" rather than "flag provided but not defined".
type typeFields struct {
	fields []typeField
}

func newTypeFields() *typeFields { return &typeFields{} }

func (t *typeFields) add(fs *flag.FlagSet, name, usage string, file bool) {
	p := new(string)
	fs.StringVar(p, name, "", usage)
	t.fields = append(t.fields, typeField{name: name, ptr: p, file: file})
}

func (t *typeFields) register(fs *flag.FlagSet) {
	t.add(fs, "url", "URL of the service (database, registry, ...)", false)
	t.add(fs, "host", "hostname, for a credential given as parts", false)
	t.add(fs, "port", "port, for a credential given as parts", false)
	t.add(fs, "database", "database name", false)
	t.add(fs, "driver", "database driver or engine", false)
	t.add(fs, "sslmode", "database TLS mode", false)
	t.add(fs, "cert", "path to a certificate PEM", true)
	t.add(fs, "key", "path to a private key PEM", true)
	t.add(fs, "ca", "path to a CA certificate PEM", true)
	t.add(fs, "private-key", "path to a private key (ssh/rsa)", true)
	t.add(fs, "public-key", "path to a public key (ssh/rsa)", true)
	t.add(fs, "access-key", "access key id (s3/aws)", false)
	t.add(fs, "secret-key", "secret access key (s3/aws)", false)
	t.add(fs, "session-token", "temporary session token (s3/aws)", false)
	t.add(fs, "region", "region (s3/aws/gcp)", false)
	t.add(fs, "bucket", "bucket name (s3)", false)
	t.add(fs, "endpoint", "service endpoint (s3)", false)
	t.add(fs, "email", "account email (registry)", false)
}

// given reports which dedicated flags were set, for the "only with --type"
// refusal on the legacy path.
func (t *typeFields) given() []string {
	var out []string
	for _, f := range t.fields {
		if *f.ptr != "" {
			out = append(out, "--"+f.name)
		}
	}
	return out
}

// collect reads the dedicated flags into a field map. File-shaped flags are
// paths to PEM material; a literal value for those is passed with --field,
// where the @ convention makes the choice explicit.
func (t *typeFields) collect() (map[string]string, error) {
	out := map[string]string{}
	for _, f := range t.fields {
		if *f.ptr == "" {
			continue
		}
		value := *f.ptr
		if f.file {
			raw, err := readTypedFile(value)
			if err != nil {
				return nil, fmt.Errorf("--%s: %w", f.name, err)
			}
			value = raw
		}
		// A flag is spelled with hyphens because that is what a shell
		// user expects; a credential field is spelled with underscores
		// because that is what the type schema (and CredHub) names it.
		out[strings.ReplaceAll(f.name, "-", "_")] = value
	}
	return out, nil
}

// readTypedFile reads a path, or @PATH / @- for an explicit file or stdin.
func readTypedFile(spec string) (string, error) {
	path := spec
	if strings.HasPrefix(spec, "@") {
		path = strings.TrimPrefix(spec, "@")
	}
	if path == "-" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			return "", fmt.Errorf("read stdin: %w", err)
		}
		return trimTrailingNewline(string(raw)), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	return trimTrailingNewline(string(raw)), nil
}

type typedSetOptions struct {
	value      string
	file       string
	username   string
	password   string
	note       string
	force      bool
	generate   bool
	length     int
	alphabet   string
	symbols    bool
	ttlSeconds *int64
}

// setTyped stores a credential whose shape is named by --type.
//
// The source rules are different from the legacy command on purpose. A
// legacy `set` stores one string, so "exactly one source" is the safe rule.
// A typed credential is several fields by definition, so the rule becomes
// "every field named once, and the type decides which are required".
func setTyped(path, typeName string, tf *typeFields, specs []string, o typedSetOptions) error {
	t, err := credtype.Parse(typeName)
	if err != nil {
		return usagef("%v", err)
	}
	schema := credtype.MustLookup(t)

	if !o.generate {
		for name, given := range map[string]bool{
			"--length": o.length != 0, "--alphabet": o.alphabet != "", "--symbols": o.symbols,
		} {
			if given {
				return usagef("%s only applies with --generate", name)
			}
		}
	}
	if o.generate && t != credtype.Password && t != credtype.User {
		return usagef("--generate can only make a password or user credential — "+
			"for a %s, generate the material first and store it with --field", t)
	}

	fields, err := tf.collect()
	if err != nil {
		return err
	}

	// addField is deliberately strict about duplicates: `--password X
	// --field password=Y` is two different values for one field, and
	// silently picking one is how a script writes a credential nobody
	// intended.
	addField := func(name, value, source string) error {
		if value == "" {
			return nil
		}
		key, ok := schema.Field(name)
		if !ok {
			return usagef("%s sets %q, which is not a field of type %s — valid fields: %s",
				source, name, t, strings.Join(schema.FieldNames(), ", "))
		}
		if _, dup := fields[key]; dup {
			return usagef("field %q is given more than once (from %s and another source)", key, source)
		}
		fields[key] = value
		return nil
	}

	// --value is the flat spelling. It maps to the one field a flat type
	// has, so `--type password --value` is accepted as well as --password.
	if o.value != "" || o.file != "" {
		v := o.value
		if o.file != "" {
			raw, err := os.ReadFile(o.file)
			if err != nil {
				return fmt.Errorf("read %s: %w", o.file, err)
			}
			v = trimTrailingNewline(string(raw))
		}
		switch t {
		case credtype.Value, credtype.JSON:
			if err := addField("value", v, "--value/--file"); err != nil {
				return err
			}
		case credtype.Password:
			if err := addField("password", v, "--value/--file"); err != nil {
				return err
			}
		default:
			return usagef("--value/--file only applies to value, password and json — "+
				"for type %s name the fields with --field or a dedicated flag", t)
		}
	}
	if err := addField("username", o.username, "--username"); err != nil {
		return err
	}
	if err := addField("password", o.password, "--password"); err != nil {
		return err
	}

	// --field in typed mode is a literal unless it starts with @, where
	// @PATH reads a file and @- reads stdin. @@ escapes a literal @. The
	// old file-only meaning is unchanged when --type is absent.
	for _, spec := range specs {
		name, raw, ok := strings.Cut(spec, "=")
		if !ok || name == "" {
			return usagef("--field entries look like name=value or name=@path — got %q", spec)
		}
		value := raw
		switch {
		case strings.HasPrefix(raw, "@@"):
			value = raw[1:]
		case strings.HasPrefix(raw, "@"):
			value, err = readTypedFile(raw)
			if err != nil {
				return err
			}
		}
		if err := addField(name, value, "--field"); err != nil {
			return err
		}
	}

	var generated string
	if o.generate {
		opts, err := generationOptions(o.length, o.alphabet, o.symbols)
		if err != nil {
			return err
		}
		if t == credtype.User && fields["username"] == "" {
			return usagef("--type user --generate needs --username — a generated password with no username is type password")
		}
		if _, has := fields["password"]; has {
			return usagef("--generate makes the password, so it cannot be combined with --password or --field password=")
		}
		generated, err = generateValueForSet(opts)
		if err != nil {
			return err
		}
		fields["password"] = generated
	}

	// A typed value/password with no explicit source reads stdin, matching
	// the untyped command. Structured types do not: there is no sensible
	// single field to read, and guessing one would be worse than an error.
	if !o.generate && len(fields) == 0 && (t == credtype.Value || t == credtype.Password || t == credtype.JSON) {
		name := "value"
		if t == credtype.Password {
			name = "password"
		}
		got, source, err := readValue("", "")
		if err != nil {
			return err
		}
		fields[name] = got
		_ = source
	}

	secret, err := schema.Encode(fields)
	if err != nil {
		return usagef("%v", err)
	}

	cfg, client, err := authedClient()
	if err != nil {
		return err
	}
	if _, err := confirmReplace(client, path, o.force, "overwrite an existing secret"); err != nil {
		return err
	}

	saved, readable, err := putValue(client, path, string(t), secret, o.note, o.ttlSeconds)
	if err != nil {
		return explainSecretError(err, path, cfg.Server)
	}
	if generated != "" {
		// The generated value goes to stdout, like `set --generate` and
		// `passgen`: the person asked the tool to invent a credential and
		// is about to need it.
		out.Raw(generated)
	}
	if !readable {
		out.Say("%s saved %s (version unknown — the server's acknowledgement was unreadable)",
			green("✓"), bold(path))
		return nil
	}
	out.Say("%s saved %s %s %s", green("✓"), bold(path),
		dim(describeVersion(saved)), dim(string(t)))
	if out.JSON {
		// Re-emit the server's document rather than the synthesized one:
		// a JSON consumer gets exactly what the server acknowledged.
		if raw, err := json.Marshal(saved); err == nil {
			out.Emit(raw, nil)
		}
	}
	return nil
}

// readValue resolves the secret's value from a flag, a file, or stdin.
//
// It reports which source it used, because that is what an error message
// about an empty value needs to name.
func readValue(value, file string) (string, string, error) {
	if value != "" {
		return value, "--value", nil
	}
	if file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return "", "--file", fmt.Errorf("read %s: %w", file, err)
		}
		return trimTrailingNewline(string(raw)), file, nil
	}

	// No flag: stdin.
	if isTerminalStdin() {
		// Interactive, and nothing to read from: prompt without echo.
		// This is the mode `keyring set path` at a terminal should use,
		// because it leaves no trace anywhere.
		fmt.Fprint(os.Stderr, "value: ")
		got, err := promptSecret("")
		if err != nil {
			return "", "prompt", err
		}
		return got, "prompt", nil
	}

	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return "", "stdin", fmt.Errorf("read stdin: %w", err)
	}
	return trimTrailingNewline(string(raw)), "stdin", nil
}

// bundleFields reads N files and returns them as one JSON object — a single
// secret at one path carrying several optional PEM payloads. The encoding is
// JSON so `get --field <name>` can hand each piece back; nothing of the
// bundle crosses the audit log, and the whole object counts as one value for
// the one path's version, note and grant.
//
// The server stores the result opaquely — any JSON bytes are valid input —
// so this stays a CLI convention rather than a schema change.
func bundleFields(specs []string) (string, error) {
	if len(specs) == 0 {
		return "", errors.New("--field given but no name=path pairs")
	}
	obj := map[string]string{}
	for _, spec := range specs {
		name, path, ok := strings.Cut(spec, "=")
		if !ok || name == "" || path == "" {
			return "", usagef("--field entries look like name=path — got %q", spec)
		}
		if !validBundleKey(name) {
			return "", usagef("--field name %q may only contain letters, digits, _ . -", name)
		}
		if _, dup := obj[name]; dup {
			return "", usagef("--field %q is given twice — the second value would be lost", name)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", path, err)
		}
		obj[name] = trimTrailingNewline(string(raw))
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return "", fmt.Errorf("encode bundle: %w", err)
	}
	return string(out), nil
}

// validBundleKey is the conservative shape accepted as a bundle field name.
// Anything else would round-trip badly through the sandwiches of shells a
// PEM file usually travels.
func validBundleKey(name string) bool {
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '.' || r == '-':
		default:
			return false
		}
	}
	return true
}

// trimTrailingNewline removes the single trailing newline that a shell
// redirect or `echo` adds.
//
// Exactly one, and only at the end — stripping all trailing whitespace would
// silently alter a value that deliberately ends in a space or a newline,
// which for a secret is the kind of change that is invisible until the
// system it belongs to rejects it. One newline is the universal accident
// from `echo "$value" > file`; anything more is content.
func trimTrailingNewline(s string) string {
	if strings.HasSuffix(s, "\r\n") {
		return s[:len(s)-2]
	}
	if strings.HasSuffix(s, "\n") {
		return s[:len(s)-1]
	}
	return s
}

// ---------------------------------------------------------------------------
// get
// ---------------------------------------------------------------------------

// cmdGet fetches a secret by path.
//
// The value goes to stdout and nothing else does. Every other stream — the
// confirmation, an error, a warning — goes to stderr, so `keyring get p >
// file` captures exactly the secret and no decoration. That property is the
// reason Output.Say writes to stderr; breaking it would make the most
// common invocation subtly wrong in a way nobody notices until the file is
// used as a credential.
func cmdGet(fs *flag.FlagSet, args []string) error {
	var (
		raw      = fs.Bool("raw", false, "print only the value, with no trailing newline handling")
		field    = fs.String("field", "", "print only this field of the JSON document (e.g. value, key_id)")
		key      = fs.String("key", "", "print only this credential field (CredHub-style alias for --field)")
		quiet    = fs.Bool("quiet", false, "suppress the metadata footer")
		versions = fs.Int("versions", 0, "show up to N recent versions instead of only the current one")
	)
	fs.BoolVar(raw, "r", false, "same as --raw")
	fs.StringVar(field, "f", "", "same as --field")
	fs.StringVar(key, "k", "", "same as --key")
	fs.BoolVar(quiet, "q", false, "same as --quiet")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring get <path> [--raw] [--field name | --key name] [--quiet] [--versions N]")
	}
	if *field != "" && *key != "" {
		return usagef("give --field or --key, not both — they name the same thing")
	}
	name := *field
	if name == "" {
		name = *key
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}
	out.Quiet = out.Quiet || *quiet
	cfg, client, err := authedClient()
	if err != nil {
		return err
	}

	if *versions > 0 {
		return getVersions(client, cfg, path, name, *versions)
	}

	doc, err := fetchSecret(client, path)
	if err != nil {
		return explainSecretError(err, path, cfg.Server)
	}

	if name != "" {
		v, err := fieldFromDoc(doc, name)
		if err != nil {
			return err
		}
		out.Raw(v)
		return nil
	}

	if out.JSON {
		out.Emit(mustMarshal(doc), nil)
	} else if *raw {
		// --raw omits the trailing newline entirely, for values that are
		// sensitive to one — a key, a certificate, something hashed exactly
		// as given. Without it, `keyring get p --raw | sha256sum` and
		// `sha256sum < file` disagree.
		fmt.Print(doc.Value)
		return nil
	} else {
		out.Raw(doc.Value)
	}

	// Metadata goes to stderr so it never lands in a redirected file, but
	// only for a human. A JSON consumer already has it in the document.
	// --field behaves like --raw: a single explicit value on stdout is the
	// contract, so even on a terminal the version/type/keyid/updated footer
	// would be noise next to the answer (the footer quoted once read as
	// part of the value when someone `read` it / another value parsed it
	// out of a captured log).
	if !out.JSON && name == "" && (doc.KeyID != "" || doc.Version > 0) {
		out.Say("%s version %d, %s, key %s, updated %s by %s",
			dim("·"), doc.Version, dash(doc.Type), doc.KeyID, utcStamp(doc.UpdatedAt), doc.UpdatedBy)
		if doc.ExpiresAt != "" {
			out.Say("  %s", dim("leased until "+utcStamp(doc.ExpiresAt)+" (lease "+doc.LeaseID+")"))
		}
	}
	return nil
}

// getVersions prints a path's history, newest first.
//
// The values are the output and the headers are commentary, so the values go
// to stdout and every header goes to stderr — the same split `get` uses, and
// for the same reason: `keyring get p --versions 5 --quiet > file` must be a
// file of values, not a file with prose in the middle of it.
func getVersions(client *Client, cfg Config, path, name string, limit int) error {
	q := url.Values{}
	q.Set("versions", strconv.Itoa(limit))
	raw, err := client.Get("/api/v1/secrets/"+escapePath(path), q)
	if err != nil {
		return explainSecretError(err, path, cfg.Server)
	}
	var payload secretVersionsDoc
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	if len(payload.Versions) == 0 {
		return fmt.Errorf("no versions of %s were returned", path)
	}
	for _, v := range payload.Versions {
		if name != "" {
			got, err := fieldFromDoc(v, name)
			if err != nil {
				return err
			}
			out.Raw(got)
			continue
		}
		out.Say("%s version %d, %s, updated %s by %s",
			dim("·"), v.Version, dash(v.Type), utcStamp(v.UpdatedAt), dash(v.UpdatedBy))
		out.Raw(v.Value)
	}
	return nil
}

// fieldFromDoc resolves one field of a secret, metadata first.
//
// The metadata names (path, version, key_id, ...) are properties of the
// secret; the credential's own fields live inside the value, and which ones
// exist depends on the type. Reading the type here is what makes
// `--field password` work the same whether the path holds a bare password, a
// username/password bundle or a `database` credential.
func fieldFromDoc(doc secretDoc, field string) (string, error) {
	var meta map[string]any
	if err := json.Unmarshal(mustMarshal(doc), &meta); err != nil {
		return "", fmt.Errorf("decode response: %w", err)
	}
	if v, ok := meta[field]; ok {
		return fmt.Sprintf("%v", v), nil
	}

	if doc.Type != "" {
		if t, err := credtype.Parse(doc.Type); err == nil {
			schema := credtype.MustLookup(t)
			v, ok, err := schema.FieldValue(doc.Value, field)
			if err != nil {
				return "", usagef("%v", err)
			}
			if ok {
				return v, nil
			}
			// A value written before the type system, or by a caller that
			// named the type but not this field, may still be a JSON object
			// with keys the schema does not know about. Reading a field that
			// is actually there is never the wrong answer.
			if v, ok := rawJSONField(doc.Value, field); ok {
				return v, nil
			}
			if isBarePasswordField(field, doc.Value) {
				return doc.Value, nil
			}
			return "", noFieldError(field, doc, schema)
		}
	}

	// No type, or a type this build does not know: fall back to the
	// historical shape. `keyring set p --field cert=cert.pem` stores a JSON
	// object; a bare password is a string with no fields at all.
	var bundle map[string]any
	if err := json.Unmarshal([]byte(doc.Value), &bundle); err == nil {
		if v, ok := bundle[field]; ok {
			return fmt.Sprintf("%v", v), nil
		}
		names := make([]string, 0, len(meta)+len(bundle))
		for k := range meta {
			names = append(names, k)
		}
		for k := range bundle {
			names = append(names, k+" (in value)")
		}
		sortStrings(names)
		return "", usagef("no field %q — available: %s", field, strings.Join(names, ", "))
	}
	if isBarePasswordField(field, doc.Value) {
		return doc.Value, nil
	}
	return "", usagef("no field %q — not a top-level metadata field, and the stored value is not a JSON object with named fields", field)
}

// rawJSONField reads a top-level key from a stored JSON object, without
// consulting a schema. It is the escape hatch that keeps `--field` honest:
// whatever is actually stored under that name is what the caller asked for.
func rawJSONField(stored, field string) (string, bool) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(stored), &obj); err != nil {
		return "", false
	}
	v, ok := obj[field]
	if !ok {
		return "", false
	}
	return fmt.Sprintf("%v", v), true
}

// noFieldError names the fields that do exist, so a typo is a one-line fix
// instead of a trip to the docs.
func noFieldError(field string, doc secretDoc, schema credtype.Schema) error {
	var meta map[string]any
	_ = json.Unmarshal(mustMarshal(doc), &meta)
	names := make([]string, 0, len(meta))
	for k := range meta {
		names = append(names, k)
	}
	// A flat type has one field and it is the value itself; listing
	// "value (in value)" beside the metadata's own "value" is noise.
	if schema.Kind != credtype.Flat {
		for _, k := range schema.FieldNamesIn(doc.Value) {
			names = append(names, k+" (in value)")
		}
	}
	sortStrings(names)
	return usagef("no field %q — available: %s", field, strings.Join(names, ", "))
}

// fetchSecret retrieves one secret, returning a typed error for a miss.
func fetchSecret(client *Client, path string) (secretDoc, error) {
	var doc secretDoc
	raw, err := client.Get("/api/v1/secrets/"+escapePath(path), nil)
	if err != nil {
		return doc, err
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return doc, fmt.Errorf("could not read the server's response: %w", err)
	}
	return doc, nil
}

// ---------------------------------------------------------------------------
// rm
// ---------------------------------------------------------------------------

// cmdRm deletes a secret by path.
//
// Deletion is the one operation here with no undo, so it requires either a
// confirmation or --force, and the confirmation names the exact path. A
// secrets store that lets `keyring rm $(cat list)` wipe a namespace on a
// mistyped variable needs the friction.
func cmdRm(fs *flag.FlagSet, args []string) error {
	var (
		force  = fs.Bool("force", false, "delete without asking")
		keepIf = fs.Bool("if-exists", false, "exit 0 when the path is already gone, for idempotent scripts")
	)
	fs.BoolVar(force, "y", false, "same as --force")
	fs.BoolVar(keepIf, "e", false, "same as --if-exists")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring rm <path> [--force] [--if-exists]")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}

	cfg, client, err := authedClient()
	if err != nil {
		return err
	}

	if !*force {
		// Show what is being deleted, so the confirmation is about a
		// known thing rather than a path the person is remembering.
		if doc, err := fetchSecret(client, path); err == nil {
			question := fmt.Sprintf("delete %q (version %d, updated %s by %s)? [y/N] ",
				path, doc.Version, utcStamp(doc.UpdatedAt), doc.UpdatedBy)
			if err := confirmChange(question, "delete a secret"); err != nil {
				return err
			}
		} else if !isNotFound(err) {
			return err
		}
		// A missing path at this point falls through to the DELETE, which
		// returns a 404 handled below. Asking to confirm something that
		// is already gone would be worse than saying so.
	}

	raw, err := client.Delete("/api/v1/secrets/" + escapePath(path))
	if err != nil {
		if isNotFound(err) && *keepIf {
			// The caller asked for "make it not there". It is not there.
			// Exit 0 — a script that deletes a secret on every deploy
			// must not fail on the second run.
			out.Say("%s %s was already absent", dim("·"), path)
			return nil
		}
		return explainSecretError(err, path, cfg.Server)
	}

	out.Say("%s deleted %s", green("✓"), bold(path))
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

// ---------------------------------------------------------------------------
// ls
// ---------------------------------------------------------------------------

// cmdLs lists the secrets the caller can see.
//
// The scoping is the point: asking for `/` as a user granted on `/team_a`
// returns `/team_a/...`, not everything. The server does the filtering, so
// this command shows what is actually visible rather than what the grants
// suggest should be — which is how a person discovers that a grant is
// missing.
//
// It deliberately cannot show values. The response type has no field for
// one, so a bug here could not leak them even if the server sent them.
func cmdLs(fs *flag.FlagSet, args []string) error {
	var (
		prefix    = fs.String("prefix", "", "prefix to list under (default: the positional argument, else /)")
		recursive = fs.Bool("recursive", true, "descend into sub-prefixes")
		long      = fs.Bool("l", false, "show version, key id and note")
		typeName  = fs.String("type", "", "only show secrets of this type")
	)
	fs.StringVar(prefix, "P", "", "same as --prefix")
	fs.BoolVar(recursive, "r", true, "same as --recursive")
	fs.BoolVar(recursive, "R", true, "same as --recursive")
	fs.StringVar(typeName, "t", "", "same as --type")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return usagef("usage: keyring ls [prefix] [--recursive] [--type T] [--l]")
	}

	p := *prefix
	if fs.NArg() == 1 {
		if *prefix != "" {
			return usagef("give the prefix either as an argument or with --prefix, not both")
		}
		p = fs.Arg(0)
	}
	// No prefix at all: the current namespace when one is set, else /.
	// resolvePrefixArg owns that default so `ls`, `find` and `export`
	// cannot drift apart on it.
	// Prefix rules, not secret rules: `ls /` must work, and it cannot with
	// normalizeArgPath, which treats a trailing slash as "you meant a
	// secret, not a prefix".
	normalized, err := resolvePrefixArg(p)
	if err != nil {
		return err
	}

	cfg, client, err := authedClient()
	if err != nil {
		return err
	}

	q := url.Values{}
	q.Set("prefix", normalized)
	if *recursive {
		// `recursive=true` only matters when the prefix has children to
		// descend into; the server treats a bare prefix as its own
		// subtree when this is set.
		q.Set("recursive", "true")
	}
	if *typeName != "" {
		t, err := credtype.Parse(*typeName)
		if err != nil {
			return usagef("%v", err)
		}
		q.Set("type", string(t))
	}
	raw, err := client.Get("/api/v1/secrets", q)
	if err != nil {
		return explainSecretError(err, normalized, cfg.Server)
	}

	var payload struct {
		Secrets []secretMeta `json:"secrets"`
		Count   int          `json:"count"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}

	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}

	t := NewTable("PATH", "TYPE", "VER", "UPDATED", "BY")
	t.Noun = "secrets"
	t.Right = []int{2}
	t.Empty = noResultsMessage(normalized)
	for _, s := range payload.Secrets {
		t.Add(s.Path, dash(s.Type), fmt.Sprint(s.Version), utcStamp(s.UpdatedAt), dash(s.UpdatedBy))
	}
	out.Emit(raw, t)

	if *long && len(payload.Secrets) > 0 {
		fmt.Println()
		for _, s := range payload.Secrets {
			if s.Note != "" {
				fmt.Printf("  %s %s\n", bold(s.Path), dim(s.Note))
			}
			if s.ExpiresAt != "" {
				fmt.Printf("  %s %s\n", bold(s.Path), dim("expires "+utcStamp(s.ExpiresAt)+" (lease "+s.LeaseID+")"))
			}
		}
	}
	return nil
}

// noResultsMessage distinguishes "nothing here" from "you can see nothing",
// which in a permissions system are different facts with different fixes.
func noResultsMessage(prefix string) string {
	if prefix == "/" {
		return "no secrets visible to you under / — " +
			"either none exist yet, or none fall within your grants (see `keyring whoami`)"
	}
	return fmt.Sprintf("no secrets under %s that you can read", prefix)
}

// ---------------------------------------------------------------------------
// Shared
// ---------------------------------------------------------------------------

// currentNamespace is the effective working namespace: the --namespace
// flag (already folded into COFFER_NAMESPACE by extractGlobals), then the
// COFFER_NAMESPACE environment variable, then the stored current
// namespace — loadConfig applies exactly that order, so this is one call.
// The returned name is validated by the join it feeds; a stored value a
// hand-edited config made fails there with the path rules, not silently.
func currentNamespace() string {
	return loadConfig().Namespace
}

// resolveArgPath turns a typed secret path into the canonical absolute one.
//
// Absolute (leading /) is used as typed, namespace or not. Relative joins
// the current namespace when one is set, and keeps the legacy
// root-relative reading when none is — so every script written before
// namespaces existed behaves byte-for-byte as it did, and
// `keyring namespace use prod` is a purely additive way to work.
//
// The join goes through paths.JoinNamespace + normalizeArgPath's checks
// rather than string concatenation a caller could smuggle "//" or ".."
// through: the resolved string is still validated as a whole, segment by
// segment, before it becomes a request.
func resolveArgPath(arg string) (string, error) {
	p := strings.TrimSpace(arg)
	if p == "" {
		return "", usagef("empty path — expected something like services/api/db/password")
	}
	if strings.HasPrefix(p, "/") {
		return normalizeArgPath(p)
	}
	ns := currentNamespace()
	if ns == "" {
		return normalizeArgPath(p)
	}
	joined, err := paths.JoinNamespace(ns, p)
	if err != nil {
		return "", usagef("invalid namespace %q: %v", ns, err)
	}
	return normalizeArgPath(joined)
}

// resolvePrefixArg is resolveArgPath for listing prefixes, where "" means
// "the current namespace, or /" and "/" stays the root.
func resolvePrefixArg(arg string) (string, error) {
	p := strings.TrimSpace(arg)
	if p == "" {
		if ns := currentNamespace(); ns != "" {
			return normalizePrefix(ns)
		}
		return "/", nil
	}
	if strings.HasPrefix(p, "/") {
		return normalizePrefix(p)
	}
	if ns := currentNamespace(); ns != "" {
		return normalizePrefix(ns + "/" + p)
	}
	return normalizePrefix(p)
}

// normalizePrefix validates a path given as a prefix argument.
//
// Separate from normalizeArgPath because a prefix and a secret are named by
// different rules, and getting that backwards breaks the most common
// invocation there is: `keyring ls /`. The root is a valid prefix — it is
// what "everything I can see" means — while `keyring get /` is meaningless,
// so the trailing-slash rejection that protects `get` must not apply here.
//
// A trailing slash on a non-root prefix is stripped rather than refused. The
// server's own ValidatePrefix does the same, so `/services/` and `/services`
// already name one grant there; refusing one of the two spellings client-side
// would make the CLI disagree with the thing it is talking to, for a
// difference nobody can observe.
//
// The remaining checks are shared with normalizeArgPath through
// checkSegments. What is deliberately NOT shared is the server's validator:
// this function has to reject a bad path on its own, before any request is
// made, because the whole value of client-side validation is that
// `keyring set /a//b` fails as exit 2 in the shell that typed it instead of
// as a 400 the person has to go and read a server log to understand. It does
// import the alphabet and the limits rather than restating them, though —
// two copies of the segment alphabet is how the CLI ends up accepting a path
// the server refuses, which is the one disagreement that costs a person a
// round trip and an error message about a character they were told was fine.
func normalizePrefix(arg string) (string, error) {
	p := strings.TrimSpace(arg)
	if p == "" {
		return "/", nil
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if p == "/" {
		return "/", nil
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		// Was only slashes: `///` is not a prefix anyone means.
		return "", usagef("invalid prefix %q: must be / or a path like /services", arg)
	}
	if err := checkSegments(p); err != nil {
		return "", err
	}
	return p, nil
}

// normalizeArgPath validates a path given as a positional argument.
//
// It runs the same rules the server does — no leading slash required, no
// `..`, no `//`, no character outside the segment alphabet — so that a bad
// path fails here with a usage error instead of round-tripping as a 400 from
// the server. The server still checks: this is a courtesy, not the control.
func normalizeArgPath(arg string) (string, error) {
	p := strings.TrimSpace(arg)
	if p == "" {
		return "", usagef("empty path — expected something like services/api/db/password")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	// The checks below mirror internal/paths. The alphabet and the bounds are
	// imported from there rather than restated, so the two cannot disagree
	// about what a path may contain; the shape checks (a leading slash, a
	// trailing slash) are applied locally because they are the ones the
	// server will not see — it only ever receives an already-formed path.
	if strings.Contains(p, "//") {
		return "", usagef("invalid path %q: must not contain //", p)
	}
	if strings.HasSuffix(p, "/") {
		return "", usagef("invalid path %q: must not end with / — "+
			"that names a prefix, which `keyring ls` takes", p)
	}
	if err := checkSegments(p); err != nil {
		return "", err
	}
	return p, nil
}

// checkSegments applies the rules every segment shares: no empty segment, no
// `.` or `..`, nothing outside the alphabet, and within the length bounds.
//
// One function rather than a copy in each of the two normalizers above. They
// differ only in whether a trailing slash is an error, and duplicating the
// per-segment loop is how a rule gets added to one and forgotten in the other
// — which for the alphabet means a path the CLI accepts and the server
// refuses.
//
// Errors come back as usageError, so a bad segment is exit 2 whether it
// arrived as a secret path or as a listing prefix.
func checkSegments(p string) error {
	segments := strings.Split(strings.Trim(p, "/"), "/")
	if len(segments) > paths.MaxSegments {
		return usagef("invalid path %q: %d segments is more than the %d allowed",
			p, len(segments), paths.MaxSegments)
	}
	for _, seg := range segments {
		if seg == "" {
			return usagef("invalid path %q: empty segment", p)
		}
		if seg == "." || seg == ".." {
			return usagef("invalid path %q: segment %q is not allowed — "+
				"paths are literal, never resolved", p, seg)
		}
		if len(seg) > paths.MaxSegmentLength {
			return usagef("invalid path %q: segment %q is longer than the %d allowed",
				p, seg, paths.MaxSegmentLength)
		}
		for i := 0; i < len(seg); i++ {
			b := seg[i]
			// Control characters are called out separately from the rest of
			// the alphabet because the message matters: "contains a control
			// character" tells someone their path has a newline in it, and a
			// path that reads as a control character is almost always a shell
			// quoting mistake they can fix.
			if b <= 0x20 || b == 0x7f {
				return usagef("invalid path %q: segment %q contains a control character", p, seg)
			}
			if !segmentByteAllowed(b) {
				return usagef("invalid path %q: %q is not allowed in a segment — "+
					"a segment may contain ASCII letters, digits, %s and %s", p, string(b), ".", "_")
			}
		}
	}
	if len(p) > paths.MaxPathLength {
		return usagef("invalid path %q: %d bytes is longer than the %d allowed",
			p, len(p), paths.MaxPathLength)
	}
	return nil
}

// segmentByteAllowed mirrors internal/paths.allowed.
//
// It is asked of internal/paths for the answer rather than kept as its own
// switch, and that is the point: the server is the authority on what a path
// may contain, and a client that maintains a second opinion is a client that
// will eventually disagree with it. paths.AllowedByte is exported for exactly
// this caller — the CLI has to reject the path before it becomes a request,
// and reimplementing the rule to do so is how the two drift.
func segmentByteAllowed(b byte) bool { return paths.AllowedByte(b) }

// escapePath percent-encodes each segment of an already-validated path.
//
// Path segments are escaped individually rather than the whole string, so
// the separating slashes survive. Escape-path encoding is used because it
// treats `/` as structural — `a/b` and `a%2Fb` stay distinct — which matters
// here since the server's routing and the ACL both treat a slash as a
// boundary, and a form that collapsed them would let one path be checked
// against another.
//
// On a valid path this is now the identity function: the segment alphabet is
// letters, digits, `.` and `_`, and all four are unreserved in RFC 3986, so
// nothing a user can type is rewritten on the way out. It still encodes,
// because encoding an untrusted string correctly is not a property worth
// having only while the current alphabet happens to cooperate — and the day
// someone widens the alphabet, the request that silently stopped being
// encoded is the one nobody would notice.
func escapePath(path string) string {
	trimmed := strings.TrimPrefix(path, "/")
	segs := strings.Split(trimmed, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// unescapePath reverses escapePath, recovering the segments the server does.
//
// It exists so escapePath's behaviour can be asserted as a round trip rather
// than against a table someone typed: a property check catches a case the
// table forgot, which for percent-encoding is the usual way a bug survives.
func unescapePath(escaped string) (string, error) {
	segs := strings.Split(escaped, "/")
	for i, s := range segs {
		got, err := url.PathUnescape(s)
		if err != nil {
			return "", err
		}
		segs[i] = got
	}
	return strings.Join(segs, "/"), nil
}

// explainSecretError turns the common failures into instructions.
func explainSecretError(err error, path, server string) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch apiErr.Status {
	case 410:
		return fmt.Errorf("expired: %s (%w)", apiErr.Message, err)
	case 404:
		return fmt.Errorf("secret not found or not accessible: %q on %s (%w)", path, server, err)
	case 403:
		return fmt.Errorf("denied: %s (%s) — ask an administrator for a grant covering this path",
			apiErr.Message, server)
	case 401:
		return fmt.Errorf("your session was rejected — run `keyring login` again (%w)", err)
	default:
		return err
	}
}

func isNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == 404
}

// isBarePasswordField reports whether asking for `field` on a value that is
// not a bundle should return the value itself.
//
// Only `password`, and only for a value that is not a JSON object — a bundle
// that happens to lack the key asked for is a real error and still reports the
// keys it does have. Widening this to any field name would make `--field
// cert` return an entire certificate bundle, which is not an answer to any
// question anybody asked.
func isBarePasswordField(field, value string) bool {
	return field == "password" && strings.TrimSpace(value) != ""
}

// isTerminalStdin reports whether stdin is a terminal.
//
// It decides whether a missing value should be prompted for (interactive) or
// read (piped), which is the difference between `keyring set p` being
// interactive and being a hang.
func isTerminalStdin() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// confirmChange asks before an irreversible change, and refuses when there is
// nobody to ask.
//
// The non-TTY branch is the important one. An earlier version prompted
// unconditionally when stdin was not a terminal, which meant
// `echo "$pwd" | keyring set p` over an existing path read the confirmation
// from a stdin that had already been consumed, got EOF, and reported
// "aborted" — a script could never overwrite anything and never learned that
// --force was the answer. Refusing with the instruction instead turns a
// silent dead end into a one-word fix.
//
// It is also why --json suppresses the prompt: a JSON consumer has nowhere
// to put a question, and answering one on its behalf would be a guess.
func confirmChange(question, doing string) error {
	if out.JSON {
		return usagef("%s needs confirmation, which --json cannot ask for — pass --force", doing)
	}
	if !isTerminalStdin() {
		return usagef("%s — no terminal to ask, so pass --force to confirm it", doing)
	}
	confirmed, err := promptConfirm(question)
	if err != nil {
		return err
	}
	if !confirmed {
		return usagef("aborted — nothing changed")
	}
	return nil
}

// promptConfirm asks a yes/no question and defaults to no.
//
// Defaulting to no means an accidental Enter — the reflex after typing a
// long path — leaves everything unchanged. It reads from stdin rather than a
// terminal device so it is testable, and the newline the terminal suppressed
// is printed by hand afterwards.
func promptConfirm(question string) (bool, error) {
	fmt.Fprint(os.Stderr, question)
	var answer string
	if _, err := fmt.Fscanln(os.Stdin, &answer); err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintln(os.Stderr)
		return false, nil
	}
	// The terminal suppressed the newline when the key was pressed, so it
	// has to be printed here or the next line of output — which may be an
	// error — starts on the prompt's line.
	fmt.Fprintln(os.Stderr)
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes", nil
}

// dash renders an empty cell as an em dash, so a blank in a column reads as
// "no value" rather than as a misaligned row.
func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return dim("—")
	}
	return s
}

// labelled prints an aligned `label   value` pair.
//
// The padding is measured against the label only, and the widest label in a
// block is what every line pads to — without it, `whoami` prints "user" and
// "session expires" at different indents and the block stops reading as one
// thing. Alignment is what makes a handful of key/value lines look like a
// report instead of an accidental list.
func labeled(width int, label, value string) {
	fmt.Printf("%-*s  %s\n", width, dim(label), value)
}

// labelWidth returns the padding width for a set of labels.
func labelWidth(labels ...string) int {
	w := 0
	for _, l := range labels {
		if len(l) > w {
			w = len(l)
		}
	}
	return w
}

// mustMarshal is json.Marshal for responses that are already known-good JSON
// the CLI just decoded. Marshalling a struct it unmarshalled from valid JSON
// cannot realistically fail, and a panic here would be a clearer bug report
// than a nil dereference three frames later.
func mustMarshal(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("re-encode response: %v", err))
	}
	return raw
}
