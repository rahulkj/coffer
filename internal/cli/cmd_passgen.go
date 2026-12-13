package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/rahulkj/coffer/internal/credtype"
	"github.com/rahulkj/coffer/internal/rng"
)

// ---------------------------------------------------------------------------
// Generating and rotating secrets
// ---------------------------------------------------------------------------
//
// Three commands touch this file's subject, and the division between them is
// worth stating because it is the whole design:
//
//	passgen   mint a value; optionally store it, optionally show it
//	set       store a value; with --generate, mint it here instead
//	rotate    replace the value at an existing path, keeping everything else
//
// The question each one answers is different. `passgen` is about producing a
// secret. `rotate` is about replacing one that already exists, which means
// the stored value's *shape* matters — see rotateValue for why replacing a
// username/password bundle's password while discarding its username is a
// data-loss bug and not a style choice.

// ---------------------------------------------------------------------------
// The wire
// ---------------------------------------------------------------------------

// generateRequest is the body of POST /api/v1/secrets/generate.
//
// Field names match the server exactly; if one is renamed here and not there
// the endpoint answers 400 with "unknown field", which is a worse failure
// than it looks because it names neither side.
type generateRequest struct {
	Path      string `json:"path"`
	Length    int    `json:"length,omitempty"`
	Alphabet  string `json:"alphabet,omitempty"`
	Symbols   bool   `json:"symbols,omitempty"`
	Username  string `json:"username,omitempty"`
	Type      string `json:"type,omitempty"`
	Note      string `json:"note,omitempty"`
	Reveal    bool   `json:"reveal,omitempty"`
	Overwrite bool   `json:"overwrite,omitempty"`
}

// generateDoc is the server's answer.
//
// Value is absent unless the request asked for it — so the struct cannot tell
// you "the value is empty" from "the server declined to say", which is the
// distinction that matters when a caller is checking whether it just learned a
// credential it was never supposed to see.
type generateDoc struct {
	Path      string `json:"path"`
	Version   int    `json:"version"`
	Note      string `json:"note,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
	UpdatedBy string `json:"updated_by"`
	Value     string `json:"value,omitempty"`
	Alphabet  string `json:"alphabet,omitempty"`
	Length    int    `json:"length,omitempty"`
}

// ---------------------------------------------------------------------------
// passgen
// ---------------------------------------------------------------------------

// cmdPassgen mints a password.
//
// With --store it mints it on the server and does not ask for the value back.
// That is the default and it is the point: a token minted for a service
// should be a value the operator never handles, because every copy is a copy
// that has to be rotated when it leaks. `--show` asks for it once, for the
// cases where a human genuinely has to type it — a database password you are
// about to configure by hand.
//
// With --local the value is generated here and sent as a PUT, which means it
// crosses the network in the request body. It exists for two honest reasons:
// minting something you intend to read, and minting something while the server
// is not reachable. Nothing else.
func cmdPassgen(fs *flag.FlagSet, args []string) error {
	var (
		length   = fs.Int("length", 0, "how many characters to generate (default 24, minimum 12, maximum 1024)")
		alphabet = fs.String("alphabet", "", "character set: readable (default), alnum, hex, base64")
		symbols  = fs.Bool("symbols", false, "add punctuation to the set — for systems that demand a special character")
		store    = fs.String("store", "", "store the generated value at this path in Coffer")
		username = fs.String("username", "", "store as a username+password bundle instead of a bare value")
		note     = fs.String("note", "", "free-text note stored alongside the value")
		show     = fs.Bool("show", false, "print the generated value to stdout (it is not printed otherwise)")
		local    = fs.Bool("local", false, "generate here and send it as a PUT instead of asking the server to mint it")
		force    = fs.Bool("force", false, "replace an existing value without confirmation")
	)
	fs.IntVar(length, "L", 0, "same as --length")
	fs.StringVar(username, "u", "", "same as --username")
	fs.StringVar(note, "n", "", "same as --note")
	fs.BoolVar(force, "y", false, "same as --force")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usagef("usage: keyring passgen [--length N] [--alphabet A] [--symbols]\n" +
			"                 keyring passgen --store <path> [--show] [--username U] [--force]\n" +
			"                 keyring passgen --store <path> --local   # generated here, sent as a PUT")
	}

	opts, err := generationOptions(*length, *alphabet, *symbols)
	if err != nil {
		return err
	}

	// No --store: the value is the output, and no server is involved at all.
	// Generating a password must work with no session, no network and no
	// Coffer — it is the operation you reach for when nothing else works.
	if *store == "" {
		value, err := rng.Password(opts)
		if err != nil {
			return err
		}
		out.Raw(value)
		return nil
	}

	path, err := resolveArgPath(*store)
	if err != nil {
		return err
	}
	if *username != "" && *username == *store {
		return usagef("--username is the same string as --store — a username is not a path")
	}

	if *local {
		return passgenLocal(path, opts, *username, *note, *show, *force)
	}
	return passgenRemote(path, opts, *username, *note, *show, *force)
}

// generationOptions resolves the three shape flags, validating the alphabet
// before anything is generated or sent.
//
// Validated here rather than only server-side so `keyring passgen --alphabet
// hexo` fails at exit 2 with the list of real names, instead of at exit 1
// after a round trip with a message written for an HTTP client.
func generationOptions(length int, alphabet string, symbols bool) (rng.Options, error) {
	a, err := rng.ParseAlphabet(alphabet)
	if err != nil {
		return rng.Options{}, usagef("%v", err)
	}
	// Bounds are checked by the generator, but checking here as well means the
	// offline path (`passgen --length 4`) reports a usage error rather than
	// an ordinary failure — the invocation is what is wrong, and exit 2 is
	// the code that says so.
	if length != 0 && length < rng.MinLength {
		return rng.Options{}, usagef("--length %d is below the %d-character minimum", length, rng.MinLength)
	}
	if length > rng.MaxLength {
		return rng.Options{}, usagef("--length %d is above the %d-character maximum", length, rng.MaxLength)
	}
	if symbols && a == rng.AlphabetHex {
		return rng.Options{}, usagef("--symbols with --alphabet hex adds punctuation, which is no longer hex — " +
			"use --alphabet readable or alnum if you want symbols")
	}
	return rng.Options{Length: length, Alphabet: a, Symbols: symbols}, nil
}

// passgenRemote asks the server to mint the value.
//
// The value is never sent in the request and, without --show, never comes
// back. That is the whole reason this path exists instead of a local
// generation followed by a PUT.
func passgenRemote(path string, opts rng.Options, username, note string, show, force bool) error {
	cfg, client, err := authedClient()
	if err != nil {
		return err
	}
	existed, err := confirmReplace(client, path, force, "replace an existing secret")
	if err != nil {
		return err
	}

	req := generateRequest{
		Path:     path,
		Length:   opts.Length,
		Alphabet: opts.Alphabet.String(),
		Symbols:  opts.Symbols,
		Username: username,
		Type:     mintedType(username),
		Note:     note,
		Reveal:   show,
		// `existed`, not `existed || force`. The flag decides whether to ask
		// the question; the answer decides whether the server is allowed to
		// replace anything. Conflating them makes `passgen --store` on a NEW
		// path --force send "replace this" for a path that does not exist
		// yet, which the server refuses — correctly, since a command that says
		// "replace" should never be the thing that created a credential.
		Overwrite: existed,
	}
	raw, err := client.Post("/api/v1/secrets/generate", req)
	if err != nil {
		return explainGenerateError(err, path, cfg.Server)
	}

	var doc generateDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		// The value was stored. Reporting a failure would be wrong, and a
		// script that treats this as an error may retry — and the retry would
		// rotate a credential that is already live.
		out.Say("%s stored %s (version unknown — the server's acknowledgement was unreadable)",
			green("✓"), bold(path))
		return nil
	}

	if show && doc.Value != "" {
		out.Raw(doc.Value)
	}
	reportMinted(doc, show)
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

// mintedType names the type of a generated credential: a username makes it a
// `user`, and no username makes it a `password`.
func mintedType(username string) string {
	if username != "" {
		return string(credtype.User)
	}
	return string(credtype.Password)
}

// passgenLocal generates here and stores it with a PUT.
//
// The value crosses the network in the request body. That is the cost, stated
// here rather than discovered: this path is for minting something you intend
// to read, and for minting while the generate endpoint is unreachable.
func passgenLocal(path string, opts rng.Options, username, note string, show, force bool) error {
	value, err := rng.Password(opts)
	if err != nil {
		return err
	}
	stored := value
	if username != "" {
		blob, err := encodeBundle(map[string]string{"username": username, "password": value})
		if err != nil {
			return err
		}
		stored = blob
	}

	saved, readable, err := storeValueAt(path, mintedType(username), stored, note, force)
	if err != nil {
		return err
	}
	if show {
		out.Raw(value)
	}
	if !readable {
		out.Say("%s stored %s (version unknown — the server's acknowledgement was unreadable)",
			green("✓"), bold(path))
		return nil
	}
	if show {
		// The value already went to stdout; one line of confirmation on
		// stderr is still worth it, because it names the version and so says
		// what was replaced.
		out.Say("%s stored %s %s", green("✓"), bold(path), dim(describeVersion(saved)))
		return nil
	}
	reportLocalMinted(path, saved, readable, opts, username)
	return nil
}

func reportMinted(doc generateDoc, shown bool) {
	shape := fmt.Sprintf("%d chars, %s alphabet", doc.Length, doc.Alphabet)
	if username := bundleUsername(doc); username != "" {
		shape += ", with username " + username
	}
	line := fmt.Sprintf("%s stored %s %s %s", green("✓"), bold(doc.Path),
		dim("version "+fmt.Sprint(doc.Version)), dim(shape))
	if !shown {
		// Say plainly that the value exists and was not displayed. Someone
		// who ran `passgen --store` expecting to see a password and saw
		// nothing should be able to tell that the command worked.
		line += "\n  " + dim("the value was not shown; read it with `keyring get "+doc.Path+" --raw`")
	}
	out.Say("%s", line)
}

func reportLocalMinted(path string, saved secretDoc, _ bool, opts rng.Options, username string) {
	shape := fmt.Sprintf("%d chars, %s alphabet", optsLength(opts), opts.Alphabet)
	if username != "" {
		shape += ", with username " + username
	}
	out.Say("%s stored %s %s %s", green("✓"), bold(path),
		dim(describeVersion(saved)), dim(shape))
}

func optsLength(o rng.Options) int {
	if o.Length == 0 {
		return rng.DefaultLength
	}
	return o.Length
}

// bundleUsername returns the username from a stored bundle, or "" — used only
// to make the confirmation line describe what was stored, and tolerant of a
// non-bundle because by this point the value is already stored either way.
func bundleUsername(doc generateDoc) string {
	fields, ok := decodeBundle(doc.Value)
	if !ok {
		return ""
	}
	return fields["username"]
}

// explainGenerateError turns the generate endpoint's refusals into
// instructions.
//
// 409 is the one that matters: it is this endpoint's answer to "there is
// already something there and you did not say to replace it", which is a
// protection rather than a failure, and it needs to say so. Left as a bare
// 409 it reads like a server fault and the instinct is to retry with more
// force than the operator intended.
func explainGenerateError(err error, path, server string) error {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status == 409 {
		return fmt.Errorf("refusing to replace %q without being told to: %s\n"+
			"  pass --force to replace it — whatever is using the current value will stop working",
			path, apiErr.Message)
	}
	return explainSecretError(err, path, server)
}

// ---------------------------------------------------------------------------
// rotate
// ---------------------------------------------------------------------------

// cmdRotate replaces the value at an existing path.
//
// The command is called "rotate" rather than being another mode of `set`
// because what it preserves is the point: the note, the bundle shape, the
// certificate's subject and SANs. `set` replaces a whole secret; this replaces
// the credential inside one and leaves the rest of it standing.
func cmdRotate(fs *flag.FlagSet, args []string) error {
	var (
		kind     = fs.String("kind", "", "what to rotate: password (default when the value is not a cert bundle), cert")
		length   = fs.Int("length", 0, "characters for a generated password (default 24, minimum 12, maximum 1024)")
		alphabet = fs.String("alphabet", "", "character set for a generated password: readable (default), alnum, hex, base64")
		symbols  = fs.Bool("symbols", false, "add punctuation to the generated password's character set")
		note     = fs.String("note", "", "replace the stored note as well (by default the note is kept)")
		show     = fs.Bool("show", false, "print the new value to stdout")
		local    = fs.Bool("local", false, "generate the password here and send it as a PUT")
		force    = fs.Bool("force", false, "rotate without confirmation")

		cn      = fs.String("cn", "", "override the certificate's Common Name")
		dns     = newMultiFlag()
		ips     = newMultiFlag()
		days    = fs.Int("days", 0, "override the certificate's validity period, in days")
		keyType = fs.String("key-type", "", "override the certificate's key type: rsa or ecdsa")
		outCert = fs.String("out-cert", "", "write the new certificate PEM to this file")
		outKey  = fs.String("out-key", "", "write the new private key PEM to this file")
		caCert  = fs.String("ca-cert", "", "CA certificate PEM to sign with (optional)")
		caKey   = fs.String("ca-key", "", "CA private key PEM to sign with (optional)")
		caPath  = fs.String("ca-path", "", "read the CA cert+key from this path in Coffer (optional)")
	)
	fs.Var(dns, "dns", "override the certificate's SAN DNS names, repeatable")
	fs.Var(ips, "ip", "override the certificate's SAN IP addresses, repeatable")
	fs.IntVar(length, "L", 0, "same as --length")
	fs.StringVar(note, "n", "", "same as --note")
	fs.BoolVar(force, "y", false, "same as --force")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring rotate <path> [--kind password|cert] [--length N] [--force]\n" +
			"       keyring rotate /prod/tls/wildcard          # re-issues the certificate as stored\n" +
			"       keyring rotate /prod/tls/leaf --ca-path /prod/tls/ca\n" +
			"       keyring rotate /tokens/api --length 64 --show")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}
	if strings.ToLower(*kind) != "" &&
		strings.ToLower(*kind) != "password" && strings.ToLower(*kind) != "cert" {
		return usagef("--kind must be password or cert, got %q", *kind)
	}
	if (*caCert != "" || *caKey != "") && *caPath != "" {
		return usagef("--ca-path cannot be combined with --ca-cert/--ca-key — the CA is either in Coffer or in a file, not both")
	}
	caPathResolved := *caPath
	if caPathResolved != "" {
		resolved, err := resolveArgPath(caPathResolved)
		if err != nil {
			return err
		}
		caPathResolved = resolved
	}

	cfg, client, err := authedClient()
	if err != nil {
		return err
	}

	// Read before writing. Rotation needs the old value twice over: once to
	// know what kind of thing it is, and once for a certificate to recover
	// its parameters from. It also means a path that does not exist fails
	// here, as a 404, instead of silently becoming a new secret — which is
	// how a typo in a rotation script leaves you holding two credentials and
	// using neither.
	doc, err := fetchSecret(client, path)
	if err != nil {
		if isNotFound(err) {
			return fmt.Errorf("nothing to rotate at %q on %s\n"+
				"  `rotate` replaces an existing value; to create one, use `keyring passgen --store %s`",
				path, cfg.Server, path)
		}
		return explainSecretError(err, path, cfg.Server)
	}
	fields, isBundle := decodeBundle(doc.Value)
	typ := storedType(doc)

	resolved := strings.ToLower(*kind)
	if resolved == "" {
		if _, hasCert := fields["cert"]; isBundle && hasCert {
			resolved = "cert"
			out.Say("%s %s holds a certificate bundle — re-issuing the certificate as stored",
				dim("·"), bold(path))
		} else {
			resolved = "password"
			out.Say("%s %s holds a %s — generating a replacement",
				dim("·"), bold(path), bundleKind(fields, isBundle))
		}
	}

	// The overwrite is confirmed inside the two rotate functions, after they
	// have validated what they are about to rotate. Asking "may I replace
	// this?" and only then discovering there is nothing here to replace is a
	// question the CLI already knows the answer to, and answering it first is
	// what makes the refusal legible.
	if resolved == "cert" {
		return rotateCertificate(client, cfg, path, fields, isBundle, typ, *force, certOverrides{
			cn: *cn, dns: dns.specs, ips: ips.specs, days: *days, keyType: *keyType,
			outCert: *outCert, outKey: *outKey,
			caCert: *caCert, caKey: *caKey, caPath: caPathResolved,
		})
	}
	opts, err := generationOptions(*length, *alphabet, *symbols)
	if err != nil {
		return err
	}
	return rotatePassword(client, cfg, path, fields, isBundle, typ, *force, passwordOverrides{
		opts: opts, note: *note, show: *show, local: *local,
	})
}

// storedType is the type to write back when a command replaces a value in
// place.
//
// A row from before types existed carries the column default, `value`, even
// when its contents are a certificate bundle. Asking the value what it is
// keeps a rotation from demoting that certificate to an opaque string; an
// explicitly typed row is left exactly as it was.
func storedType(doc secretDoc) string {
	if doc.Type != "" && doc.Type != string(credtype.Value) {
		return doc.Type
	}
	return string(credtype.Infer(doc.Value))
}

type passwordOverrides struct {
	opts  rng.Options
	note  string
	show  bool
	local bool
}

// rotatePassword replaces the password in a value, keeping everything else.
//
// The shape rule is the important part. A value that is a bundle containing a
// `password` gets a new password and keeps its other fields; a value that is
// a bare string gets a new bare string. Both because that is what the caller
// meant, and because the alternative is data loss: replacing
// `{"username": "api", "password": "..."}` with a bare string destroys a
// username nobody asked to lose, and the service it belonged to stops
// authenticating with no indication that this command was why.
func rotatePassword(client *Client, cfg Config, path string, fields map[string]string, isBundle bool, typ string, force bool, ov passwordOverrides) error {
	if isBundle {
		if _, hasPassword := fields["password"]; !hasPassword {
			return usagef("%s is a bundle with no password field (it has %s) — there is no password here to rotate\n"+
				"  to replace the whole value, use `keyring set %s ...`", path, strings.Join(sortedKeys(fields), ", "), path)
		}
		if _, hasCert := fields["cert"]; hasCert {
			return usagef("%s looks like a certificate bundle — rotate it as one with `keyring rotate %s --kind cert`",
				path, path)
		}
		if !ov.local {
			// The server's generate endpoint replaces a whole value, and its
			// request has no field for "keep these other entries". Rotating
			// this bundle there would silently discard the username — and a
			// service that stops authenticating, with nothing in the log
			// pointing at the command that did it, is the worst outcome this
			// tool has available.
			//
			// So the flag is not a preference here, it is the only correct
			// spelling, and the message says so rather than letting someone
			// find out by losing a credential.
			return usagef("%s is a %s bundle, and rotating it needs --local\n"+
				"  the server replaces the whole value and cannot be asked to keep the other fields, "+
				"so rotating it there would discard the username", path, bundleKind(fields, isBundle))
		}
	}

	// Every shape check has passed; now it is fair to ask whether to replace.
	if _, err := confirmReplace(client, path, force, "rotate a secret"); err != nil {
		return err
	}

	if !ov.local {
		// Minted server-side. Overwrite is set because the path was confirmed
		// to exist above — rotate has nothing else to do.
		raw, err := client.Post("/api/v1/secrets/generate", generateRequest{
			Path:      path,
			Length:    ov.opts.Length,
			Alphabet:  ov.opts.Alphabet.String(),
			Symbols:   ov.opts.Symbols,
			Type:      string(credtype.Password),
			Reveal:    ov.show,
			Overwrite: true,
		})
		if err != nil {
			return explainGenerateError(err, path, cfg.Server)
		}
		var gen generateDoc
		if err := json.Unmarshal(raw, &gen); err != nil {
			return fmt.Errorf("the value was rotated but the server's acknowledgement was unreadable: %w", err)
		}
		if ov.show && gen.Value != "" {
			out.Raw(gen.Value)
		}
		out.Say("%s rotated %s %s %s", green("✓"), bold(path),
			dim("version "+fmt.Sprint(gen.Version)),
			dim(fmt.Sprintf("%d chars, %s alphabet", gen.Length, gen.Alphabet)))
		if !ov.show {
			out.Say("  %s", dim("the new value was not shown; read it with `keyring get "+path+" --raw`"))
		}
		return nil
	}

	// Local: the bundle is rebuilt here, because the server's generate
	// endpoint would replace the whole value and there is no way to ask it for
	// "a new password in this bundle".
	value, err := rng.Password(ov.opts)
	if err != nil {
		return err
	}
	stored := value
	if isBundle {
		next := make(map[string]string, len(fields))
		for k, v := range fields {
			next[k] = v
		}
		next["password"] = value
		if stored, err = encodeBundle(next); err != nil {
			return err
		}
	}
	saved, readable, err := putValue(client, path, typ, stored, ov.note, nil)
	if err != nil {
		return explainSecretError(err, path, cfg.Server)
	}
	if ov.show {
		out.Raw(value)
	}
	if !readable {
		out.Say("%s rotated %s (version unknown — the server's acknowledgement was unreadable)",
			green("✓"), bold(path))
		return nil
	}
	kind := "a bare password"
	if isBundle {
		kind = "the password, keeping " + describeKept(fields, "password")
	}
	out.Say("%s rotated %s %s %s", green("✓"), bold(path),
		dim(describeVersion(saved)), dim("replaced "+kind))
	return nil
}

// describeKept names the fields a rotation preserved, so the confirmation says
// what survived rather than leaving the reader to check.
func describeKept(fields map[string]string, except string) string {
	var kept []string
	for k := range fields {
		if k != except {
			kept = append(kept, k)
		}
	}
	sortStrings(kept)
	switch len(kept) {
	case 0:
		return "nothing else"
	case 1:
		return kept[0]
	default:
		return strings.Join(kept, ", ")
	}
}

// sortedKeys returns a bundle's field names in a stable order, for messages.
//
// Sorted rather than map order: an error message that lists a bundle's fields
// in a different order on every run is one nobody can compare against a
// remembered one, and the whole point of naming them is that the reader is
// looking for the one they expected.
func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sortStrings(out)
	return out
}

// bundleKind describes a stored value in one phrase, for the confirmation a
// rotation prints before it does anything.
func bundleKind(fields map[string]string, isBundle bool) string {
	if !isBundle {
		return "bare password"
	}
	if _, ok := fields["username"]; ok {
		return "username+password bundle"
	}
	return "bundle"
}

type certOverrides struct {
	cn      string
	dns     []string
	ips     []string
	days    int
	keyType string
	outCert string
	outKey  string
	caCert  string
	caKey   string
	caPath  string
}

// rotateCertificate re-issues the certificate stored at a path.
//
// The parameters come from the stored certificate, so the command is the path
// and nothing else. Anything given explicitly wins — a rotation where you
// cannot also change the validity period is a rotation you have to do twice.
func rotateCertificate(client *Client, cfg Config, path string, fields map[string]string, isBundle bool, typ string, force bool, ov certOverrides) error {
	if !isBundle {
		return usagef("%s does not hold a certificate bundle — its value is a plain string, "+
			"so there are no SANs or key type to recover\n"+
			"  if it really is a certificate, re-create it with `keyring certgen --store %s`", path, path)
	}
	certPEM, ok := fields["cert"]
	if !ok {
		return usagef("%s is a bundle with no cert field (it has %s) — there is no certificate here to rotate",
			path, strings.Join(sortedKeys(fields), ", "))
	}

	params, err := certParamsFrom([]byte(certPEM))
	if err != nil {
		return usagef("%v", err)
	}

	// Overrides, applied one at a time and only when given. `--dns` replaces
	// the SAN list rather than adding to it: a rotation that merged the new
	// names with the old would make removing a hostname impossible, and the
	// SAN list is the one part of a certificate people need to be able to
	// take things off.
	if ov.cn != "" {
		params.cn = ov.cn
	}
	if ov.dns != nil {
		params.dnsNames = ov.dns
	}
	if ov.ips != nil {
		params.ips = parseIPs(ov.ips)
	}
	if ov.days > 0 {
		params.days = ov.days
	}
	if ov.keyType != "" {
		params.keyType = ov.keyType
	}

	caCertPEM, caKeyPEM, err := readCAPair(ov.caCert, ov.caKey)
	if err != nil {
		return err
	}
	switch {
	case ov.caPath != "":
		if caCertPEM, caKeyPEM, err = readCAPairFromStore(client, ov.caPath); err != nil {
			return err
		}
	case len(caCertPEM) == 0 && fields["ca"] != "":
		// The stored bundle carries a CA, so this is a CA-signed leaf. It
		// cannot be re-signed without that CA's private key, which is not in
		// this bundle — by design, a bundle stores the CA's certificate so a
		// reader can verify, not its key so anyone can mint.
		//
		// Re-signing self instead would be the wrong answer twice over: the
		// result would not chain to the CA anything already trusts, and it
		// would look like a successful rotation while being a different kind
		// of certificate entirely.
		return usagef("%s was signed by a CA, and its private key is not in the bundle — "+
			"pass --ca-path <path in Coffer> or --ca-cert/--ca-key to re-sign with the same CA", path)
	}

	// Every check has passed and a valid spec is in hand; now it is fair to
	// ask whether to replace what is there.
	if _, err := confirmReplace(client, path, force, "rotate a secret"); err != nil {
		return err
	}

	// A new key every time. Reusing the stored one would make the rotation a
	// no-op for anyone who obtained the old private key, which is the entire
	// reason to rotate a certificate.
	spec := certSpec{
		cn:        params.cn,
		dnsNames:  params.dnsNames,
		ipAddrs:   params.ips,
		days:      params.days,
		keyType:   params.keyType,
		org:       params.org,
		caCertPEM: caCertPEM,
		caKeyPEM:  caKeyPEM,
	}
	if err := spec.validate(); err != nil {
		return err
	}
	newCert, newKey, err := spec.issue()
	if err != nil {
		return err
	}
	if err := writeCertFiles(newCert, newKey, ov.outCert, ov.outKey); err != nil {
		return err
	}

	// Replace cert and key; keep every other field, including `ca`. The
	// bundle may hold things this command knows nothing about, and a rotation
	// that rebuilt it from two known fields would drop them.
	next := make(map[string]string, len(fields))
	for k, v := range fields {
		next[k] = v
	}
	next["cert"] = string(newCert)
	next["key"] = string(newKey)
	bundle, err := encodeBundle(next)
	if err != nil {
		return err
	}
	saved, readable, err := putValue(client, path, typ, bundle, "", nil)
	if err != nil {
		return explainSecretError(err, path, cfg.Server)
	}
	if !readable {
		out.Say("%s rotated %s (version unknown — the server's acknowledgement was unreadable)",
			green("✓"), bold(path))
		return nil
	}
	summary := fmt.Sprintf("%s, %d days, %s key", params.cn, params.days, params.keyType)
	if len(params.dnsNames) > 0 {
		summary += ", SANs " + strings.Join(params.dnsNames, " ")
	}
	if len(caCertPEM) > 0 {
		summary += ", CA-signed"
	}
	out.Say("%s rotated %s %s", green("✓"), bold(path), dim(describeVersion(saved)))
	out.Say("  %s", dim(summary))
	if len(next) > 2 {
		out.Say("  %s", dim("kept "+describeKept(next, "cert")))
	}
	return nil
}

// ---------------------------------------------------------------------------
// Shared: writing a value back
// ---------------------------------------------------------------------------

// storeValueAt PUTs a value at a path, asking first if anything is there.
//
// Returns the server's document, whether that document was readable, and an
// error only when nothing was stored. The readability flag is separate because
// the write having succeeded is the fact that matters: a caller that treats an
// unreadable acknowledgement as a failure will retry, and retrying a rotation
// is not a no-op.
func storeValueAt(path, typ, value, note string, force bool) (secretDoc, bool, error) {
	_, client, err := authedClient()
	if err != nil {
		return secretDoc{}, false, err
	}
	if _, err := confirmReplace(client, path, force, "overwrite an existing secret"); err != nil {
		return secretDoc{}, false, err
	}
	return putValue(client, path, typ, value, note, nil)
}

// putValue is storeValueAt for a caller that already holds a client and has
// already settled the overwrite question — `rotate` has, because it read the
// old value in order to know what it was rotating.
//
// Splitting them is what stops rotation from asking twice: a command whose
// entire purpose is replacing a value that is already there must not stop to
// ask whether it may.
func putValue(client *Client, path, typ, value, note string, ttlSeconds *int64) (secretDoc, bool, error) {
	body := map[string]any{"value": value}
	if typ != "" {
		body["type"] = typ
	}
	if note != "" {
		body["note"] = note
	}
	if ttlSeconds != nil {
		body["ttl_seconds"] = *ttlSeconds
	}
	raw, err := client.Put("/api/v1/secrets/"+escapePath(path), body)
	if err != nil {
		return secretDoc{}, false, err
	}
	var saved secretDoc
	if err := json.Unmarshal(raw, &saved); err != nil {
		return saved, false, nil
	}
	return saved, true, nil
}

// confirmReplace asks before an overwrite and reports whether one will happen.
//
// It returns the answer because callers need it for two different things: a
// CLI asks the question, while `passgen --store` has to tell the server it is
// allowed to replace what is there. Both need the same fetch and the same
// consent, and a script that got the first and not the second would either
// prompt pointlessly or rotate silently.
//
// A missing path is not an error and needs no confirmation — there is nothing
// to lose.
func confirmReplace(client *Client, path string, force bool, doing string) (bool, error) {
	doc, err := fetchSecret(client, path)
	switch {
	case err == nil:
		if !force {
			question := fmt.Sprintf("%q exists at version %d (updated %s by %s) — replace it? [y/N] ",
				path, doc.Version, utcStamp(doc.UpdatedAt), doc.UpdatedBy)
			if err := confirmChange(question, doing); err != nil {
				return true, err
			}
		}
		return true, nil
	case isNotFound(err):
		return false, nil
	default:
		return false, err
	}
}

// describeVersion renders the version half of a confirmation line.
func describeVersion(doc secretDoc) string {
	if doc.Version <= 0 {
		return "version unknown"
	}
	return fmt.Sprintf("version %d", doc.Version)
}

// ---------------------------------------------------------------------------
// set --generate
// ---------------------------------------------------------------------------

// generateValueForSet mints the value `keyring set --generate` stores.
//
// It is the local generator on purpose, unlike `passgen --store`. `set` is a
// command whose output contract is "the value went in"; a `set` that minted a
// value on the server would either print nothing (and the value would be
// unreachable without a second round trip) or print a secret, which breaks
// the one rule every other command here follows.
//
// The result is returned rather than printed so the caller decides. `set`
// prints it, because a person who asked for a generated password is about to
// need it, and stdout is where a secret belongs.
func generateValueForSet(o rng.Options) (string, error) { return rng.Password(o) }
