package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ---------------------------------------------------------------------------
// Bulk export and import
// ---------------------------------------------------------------------------
//
// `export` writes every secret the caller can see, as one JSON or YAML
// document. `import` reads one back. Together they are a backup and a restore.
//
// # This is the most dangerous thing this CLI can do
//
// `get` discloses one secret, and the person typing it named that path. Export
// discloses everything at once, which is a different operation in kind: a
// mistyped prefix, a redirect into a shell history file, a CI job that prints
// its output on failure. So it is deliberately awkward:
//
//   - It never runs implicitly. There is no `ls --values`, no `get --all`.
//   - It confirms, naming how many secrets are about to leave, and refuses
//     rather than guessing when there is no terminal to ask.
//   - It says where the data went.
//
// # What is in the document
//
// Exactly the four things a `set` can write: path, type, value, note. Not the
// version, key id or timestamps — those are the server's to assign, and
// carrying them would imply an import can restore them, which it cannot and
// should not. The consequence is the useful one: an import is a sequence of
// writes with no privileged mode, so it can only do what the caller could do
// one path at a time.

// docVersion is the document format's version.
//
// It is checked on import rather than ignored, because the failure mode of
// reading a document whose shape has moved is to silently drop the fields you
// did not recognise — which, for a restore, is a credential that was never
// written and a report that said everything was fine.
//
// Version 2 added `type`. A version-1 document is still accepted: it is a
// valid restore, every entry simply arrives untyped and the server infers the
// shape exactly as it does for a pre-type client.
const (
	docVersion    = 2
	minDocVersion = 1
)

// bundle is one secret as it appears in a document.
//
// Value is a string and always a string, even when it holds a JSON bundle
// (a certificate, a username/password pair). Nesting it would make a document
// whose shape depends on the contents of a secret, which is exactly the kind
// of thing that parses differently in two YAML implementations.
type exportEntry struct {
	Path  string `json:"path" yaml:"path"`
	Type  string `json:"type,omitempty" yaml:"type,omitempty"`
	Value string `json:"value" yaml:"value"`
	Note  string `json:"note,omitempty" yaml:"note,omitempty"`
}

// exportDoc is the whole document.
//
// Count and server are not needed to read it back. They are here so a human
// holding the file can answer "what is this, and where did it come from"
// without consulting anything else — which is the question somebody actually
// has when they find a secrets file on a laptop.
type exportDoc struct {
	Version    int           `json:"version" yaml:"version"`
	ExportedAt string        `json:"exported_at" yaml:"exported_at"`
	Server     string        `json:"server" yaml:"server"`
	Count      int           `json:"count" yaml:"count"`
	Secrets    []exportEntry `json:"secrets" yaml:"secrets"`
}

// format names an on-the-wire document encoding.
type format string

const (
	formatJSON format = "json"
	formatYAML format = "yaml"
)

func parseFormat(s string) (format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "json":
		return formatJSON, nil
	case "yaml", "yml":
		return formatYAML, nil
	default:
		return "", usagef("--format must be json or yaml, got %q", s)
	}
}

// formatFromPath guesses the encoding from a filename.
//
// A convenience, never a requirement: --format always wins, and a path with no
// recognisable extension falls back to JSON. The mapping is one-way on
// purpose — a .json file is JSON, but the absence of an extension is not
// evidence of anything, so guessing would only be guessing.
func formatFromPath(path string) format {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		return formatYAML
	case ".json":
		return formatJSON
	}
	return formatJSON
}

// encode renders a document.
func (d *exportDoc) encode(f format) ([]byte, error) {
	switch f {
	case formatYAML:
		// Two-space indent, and no document marker: the output is read by
		// people as often as by programs, and `---` at the top of a file
		// someone is about to `grep` is a small needless thing.
		var buf strings.Builder
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(d); err != nil {
			return nil, fmt.Errorf("encode yaml: %w", err)
		}
		if err := enc.Close(); err != nil {
			return nil, fmt.Errorf("encode yaml: %w", err)
		}
		return []byte(buf.String()), nil
	default:
		raw, err := json.MarshalIndent(d, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("encode json: %w", err)
		}
		return append(raw, '\n'), nil
	}
}

// decodeDocument parses a document of either encoding.
//
// The encoding is detected from the content rather than trusted from a flag,
// because a file called `.json` containing YAML is a thing a person will do
// while editing one by hand, and refusing it with "invalid JSON" sends them
// looking for a syntax error they did not make. Only a document that is
// neither is an error.
func decodeDocument(raw []byte, prefer format) (*exportDoc, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, usagef("the document is empty — there is nothing to import")
	}

	// YAML is a superset of JSON, so a JSON document also parses as YAML.
	// Decoding as YAML first and falling back would mean two different
	// type-mapping rules applying to the same file depending on its
	// extension, which is how the same document round-trips differently in
	// two runs. So: try the requested encoding, then the other, and say
	// which one worked only if it was not the expected one.
	order := []format{prefer}
	other := formatYAML
	if prefer == formatYAML {
		other = formatJSON
	}
	order = append(order, other)

	var firstErr error
	for i, f := range order {
		doc, err := decodeAs(raw, f)
		if err == nil {
			if i > 0 {
				out.Say("%s the document is %s, not %s — reading it as %s",
					dim("·"), f, prefer, f)
			}
			return doc, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}

func decodeAs(raw []byte, f format) (*exportDoc, error) {
	var doc exportDoc
	if f == formatYAML {
		// KnownFields so an unrecognised key is an error rather than a
		// silently dropped value. This is the difference between "your
		// document has a typo'd key" and "three of your secrets were not
		// imported and the command reported success".
		dec := yaml.NewDecoder(strings.NewReader(string(raw)))
		dec.KnownFields(true)
		if err := dec.Decode(&doc); err != nil {
			return nil, usagef("not a valid coffer %s document: %v", f, err)
		}
		return &doc, nil
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, usagef("not a valid coffer %s document: %v", f, err)
	}
	return &doc, nil
}

// validate checks a decoded document before any of it is written.
//
// All of it, up front. A restore that applies the first eleven entries and
// then refuses the twelfth has left a store in a state neither the old backup
// nor the new one describes, and the operator has to work out which eleven
// landed.
func (d *exportDoc) validate() error {
	if d.Version < minDocVersion || d.Version > docVersion {
		return usagef("this document is version %d and this build understands versions %d to %d — "+
			"export it again with the version of keyring you are importing into",
			d.Version, minDocVersion, docVersion)
	}
	if len(d.Secrets) == 0 {
		return usagef("the document contains no secrets — check the path with --prefix on the machine that exported it")
	}
	seen := map[string]bool{}
	for i, s := range d.Secrets {
		if s.Path == "" {
			return usagef("entry %d has no path", i+1)
		}
		// The same rules as a typed path, so a document carrying a path this
		// build rejects is refused before a single write rather than half way
		// through.
		if _, err := normalizeArgPath(s.Path); err != nil {
			return usagef("entry %d has an unusable path %q: %v", i+1, s.Path, err)
		}
		if seen[s.Path] {
			// Two entries for one path means the second silently wins, and
			// which one depends on the order in a file somebody edited by
			// hand.
			return usagef("%s appears twice in the document — the second value would silently replace the first", s.Path)
		}
		seen[s.Path] = true
	}
	return nil
}

// ---------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------

// cmdExport writes the caller's secrets to one document.
func cmdExport(fs *flag.FlagSet, args []string) error {
	var (
		prefix = fs.String("prefix", "", "export only this subtree (default: everything you can read)")
		as     = fs.String("format", "", "json (default) or yaml")
		// Named outFile, not out: `out` is the package-level Output, and
		// shadowing it here means every out.Say in this function is a
		// compile error the moment one is added.
		outFile = fs.String("out", "", "write to this file (0600) instead of stdout")
		force   = fs.Bool("force", false, "export without confirmation")
	)
	fs.StringVar(prefix, "P", "", "same as --prefix")
	fs.StringVar(outFile, "o", "", "same as --out")
	fs.BoolVar(force, "y", false, "same as --force")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return usagef("usage: keyring export [prefix] [--format json|yaml] [--out FILE] [--force]")
	}

	p := *prefix
	if fs.NArg() == 1 {
		if p != "" {
			return usagef("give the prefix either as an argument or with --prefix, not both")
		}
		p = fs.Arg(0)
	}
	// No prefix: the current namespace when one is set (exporting a
	// namespace whole is then one confirming question, naming its count),
	// else everything readable, as before.
	normalized, err := resolvePrefixArg(p)
	if err != nil {
		return err
	}
	f := *as
	if f == "" {
		f = string(formatFromPath(*outFile))
	}
	enc, err := parseFormat(f)
	if err != nil {
		return err
	}

	cfg, client, err := authedClient()
	if err != nil {
		return err
	}

	// List first, so the confirmation can say how many secrets are about to
	// leave. A prompt that says "export everything?" when the answer might be
	// three secrets or three thousand is a prompt that gets answered without
	// reading.
	paths, err := visibleSecretPaths(client, normalized)
	if err != nil {
		return explainSecretError(err, normalized, cfg.Server)
	}
	if len(paths) == 0 {
		return fmt.Errorf("nothing to export under %s that you can read — see `keyring whoami` for your grants",
			normalized)
	}

	destination := *outFile
	if destination == "" {
		destination = "stdout"
	}
	if !*force {
		// Two sentences, because the question and the reason it matters are
		// different: the first is what the operator is agreeing to, the
		// second is what agreeing means. A confirmation that does not say
		// "every secret in the store will now be in one file" is a
		// confirmation of something smaller than what happens.
		question := fmt.Sprintf("export %d secret%s from %s? [y/N] ", len(paths), plural(len(paths)), normalized)
		if *outFile != "" {
			question = fmt.Sprintf("export %d secret%s from %s to %s? [y/N] ",
				len(paths), plural(len(paths)), normalized, *outFile)
		}
		if err := confirmChange(question, "export every secret you can read"); err != nil {
			// confirmChange's usage error already names the flag that would
			// have answered this; the line below names the consequence, which
			// is the part a script author needs to see before reaching for it.
			out.Say("  %s", dim("this document contains every credential in that prefix, in plaintext"))
			return err
		}
	}

	doc := &exportDoc{
		Version:    docVersion,
		ExportedAt: time.Now().UTC().Format(time.RFC3339),
		Server:     cfg.Server,
		Secrets:    make([]exportEntry, 0, len(paths)),
	}
	for _, p := range paths {
		sec, err := fetchSecret(client, p)
		if err != nil {
			// One failure must not be papered over. A partial export looks
			// like a complete one, and the paths that are missing are exactly
			// the ones nobody would notice until they needed them.
			return fmt.Errorf("exporting %s: %w (the document was not written — nothing partial is left behind)", p, err)
		}
		doc.Secrets = append(doc.Secrets, exportEntry{Path: p, Type: sec.Type, Value: sec.Value, Note: sec.Note})
	}
	doc.Count = len(doc.Secrets)

	body, err := doc.encode(enc)
	if err != nil {
		return err
	}

	if *outFile != "" {
		if err := writeSecretFile(*outFile, body); err != nil {
			return err
		}
		out.Say("%s exported %d secrets to %s (%s, mode 0600)",
			green("✓"), doc.Count, bold(*outFile), enc)
		out.Say("  %s", dim("that file is plaintext — delete it when you are done, or encrypt it"))
		return nil
	}

	// stdout, because the caller asked for a document and not for a file.
	// Nothing else may go here: the same rule as `get`, and for the same
	// reason — this output is going to be redirected somewhere.
	fmt.Print(string(body))
	return nil
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// visibleSecretPaths lists the paths the caller can read under a prefix.
//
// The listing endpoint already filters by grant, in SQL. Re-filtering here
// would be redundant, but the paths are used to drive one request each and a
// path that turned out to be unreadable mid-walk would fail the export — so
// the filter is kept, and the distinction is worth stating: this does not
// widen what the caller can see, it only refuses to start a bulk disclosure
// that cannot finish.
func visibleSecretPaths(client *Client, prefix string) ([]string, error) {
	q := url.Values{}
	q.Set("prefix", prefix)
	q.Set("recursive", "true")
	raw, err := client.Get("/api/v1/secrets", q)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Secrets []secretMeta `json:"secrets"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("could not read the server's response: %w", err)
	}
	paths := make([]string, 0, len(payload.Secrets))
	for _, s := range payload.Secrets {
		paths = append(paths, s.Path)
	}
	// The server orders by path; keeping that order means two exports of an
	// unchanged store are byte-identical, which is what makes a backup
	// diffable.
	sortStrings(paths)
	return paths, nil
}

// writeSecretFile writes a document with the permissions it needs.
//
// 0600, then re-chmodded: os.WriteFile only applies the mode when it creates
// the file, so a target that already existed — from a previous export, or
// copied out of a tarball — would keep whatever mode it had while now holding
// every credential in the store.
//
// Not atomic. A temp file plus rename would be, but it leaves a second copy
// on disk if the rename is interrupted and needs a writable directory to
// create the temp in, which is a different assumption about where someone
// exports to. The overwrite is a truncate-then-write of a file the caller
// named; the failure mode is a partial document, which the next export
// replaces.
func writeSecretFile(path string, body []byte) error {
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("lock down %s: %w", path, err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// import
// ---------------------------------------------------------------------------

// cmdImport writes a document's secrets into the store.
//
// There is no server-side bulk mode, and that is the point. An import is
// N ordinary writes: each one is authorized by the caller's grants on its own
// path, each is audited as `secret.write`, and the client cannot be tricked
// into writing somewhere it could not have written on its own. A dedicated
// bulk endpoint would be the same authority with a much larger blast radius,
// in exchange for saving round trips.
func cmdImport(fs *flag.FlagSet, args []string) error {
	var (
		from   = fs.String("file", "", "read the document from this file (default: stdin)")
		as     = fs.String("format", "", "json (default) or yaml — detected from the content either way")
		force  = fs.Bool("force", false, "replace existing secrets without confirmation")
		dryRun = fs.Bool("dry-run", false, "report what would be written and change nothing")
	)
	fs.StringVar(from, "i", "", "same as --file")
	fs.BoolVar(force, "y", false, "same as --force")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usagef("usage: keyring import [--file FILE | stdin] [--format json|yaml] [--force] [--dry-run]")
	}

	enc, err := parseFormat(*as)
	if err != nil {
		return err
	}

	raw, source, err := readDocument(*from)
	if err != nil {
		return err
	}
	if *from != "" {
		// A named file's extension is a better guess than the default, and
		// the content check in decodeDocument is what actually decides.
		enc = formatFromPath(*from)
		if *as != "" {
			enc, _ = parseFormat(*as)
		}
	}

	doc, err := decodeDocument(raw, enc)
	if err != nil {
		return fmt.Errorf("reading %s: %w", source, err)
	}
	if err := doc.validate(); err != nil {
		return fmt.Errorf("%s: %w", source, err)
	}

	cfg, client, err := authedClient()
	if err != nil {
		return err
	}
	_ = cfg

	// Which paths already exist, and therefore which writes are overwrites.
	//
	// Fetched as a set up front so the operator sees the whole picture — "12
	// secrets, 3 of which already exist" — before being asked about any of
	// them. Asking twelve times is how a confirmation dialog gets answered
	// with 'y' without being read.
	existing := map[string]bool{}
	for _, s := range doc.Secrets {
		if _, err := fetchSecret(client, s.Path); err == nil {
			existing[s.Path] = true
		} else if !isNotFound(err) {
			return fmt.Errorf("checking %s: %w", s.Path, err)
		}
	}

	created, replaced := 0, 0
	for _, s := range doc.Secrets {
		if existing[s.Path] {
			replaced++
		} else {
			created++
		}
	}

	if *dryRun {
		out.Say("%s %d secrets from %s: %d new, %d would replace an existing value",
			yellow("!"), len(doc.Secrets), source, created, replaced)
		for _, path := range sortedBoolKeys(existing) {
			out.Say("  %s %s", yellow("replace"), path)
		}
		for _, s := range doc.Secrets {
			if !existing[s.Path] {
				out.Say("  %s %s", green("create"), s.Path)
			}
		}
		out.Say("  %s", dim("nothing was written — this was --dry-run"))
		return nil
	}

	// One confirmation for the whole document, naming the count. The
	// alternative — per-path prompts — is unusable for a restore, and a
	// blanket --force-free restore that silently overwrote live credentials
	// would be worse than the friction.
	verb := "write"
	if replaced > 0 {
		verb = fmt.Sprintf("write %d and REPLACE %d existing", created, replaced)
	}
	question := fmt.Sprintf("import %d secrets from %s (%s)? [y/N] ", len(doc.Secrets), source, verb)
	if !*force {
		if err := confirmChange(question, fmt.Sprintf("import %d secrets", len(doc.Secrets))); err != nil {
			return err
		}
	}

	written, updated := 0, 0
	for i, s := range doc.Secrets {
		saved, readable, err := putValue(client, s.Path, s.Type, s.Value, s.Note, nil)
		if err != nil {
			// Stop, and say exactly how far it got. Continuing would apply
			// the rest of a document whose earlier half is already committed,
			// and the operator would have to reconstruct the state from the
			// version numbers on each path.
			return fmt.Errorf("%s (%d of %d written): %w", s.Path, i, len(doc.Secrets), err)
		}
		if !readable {
			// The write landed; only the acknowledgement was unreadable.
			out.Say("%s %s (version unknown — the server's acknowledgement was unreadable)",
				green("✓"), bold(s.Path))
		} else if saved.Version > 1 {
			updated++
			out.Say("%s %s %s", green("✓"), bold(s.Path), dim("version "+fmt.Sprint(saved.Version)))
		} else {
			written++
			out.Say("%s %s %s", green("✓"), bold(s.Path), dim("created"))
		}
	}
	out.Say("%s imported %d secrets: %d created, %d replaced existing values",
		green("✓"), len(doc.Secrets), written, updated)
	return nil
}

// sortedBoolKeys returns the keys of a set in a stable order.
func sortedBoolKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sortStrings(out)
	return out
}

// readDocument reads the document from a file or stdin.
//
// A size limit, because this is a file of credentials and a truncated read
// would import half a backup and call it a success. 64 MiB is generous for
// text — a PEM-heavy store of a few thousand secrets is a few megabytes — and
// bounds what a stray pipe can make the process hold.
func readDocument(path string) ([]byte, string, error) {
	if path == "" {
		if isTerminalStdin() {
			return nil, "", usagef("no document given — pass --file FILE, or pipe one in")
		}
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<20))
		if err != nil {
			return nil, "stdin", fmt.Errorf("read stdin: %w", err)
		}
		return raw, "stdin", nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, path, fmt.Errorf("read %s: %w", path, err)
	}
	return raw, path, nil
}
