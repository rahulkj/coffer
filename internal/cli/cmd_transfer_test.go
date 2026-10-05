package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// ---------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------

// Export discloses everything the caller can read in one document. It is the
// single most dangerous operation in the CLI, so the two properties asserted
// first are that it does not happen by accident and that it does not happen
// silently.
func TestExportNeedsConfirmation(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/tokens/api", "--value", "a-secret-value")

	// No TTY in a test, so the absence of --force must be a refusal rather
	// than a guess. This is the assertion that keeps export from becoming
	// something a script does by accident.
	code, stdout, stderr := e.run("export")
	if code != 2 {
		t.Fatalf("export without --force = exit %d, want 2", code)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing — a refused export must not leak the document", stdout)
	}
	// The refusal has to say what is being disclosed, or it is just friction.
	if !strings.Contains(stderr, "1 secret") {
		t.Errorf("stderr = %q, want it to say how many secrets are about to leave", stderr)
	}
	if !strings.Contains(stderr, "plaintext") {
		t.Errorf("stderr = %q, want it to say the document is plaintext", stderr)
	}

	e.mustRun("export", "--force")
}

func TestExportToStdoutIsOnlyTheDocument(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/tokens/api", "--value", "a-secret-value")
	e.mustRun("set", "/prod/db", "--username", "app", "--password", "db-pass")

	// Everything on stdout and nothing else, because the whole point is that
	// this can be redirected. A confirmation line mixed in would corrupt the
	// file, which is the same rule as `get` and for the same reason.
	stdout, stderr := e.mustRun("export", "--force")
	if stderr != "" {
		t.Errorf("stderr = %q, want nothing on an export to stdout", stderr)
	}
	var doc exportDoc
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("stdout is not a JSON document: %v\n%s", err, stdout)
	}
	if doc.Count != 2 || len(doc.Secrets) != 2 {
		t.Errorf("count = %d, %d entries; want 2", doc.Count, len(doc.Secrets))
	}

	got := map[string]string{}
	for _, s := range doc.Secrets {
		got[s.Path] = s.Value
	}
	if got["/tokens/api"] != "a-secret-value" {
		t.Errorf("/tokens/api = %q, want the stored value", got["/tokens/api"])
	}
	// A bundle is carried as its JSON string, not decoded — so the document's
	// shape does not depend on what a secret happens to contain.
	if !strings.HasPrefix(got["/prod/db"], "{") {
		t.Errorf("/prod/db = %.30s, want the JSON bundle verbatim", got["/prod/db"])
	}
}

// A backup that is readable by other people is not a backup, it is a leak
// with a timestamp on it.
func TestExportFileIsPrivate(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/tokens/api", "--value", "a-secret-value")

	dir := t.TempDir()
	path := filepath.Join(dir, "backup.json")
	e.mustRun("export", "--out", path, "--force")

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("the export is mode %o, want 600 — it holds every credential in the store", perm)
	}

	// The re-chmod matters: a file that already existed as 0644 keeps its mode
	// through a plain WriteFile, which is the common case when re-exporting
	// over a previous backup that came out of a tarball.
	loose := filepath.Join(dir, "loose.json")
	if err := os.WriteFile(loose, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.mustRun("export", "--out", loose, "--force")
	if perm := mustStat(t, loose).Mode().Perm(); perm != 0o600 {
		t.Errorf("an overwritten export is mode %o, want 600", perm)
	}
}

func TestExportHonoursPrefix(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/team_a/one", "--value", "value-one")
	e.mustRun("set", "/team_b/two", "--value", "value-two")

	stdout, _ := e.mustRun("export", "/team_a", "--force")
	doc := mustDecode(t, stdout)
	if len(doc.Secrets) != 1 || doc.Secrets[0].Path != "/team_a/one" {
		t.Errorf("export /team_a = %+v, want only /team_a/one", doc.Secrets)
	}

	// An empty prefix is a refusal, not an empty file: a backup that silently
	// contains nothing is discovered at restore time.
	if code, _, _ := e.run("export", "/team_c", "--force"); code != 1 {
		t.Error("export of a prefix with nothing in it should be refused")
	}
}

func TestExportFormatsRoundTrip(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	// A value with characters that are interesting in both encodings: quotes,
	// a colon, a newline, a tab, and something that looks like YAML syntax.
	nasty := "line1\nline2: with colon\n\ttabbed \"quoted\" #hash"
	e.mustRun("set", "/tokens/api", "--value", nasty)

	for _, f := range []format{formatJSON, formatYAML} {
		t.Run(string(f), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "doc"+map[format]string{
				formatJSON: ".json", formatYAML: ".yaml"}[f])
			e.mustRun("export", "--out", path, "--format", string(f), "--force")

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := decodeDocument(raw, f)
			if err != nil {
				t.Fatalf("the %s document does not decode: %v", f, err)
			}
			if len(doc.Secrets) != 1 {
				t.Fatalf("%s document has %d entries, want 1", f, len(doc.Secrets))
			}
			if doc.Secrets[0].Value != nasty {
				t.Errorf("%s round trip changed the value:\n got %q\nwant %q", f, doc.Secrets[0].Value, nasty)
			}
		})
	}
}

// Two exports of an unchanged store are byte-identical, so a backup is
// diffable and a diff means something.
func TestExportIsStable(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/tokens/b", "--value", "value-b")
	e.mustRun("set", "/tokens/a", "--value", "value-a")

	first, _ := e.mustRun("export", "--force")
	second, _ := e.mustRun("export", "--force")

	// exported_at differs by design, so compare the part that describes the
	// store rather than the whole document.
	var a, b exportDoc
	if err := json.Unmarshal([]byte(first), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(second), &b); err != nil {
		t.Fatal(err)
	}
	ja, _ := json.Marshal(a.Secrets)
	jb, _ := json.Marshal(b.Secrets)
	if string(ja) != string(jb) {
		t.Errorf("two exports differ:\n%s\n%s", ja, jb)
	}
	// Sorted by path, so the order is not the server's to change.
	if a.Secrets[0].Path != "/tokens/a" {
		t.Errorf("first entry is %q, want /tokens/a — entries must be path-sorted", a.Secrets[0].Path)
	}
}

// A read-only user can export what they can read and nothing else. The bulk
// disclosure must not be a way around grants.
func TestExportRespectsGrants(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/team_a/one", "--value", "value-one")
	e.mustRun("set", "/team_b/two", "--value", "value-two")

	e.mustRun("users", "create", "scoped", "--password", "scoped-user-passphrase", "--grant", "/team_a:read")
	e.login("scoped", "scoped-user-passphrase")

	stdout, _ := e.mustRun("export", "--force")
	doc := mustDecode(t, stdout)
	if len(doc.Secrets) != 1 {
		t.Fatalf("a scoped user exported %d secrets, want 1", len(doc.Secrets))
	}
	if doc.Secrets[0].Path != "/team_a/one" {
		t.Errorf("exported %q, want only /team_a/one", doc.Secrets[0].Path)
	}
	// And the value of the other team's secret is nowhere in the document.
	if strings.Contains(stdout, "value-two") {
		t.Error("the export leaked a secret outside the caller's grants")
	}
}

// ---------------------------------------------------------------------------
// import
// ---------------------------------------------------------------------------

// The round trip is the whole feature: export from one store, import into
// another, get the same bytes back. Asserted through a second server rather
// than by comparing the document, because a document that round-trips through
// the encoder is not the same as a secret that survived.
func TestImportRoundTripAcrossServers(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	e.mustRun("set", "/tokens/api", "--value", "token-value")
	e.mustRun("set", "/prod/db", "--username", "app", "--password", "db-pass")
	e.mustRun("set", "/services/config", "--value", "a: b\nc\t\"d\"")

	backup := filepath.Join(t.TempDir(), "backup.json")
	e.mustRun("export", "--out", backup, "--force")

	before := map[string]string{}
	for _, p := range []string{"/tokens/api", "/prod/db", "/services/config"} {
		before[p] = strings.TrimSpace(mustGet(t, e, "get", p, "--raw"))
	}

	// Delete them all, then restore. Deleting first is what makes this a
	// round trip rather than a no-op overwrite.
	for _, p := range []string{"/tokens/api", "/prod/db", "/services/config"} {
		e.mustRun("rm", p, "--force")
	}
	e.mustRun("import", "--file", backup, "--force")

	for path, want := range before {
		if got := strings.TrimSpace(mustGet(t, e, "get", path, "--raw")); got != want {
			t.Errorf("%s after import = %q, want %q", path, got, want)
		}
	}
}

func TestImportPreservesNotes(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/tokens/api", "--value", "token-value", "--note", "rotated every 90 days")

	backup := filepath.Join(t.TempDir(), "backup.json")
	e.mustRun("export", "--out", backup, "--force")
	e.mustRun("rm", "/tokens/api", "--force")
	e.mustRun("import", "--file", backup, "--force")

	if got := mustGet(t, e, "ls", "/tokens", "--json"); !strings.Contains(got, "rotated every 90 days") {
		t.Errorf("ls --json = %s, want the note to have survived the round trip", got)
	}
}

// --dry-run answers "what would this change" without changing anything, which
// is the question a restore should always be asked first.
func TestImportDryRunChangesNothing(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/tokens/api", "--value", "original-value")

	backup := filepath.Join(t.TempDir(), "backup.json")
	e.mustRun("export", "--out", backup, "--force")

	// Change it behind the document's back, so the dry run has something to
	// report as a replacement.
	e.mustRun("set", "/tokens/api", "--value", "changed-since-export", "--force")

	_, stderr := e.mustRun("import", "--file", backup, "--dry-run")
	if !strings.Contains(stderr, "1 would replace") {
		t.Errorf("stderr = %q, want it to say the value already exists", stderr)
	}
	if !strings.Contains(stderr, "nothing was written") {
		t.Errorf("stderr = %q, want it to say nothing was written", stderr)
	}
	if got := strings.TrimSpace(mustGet(t, e, "get", "/tokens/api", "--raw")); got != "changed-since-export" {
		t.Errorf("value = %q, want --dry-run to have changed nothing", got)
	}
}

func TestImportNeedsConfirmation(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/tokens/api", "--value", "a-secret-value")

	backup := filepath.Join(t.TempDir(), "backup.json")
	e.mustRun("export", "--out", backup, "--force")

	if code, _, _ := e.run("import", "--file", backup); code != 2 {
		t.Error("import without --force should be refused when there is no terminal")
	}
	if got := strings.TrimSpace(mustGet(t, e, "get", "/tokens/api", "--raw")); got != "a-secret-value" {
		t.Error("the refused import changed a value")
	}

	e.mustRun("import", "--file", backup, "--force")
}

// A document is validated in full before any of it is written. A restore that
// applied eleven of twelve entries leaves a store that neither backup
// describes.
func TestImportValidatesTheWholeDocumentFirst(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	cases := []struct {
		name     string
		document string
		want     string
	}{
		{
			name:     "future version",
			document: `{"version":2,"secrets":[{"path":"/tokens/good","value":"v"},{"path":"/tokens/ok","value":"v"}]}`,
			want:     "version 2",
		},
		{
			name:     "unusable path",
			document: `{"version":1,"secrets":[{"path":"/tokens/good","value":"v"},{"path":"/team-a/bad","value":"v"}]}`,
			want:     "unusable path",
		},
		{
			name:     "duplicate path",
			document: `{"version":1,"secrets":[{"path":"/tokens/dup","value":"1"},{"path":"/tokens/dup","value":"2"}]}`,
			want:     "appears twice",
		},
		{
			name:     "misspelled field",
			document: `{"version":1,"secrets":[{"path":"/tokens/a","valu":"typo"}]}`,
			want:     "unknown field",
		},
		{
			name:     "no secrets",
			document: `{"version":1,"secrets":[]}`,
			want:     "no secrets",
		},
		{
			name:     "empty",
			document: ``,
			want:     "empty",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "doc.json")
			if err := os.WriteFile(path, []byte(tc.document), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, stderr := e.run("import", "--file", path, "--force")
			if code != 2 {
				t.Errorf("= exit %d, want 2", code)
			}
			if !strings.Contains(stderr, tc.want) {
				t.Errorf("stderr = %q, want it to mention %q", stderr, tc.want)
			}
			// Nothing written — not even the valid entry that came first.
			if out := mustGet(t, e, "ls", "/", "--json"); strings.Contains(out, "/tokens/") {
				t.Errorf("a rejected document wrote something: %s", out)
			}
		})
	}
}

func TestImportRespectsGrants(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/tokens/api", "--value", "original-value")

	backup := filepath.Join(t.TempDir(), "backup.json")
	e.mustRun("export", "--out", backup, "--force")

	// A read-only user importing the document must fail on the write, with
	// the server's reason intact — not silently succeed and not be reported as
	// a usage error.
	e.mustRun("users", "create", "scoped", "--password", "scoped-user-passphrase", "--grant", "/tokens:read")
	e.login("scoped", "scoped-user-passphrase")

	code, _, stderr := e.run("import", "--file", backup, "--force")
	if code != 1 {
		t.Fatalf("import with a read-only grant = exit %d, want 1 (the server refused)", code)
	}
	if !strings.Contains(stderr, "grant") {
		t.Errorf("stderr = %q, want the refusal to name the deciding grant", stderr)
	}

	e.login("admin", adminPass)
	if got := strings.TrimSpace(mustGet(t, e, "get", "/tokens/api", "--raw")); got != "original-value" {
		t.Errorf("value = %q, want the refused import to have changed nothing", got)
	}
}

// An import is N ordinary writes, so the audit log shows N writes and the
// version numbers advance. A privileged bulk mode would show neither.
func TestImportIsAuditedAsOrdinaryWrites(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/tokens/api", "--value", "value-one")
	e.mustRun("set", "/tokens/b", "--value", "value-two")

	backup := filepath.Join(t.TempDir(), "backup.json")
	e.mustRun("export", "--out", backup, "--force")
	e.mustRun("import", "--file", backup, "--force")

	audit := mustGet(t, e, "audit", "--limit", "30", "--json")
	// Two writes per path from the export walk, plus the import's two.
	if strings.Count(audit, `"secret.write"`) < 4 {
		t.Errorf("audit log has %d writes; an import must be ordinary audited writes",
			strings.Count(audit, `"secret.write"`))
	}
	// The values did not change, so the versions advanced instead.
	if got := mustGet(t, e, "get", "/tokens/api", "--json"); !strings.Contains(got, `"version": 2`) {
		t.Errorf("get --json = %s, want version 2 after a re-import", got)
	}
}

func TestImportFromStdin(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/tokens/api", "--value", "value-one")

	// A pipe is how a restore is actually done: export on one host, import on
	// another, with no file in between. Both encodings, because a document
	// arriving on stdin has no filename to infer the format from.
	for _, f := range []format{formatJSON, formatYAML} {
		t.Run(string(f), func(t *testing.T) {
			path := "/tokens/piped_" + string(f)
			doc := &exportDoc{
				Version: docVersion,
				Count:   1,
				Secrets: []exportEntry{{Path: path, Value: "value-" + string(f)}},
			}
			body, err := doc.encode(f)
			if err != nil {
				t.Fatal(err)
			}
			e.setStdin(strings.TrimRight(string(body), "\n"), "import", "--force")

			if got := strings.TrimSpace(mustGet(t, e, "get", path, "--raw")); got != "value-"+string(f) {
				t.Errorf("%s: %s = %q, want the piped value", f, path, got)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Document encoding
// ---------------------------------------------------------------------------

// The encoding is detected from the content, so a file called .json that holds
// YAML — which is what happens when somebody edits one by hand — is read
// rather than refused with an error about a syntax mistake they did not make.
func TestDecodeDocumentDetectsEncoding(t *testing.T) {
	doc := &exportDoc{
		Version:    docVersion,
		ExportedAt: "2026-10-05T00:00:00Z",
		Server:     "https://coffer.example.com",
		Count:      1,
		Secrets:    []exportEntry{{Path: "/tokens/api", Value: "abc", Note: "n"}},
	}
	asJSON, err := doc.encode(formatJSON)
	if err != nil {
		t.Fatal(err)
	}
	asYAML, err := doc.encode(formatYAML)
	if err != nil {
		t.Fatal(err)
	}

	// Both encodings, both preferred formats.
	for _, raw := range [][]byte{asJSON, asYAML} {
		for _, prefer := range []format{formatJSON, formatYAML} {
			got, err := decodeDocument(raw, prefer)
			if err != nil {
				t.Fatalf("decode as %s: %v", prefer, err)
			}
			if len(got.Secrets) != 1 || got.Secrets[0].Value != "abc" {
				t.Errorf("decode as %s = %+v, want the one entry", prefer, got.Secrets)
			}
		}
	}
}

func TestFormatFromPath(t *testing.T) {
	cases := map[string]format{
		"backup.json":   formatJSON,
		"backup.yaml":   formatYAML,
		"backup.yml":    formatYAML,
		"backup.YAML":   formatYAML,
		"backup":        formatJSON, // no extension is not evidence
		"backup.tar.gz": formatJSON,
		"a.b.yaml":      formatYAML,
	}
	for path, want := range cases {
		if got := formatFromPath(path); got != want {
			t.Errorf("formatFromPath(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestParseFormat(t *testing.T) {
	for _, in := range []string{"", "json", "JSON", " yaml ", "yml"} {
		if _, err := parseFormat(in); err != nil {
			t.Errorf("parseFormat(%q) = %v, want nil", in, err)
		}
	}
	if _, err := parseFormat("toml"); err == nil {
		t.Error("parseFormat(\"toml\") was accepted")
	}
}

// The YAML must be readable as YAML by something that is not this program —
// the assertion is on the text, not on a round trip through our own decoder.
func TestExportedYAMLLooksLikeYAML(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("set", "/tokens/api", "--value", "value-one")

	stdout, _ := e.mustRun("export", "--format", "yaml", "--force")
	if !strings.Contains(stdout, "secrets:") || !strings.Contains(stdout, "path: /tokens/api") {
		t.Errorf("the document does not look like YAML:\n%s", stdout)
	}
	// A `---` document marker would be noise at the top of a file someone is
	// about to grep.
	if strings.HasPrefix(stdout, "---") {
		t.Error("the YAML document starts with a document marker")
	}

	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(stdout), &parsed); err != nil {
		t.Fatalf("the output does not parse as YAML: %v", err)
	}
	if parsed["version"] != docVersion {
		t.Errorf("version = %v, want %d", parsed["version"], docVersion)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func mustDecode(t *testing.T, raw string) exportDoc {
	t.Helper()
	var doc exportDoc
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("not a JSON document: %v\n%s", err, raw)
	}
	return doc
}

func mustStat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}
