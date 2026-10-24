package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A typed credential is one path with several named fields, and `get --key`
// reaches into it without the caller having to know how it was encoded.
func TestTypedSetAndGet(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	e.mustRun("set", "/prod/db", "--type", "database",
		"--url", "postgres://app@db:5432/app",
		"--username", "app", "--password", "db-pass",
		"--note", "primary")

	for _, tc := range []struct{ field, want string }{
		{"username", "app"},
		{"user", "app"}, // alias on the way in
		{"password", "db-pass"},
		{"url", "postgres://app@db:5432/app"},
	} {
		if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--key", tc.field)); got != tc.want {
			t.Errorf("--key %s = %q, want %q", tc.field, got, tc.want)
		}
	}

	// The metadata says what the path is, and a script can read it as JSON.
	var doc map[string]any
	if err := json.Unmarshal([]byte(mustGet(t, e, "get", "/prod/db", "--json")), &doc); err != nil {
		t.Fatalf("get --json: %v", err)
	}
	if doc["type"] != "database" {
		t.Errorf("type = %v, want database", doc["type"])
	}

	// ls grows a TYPE column and can be narrowed to one.
	stdout, _ := e.mustRun("ls", "/prod")
	if !strings.Contains(stdout, "TYPE") || !strings.Contains(stdout, "database") {
		t.Errorf("ls = %q, want a TYPE column showing database", stdout)
	}
	stdout, _ = e.mustRun("ls", "/prod", "--type", "database")
	if !strings.Contains(stdout, "/prod/db") {
		t.Errorf("ls --type database = %q, want /prod/db", stdout)
	}
	if stdout, _ := e.mustRun("ls", "/prod", "--type", "certificate"); strings.Contains(stdout, "/prod/db") {
		t.Errorf("ls --type certificate included a database: %q", stdout)
	}

	// find prints paths only, so it can drive a shell loop.
	stdout, _ = e.mustRun("find", "/prod", "--type", "database", "--quiet")
	if strings.TrimSpace(stdout) != "/prod/db" {
		t.Errorf("find = %q, want only /prod/db", stdout)
	}

	// --quiet suppresses the footer, leaving the value alone on stdout.
	stdout, stderr := e.mustRun("get", "/prod/db", "--quiet")
	if !strings.Contains(stdout, `"password":"db-pass"`) {
		t.Errorf("quiet stdout = %q, want the stored value", stdout)
	}
	if strings.TrimSpace(stderr) != "" {
		t.Errorf("quiet stderr = %q, want nothing", stderr)
	}
}

func TestTypedSetValidation(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "missing required field",
			args: []string{"set", "/x", "--type", "database", "--url", "postgres://db/app"},
			want: "password",
		},
		{
			name: "unknown type",
			args: []string{"set", "/x", "--type", "databse", "--value", "x"},
			want: "unknown type",
		},
		{
			name: "unknown field",
			args: []string{"set", "/x", "--type", "database", "--url", "postgres://db/app", "--password", "p", "--field", "tenant=acme"},
			want: "not a field of type database",
		},
		{
			name: "dedicated flag without type",
			args: []string{"set", "/x", "--url", "postgres://db/app"},
			want: "only applies with --type",
		},
		{
			name: "generate a certificate",
			args: []string{"set", "/x", "--type", "certificate", "--generate"},
			want: "can only make a password or user",
		},
		{
			name: "generated user needs a username",
			args: []string{"set", "/x", "--type", "user", "--generate"},
			want: "needs --username",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := e.run(tc.args...)
			if code != 2 {
				t.Errorf("= exit %d, want 2 (stderr %q)", code, stderr)
			}
			if !strings.Contains(stderr, tc.want) {
				t.Errorf("stderr = %q, want it to mention %q", stderr, tc.want)
			}
		})
	}
}

// In typed mode, --field values are literals unless prefixed with @, and @@
// escapes a literal @. The untyped file-only meaning is unchanged.
func TestTypedFieldFileAndStdin(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id")
	pubPath := filepath.Join(dir, "id.pub")
	if err := os.WriteFile(keyPath, []byte("PRIVATE-KEY-PEM\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, []byte("PUBLIC-KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	e.mustRun("set", "/prod/ssh", "--type", "ssh",
		"--private-key", "@"+keyPath,
		"--public-key", "@"+pubPath,
		"--field", "comment=deploy@example.com",
		"--field", "public_key_fingerprint=@@literal")

	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/ssh", "--field", "private_key")); got != "PRIVATE-KEY-PEM" {
		t.Errorf("private_key = %q, want the file contents", got)
	}
	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/ssh", "--field", "comment")); got != "deploy@example.com" {
		t.Errorf("comment = %q, want the literal value", got)
	}
	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/ssh", "--field", "public_key_fingerprint")); got != "@literal" {
		t.Errorf("fingerprint = %q, want @@ to escape to a literal @", got)
	}

	// @- reads the field from stdin, which is how a pipe can fill a named
	// field without a temporary file.
	e.setStdin("stdin-comment", "set", "/prod/ssh2", "--type", "ssh",
		"--private-key", "@"+keyPath, "--public-key", "@"+pubPath,
		"--field", "comment=@-")
	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/ssh2", "--field", "comment")); got != "stdin-comment" {
		t.Errorf("stdin comment = %q, want stdin-comment", got)
	}
}

func TestTypedGenerateAndVersions(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	// A generated password is printed and stored.
	stdout, _ := e.mustRun("set", "/tokens/api", "--type", "password", "--generate")
	generated := strings.TrimSpace(stdout)
	if generated == "" {
		t.Fatal("--generate printed no value")
	}
	if got := storedValue(t, e, "/tokens/api"); got != generated {
		t.Errorf("stored value = %q, want the printed %q", got, generated)
	}

	// A generated user keeps the username and mints the password.
	e.mustRun("set", "/tokens/user", "--type", "user", "--generate", "--username", "svc")
	if got := strings.TrimSpace(mustGet(t, e, "get", "/tokens/user", "--field", "username")); got != "svc" {
		t.Errorf("username = %q, want svc", got)
	}
	if got := strings.TrimSpace(mustGet(t, e, "get", "/tokens/user", "--field", "password")); got == "" {
		t.Error("generated user has no password")
	}

	// Three writes, then the last two versions, newest first.
	e.mustRun("set", "/tokens/history", "--type", "password", "--value", "one", "--force")
	e.mustRun("set", "/tokens/history", "--type", "password", "--value", "two", "--force")
	e.mustRun("set", "/tokens/history", "--type", "password", "--value", "three", "--force")

	stdout, _ = e.mustRun("get", "/tokens/history", "--versions", "2", "--quiet")
	if got := strings.TrimSpace(stdout); got != "three\ntwo" {
		t.Errorf("versions = %q, want three then two", got)
	}
	stdout, _ = e.mustRun("get", "/tokens/history", "--versions", "2", "--key", "value")
	if got := strings.TrimSpace(stdout); got != "three\ntwo" {
		t.Errorf("versions --key value = %q, want three then two", got)
	}
}

// A rotation writes the type back, not just the value.
func TestRotatePreservesType(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	e.mustRun("set", "/tokens/api", "--type", "password", "--value", "old")
	e.mustRun("rotate", "/tokens/api", "--local", "--force")

	var doc map[string]any
	if err := json.Unmarshal([]byte(mustGet(t, e, "get", "/tokens/api", "--json")), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["type"] != "password" {
		t.Errorf("type after rotate = %v, want password", doc["type"])
	}
	if doc["value"] == "old" {
		t.Error("rotate did not change the value")
	}
}

// Export and import carry the type, so a restore is a restore and not a pile
// of untyped values that happen to decrypt.
func TestExportImportPreservesType(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	e.mustRun("set", "/prod/db", "--type", "database",
		"--url", "postgres://app@db/app", "--username", "app", "--password", "p")
	e.mustRun("set", "/tokens/api", "--type", "password", "--value", "token")

	backup := filepath.Join(t.TempDir(), "backup.json")
	e.mustRun("export", "--out", backup, "--force")

	// The document says version 2 and records each entry's type.
	var doc struct {
		Version int `json:"version"`
		Secrets []struct {
			Path  string `json:"path"`
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal([]byte(readFile(t, backup)), &doc); err != nil {
		t.Fatalf("read export: %v", err)
	}
	if doc.Version != 2 {
		t.Errorf("document version = %d, want 2", doc.Version)
	}
	types := map[string]string{}
	for _, s := range doc.Secrets {
		types[s.Path] = s.Type
	}
	if types["/prod/db"] != "database" || types["/tokens/api"] != "password" {
		t.Errorf("exported types = %v", types)
	}

	e.mustRun("rm", "/prod/db", "--force")
	e.mustRun("rm", "/tokens/api", "--force")
	e.mustRun("import", "--file", backup, "--force")

	var got map[string]any
	if err := json.Unmarshal([]byte(mustGet(t, e, "get", "/prod/db", "--json")), &got); err != nil {
		t.Fatal(err)
	}
	if got["type"] != "database" {
		t.Errorf("restored type = %v, want database", got["type"])
	}
	if v := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--field", "username")); v != "app" {
		t.Errorf("restored username = %q, want app", v)
	}
}

// A version-1 document predates types and must still import; the server
// infers each entry's shape exactly as it does for an old client.
func TestImportAcceptsVersionOne(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	path := filepath.Join(t.TempDir(), "v1.json")
	body := `{"version":1,"secrets":[{"path":"/legacy/creds","value":"{\"username\":\"app\",\"password\":\"p\"}"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	e.mustRun("import", "--file", path, "--force")

	var doc map[string]any
	if err := json.Unmarshal([]byte(mustGet(t, e, "get", "/legacy/creds", "--json")), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["type"] != "user" {
		t.Errorf("inferred type = %v, want user", doc["type"])
	}
}

// certgen stores a certificate as a certificate, not as an opaque bundle.
func TestCertgenStoresCertificateType(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	e.mustRun("certgen", "--cn", "api.example.com", "--dns", "api.example.com", "--store", "/prod/tls/api")

	var doc map[string]any
	if err := json.Unmarshal([]byte(mustGet(t, e, "get", "/prod/tls/api", "--json")), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["type"] != "certificate" {
		t.Errorf("type = %v, want certificate", doc["type"])
	}
	if got := mustGet(t, e, "get", "/prod/tls/api", "--field", "cert"); !strings.Contains(got, "BEGIN CERTIFICATE") {
		t.Errorf("cert field = %.40q, want PEM", got)
	}
}
