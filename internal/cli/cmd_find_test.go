package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// `find` answers "which paths match", one per line, so it can drive a shell
// loop. The plain form is a path per line with commentary on stderr; the
// `--json` form is the server's response, filtered the same way, so a script
// can read fields off the hit instead of doing a second lookup per path.
func TestFind(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	e.mustRun("set", "/prod/db", "--type", "database",
		"--url", "postgres://app@db:5432/app", "--username", "app", "--password", "db-pass")
	e.mustRun("set", "/prod/api_token", "--type", "password", "--value", "tok")

	// Plain output: paths only, for a shell loop.
	stdout, _ := e.mustRun("find", "/prod", "--quiet")
	if got := strings.TrimSpace(stdout); got != "/prod/api_token\n/prod/db" {
		t.Errorf("find = %q, want both paths", got)
	}

	// --name narrows client-side, case-insensitively.
	stdout, _ = e.mustRun("find", "/prod", "--name", "API")
	if got := strings.TrimSpace(stdout); got != "/prod/api_token" {
		t.Errorf("find --name API = %q, want /prod/api_token", got)
	}

	// Type narrowing is a server-side query parameter.
	stdout, _ = e.mustRun("find", "/prod", "--type", "database", "--quiet")
	if got := strings.TrimSpace(stdout); got != "/prod/db" {
		t.Errorf("find --type database = %q, want /prod/db", got)
	}

	// The footer is commentary, so --quiet and stderr are where it lives.
	stdout, stderr := e.mustRun("find", "/prod", "--name", "db")
	if !strings.Contains(stderr, "1 path") {
		t.Errorf("find footer stderr = %q, want it to say 1 path", stderr)
	}
	if !strings.HasPrefix(stdout, "/prod/db") {
		t.Errorf("find stdout = %q, want the path first", stdout)
	}

	// With --json the answer is a document, not a list of paths, and the
	// --name filter is applied before it is returned.
	var payload struct {
		Secrets []struct {
			Path string `json:"path"`
		} `json:"secrets"`
	}
	stdout, _ = e.mustRun("find", "/prod", "--name", "token", "--json")
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("find --json --name token: %v\n%s", err, stdout)
	}
	if len(payload.Secrets) != 1 || payload.Secrets[0].Path != "/prod/api_token" {
		t.Errorf("filtered find --json = %+v, want only /prod/api_token", payload.Secrets)
	}
	if len(payload.Secrets) > 0 && payload.Secrets[0].Path == "/prod/db" {
		t.Errorf("find --name token leaked a non-matching path: %+v", payload.Secrets)
	}

	// No matches is still a clean exit and an empty list, not a failure.
	stdout, _ = e.mustRun("find", "/prod", "--name", "no-such-thing", "--json")
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("find --json empty: %v", err)
	}
	if len(payload.Secrets) != 0 {
		t.Errorf("find no-match --json = %+v, want none", payload.Secrets)
	}
}
