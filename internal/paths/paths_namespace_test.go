package paths

import "testing"

func TestNamespaceOf(t *testing.T) {
	cases := map[string]string{
		"/prod/db/password": "prod",
		"/prod":             "prod",
		"/users/alice":      "users",
		"/":                 "",
	}
	for in, want := range cases {
		if got := NamespaceOf(in); got != want {
			t.Errorf("NamespaceOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidateNamespace(t *testing.T) {
	for _, ok := range []string{"prod", "team_a", "a.b", "A1"} {
		if _, err := ValidateNamespace(ok); err != nil {
			t.Errorf("ValidateNamespace(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "users", "a/b", "team-a", "/prod", ".", "..", "has space"} {
		if got, err := ValidateNamespace(bad); err == nil {
			t.Errorf("ValidateNamespace(%q) = %q, want error", bad, got)
		}
	}
}

func TestJoinNamespace(t *testing.T) {
	got, err := JoinNamespace("prod", "db/password")
	if err != nil {
		t.Fatal(err)
	}
	if got != "/prod/db/password" {
		t.Errorf("JoinNamespace = %q", got)
	}
	// A leading slash on the relative half is trimmed once, then the whole
	// is validated — traversal and doubling still refuse.
	if got, err := JoinNamespace("prod", "/db/password"); err != nil || got != "/prod/db/password" {
		t.Errorf("JoinNamespace(/db/password) = %q, %v", got, err)
	}
	for _, rel := range []string{"../etc", "a//b", "/"} {
		if got, err := JoinNamespace("prod", rel); err == nil {
			t.Errorf("JoinNamespace(prod, %q) = %q, want error", rel, got)
		}
	}
	if _, err := JoinNamespace("users", "alice/x"); err == nil {
		t.Error("JoinNamespace(users, …) accepted the reserved namespace")
	}
}
