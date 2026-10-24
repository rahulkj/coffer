package credtype

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseAliases(t *testing.T) {
	cases := map[string]Type{
		"":           Value,
		"value":      Value,
		"string":     Value,
		"pass":       Password,
		"cert":       Certificate,
		"tls":        Certificate,
		"ssh_key":    SSH,
		"db":         Database,
		"docker":     Registry,
		"gcs":        GCP,
		"oauth2":     OAuth,
		"cred":       Credential,
		" Database ": Database,
	}
	for in, want := range cases {
		got, err := Parse(in)
		if err != nil {
			t.Errorf("Parse(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("Parse(%q) = %q, want %q", in, got, want)
		}
	}
	if _, err := Parse("not-a-type"); err == nil {
		t.Error("Parse accepted an unknown type")
	} else if !strings.Contains(err.Error(), "database") {
		t.Errorf("error = %v, want it to list the valid types", err)
	}
}

func TestEncodeFlatTypes(t *testing.T) {
	// A flat type stores the bare string, which is what --raw has always
	// returned and what every pre-type path holds.
	got, err := MustLookup(Password).Encode(map[string]string{"password": "hunter2"})
	if err != nil {
		t.Fatal(err)
	}
	if got != "hunter2" {
		t.Errorf("Encode = %q, want the bare value", got)
	}
	got, err = MustLookup(Value).Encode(map[string]string{"value": "anything"})
	if err != nil || got != "anything" {
		t.Errorf("Encode(value) = %q, %v", got, err)
	}
}

func TestEncodeObjectAndValidate(t *testing.T) {
	schema := MustLookup(Database)
	got, err := schema.Encode(map[string]string{
		"url": "postgres://app@db:5432/app", "password": "p", "user": "app",
	})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(got), &fields); err != nil {
		t.Fatalf("encoded value is not a JSON object: %v", err)
	}
	// The alias `user` was normalized to `username`.
	if fields["username"] != "app" {
		t.Errorf("username = %q, want app", fields["username"])
	}
	if fields["url"] == "" || fields["password"] == "" {
		t.Errorf("fields = %v, want url and password preserved", fields)
	}

	// A required field is required.
	if _, err := schema.Encode(map[string]string{"url": "postgres://x"}); err == nil {
		t.Error("database without a password was accepted")
	}
	// An unknown field is refused by the strict (CLI) path.
	if _, err := schema.Encode(map[string]string{"password": "p", "host": "h", "typo": "x"}); err == nil {
		t.Error("an unknown field was accepted by ValidateFields")
	}
	// The server's lenient path keeps a legacy bundle writable.
	if err := schema.ValidateValue(`{"host":"h","password":"p","tenant":"acme"}`); err != nil {
		t.Errorf("ValidateValue rejected an extra field: %v", err)
	}
}

func TestEncodeJSON(t *testing.T) {
	got, err := MustLookup(JSON).Encode(map[string]string{"value": "{\n  \"b\": 1,\n  \"a\": true\n}"})
	if err != nil {
		t.Fatal(err)
	}
	if got != `{"b":1,"a":true}` {
		t.Errorf("Encode(json) = %q, want compact JSON", got)
	}
	if _, err := MustLookup(JSON).Encode(map[string]string{"value": "{not json"}); err == nil {
		t.Error("invalid JSON was accepted")
	}
}

func TestFieldValue(t *testing.T) {
	// Flat: only its own field, plus the historical password alias handled
	// by the CLI's bare-password fallback.
	v, ok, err := MustLookup(Password).FieldValue("hunter2", "password")
	if err != nil || !ok || v != "hunter2" {
		t.Errorf("password field = %q, %v, %v", v, ok, err)
	}
	if _, ok, _ := MustLookup(Password).FieldValue("hunter2", "username"); ok {
		t.Error("a flat password answered a username field")
	}

	// Object with an alias on the way in, canonical on the way out.
	v, ok, err = MustLookup(Database).FieldValue(`{"username":"app","password":"p"}`, "user")
	if err != nil || !ok || v != "app" {
		t.Errorf("database user = %q, %v, %v", v, ok, err)
	}

	// JSON: any top-level key is readable.
	v, ok, err = MustLookup(JSON).FieldValue(`{"tenant":"acme","nested":{"x":1}}`, "tenant")
	if err != nil || !ok || v != "acme" {
		t.Errorf("json tenant = %q, %v, %v", v, ok, err)
	}
	v, ok, err = MustLookup(JSON).FieldValue(`{"tenant":"acme","nested":{"x":1}}`, "nested")
	if err != nil || !ok || v != `{"x":1}` {
		t.Errorf("json nested = %q, %v, %v", v, ok, err)
	}
}

func TestInfer(t *testing.T) {
	cases := map[string]Type{
		"hunter2":                                               Value,
		`{"username":"app","password":"p"}`:                     User,
		`{"cert":"CERT","key":"KEY"}`:                           Certificate,
		`{"access_key":"a","secret_key":"s"}`:                   AWS,
		`{"access_key":"a","secret_key":"s","bucket":"b"}`:      S3,
		`{"client_id":"i","client_secret":"s","token_url":"u"}`: OAuth,
		`{"private_key":"k","public_key":"p"}`:                  RSA,
		`{"tenant":"acme","region":"eu"}`:                       JSON,
		`{"username":"app","password":"p","tenant":"acme"}`:     User,
		`[1,2,3]`:     JSON,
		`{"count":1}`: JSON,
	}
	for in, want := range cases {
		if got := Infer(in); got != want {
			t.Errorf("Infer(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNamesAndSummaries(t *testing.T) {
	names := Names()
	for _, want := range []string{"value", "password", "user", "json", "certificate", "database", "registry", "s3", "credential"} {
		found := false
		for _, n := range names {
			if n == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Names() is missing %q: %v", want, names)
		}
	}
	if len(Summaries()) != len(names) {
		t.Errorf("Summaries() has %d lines for %d types", len(Summaries()), len(names))
	}
}
