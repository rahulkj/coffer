// Package credtype defines the kinds of value Coffer can store and the
// fields each kind carries.
//
// The store itself is deliberately blind: it encrypts a string and keeps a
// type name beside it. Everything that decides what a `database` credential
// looks like — which fields are required, which are secret, how the value is
// encoded — lives here, so the server and the CLI cannot disagree about it.
//
// # Why a type at all
//
// A secrets store that only knows "string" makes the caller remember the
// shape of every credential. `keyring get /prod/db` then returns a JSON blob
// for one path and a bare password for another, and the script reading it
// has to guess. A type is a promise about the shape, checked on the way in
// and used on the way out. It is metadata, not encryption: the value is
// still sealed by internal/crypto exactly as before.
//
// # The encoding
//
// Flat types (value, password) store the value as a bare string, which is
// what every existing path already holds and what `--raw` must keep
// returning. JSON stores the document itself. Every other type stores a JSON
// object of named string fields. That keeps the wire format opaque to the
// server — it can validate and list a type without ever understanding a
// private key.
package credtype

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Type is the name stored alongside a secret.
type Type string

// The types Coffer understands. The first group mirrors CredHub's value
// types; the second is the structured credentials people actually store
// (a database URL, a registry login, an S3 key) so that one path carries a
// whole credential instead of three unrelated paths.
const (
	Value       Type = "value"
	Password    Type = "password"
	User        Type = "user"
	JSON        Type = "json"
	Certificate Type = "certificate"
	SSH         Type = "ssh"
	RSA         Type = "rsa"

	Database   Type = "database"
	Registry   Type = "registry"
	S3         Type = "s3"
	AWS        Type = "aws"
	GCP        Type = "gcp"
	Azure      Type = "azure"
	SMTP       Type = "smtp"
	LDAP       Type = "ldap"
	Redis      Type = "redis"
	Kafka      Type = "kafka"
	OAuth      Type = "oauth"
	Webhook    Type = "webhook"
	Credential Type = "credential"
)

// Kind is how a type's value is encoded.
type Kind int

const (
	// Flat is one bare string: value, password.
	Flat Kind = iota
	// JSONValue is the document itself: json.
	JSONValue
	// Object is a JSON object of named string fields.
	Object
)

// Field is one named piece of a typed credential.
type Field struct {
	// Name is the canonical field name, the one stored and returned.
	Name string
	// Aliases are accepted on input and normalized to Name. They exist for
	// the spellings people arrive with from other tools (CredHub's
	// `certificate`/`private_key`, AWS's `access_key_id`).
	Aliases []string
	// Required means the credential is not usable without it.
	Required bool
	// Secret marks material that should not be echoed in a summary. It is
	// advisory: `get` still returns the value, because that is its job.
	Secret bool
	// File marks a field whose value is normally a path to PEM material.
	// The CLI uses it to decide whether a dedicated flag reads a file.
	File bool
	// Help is one line of description, used in errors and help text.
	Help string
}

// Schema is everything known about one type.
type Schema struct {
	Type    Type
	Summary string
	Kind    Kind
	Fields  []Field
	// AtLeastOne names groups of fields where at least one member must be
	// present. Used for types that can be described by a URL or by parts.
	AtLeastOne [][]string
	// AllowUnknown is set only for the generic `credential` type, where the
	// whole point is that the caller names the fields.
	AllowUnknown bool
}

// schemas is the single table every other function reads. Adding a type is
// one entry here plus a constant above; no switch elsewhere needs editing.
var schemas = []Schema{
	{
		Type: Value, Summary: "an opaque string", Kind: Flat,
		Fields: []Field{{Name: "value", Required: true, Help: "the value"}},
	},
	{
		Type: Password, Summary: "a password or token with no username", Kind: Flat,
		Fields: []Field{{Name: "password", Required: true, Secret: true, Help: "the password"}},
	},
	{
		Type: User, Summary: "a username and password", Kind: Object,
		Fields: []Field{
			{Name: "username", Help: "the username"},
			{Name: "password", Required: true, Secret: true, Help: "the password"},
			{Name: "password_hash", Secret: true, Help: "a stored password hash, if the consumer needs one"},
		},
	},
	{
		Type: JSON, Summary: "a JSON document", Kind: JSONValue,
		Fields: []Field{{Name: "value", Required: true, Help: "a JSON object, array or scalar"}},
	},
	{
		Type: Certificate, Summary: "a certificate, its private key and optionally its CA", Kind: Object,
		Fields: []Field{
			{Name: "cert", Aliases: []string{"certificate"}, File: true, Help: "certificate PEM"},
			{Name: "key", Aliases: []string{"private_key"}, File: true, Secret: true, Help: "private key PEM"},
			{Name: "ca", Aliases: []string{"root_ca"}, File: true, Help: "CA certificate PEM"},
		},
		AtLeastOne: [][]string{{"cert", "key", "ca"}},
	},
	{
		Type: SSH, Summary: "an SSH key pair", Kind: Object,
		Fields: []Field{
			{Name: "private_key", Aliases: []string{"key"}, File: true, Secret: true, Help: "private key"},
			{Name: "public_key", File: true, Help: "public key"},
			{Name: "public_key_fingerprint", Help: "fingerprint of the public key"},
			{Name: "comment", Help: "key comment"},
		},
		AtLeastOne: [][]string{{"private_key", "public_key"}},
	},
	{
		Type: RSA, Summary: "an RSA key pair", Kind: Object,
		Fields: []Field{
			{Name: "private_key", Aliases: []string{"key"}, File: true, Secret: true, Help: "private key PEM"},
			{Name: "public_key", File: true, Help: "public key PEM"},
			{Name: "public_key_fingerprint", Help: "fingerprint of the public key"},
		},
		AtLeastOne: [][]string{{"private_key", "public_key"}},
	},
	{
		Type: Database, Summary: "a database connection credential", Kind: Object,
		Fields: []Field{
			{Name: "url", Help: "connection URL, e.g. postgres://user:pass@host:5432/db"},
			{Name: "host", Help: "hostname, if not using a URL"},
			{Name: "port", Help: "port, if not using a URL"},
			{Name: "database", Aliases: []string{"db", "name"}, Help: "database name"},
			{Name: "driver", Help: "driver or engine, e.g. postgres, mysql"},
			{Name: "username", Aliases: []string{"user"}, Help: "the username"},
			{Name: "password", Required: true, Secret: true, Help: "the password"},
			{Name: "sslmode", Help: "TLS mode, e.g. require"},
		},
		AtLeastOne: [][]string{{"url", "host"}},
	},
	{
		Type: Registry, Summary: "a container registry login", Kind: Object,
		Fields: []Field{
			{Name: "url", Help: "registry URL or hostname"},
			{Name: "username", Aliases: []string{"user"}, Required: true, Help: "the username"},
			{Name: "password", Required: true, Secret: true, Help: "the password or token"},
			{Name: "email", Help: "the account email, for older clients"},
		},
	},
	{
		Type: S3, Summary: "an S3-compatible bucket credential", Kind: Object,
		Fields: []Field{
			{Name: "bucket", Required: true, Help: "the bucket name"},
			{Name: "endpoint", Aliases: []string{"url"}, Help: "S3 endpoint, if not AWS"},
			{Name: "region", Help: "the region"},
			{Name: "access_key", Aliases: []string{"access_key_id"}, Required: true, Help: "the access key id"},
			{Name: "secret_key", Aliases: []string{"secret_access_key"}, Required: true, Secret: true, Help: "the secret access key"},
			{Name: "session_token", Secret: true, Help: "a temporary session token"},
		},
	},
	{
		Type: AWS, Summary: "an AWS access key", Kind: Object,
		Fields: []Field{
			{Name: "access_key", Aliases: []string{"access_key_id"}, Required: true, Help: "the access key id"},
			{Name: "secret_key", Aliases: []string{"secret_access_key"}, Required: true, Secret: true, Help: "the secret access key"},
			{Name: "session_token", Secret: true, Help: "a temporary session token"},
			{Name: "region", Help: "the default region"},
		},
	},
	{
		Type: GCP, Summary: "a GCP service-account credential", Kind: Object,
		Fields: []Field{
			{Name: "project_id", Required: true, Help: "the project id"},
			{Name: "client_email", Required: true, Help: "the service account email"},
			{Name: "private_key", Required: true, Secret: true, File: true, Help: "the service account private key"},
			{Name: "region", Help: "the default region"},
		},
	},
	{
		Type: Azure, Summary: "an Azure service-principal credential", Kind: Object,
		Fields: []Field{
			{Name: "client_id", Required: true, Help: "the application (client) id"},
			{Name: "client_secret", Required: true, Secret: true, Help: "the client secret"},
			{Name: "tenant_id", Required: true, Help: "the tenant id"},
			{Name: "subscription_id", Help: "the subscription id"},
		},
	},
	{
		Type: SMTP, Summary: "an SMTP login", Kind: Object,
		Fields: []Field{
			{Name: "host", Required: true, Help: "the SMTP host"},
			{Name: "port", Help: "the SMTP port"},
			{Name: "username", Aliases: []string{"user"}, Required: true, Help: "the username"},
			{Name: "password", Required: true, Secret: true, Help: "the password"},
			{Name: "from", Help: "the envelope From address"},
		},
	},
	{
		Type: LDAP, Summary: "an LDAP bind credential", Kind: Object,
		Fields: []Field{
			{Name: "url", Help: "ldap:// or ldaps:// URL"},
			{Name: "bind_dn", Required: true, Help: "the bind distinguished name"},
			{Name: "password", Required: true, Secret: true, Help: "the bind password"},
			{Name: "base_dn", Help: "the search base"},
		},
		AtLeastOne: [][]string{{"url", "bind_dn"}},
	},
	{
		Type: Redis, Summary: "a Redis connection credential", Kind: Object,
		Fields: []Field{
			{Name: "url", Help: "redis:// URL"},
			{Name: "host", Help: "hostname, if not using a URL"},
			{Name: "port", Help: "port, if not using a URL"},
			{Name: "username", Aliases: []string{"user"}, Help: "the ACL username, if any"},
			{Name: "password", Required: true, Secret: true, Help: "the password"},
		},
		AtLeastOne: [][]string{{"url", "host"}},
	},
	{
		Type: Kafka, Summary: "a Kafka client credential", Kind: Object,
		Fields: []Field{
			{Name: "brokers", Aliases: []string{"bootstrap_servers"}, Required: true, Help: "comma-separated broker list"},
			{Name: "username", Aliases: []string{"user"}, Required: true, Help: "the username"},
			{Name: "password", Required: true, Secret: true, Help: "the password"},
		},
	},
	{
		Type: OAuth, Summary: "an OAuth client credential", Kind: Object,
		Fields: []Field{
			{Name: "client_id", Required: true, Help: "the client id"},
			{Name: "client_secret", Required: true, Secret: true, Help: "the client secret"},
			{Name: "token_url", Required: true, Help: "the token endpoint"},
			{Name: "scopes", Help: "space- or comma-separated scopes"},
		},
	},
	{
		Type: Webhook, Summary: "a webhook URL and signing secret", Kind: Object,
		Fields: []Field{
			{Name: "url", Required: true, Help: "the webhook URL"},
			{Name: "secret", Required: true, Secret: true, Help: "the signing secret"},
		},
	},
	{
		Type: Credential, Summary: "an arbitrary set of named fields", Kind: Object,
		Fields:       []Field{{Name: "value", Help: "any named field"}},
		AllowUnknown: true,
	},
}

// schemaByType is built once from the table.
var schemaByType = func() map[Type]Schema {
	m := make(map[Type]Schema, len(schemas))
	for _, s := range schemas {
		m[s.Type] = s
	}
	return m
}()

// aliasToCanonical maps every accepted type spelling to its canonical name.
var aliasToCanonical = map[string]Type{
	"":            Value,
	"string":      Value,
	"secret":      Value,
	"pass":        Password,
	"cred":        Credential,
	"creds":       Credential,
	"cert":        Certificate,
	"tls":         Certificate,
	"sshkey":      SSH,
	"ssh_key":     SSH,
	"rsakey":      RSA,
	"rsa_key":     RSA,
	"db":          Database,
	"docker":      Registry,
	"oci":         Registry,
	"aws_s3":      S3,
	"gcs":         GCP,
	"google":      GCP,
	"az":          Azure,
	"mail":        SMTP,
	"redis_url":   Redis,
	"oauth2":      OAuth,
	"hook":        Webhook,
	"web_hook":    Webhook,
	"json_object": JSON,
}

// Names returns every canonical type name, in the table's order, for help
// text and error messages.
func Names() []string {
	out := make([]string, 0, len(schemas))
	for _, s := range schemas {
		out = append(out, string(s.Type))
	}
	return out
}

// Summaries returns "name — summary" lines, one per type.
func Summaries() []string {
	out := make([]string, 0, len(schemas))
	for _, s := range schemas {
		out = append(out, fmt.Sprintf("%-12s %s", s.Type, s.Summary))
	}
	return out
}

// Parse resolves a type name, accepting the aliases people arrive with.
// An empty string means Value, which is what every pre-type secret is.
func Parse(name string) (Type, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	if t, ok := aliasToCanonical[key]; ok {
		return t, nil
	}
	t := Type(key)
	if _, ok := schemaByType[t]; ok {
		return t, nil
	}
	return "", fmt.Errorf("unknown type %q — valid types: %s", name, strings.Join(Names(), ", "))
}

// Lookup returns the schema for a type.
func Lookup(t Type) (Schema, bool) {
	s, ok := schemaByType[t]
	return s, ok
}

// MustLookup is Lookup for callers that have already validated the type.
func MustLookup(t Type) Schema {
	s, ok := schemaByType[t]
	if !ok {
		panic("credtype: no schema for " + string(t))
	}
	return s
}

// Field returns the canonical name for a field of this type, accepting its
// aliases.
func (s Schema) Field(name string) (string, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	for _, f := range s.Fields {
		if f.Name == key {
			return f.Name, true
		}
		for _, a := range f.Aliases {
			if a == key {
				return f.Name, true
			}
		}
	}
	if s.AllowUnknown && validFieldName(key) {
		return key, true
	}
	return "", false
}

// FieldNames returns the canonical field names, for error messages.
func (s Schema) FieldNames() []string {
	out := make([]string, 0, len(s.Fields))
	for _, f := range s.Fields {
		if s.AllowUnknown && f.Name == "value" {
			continue
		}
		out = append(out, f.Name)
	}
	sort.Strings(out)
	return out
}

// ValidateFields normalizes a set of input fields and checks the type's
// rules. The returned map is canonical, has empty optional fields removed,
// and is safe to encode.
func (s Schema) ValidateFields(fields map[string]string) (map[string]string, error) {
	return s.normalizeFields(fields, false)
}

// normalizeFields is ValidateFields with an escape hatch for the server.
//
// The CLI is strict: a person typing `--field usrename=x` gets an error that
// names the real fields. The server is open about extra fields because a
// value can predate the type system — a legacy username/password bundle with
// a `tenant` key is still a perfectly good `user` credential — and because a
// store that refuses to write back what it just read is a store that cannot
// rotate its own secrets. Required fields are still enforced either way.
func (s Schema) normalizeFields(fields map[string]string, allowUnknown bool) (map[string]string, error) {
	canonical := make(map[string]string, len(fields))
	for name, value := range fields {
		key, ok := s.Field(name)
		if !ok {
			if allowUnknown && s.Kind == Object && validFieldName(strings.ToLower(strings.TrimSpace(name))) {
				key = strings.ToLower(strings.TrimSpace(name))
			} else {
				if len(s.FieldNames()) == 0 {
					return nil, fmt.Errorf("type %s does not take named fields", s.Type)
				}
				return nil, fmt.Errorf("unknown field %q for type %s — valid fields: %s",
					name, s.Type, strings.Join(s.FieldNames(), ", "))
			}
		}
		if _, dup := canonical[key]; dup {
			return nil, fmt.Errorf("field %q is given more than once (possibly under two spellings)", key)
		}
		if value == "" {
			continue
		}
		canonical[key] = value
	}

	for _, f := range s.Fields {
		if !f.Required {
			continue
		}
		if canonical[f.Name] == "" {
			return nil, fmt.Errorf("type %s requires %s — %s", s.Type, f.Name, f.Help)
		}
	}
	for _, group := range s.AtLeastOne {
		found := false
		for _, name := range group {
			if canonical[name] != "" {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("type %s needs at least one of: %s", s.Type, strings.Join(group, ", "))
		}
	}
	if len(canonical) == 0 {
		return nil, fmt.Errorf("type %s needs at least one field", s.Type)
	}
	return canonical, nil
}

// Encode turns named fields into the string the store encrypts.
//
// Object types marshal through encoding/json, which sorts keys, so two
// writes of the same credential produce byte-identical plaintext — what
// makes a re-import a no-op rather than a new version every time. A JSON
// document keeps its own key order and is only compacted: reordering a
// document the caller wrote would be a change nobody asked for.
func (s Schema) Encode(fields map[string]string) (string, error) {
	canonical, err := s.ValidateFields(fields)
	if err != nil {
		return "", err
	}
	switch s.Kind {
	case Flat:
		// The one field is the whole value.
		return canonical[s.Fields[0].Name], nil
	case JSONValue:
		raw := canonical["value"]
		if !json.Valid([]byte(raw)) {
			return "", fmt.Errorf("type %s needs valid JSON: %v", s.Type, jsonError(raw))
		}
		var buf bytes.Buffer
		if err := json.Compact(&buf, []byte(raw)); err != nil {
			return "", fmt.Errorf("type %s needs valid JSON: %w", s.Type, err)
		}
		return buf.String(), nil
	default:
		raw, err := json.Marshal(canonical)
		if err != nil {
			return "", fmt.Errorf("encode %s: %w", s.Type, err)
		}
		return string(raw), nil
	}
}

// DecodeFields parses a stored value back into named fields.
func (s Schema) DecodeFields(stored string) (map[string]string, error) {
	switch s.Kind {
	case Flat:
		return map[string]string{s.Fields[0].Name: stored}, nil
	case JSONValue:
		// A JSON document has no fixed field list; callers that want one
		// key use FieldValue, which understands arbitrary JSON.
		return map[string]string{"value": stored}, nil
	default:
		var fields map[string]string
		if err := json.Unmarshal([]byte(stored), &fields); err != nil {
			return nil, fmt.Errorf("stored value is not a %s object: %w", s.Type, err)
		}
		return fields, nil
	}
}

// ValidateValue checks that a stored string is a usable value of this type.
// It is what the server runs on every write, so an API client cannot store a
// `database` that has no password just because it did not use the CLI.
func (s Schema) ValidateValue(stored string) error {
	if stored == "" {
		return fmt.Errorf("a %s value cannot be empty", s.Type)
	}
	switch s.Kind {
	case Flat:
		return nil
	case JSONValue:
		if !json.Valid([]byte(stored)) {
			return fmt.Errorf("a %s value must be valid JSON: %v", s.Type, jsonError(stored))
		}
		return nil
	default:
		var fields map[string]string
		if err := json.Unmarshal([]byte(stored), &fields); err != nil {
			return fmt.Errorf("a %s value must be a JSON object of named string fields: %w", s.Type, err)
		}
		// allowUnknown: a stored value may carry fields this schema does
		// not name. See normalizeFields.
		_, err := s.normalizeFields(fields, true)
		return err
	}
}

// FieldValue returns one named field from a stored value.
//
// It handles the three encodings uniformly, so `get --field` does not need
// to know whether a path holds a flat password, a JSON config or a
// structured credential. The bool is false when the field is absent; the
// error is reserved for a stored value that cannot be parsed at all.
func (s Schema) FieldValue(stored, name string) (string, bool, error) {
	// A JSON document has no fixed field list: `value` is the whole
	// document, and any other name is a top-level key. This is what lets
	// `--field tenant` keep working on a stored config object.
	if s.Kind == JSONValue {
		key := strings.TrimSpace(name)
		if key == "value" {
			return stored, true, nil
		}
		var doc any
		if err := json.Unmarshal([]byte(stored), &doc); err != nil {
			return "", false, fmt.Errorf("stored value is not valid JSON: %w", err)
		}
		obj, ok := doc.(map[string]any)
		if !ok {
			return "", false, nil
		}
		v, ok := obj[key]
		if !ok {
			return "", false, nil
		}
		return jsonFieldString(v)
	}

	key, ok := s.Field(name)
	if !ok {
		return "", false, nil
	}
	switch s.Kind {
	case Flat:
		if key != s.Fields[0].Name {
			return "", false, nil
		}
		return stored, true, nil
	default:
		fields, err := s.DecodeFields(stored)
		if err != nil {
			return "", false, err
		}
		v, ok := fields[key]
		return v, ok, nil
	}
}

// jsonFieldString renders one JSON value as the string `get --field` prints.
func jsonFieldString(v any) (string, bool, error) {
	switch x := v.(type) {
	case string:
		return x, true, nil
	case nil:
		return "null", true, nil
	default:
		raw, err := json.Marshal(x)
		if err != nil {
			return "", false, err
		}
		return string(raw), true, nil
	}
}

// FieldNamesIn returns the field names actually present in a stored value,
// for the "no field X — available: ..." error.
func (s Schema) FieldNamesIn(stored string) []string {
	var out []string
	switch s.Kind {
	case Flat:
		out = append(out, s.Fields[0].Name)
	case JSONValue:
		var doc map[string]any
		if err := json.Unmarshal([]byte(stored), &doc); err == nil {
			for k := range doc {
				out = append(out, k)
			}
		}
	default:
		var fields map[string]string
		if err := json.Unmarshal([]byte(stored), &fields); err == nil {
			for k := range fields {
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Infer guesses the type of a value written before types existed.
//
// This is only used when a request carries no type. It keeps an old CLI (or
// a script talking to the API directly) useful: a username/password bundle
// becomes `user`, a cert bundle becomes `certificate`, and everything else
// stays an opaque `value` unless it is a JSON document. Guessing is
// deliberately conservative — it never invents a structured service type,
// because `{"url": "...", "username": "..."}` could be any of a dozen
// things and a wrong guess is worse than `credential`.
func Infer(stored string) Type {
	trimmed := strings.TrimSpace(stored)
	// An array is a JSON document and nothing else. A quoted scalar or a
	// bare number is left alone: `1234` is a perfectly ordinary token, and
	// calling it a JSON document would make `--raw` disagree with `ls`.
	if strings.HasPrefix(trimmed, "[") && json.Valid([]byte(trimmed)) {
		return JSON
	}
	if !strings.HasPrefix(trimmed, "{") || !json.Valid([]byte(trimmed)) {
		return Value
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(trimmed), &fields); err != nil {
		// Valid JSON, but not a flat object of strings: a JSON config with
		// numbers or booleans is a document, not a credential bundle.
		return JSON
	}
	has := func(names ...string) bool {
		for _, n := range names {
			if strings.TrimSpace(fields[n]) != "" {
				return true
			}
		}
		return false
	}
	switch {
	case has("cert", "certificate") && has("key", "private_key"):
		return Certificate
	case has("username") && has("password"):
		return User
	case has("access_key", "access_key_id") && has("secret_key", "secret_access_key"):
		if has("bucket") {
			return S3
		}
		return AWS
	case has("client_id") && has("client_secret") && has("token_url"):
		return OAuth
	case has("private_key", "key") && (has("public_key") || has("public_key_fingerprint")):
		return RSA
	case len(fields) > 0:
		// A JSON object of strings with no recognised credential shape.
		// Treat it as a document, not a credential: `credential` is for
		// callers who say so, and mislabelling config as a credential
		// would make `ls` lie about what is stored.
		return JSON
	default:
		return JSON
	}
}

// jsonError renders a JSON syntax error without the byte-offset noise that
// encoding/json adds for a document a person typed by hand.
func jsonError(s string) error {
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return err
	}
	return nil
}

// validFieldName is the alphabet accepted for a generic credential's field
// names. It matches the bundle-key rule the CLI has always used, so a field
// that round-trips through a shell, a YAML key and a JSON object is safe.
func validFieldName(name string) bool {
	if name == "" {
		return false
	}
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
