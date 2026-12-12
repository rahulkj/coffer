package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/paths"
	"github.com/rahulkj/coffer/internal/ttl"
)

// ---------------------------------------------------------------------------
// Named API tokens
//
// `keyring tokens create` mints the credential CI runs on: named, scoped
// to one namespace and a mode, revocable, and — by default — never
// expiring. The value is printed once, on stdout like a secret from
// `get`, because a token nobody can copy is a token nobody can deploy
// with; everything after that first sighting is server-side hash only.
// ---------------------------------------------------------------------------

type tokenDoc struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Kind         string  `json:"kind"`
	Namespace    string  `json:"namespace"`
	CanRead      bool    `json:"can_read"`
	CanWrite     bool    `json:"can_write"`
	NeverExpires bool    `json:"never_expires"`
	ExpiresAt    string  `json:"expires_at"`
	CreatedAt    string  `json:"created_at"`
	LastUsedAt   *string `json:"last_used_at,omitempty"`
	Revoked      bool    `json:"revoked"`
	Token        string  `json:"token,omitempty"`
}

func cmdTokens(fs *flag.FlagSet, args []string) error {
	if len(args) == 0 {
		return tokensList(fs, nil)
	}
	switch args[0] {
	case "list", "ls":
		return tokensList(fs, args[1:])
	case "create", "add", "new":
		return tokensCreate(fs, args[1:])
	case "revoke", "delete", "rm":
		return tokensRevoke(fs, args[1:])
	case "show", "get", "inspect":
		return tokensShow(fs, args[1:])
	case "-h", "--help", "help":
		tokensUsage()
		return nil
	default:
		tokensUsage()
		return usagef("unknown tokens sub-command %q", args[0])
	}
}

func tokensUsage() {
	fmt.Fprint(os.Stderr, `Usage:
  keyring tokens create --name NAME [--namespace NS] [--mode read|write] [--ttl DUR] [--out FILE]
  keyring tokens list [--namespace NS] [--never]
  keyring tokens revoke <name-or-id>
  keyring tokens show <name-or-id>

A token authenticates as you, confined to one namespace and a mode.
--ttl takes hours/days/weeks/years (24h, 7d, 52w, 1y) or never/unlimited.
Omitted --ttl means the token never expires; --mode defaults to read and
--namespace defaults to the current namespace.

Examples:
  keyring tokens create --name ci-deploy --namespace prod --mode read --ttl 720h
  keyring tokens create --name ci-deploy --namespace prod
  keyring tokens list --never
  keyring tokens revoke ci-deploy

`)
}

func tokensCreate(fs *flag.FlagSet, args []string) error {
	var (
		name      = fs.String("name", "", "token name, required — it is how the token is found and revoked")
		namespace = fs.String("namespace", "", "namespace the token is confined to (default: the current namespace)")
		mode      = fs.String("mode", "read", "read or write")
		ttlFlag   = fs.String("ttl", "", "lifetime: 24h, 7d, 52w, 1y…, or never/unlimited. Omitted means never expires")
		outFile   = fs.String("out", "", "write the token to this file (0600) instead of stdout")
	)
	fs.StringVar(outFile, "o", "", "same as --out")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("usage: keyring tokens create --name NAME [--namespace NS] [--mode read|write] [--ttl DUR] [--out FILE]")
	}
	if *name == "" {
		return usagef("--name is required — an unnamed forever token cannot be found to revoke")
	}

	ns := *namespace
	if ns == "" {
		ns = currentNamespace()
	}
	if ns == "" {
		return usagef("no namespace — pass --namespace or set one with `keyring namespace use <name>`: " +
			"an unlimited token with no namespace scope is deliberately not a default")
	}
	if _, err := validateNamespaceName(ns); err != nil {
		return err
	}

	var canRead, canWrite bool
	switch strings.ToLower(*mode) {
	case "read", "r":
		canRead = true
	case "write", "w", "readwrite", "read,write", "rw":
		canRead, canWrite = true, true
	default:
		return usagef("--mode must be read or write, got %q", *mode)
	}

	// Omitted --ttl is never, deliberately: the server treats an absent
	// ttl_seconds the same way, so the CLI and the API cannot disagree
	// about what "no flag" minted.
	var ttlSeconds *int64
	d, err := parseTTLFlag(*ttlFlag)
	if err != nil {
		return err
	}
	if d != ttl.Never {
		secs := int64(d / time.Second)
		ttlSeconds = &secs
	}

	_, client, err := authedClient()
	if err != nil {
		return err
	}
	body := map[string]any{
		"name":      *name,
		"namespace": ns,
		"can_read":  canRead,
		"can_write": canWrite,
	}
	if ttlSeconds != nil {
		body["ttl_seconds"] = *ttlSeconds
	}
	raw, err := client.Post("/api/v1/auth/tokens", body)
	if err != nil {
		return explainTokenError(err, "create a token")
	}
	var created tokenDoc
	if err := json.Unmarshal(raw, &created); err != nil {
		return fmt.Errorf("the token was created but the server's acknowledgement was unreadable: %w", err)
	}
	if created.Token == "" {
		return errors.New("the server returned no token value — is this really a cofferd with named-token support?")
	}

	if *outFile != "" {
		if err := writeSecretFile(*outFile, []byte(created.Token+"\n")); err != nil {
			return err
		}
		out.Say("%s created token %s %s", green("✓"), bold(created.Name), dim(describeToken(created)))
		out.Say("  %s", dim("the value was written to "+*outFile+" (0600) and not printed"))
	} else if out.JSON {
		out.Emit(raw, nil)
		return nil
	} else {
		out.Raw(created.Token)
		out.Say("%s created token %s %s", green("✓"), bold(created.Name), dim(describeToken(created)))
		out.Say("  %s", yellow("copy it now — it is shown once and cannot be shown again"))
	}
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

// parseTTLFlag resolves --ttl, where the empty string (flag omitted) is
// the documented default: never expires.
func parseTTLFlag(s string) (time.Duration, error) {
	if strings.TrimSpace(s) == "" {
		return ttl.Never, nil
	}
	d, err := ttl.Parse(s)
	if err != nil {
		return 0, usagef("--ttl: %v (try 720h, 30d, 1y, or never)", err)
	}
	return d, nil
}

func describeToken(t tokenDoc) string {
	mode := "read"
	if t.CanWrite {
		mode = "read/write"
	}
	if t.NeverExpires {
		return fmt.Sprintf("namespace %s, %s, never expires", t.Namespace, mode)
	}
	return fmt.Sprintf("namespace %s, %s, expires %s", t.Namespace, mode, utcStamp(t.ExpiresAt))
}

func tokensList(fs *flag.FlagSet, args []string) error {
	var (
		namespace = fs.String("namespace", "", "only tokens scoped to this namespace")
		never     = fs.Bool("never", false, "only tokens that never expire")
	)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("usage: keyring tokens list [--namespace NS] [--never]")
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	q := url.Values{}
	if *namespace != "" {
		q.Set("namespace", *namespace)
	}
	raw, err := client.Get("/api/v1/auth/tokens", q)
	if err != nil {
		return explainTokenError(err, "list tokens")
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var payload struct {
		Tokens []tokenDoc `json:"tokens"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	t := NewTable("NAME", "KIND", "NAMESPACE", "MODE", "EXPIRES", "LAST USED")
	t.Noun = "tokens"
	t.Empty = "no tokens — create one with `keyring tokens create --name … --namespace …`"
	for _, tok := range payload.Tokens {
		if *never && !tok.NeverExpires {
			continue
		}
		mode := "read"
		if tok.CanWrite {
			mode = "read/write"
		}
		expires := utcStamp(tok.ExpiresAt)
		if tok.NeverExpires {
			expires = red("never")
		}
		if tok.Revoked {
			expires = dim("revoked")
		}
		lastUsed := "—"
		if tok.LastUsedAt != nil {
			lastUsed = utcStamp(*tok.LastUsedAt)
		}
		name := tok.Name
		if name == "" {
			name = dim("(session)")
		}
		t.Add(name, dash(tok.Kind), dash(tok.Namespace), mode, expires, lastUsed)
	}
	out.Emit(nil, t)
	return nil
}

func tokensShow(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring tokens show <name-or-id>")
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Get("/api/v1/auth/tokens/"+url.PathEscape(fs.Arg(0)), nil)
	if err != nil {
		return explainTokenError(err, "show a token")
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var tok tokenDoc
	if err := json.Unmarshal(raw, &tok); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	w := labelWidth("name", "id", "kind", "namespace", "mode", "expires", "created", "last used", "state")
	labeled(w, "name", bold(tok.Name))
	labeled(w, "id", dim(tok.ID))
	labeled(w, "kind", tok.Kind)
	labeled(w, "namespace", tok.Namespace)
	mode := "read"
	if tok.CanWrite {
		mode = "read/write"
	}
	labeled(w, "mode", mode)
	if tok.NeverExpires {
		labeled(w, "expires", red("never"))
	} else {
		labeled(w, "expires", utcStamp(tok.ExpiresAt))
	}
	labeled(w, "created", utcStamp(tok.CreatedAt))
	if tok.LastUsedAt != nil {
		labeled(w, "last used", utcStamp(*tok.LastUsedAt))
	}
	state := green("live")
	if tok.Revoked {
		state = red("revoked")
	}
	labeled(w, "state", state)
	return nil
}

func tokensRevoke(fs *flag.FlagSet, args []string) error {
	force := fs.Bool("force", false, "revoke without confirmation")
	fs.BoolVar(force, "y", false, "same as --force")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring tokens revoke <name-or-id> [--force]")
	}
	target := fs.Arg(0)
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	if !*force {
		question := fmt.Sprintf("revoke token %q? anything using it stops authenticating immediately. [y/N] ", target)
		if err := confirmChange(question, "revoke a token"); err != nil {
			return err
		}
	}
	raw, err := client.Delete("/api/v1/auth/tokens/" + url.PathEscape(target))
	if err != nil {
		return explainTokenError(err, "revoke a token")
	}
	out.Say("%s revoked token %s", green("✓"), bold(target))
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

func explainTokenError(err error, doing string) error {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		switch apiErr.Status {
		case 401:
			return fmt.Errorf("your session was rejected — run `keyring login` again (%w)", err)
		case 403:
			return fmt.Errorf("denied: %s — %s needs a password session, not a named API token (%w)", apiErr.Message, doing, err)
		case 404:
			return fmt.Errorf("not found: %s (%w)", apiErr.Message, err)
		case 409:
			return fmt.Errorf("%s (%w)", apiErr.Message, err)
		}
	}
	return err
}

// validateNamespaceName is the client-side spelling check for a namespace
// name, via the one shared validator so the CLI cannot accept a name the
// server will refuse.
func validateNamespaceName(name string) (string, error) {
	checked, err := paths.ValidateNamespace(name)
	if err != nil {
		return "", usagef("invalid namespace %q: %v", name, err)
	}
	return checked, nil
}
