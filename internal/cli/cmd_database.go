package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/ttl"
)

// ---------------------------------------------------------------------------
// Dynamic database credentials and the lease registry
//
// `database creds` mints an ephemeral Postgres role (VALID UNTIL the
// lease expiry), stores it as a leased user-bundle secret, and prints the
// password once. `leases` manages the lifecycle of every lease — static
// TTL secrets and dynamic credentials share the registry, so renew and
// revoke are one command each regardless of kind.
// ---------------------------------------------------------------------------

type leaseDoc struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	TTLSec    int64  `json:"ttl_seconds"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
	Renewable bool   `json:"renewable"`
	Revoked   bool   `json:"revoked"`
	CreatedBy string `json:"created_by"`
	DBUser    string `json:"db_user,omitempty"`
	DBName    string `json:"db_name,omitempty"`
	Expired   bool   `json:"expired,omitempty"`
}

func leaseState(l leaseDoc) string {
	switch {
	case l.Revoked:
		return red("revoked")
	case l.Expired:
		return yellow("expired")
	default:
		return green("live")
	}
}

func cmdLeases(fs *flag.FlagSet, args []string) error {
	if len(args) == 0 {
		return leasesList(fs, nil)
	}
	switch args[0] {
	case "list", "ls":
		return leasesList(fs, args[1:])
	case "show", "get", "inspect":
		return leasesShow(fs, args[1:])
	case "renew":
		return leasesRenew(fs, args[1:])
	case "revoke", "delete", "rm":
		return leasesRevoke(fs, args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(os.Stderr, `Usage:
  keyring leases list [--path P]
  keyring leases show <id>
  keyring leases renew <id> [--ttl DUR]     (default: the lease's own TTL from now)
  keyring leases revoke <id> --force        (dynamic: drops the DB role + secret)

`)
		return nil
	default:
		return usagef("unknown leases sub-command %q", args[0])
	}
}

func leasesList(fs *flag.FlagSet, args []string) error {
	pathFlag := fs.String("path", "", "only leases for this secret path")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("usage: keyring leases list [--path P]")
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	q := url.Values{}
	if *pathFlag != "" {
		resolved, err := resolveArgPath(*pathFlag)
		if err != nil {
			return err
		}
		q.Set("path", resolved)
	}
	raw, err := client.Get("/api/v1/leases", q)
	if err != nil {
		return explainAdminError(err, "list leases")
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var payload struct {
		Leases []leaseDoc `json:"leases"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	t := NewTable("LEASE", "PATH", "KIND", "EXPIRES", "STATE", "BY")
	t.Noun = "leases"
	t.Empty = "no leases — issue one with `keyring set <path> --ttl 720h …` or `keyring database creds <path>`"
	for _, l := range payload.Leases {
		t.Add(l.ID, l.Path, l.Kind, utcStamp(l.ExpiresAt), leaseState(l), dash(l.CreatedBy))
	}
	out.Emit(nil, t)
	return nil
}

func leasesShow(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring leases show <id>")
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Get("/api/v1/leases/"+url.PathEscape(fs.Arg(0)), nil)
	if err != nil {
		return explainAdminError(err, "show lease")
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var l leaseDoc
	if err := json.Unmarshal(raw, &l); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	w := labelWidth("lease", "path", "kind", "created", "expires", "ttl", "renewable", "state", "created by", "db user", "database")
	labeled(w, "lease", bold(l.ID))
	labeled(w, "path", l.Path)
	labeled(w, "kind", l.Kind)
	labeled(w, "created", utcStamp(l.CreatedAt))
	labeled(w, "expires", utcStamp(l.ExpiresAt))
	labeled(w, "ttl", (time.Duration(l.TTLSec) * time.Second).String())
	labeled(w, "renewable", fmt.Sprint(l.Renewable))
	labeled(w, "state", leaseState(l))
	if l.CreatedBy != "" {
		labeled(w, "created by", l.CreatedBy)
	}
	if l.DBUser != "" {
		labeled(w, "db user", l.DBUser)
	}
	if l.DBName != "" {
		labeled(w, "database", l.DBName)
	}
	return nil
}

func leasesRenew(fs *flag.FlagSet, args []string) error {
	ttlFlag := fs.String("ttl", "", "new lifetime from now: 720h, 30d, 1y… (default: the lease's own TTL)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring leases renew <id> [--ttl DUR]")
	}
	body := map[string]any{}
	if *ttlFlag != "" {
		d, err := ttl.Parse(*ttlFlag)
		if err != nil || d == ttl.Never {
			return usagef("--ttl: must be a finite duration like 720h or 30d, got %q", *ttlFlag)
		}
		body["ttl_seconds"] = int64(d / time.Second)
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Post("/api/v1/leases/"+url.PathEscape(fs.Arg(0))+"/renew", body)
	if err != nil {
		return explainAdminError(err, "renew lease")
	}
	var l leaseDoc
	_ = json.Unmarshal(raw, &l)
	out.Say("%s renewed lease %s %s %s", green("✓"), bold(l.ID), bold(l.Path), dim("expires "+utcStamp(l.ExpiresAt)))
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

func leasesRevoke(fs *flag.FlagSet, args []string) error {
	force := fs.Bool("force", false, "revoke without confirmation")
	fs.BoolVar(force, "y", false, "same as --force")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring leases revoke <id> --force")
	}
	id := fs.Arg(0)
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	if !*force {
		question := fmt.Sprintf("revoke lease %s? the credential dies now (dynamic DB roles are dropped). [y/N] ", id)
		if err := confirmChange(question, "revoke a lease"); err != nil {
			return err
		}
	}
	raw, err := client.Delete("/api/v1/leases/" + url.PathEscape(id))
	if err != nil {
		return explainAdminError(err, "revoke lease")
	}
	out.Say("%s revoked lease %s", green("✓"), bold(id))
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

// --- dynamic credentials ------------------------------------------------------

func cmdDatabase(fs *flag.FlagSet, args []string) error {
	if len(args) == 0 {
		return usagef("usage: keyring database creds <path> [--ttl DUR] [--database NAME]")
	}
	switch args[0] {
	case "creds", "credentials", "issue":
		return databaseCreds(fs, args[1:])
	default:
		return usagef("unknown database sub-command %q (want: creds)", args[0])
	}
}

func databaseCreds(fs *flag.FlagSet, args []string) error {
	var (
		ttlFlag  = fs.String("ttl", "1h", "lease lifetime: 1h, 24h, 7d… (default 1h)")
		database = fs.String("database", "", "target database name (default: the admin connection's database)")
	)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring database creds <path> [--ttl DUR] [--database NAME]")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}
	d, err := ttl.Parse(*ttlFlag)
	if err != nil || d == ttl.Never {
		return usagef("--ttl: must be a finite duration like 1h or 720h, got %q", *ttlFlag)
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	body := map[string]any{"path": path, "ttl_seconds": int64(d / time.Second)}
	if *database != "" {
		body["database"] = *database
	}
	raw, err := client.Post("/api/v1/database/creds", body)
	if err != nil {
		return explainSecretError(err, path, "")
	}
	var resp struct {
		Path      string `json:"path"`
		LeaseID   string `json:"lease_id"`
		Username  string `json:"username"`
		Password  string `json:"password"`
		Database  string `json:"database"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	// Password to stdout (the capturable secret), everything else stderr —
	// the same split get uses.
	out.Raw(resp.Password)
	out.Say("%s issued dynamic credentials %s %s", green("✓"), bold(path), dim("user "+resp.Username+" on "+resp.Database))
	out.Say("  %s", dim(fmt.Sprintf("lease %s expires %s — renew with `keyring leases renew %s`", resp.LeaseID, utcStamp(resp.ExpiresAt), resp.LeaseID)))
	return nil
}

// parseFiniteTTL resolves a --ttl flag that must name a finite lifetime
// (leases always die; "never" is a token concept, not a lease one).
func parseFiniteTTL(s, flag string) (time.Duration, error) {
	d, err := ttl.Parse(s)
	if err != nil || d == ttl.Never {
		return 0, usagef("%s: must be a finite duration like 720h, 30d or 1y, got %q (never/unlimited is for API tokens, not leases)", flag, s)
	}
	if d <= 0 {
		return 0, usagef("%s: duration must be positive, got %q", flag, s)
	}
	return d, nil
}

var _ = strings.TrimSpace
