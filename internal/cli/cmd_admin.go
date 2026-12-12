package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// userDoc is the server's user representation, grants included.
type userDoc struct {
	ID        string  `json:"id"`
	Username  string  `json:"username"`
	Role      string  `json:"role"`
	Disabled  bool    `json:"disabled"`
	Grants    []grant `json:"grants"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

// ---------------------------------------------------------------------------
// users
// ---------------------------------------------------------------------------

// cmdUsers is the user-management sub-command.
//
// It is a verb-style dispatcher rather than five top-level commands, because
// `keyring users` with no verb already means "list them" — the form people
// type first. The alternative, five commands named `user-create` and friends,
// is what happens when each verb gets its own top-level name and the
// top-level list stops being scannable.
func cmdUsers(fs *flag.FlagSet, args []string) error {
	if len(args) == 0 {
		return usersList(fs, nil)
	}
	verb := args[0]
	rest := args[1:]

	switch verb {
	case "list", "ls":
		return usersList(fs, rest)
	case "create", "add":
		return usersCreate(fs, rest)
	case "show", "get":
		return usersShow(fs, rest)
	case "update", "set", "patch":
		return usersUpdate(fs, rest)
	case "delete", "rm", "remove":
		return usersDelete(fs, rest)
	case "grant":
		return usersGrant(fs, rest)
	case "-h", "--help", "help":
		usersUsage()
		return nil
	default:
		usersUsage()
		return usagef("unknown users sub-command %q", verb)
	}
}

func usersUsage() {
	fmt.Fprint(os.Stderr, `Usage:
  keyring users                          list everyone and their grants
  keyring users create <name>            create an account (prompts for a password)
  keyring users show <name>              one account in detail
  keyring users update <name>            change password, role, state or grants
  keyring users delete <name>            remove an account
  keyring users grant <name> <prefix>    replace an account's grants

Sub-command flags:
  create:  --role admin|user  --password P  --grant /prefix:read,write
  update:  --new-password P  --role  --enable  --disable  --grant /prefix:read,write
  grant:   the same --grant flag, repeatable; the set given replaces the old one

Grant syntax is <prefix>:<modes> where modes is any of read, write, or both:
  --grant /team_a:read           read-only on /team_a
  --grant /team_a:read,write     full access on /team_a
  --grant /:read,write           everything (administrators already have this)

Examples:
  keyring users create bob --role user --password 'initial-pass' --grant /team_b:read,write
  keyring users grant bob --grant /team_b:read
  keyring users update bob --new-password 'new-pass'
  keyring users delete bob --force

`)
}

func usersList(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("usage: keyring users [list]")
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Get("/api/v1/users", nil)
	if err != nil {
		return explainAdminError(err, "list users")
	}

	var payload struct {
		Users []userDoc `json:"users"`
		Count int       `json:"count"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}

	t := NewTable("USER", "ROLE", "STATE", "GRANTS", "CREATED")
	t.Noun = "users"
	t.Empty = "no users — the bootstrap admin may not have been created yet"
	for _, u := range payload.Users {
		state := green("active")
		if u.Disabled {
			state = red("disabled")
		}
		role := u.Role
		if role == "admin" {
			role = yellow(role)
		}
		t.Add(u.Username, role, state, fmt.Sprint(len(u.Grants)), utcStamp(u.CreatedAt))
	}
	out.Emit(raw, t)
	return nil
}

func usersCreate(fs *flag.FlagSet, args []string) error {
	var (
		role     = fs.String("role", "user", "admin or user")
		password = fs.String("password", "", "initial password (COFFER_PASSWORD is also read); prompts if unset")
		grants   = fs.String("grant", "", "grant spec, repeatable via separate flags is not supported — use --grant /a:read,write")
		multi    = newMultiFlag()
	)
	fs.StringVar(role, "r", "user", "same as --role")
	fs.StringVar(password, "p", "", "same as --password")
	fs.Var(multi, "g", "same as --grant")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring users create <name> [--role admin|user] [--grant /prefix:read,write]")
	}
	name := fs.Arg(0)
	if err := validateUsernameArg(name); err != nil {
		return err
	}

	_, client, err := authedClient()
	if err != nil {
		return err
	}

	pass := *password
	if pass == "" {
		pass = os.Getenv("COFFER_PASSWORD")
	}
	if pass == "" {
		// Prompting rather than generating. A generated password has to
		// be shown somewhere, and a terminal scrolled past is a password
		// in someone's scrollback — the same objection that keeps the
		// server's API from returning one.
		fmt.Fprint(os.Stderr, "initial password: ")
		got, err := promptSecret("")
		if err != nil {
			return err
		}
		pass = got
	}
	if pass == "" {
		return usagef("no password — pass --password, set COFFER_PASSWORD, or run interactively")
	}

	specs := append(multi.specs, parseGrantFlag(*grants)...)
	parsed, err := parseGrants(specs)
	if err != nil {
		return err
	}

	body := map[string]any{
		"username": name,
		"password": pass,
		"role":     *role,
		"grants":   parsed,
	}
	raw, err := client.Post("/api/v1/users", body)
	if err != nil {
		return explainAdminError(err, "create "+name)
	}

	out.Say("%s created %s (%s)", green("✓"), bold(name), *role)
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var created userDoc
	_ = json.Unmarshal(raw, &created)
	printUser(created)
	return nil
}

func usersShow(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring users show <name>")
	}
	name := fs.Arg(0)
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Get("/api/v1/users/"+url.PathEscape(name), nil)
	if err != nil {
		return explainAdminError(err, "show "+name)
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var u userDoc
	if err := json.Unmarshal(raw, &u); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	printUser(u)
	return nil
}

func usersUpdate(fs *flag.FlagSet, args []string) error {
	var (
		newPassword = fs.String("new-password", "", "set a new password (COFFER_PASSWORD is also read)")
		role        = fs.String("role", "", "admin or user")
		enable      = fs.Bool("enable", false, "re-enable a disabled account")
		disable     = fs.Bool("disable", false, "disable the account and revoke its sessions")
		grant       = fs.String("grant", "", "replace the grant set with this spec")
		multi       = newMultiFlag()
	)
	fs.StringVar(newPassword, "p", "", "same as --new-password")
	fs.StringVar(role, "r", "", "same as --role")
	fs.BoolVar(enable, "e", false, "same as --enable")
	fs.BoolVar(disable, "d", false, "same as --disable")
	fs.Var(multi, "g", "same as --grant")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring users update <name> [--new-password P] [--role R] [--enable|--disable] [--grant /p:modes]")
	}
	name := fs.Arg(0)

	if *enable && *disable {
		return usagef("--enable and --disable contradict each other")
	}

	body := map[string]any{}
	changed := false

	if *newPassword != "" || (os.Getenv("COFFER_PASSWORD") != "" && flagWasSet(fs, "new-password")) {
		pass := *newPassword
		if pass == "" {
			pass = os.Getenv("COFFER_PASSWORD")
		}
		body["password"] = pass
		changed = true
	}
	if *role != "" {
		if *role != "admin" && *role != "user" {
			return usagef("--role must be admin or user, got %q", *role)
		}
		body["role"] = *role
		changed = true
	}
	if *enable {
		body["disabled"] = false
		changed = true
	}
	if *disable {
		body["disabled"] = true
		changed = true
	}
	specs := append(multi.specs, parseGrantFlag(*grant)...)
	if len(specs) > 0 {
		parsed, err := parseGrants(specs)
		if err != nil {
			return err
		}
		body["grants"] = parsed
		changed = true
	}
	if !changed {
		return usagef("nothing to change — pass --new-password, --role, --enable/--disable, or --grant")
	}

	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Patch("/api/v1/users/"+url.PathEscape(name), body)
	if err != nil {
		return explainAdminError(err, "update "+name)
	}

	// Saying what happened matters more than usual here: a password change
	// also revokes that user's sessions, and an administrator who does not
	// know that will spend the next five minutes wondering why the person
	// they just "fixed" is logged out.
	if _, ok := body["password"]; ok {
		out.Say("%s updated %s — their existing sessions were revoked, so they must log in again",
			green("✓"), bold(name))
	} else if disabled, ok := body["disabled"].(bool); ok && disabled {
		out.Say("%s disabled %s — their sessions were revoked", green("✓"), bold(name))
	} else {
		out.Say("%s updated %s", green("✓"), bold(name))
	}

	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var u userDoc
	_ = json.Unmarshal(raw, &u)
	printUser(u)
	return nil
}

func usersDelete(fs *flag.FlagSet, args []string) error {
	force := fs.Bool("force", false, "delete without asking")
	fs.BoolVar(force, "y", false, "same as --force")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring users delete <name> [--force]")
	}
	name := fs.Arg(0)

	if !*force {
		question := fmt.Sprintf("delete user %q and all their grants? their audit history is kept. [y/N] ", name)
		if err := confirmChange(question, "deleting a user"); err != nil {
			return err
		}
	}

	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Delete("/api/v1/users/" + url.PathEscape(name))
	if err != nil {
		return explainAdminError(err, "delete "+name)
	}
	out.Say("%s deleted %s", green("✓"), bold(name))
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

// usersGrant replaces an account's grants from positional specs.
//
// Separate from update because grant management is the operation done most
// often and the one whose syntax is least flag-shaped: `keyring users grant
// alice /team_a:read,write` reads as a sentence, while the equivalent through
// update needs the username twice.
func usersGrant(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return usagef("usage: keyring users grant <name> [<prefix>:<modes> ...]\n" +
			"       with no specs, the account's grants are cleared")
	}
	name := fs.Arg(0)
	specs := fs.Args()[1:]

	parsed, err := parseGrants(specs)
	if err != nil {
		return err
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Patch("/api/v1/users/"+url.PathEscape(name), map[string]any{
		"grants": parsed,
	})
	if err != nil {
		return explainAdminError(err, "grant "+name)
	}

	if len(parsed) == 0 {
		out.Say("%s cleared every grant for %s — they will now be denied everywhere",
			green("✓"), bold(name))
	} else {
		out.Say("%s set %d grant(s) for %s", green("✓"), len(parsed), bold(name))
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var u userDoc
	_ = json.Unmarshal(raw, &u)
	printUser(u)
	return nil
}

// printUser renders one account with its grants.
func printUser(u userDoc) {
	if u.Username == "" {
		fmt.Println(dim("(no details returned)"))
		return
	}
	state := green("active")
	if u.Disabled {
		state = red("disabled")
	}
	w := labelWidth("user", "role", "state", "created", "id")
	labeled(w, "user", bold(u.Username))
	role := u.Role
	if role == "admin" {
		role = yellow(role)
	}
	labeled(w, "role", role)
	labeled(w, "state", state)
	if u.CreatedAt != "" {
		labeled(w, "created", utcStamp(u.CreatedAt))
	}
	if u.ID != "" {
		labeled(w, "id", dim(u.ID))
	}
	if len(u.Grants) == 0 {
		fmt.Println()
		fmt.Println(dim("no grants"))
		return
	}
	fmt.Println()
	t := NewTable("PREFIX", "READ", "WRITE")
	t.Noun = "grants"
	for _, g := range u.Grants {
		read, write := red("no"), red("no")
		if g.CanRead {
			read = green("yes")
		}
		if g.CanWrite {
			write = green("yes")
		}
		t.Add(g.Prefix, read, write)
	}
	t.Print()
}

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

// cmdAudit shows recent access log entries.
//
// The log records actors, paths, addresses and outcomes — never values. If a
// value ever appeared here it would mean the server wrote one into the audit
// table, which is a bug in the server; this command renders what it is given
// and adds nothing.
func cmdAudit(fs *flag.FlagSet, args []string) error {
	var (
		limit  = fs.Int("limit", 50, "how many entries to fetch (max 1000)")
		actor  = fs.String("actor", "", "only entries for this username")
		action = fs.String("action", "", "only entries with this action (e.g. secret.read, token.create)")
		path   = fs.String("path", "", "only entries under this path prefix")
		since  = fs.String("since", "", "only entries at or after this RFC3339 time")
		until  = fs.String("until", "", "only entries at or before this RFC3339 time")
		deny   = fs.Bool("denied", false, "only entries that were denied")
		follow = fs.Bool("f", false, "keep printing new entries until interrupted")
	)
	fs.IntVar(limit, "l", 50, "same as --limit")
	fs.StringVar(actor, "a", "", "same as --actor")
	fs.BoolVar(deny, "d", false, "same as --denied")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("usage: keyring audit [--limit N] [--actor U] [--action A] [--path P] [--since T] [--until T] [--denied]")
	}
	if *limit < 1 || *limit > 1000 {
		return usagef("--limit must be between 1 and 1000, got %d", *limit)
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}

	// Every filter goes to the server, in the query. Filtering here over
	// the newest LIMIT rows would report "no denials" whenever the
	// denials fell outside the window — the one false negative an audit
	// log must never produce.
	q := url.Values{}
	q.Set("limit", fmt.Sprint(*limit))
	for k, v := range map[string]string{
		"actor": *actor, "action": *action, "path": *path,
		"since": *since, "until": *until,
	} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if *deny {
		q.Set("outcome", "deny")
	}

	if *follow {
		return auditFollow(client, q, *deny)
	}

	raw, err := client.Get("/api/v1/audit", q)
	if err != nil {
		return explainAdminError(err, "read the audit log")
	}

	var payload struct {
		Entries []auditEntry `json:"entries"`
		Count   int          `json:"count"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}

	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	printAudit(payload.Entries)
	return nil
}

type auditEntry struct {
	At         string `json:"at"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	Path       string `json:"path"`
	RemoteAddr string `json:"remote_addr"`
	Outcome    string `json:"outcome"`
}

func printAudit(entries []auditEntry) {
	if len(entries) == 0 {
		// Worth distinguishing the two empties: "no denials in the window"
		// and "no activity at all" call for different conclusions.
		fmt.Println("no matching entries — either nothing was denied, or nothing happened in this window")
		return
	}
	// Rendered in the order received: newest first, which is what the server
	// returns (the audit table's id is auto-increment, so ORDER BY id DESC
	// is genuinely chronological).
	//
	// An earlier version of this function reversed the slice "to be sure"
	// of the order. That was the bug — it turned a correct newest-first
	// listing into oldest-first, putting the most recent event at the
	// bottom of the one view people scroll to for the latest activity.
	// Sorting here again would repeat it: the contract belongs to the
	// server, and trusting it is what keeps one of the two correct.
	t := NewTable("WHEN", "WHO", "ACTION", "PATH", "RESULT")
	t.Noun = "entries"
	t.Empty = "no matching entries"
	for _, e := range entries {
		actor := e.Actor
		if actor == "" {
			actor = dim("—")
		}
		t.Add(utcStamp(e.At), actor, actionColor(e.Action, e.Outcome), e.Path, statusColor(e.Outcome))
	}
	t.Print()
}

// auditFollow polls for new entries until interrupted.
//
// It exists because "watch what this deployment is doing right now" is the
// main reason to open the audit log, and re-running the command every second
// is what people do without it. Polling rather than streaming: the server has
// no streaming endpoint, and adding one for this would be a second
// authentication surface to get right in exchange for saving a client-side
// loop.
func auditFollow(client *Client, q url.Values, deny bool) error {
	seen := map[string]bool{}
	first := true

	for {
		raw, err := client.Get("/api/v1/audit", q)
		if err != nil {
			return explainAdminError(err, "read the audit log")
		}
		var payload struct {
			Entries []auditEntry `json:"entries"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return fmt.Errorf("could not read the server's response: %w", err)
		}

		var fresh []auditEntry
		for _, e := range payload.Entries {
			// The identity of an entry is its timestamp plus everything
			// that makes it unique. Timestamps alone collide whenever two
			// requests land in the same second, which under load is
			// constantly, and a collision silently drops a real event.
			key := e.At + "\x00" + e.Actor + "\x00" + e.Action + "\x00" +
				e.Path + "\x00" + e.RemoteAddr + "\x00" + e.Outcome
			if seen[key] {
				continue
			}
			seen[key] = true
			fresh = append(fresh, e)
		}
		if !first && len(fresh) > 0 {
			// The window slides, so entries drop out of it. Only those
			// still unseen are printed, in the same newest-first order.
			printAudit(fresh)
		}
		first = false

		select {
		case <-interrupted():
			out.Say("%s stopped following", dim("·"))
			return nil
		case <-timeAfter(followInterval):
		}
	}
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

// explainAdminError maps the failures that are specific to privileged
// commands onto something actionable.
//
// The 403 case is the important one: an administrator command run by a
// non-admin produces "forbidden", and without the extra sentence a person
// spends time checking the server rather than their own role.
func explainAdminError(err error, doing string) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch apiErr.Status {
	case 401:
		return fmt.Errorf("your session was rejected — run `keyring login` again (%w)", err)
	case 403:
		return fmt.Errorf("denied: %s — %s requires an administrator account "+
			"(check `keyring whoami` for your role) (%w)", apiErr.Message, doing, err)
	case 404:
		return fmt.Errorf("not found: %s (%w)", apiErr.Message, err)
	case 409:
		// Conflicts here are almost always the last-admin guard, whose
		// server-side message already explains the fix. Passing it
		// through rather than paraphrasing keeps the advice specific.
		return fmt.Errorf("%s (%w)", apiErr.Message, err)
	default:
		return err
	}
}

// ---------------------------------------------------------------------------
// Grant parsing
// ---------------------------------------------------------------------------

// multiFlag collects repeated --grant/-g flags.
//
// A single string flag could not express "granted on two prefixes", which is
// the normal shape of a real person's access. Go's flag package has no
// repeated-string type, so this is one.
type multiFlag struct {
	specs []string
	set   bool
}

func newMultiFlag() *multiFlag { return &multiFlag{} }

func (m *multiFlag) String() string { return strings.Join(m.specs, " ") }

func (m *multiFlag) Set(v string) error {
	m.specs = append(m.specs, v)
	m.set = true
	return nil
}

func (m *multiFlag) IsBoolFlag() bool { return false }

// parseGrantFlag turns a --grant value into a list, so an empty flag contributes
// nothing rather than an empty spec that would fail validation.
func parseGrantFlag(v string) []string {
	if v == "" {
		return nil
	}
	return []string{v}
}

// parseGrants converts `prefix:read,write` specs into the wire form.
//
// The validation is strict about the shape and names the offending spec,
// because a grant typo is the kind of error that otherwise shows up as "why
// can't this user read anything" days later. An unparsable grant is refused
// rather than partially applied — a user with half the access someone
// intended is worse than one with none, since nobody notices the missing half.
func parseGrants(specs []string) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(specs))
	for _, spec := range specs {
		prefix, modes, ok := strings.Cut(spec, ":")
		if !ok {
			return nil, usagef("grant %q needs a mode — expected /prefix:read, write, or read,write", spec)
		}
		prefix = strings.TrimSpace(prefix)
		if prefix == "" {
			return nil, usagef("grant %q has an empty prefix", spec)
		}
		if !strings.HasPrefix(prefix, "/") {
			prefix = "/" + prefix
		}

		var read, write bool
		for _, mode := range strings.Split(strings.ToLower(modes), ",") {
			switch strings.TrimSpace(mode) {
			case "read", "r":
				read = true
			case "write", "w":
				write = true
			case "all":
				read, write = true, true
			case "":
				// Trailing comma — harmless, ignore.
			default:
				return nil, usagef("grant %q: unknown mode %q — use read, write, or read,write", spec, mode)
			}
		}
		if !read && !write {
			return nil, usagef("grant %q grants nothing — specify at least read or write", spec)
		}
		if write && !read {
			// Write implies read server-side, so saying only "write"
			// here would store something that behaves differently from
			// what the operator wrote. Making it explicit keeps the
			// stored grant identical to the intent, and to what
			// `keyring whoami` will show.
			read = true
		}
		out = append(out, map[string]any{
			"prefix":    prefix,
			"can_read":  read,
			"can_write": write,
		})
	}
	return out, nil
}

func validateUsernameArg(name string) error {
	if name == "" {
		return usagef("empty username")
	}
	if len(name) > 64 {
		return usagef("username %q is longer than the 64 character limit", name)
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-' || b == '@' || b == '+' || b == ':'
		if !ok {
			// Naming the character rather than the rule: a username with
			// a slash is the case people actually hit, and "contains a
			// disallowed character" makes them hunt for it.
			return usagef("username %q contains %q — allowed are letters, digits and . _ - @ + :",
				name, string(b))
		}
	}
	return nil
}

// flagWasSet reports whether the named flag appeared on the command line.
//
// It is what lets COFFER_PASSWORD be read only when the operator actually
// asked for a password change — otherwise the variable, set for `login`,
// would silently rotate an account's password on any `users update`.
func flagWasSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}
