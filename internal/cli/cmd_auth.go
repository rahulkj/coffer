package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"
)

// sessionUser is the identity the server reports, and the shape `whoami`
// renders.
type sessionUser struct {
	ID       string  `json:"id"`
	Username string  `json:"username"`
	Role     string  `json:"role"`
	Disabled bool    `json:"disabled"`
	Grants   []grant `json:"grants"`
	Home     string  `json:"home,omitempty"`
	// The credential this session was reached with. A named API token is
	// confined to its namespace and mode and cannot mint tokens — whoami
	// saying so is how a person in CI discovers why a 403 happened.
	TokenKind      string `json:"token_kind,omitempty"`
	TokenName      string `json:"token_name,omitempty"`
	TokenNamespace string `json:"token_namespace,omitempty"`
	TokenCanWrite  bool   `json:"token_can_write,omitempty"`
	Namespaces     []struct {
		Namespace string `json:"namespace"`
		Role      string `json:"role"`
	} `json:"namespaces,omitempty"`
}

type grant struct {
	Prefix   string `json:"prefix"`
	CanRead  bool   `json:"can_read"`
	CanWrite bool   `json:"can_write"`
}

// cmdLogin authenticates and stores the resulting bearer token.
//
// Three ways to supply a password, in the order they are tried:
//
//  1. COFFER_PASSWORD — CI, and anything that must not prompt.
//  2. --password — the same, spelled as a flag for a one-off. It is
//     documented as worse than the variable because a flag is visible in
//     `ps` to every other process on the box, whereas an environment
//     variable is not (on Linux; on macOS it is equally visible, so the
//     recommendation stands either way).
//  3. A no-echo prompt — the default, and the only mode that is safe for a
//     human at a terminal.
//
// There is deliberately no "password on the command line as a positional
// argument" mode. `keyring login alice hunter2` would put a credential in
// the shell history, in `ps`, and in any process accounting the host keeps,
// and it is the form people reach for first because that is how su works.
func cmdLogin(fs *flag.FlagSet, args []string) error {
	var (
		server   = fs.String("server", "", "server URL (default: the stored one)")
		username = fs.String("user", "", "username (default: COFFER_USERNAME, then prompt)")
		password = fs.String("password", "", "password — prefer COFFER_PASSWORD; visible in `ps` here")
		wait     = fs.Bool("wait", false, "retry for up to 60s if the server is unreachable")
	)
	fs.StringVar(server, "s", "", "same as --server")
	fs.StringVar(username, "u", "", "same as --user")
	fs.StringVar(password, "p", "", "same as --password")
	fs.BoolVar(wait, "w", false, "same as --wait")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		// The most dangerous invocation available, so it is refused with
		// an explanation rather than being accepted into someone's
		// history file.
		return usagef("`keyring login` takes no positional arguments — "+
			"a password given as one lands in your shell history. "+
			"Use --user and the COFFER_PASSWORD environment variable, or run plain `keyring login` to be prompted (got %q)",
			strings.Join(fs.Args(), " "))
	}

	cfg := loadConfig()
	if *server != "" {
		cfg.Server = strings.TrimRight(*server, "/")
	}
	if cfg.Server == "" {
		return usagef("no server — pass --server https://coffer.example.com, " +
			"set COFFER_SERVER, or run `keyring login --server <url>` once to store it")
	}

	user := *username
	if user == "" {
		user = os.Getenv("COFFER_USERNAME")
	}
	if user == "" {
		prompted, err := promptLine("username: ")
		if err != nil {
			return err
		}
		user = prompted
	}
	if user == "" {
		return usagef("no username")
	}

	pass := *password
	if pass == "" {
		pass = os.Getenv("COFFER_PASSWORD")
	}
	if pass == "" {
		prompted, err := promptSecret("password: ")
		if err != nil {
			return err
		}
		pass = prompted
	}
	if pass == "" {
		return usagef("no password")
	}

	client := NewClient(cfg.Server)
	do := func() (json.RawMessage, error) {
		return client.Post("/api/v1/auth/login", map[string]string{
			"username": user,
			"password": pass,
		})
	}

	raw, err := do()
	if err != nil && *wait {
		// `--wait` exists for the container case: the CLI and the server
		// are often started by the same compose file, and the CLI
		// running a second before cofferd accepts connections is the
		// normal outcome rather than a fault. It retries only transport
		// failures — a 401 is a real answer and retrying it would just
		// delay the error.
		if apiErr := (*APIError)(nil); !errors.As(err, &apiErr) {
			raw, err = retryFor(err, do, 60*time.Second)
		}
	}
	if err != nil {
		return explainLoginError(err, cfg.Server)
	}

	var resp struct {
		Token     string      `json:"token"`
		ExpiresAt time.Time   `json:"expires_at"`
		User      sessionUser `json:"user"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	if resp.Token == "" {
		return errors.New("the server returned no token — is this really a cofferd?")
	}

	cfg.Token = resp.Token
	cfg.Username = resp.User.Username
	cfg.UserID = resp.User.ID
	cfg.Role = resp.User.Role
	cfg.TokenKind = resp.User.TokenKind
	if cfg.TokenKind == "" {
		cfg.TokenKind = "session"
	}
	cfg.ExpiresAt = resp.ExpiresAt.Format(time.RFC3339)
	if err := saveConfig(cfg); err != nil {
		// A token we cannot store is a login that did not happen, so the
		// failure is reported rather than swallowed — otherwise the next
		// command fails with "not signed in" and points at nothing.
		return fmt.Errorf("could not save the session: %w", err)
	}

	out.Say("%s signed in to %s as %s (%s)",
		green("✓"), cfg.Server, bold(resp.User.Username), resp.User.Role)
	if !out.JSON {
		return nil
	}

	// JSON mode emits the same document `whoami` would, so a script can
	// log in and learn the identity in one round trip.
	return emitSession(resp.User, cfg)
}

// retryFor keeps trying a transport failure until the deadline passes.
//
// Only the first error is kept: the reason for retrying is that the server
// was not up yet, and by the time it succeeds the intermediate failures are
// not interesting. If it never succeeds, the ORIGINAL error is returned —
// that is the one with the actionable diagnosis in it, since later attempts
// tend to fail differently as the deadline closes in.
func retryFor(first error, do func() (json.RawMessage, error), budget time.Duration) (json.RawMessage, error) {
	deadline := time.Now().Add(budget)
	delay := 250 * time.Millisecond
	for {
		time.Sleep(delay)
		if time.Now().After(deadline) {
			return nil, first
		}
		raw, err := do()
		if err == nil {
			return raw, nil
		}
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			// The server answered. That is a decision, not a failure to
			// reach it, so stop and report it.
			return nil, err
		}
		// Back off gradually rather than hammering: the server is
		// starting up, and a fixed 250ms loop for a minute is 240
		// refused connections in its log.
		delay = time.Duration(float64(delay) * 1.5)
		if delay > 2*time.Second {
			delay = 2 * time.Second
		}
	}
}

// explainLoginError turns the common login failures into instructions.
//
// Without this, a wrong password surfaces as "POST /api/v1/auth/login
// (HTTP 401): invalid username or password" — accurate, but it does not say
// that the message is deliberately identical for a missing user, nor what to
// do about it.
func explainLoginError(err error, server string) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch apiErr.Status {
	case 401:
		return fmt.Errorf("login to %s rejected: username or password is wrong "+
			"(the server deliberately does not say which — check both, and note that "+
			"an unknown username gives the same message) (%w)", server, err)
	case 403:
		return fmt.Errorf("account is disabled on %s — an administrator has to re-enable "+
			"it with `keyring users update <name> --enable` (%w)", server, err)
	default:
		return err
	}
}

// cmdLogout revokes the current token on the server, then forgets it locally.
//
// Server first, deliberately. If the local file were cleared first and the
// request then failed, the token would still be valid on the server with
// nobody holding a copy of it — an unrevocable credential that cannot be
// logged out, because the only way to name it was the file just deleted. Doing
// it in the other order leaves a stale token on the server at worst, which is
// a state someone can clean up by deleting rows.
func cmdLogout(fs *flag.FlagSet, args []string) error {
	var keepServer = fs.Bool("keep-server", false,
		"forget the session locally without asking the server to revoke it")
	fs.BoolVar(keepServer, "k", false, "same as --keep-server")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("usage: keyring logout [--keep-server]")
	}

	cfg := loadConfig()
	if cfg.Token == "" {
		// Not an error: the goal (no session) is already true, and
		// failing would break `keyring logout && keyring login` in a
		// script the first time it runs on a fresh machine.
		out.Say("%s no session stored — nothing to do", dim("·"))
		return nil
	}

	if !*keepServer && cfg.Server != "" {
		client := NewClient(cfg.Server)
		client.Token = cfg.Token
		if _, err := client.Post("/api/v1/auth/logout", nil); err != nil {
			var apiErr *APIError
			if errors.As(err, &apiErr) && apiErr.Status == 401 {
				// Already invalid server-side — expired, or revoked by
				// an administrator. The outcome the command wanted
				// holds, so this is not a failure.
				out.Say("%s session was already invalid on the server", dim("·"))
			} else if isTransport(err) {
				// The server is unreachable. Fall through and clear the
				// local token anyway, but say so: the caller should know
				// the credential is still live on the far side.
				out.Say("%s could not reach %s — the token may still be valid until it expires (%s)",
					yellow("!"), cfg.Server, utcStamp(cfg.ExpiresAt))
				out.Say("  run `keyring logout` again once the server is back, or ask an administrator to revoke it")
			} else {
				return fmt.Errorf("could not revoke the session on the server: %w", err)
			}
		}
	}

	if err := clearToken(cfg); err != nil {
		return err
	}
	out.Say("%s signed out of %s", green("✓"), cfg.Server)
	return nil
}

// cmdWhoami shows the stored identity and the grants that go with it.
//
// It asks the server rather than reading the cached copy, because the cached
// one is whatever was true at login: a grant added since then would not show,
// and a grant removed would still appear. For a command whose entire purpose
// is "what am I allowed to do", being stale is worse than being slow.
func cmdWhoami(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("usage: keyring whoami")
	}
	cfg, client, err := authedClient()
	if err != nil {
		return err
	}

	raw, err := client.Get("/api/v1/auth/me", nil)
	if err != nil {
		return err
	}
	var me sessionUser
	if err := json.Unmarshal(raw, &me); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}

	// Refresh the cache with what the server just said. The file is a
	// cache of convenience, so a write failure here is reported but does
	// not fail the command — the answer is already on the screen.
	cfg.Username = me.Username
	cfg.UserID = me.ID
	cfg.Role = me.Role
	if err := saveConfig(cfg); err != nil {
		out.Say("%s could not refresh the stored session: %v", yellow("!"), err)
	}

	return emitSession(me, cfg)
}

// emitSession renders the identity, in JSON or as a table of grants.
func emitSession(me sessionUser, cfg Config) error {
	if out.JSON {
		raw, err := json.Marshal(me)
		if err != nil {
			return err
		}
		out.Emit(raw, nil)
		return nil
	}

	// Every line pads to the widest label in the block, so the values form
	// one column and the block reads as a report rather than a list.
	w := labelWidth("user", "role", "home", "server", "session expires", "state", "namespace", "token")
	labeled(w, "user", bold(me.Username))
	role := me.Role
	if role == "admin" {
		role = green(role)
	}
	labeled(w, "role", role)
	if me.Home != "" {
		labeled(w, "home", me.Home)
	}
	labeled(w, "server", cfg.Server)
	if cfg.Namespace != "" {
		labeled(w, "namespace", bold(cfg.Namespace))
	}
	if me.TokenKind == "api" {
		scope := "namespace " + me.TokenNamespace
		if me.TokenCanWrite {
			scope += ", read/write"
		} else {
			scope += ", read-only"
		}
		labeled(w, "token", fmt.Sprintf("%s (%s) — cannot mint tokens or administer", bold(me.TokenName), scope))
	} else if cfg.ExpiresAt != "" {
		labeled(w, "session expires", utcStamp(cfg.ExpiresAt))
	}
	if me.Disabled {
		labeled(w, "state", red("disabled"))
	}

	fmt.Println()
	if len(me.Grants) == 0 {
		// Worth saying explicitly. "No grants" plus "admin" is normal
		// (admins bypass the grant check), but "no grants" plus "user"
		// means every request will be denied and the person should know
		// that before they try.
		if me.Role == "admin" {
			fmt.Println(dim("no explicit grants — administrators are not limited by the grant list"))
		} else {
			fmt.Println(yellow("no grants — every secret path will be denied until an administrator grants you one"))
		}
		return nil
	}

	t := NewTable("PREFIX", "READ", "WRITE")
	t.Noun = "grants"
	for _, g := range me.Grants {
		read, write := red("no"), red("no")
		if g.CanRead {
			read = green("yes")
		}
		if g.CanWrite {
			// Write implies read, which is why it is shown with a note
			// rather than as a separate thing to ask for.
			write = green("yes")
		}
		t.Add(g.Prefix, read, write)
	}
	out.Emit(nil, t)
	if me.Role == "admin" {
		fmt.Println(dim("(administrators bypass grants — these are what `ls` will show)"))
	}
	return nil
}

// cmdStatus reports server health and this client's configuration.
//
// It is the command to run when something is wrong, so it never requires a
// token: being signed out is one of the things it needs to be able to say.
func cmdStatus(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("usage: keyring status")
	}
	cfg := loadConfig()

	type probe struct {
		name   string
		path   string
		status string
		detail string
	}
	var probes []probe

	if cfg.Server == "" {
		return usagef("no server configured — run `keyring login --server <url>` first")
	}

	client := NewClient(cfg.Server)

	// Liveness first: it answers without touching the database, so a 200
	// here alongside a failure below means "process up, storage down",
	// which is a different incident with a different fix.
	for _, p := range []struct{ name, path string }{
		{"healthz", "/healthz"},
		{"readyz", "/readyz"},
	} {
		pr := probe{name: p.name, path: p.path, status: green("ok")}
		if _, err := client.Get(p.path, nil); err != nil {
			pr.status = red("fail")
			pr.detail = err.Error()
		}
		probes = append(probes, pr)
	}

	// Then the session, if there is one.
	session := probe{name: "session", path: "stored token", status: dim("none")}
	switch {
	case cfg.Token == "":
		session.detail = "not signed in"
	case cfg.tokenExpired():
		session.status = yellow("expired")
		session.detail = "expired " + utcStamp(cfg.ExpiresAt) + " — run `keyring login`"
	default:
		meClient := NewClient(cfg.Server)
		meClient.Token = cfg.Token
		if raw, err := meClient.Get("/api/v1/auth/me", nil); err != nil {
			session.status = red("invalid")
			session.detail = err.Error()
		} else {
			var me sessionUser
			_ = json.Unmarshal(raw, &me)
			session.status = green("valid")
			session.detail = me.Username + " (" + me.Role + ")"
			if cfg.ExpiresAt != "" {
				session.detail += ", expires " + utcStamp(cfg.ExpiresAt)
			}
		}
	}
	probes = append(probes, session)

	if out.JSON {
		type jprobe struct {
			Name   string `json:"name"`
			OK     bool   `json:"ok"`
			Detail string `json:"detail,omitempty"`
		}
		var list []jprobe
		for _, p := range probes {
			list = append(list, jprobe{
				Name:   p.name,
				OK:     strings.HasPrefix(stripANSI(p.status), "ok") || stripANSI(p.status) == "valid",
				Detail: p.detail,
			})
		}
		doc := map[string]any{
			"server":       cfg.Server,
			"config":       configPath(),
			"probes":       list,
			"tls_insecure": insecureTLS(),
			"version":      version,
		}
		raw, _ := json.Marshal(doc)
		out.Emit(raw, nil)
		return nil
	}

	w := labelWidth("server", "config")
	labeled(w, "server", cfg.Server)
	labeled(w, "config", configPath())
	fmt.Println()

	t := NewTable("CHECK", "STATE", "DETAIL")
	t.Noun = "checks"
	t.Empty = "(no checks ran)"
	for _, p := range probes {
		t.Add(p.name, p.status, p.detail)
	}
	out.Emit(nil, t)

	// Saying this out loud matters: an operator who has COFFER_INSECURE set
	// in their shell profile may not know that their session's TLS is
	// unverified, and that is exactly the kind of thing that should not be
	// invisible during an incident.
	if insecureTLS() {
		fmt.Println()
		fmt.Println(yellow("COFFER_INSECURE is set — TLS certificates are NOT being verified"))
	}
	return nil
}

// cmdMetrics prints the server's Prometheus exposition text.
//
// The server authorizes this exactly like /docs is not: metrics name routes
// and volumes, so the endpoint accepts an admin session or a dedicated scrape
// token (COFFER_METRICS_TOKEN on the server). A non-admin session gets the
// server's normal 403, which the client renders like any other refusal.
func cmdMetrics(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("usage: keyring metrics")
	}

	cfg := loadConfig()
	if cfg.Server == "" {
		return usagef("no server configured — run `keyring login --server <url>` first")
	}
	client := NewClient(cfg.Server)
	if token := strings.TrimSpace(os.Getenv("COFFER_METRICS_TOKEN")); token != "" {
		// A scrape token works without a human session, which is what makes
		// this usable from the same automation that scrapes the endpoint.
		client.Token = token
	} else {
		if err := requireAuth(cfg); err != nil {
			return err
		}
		client.Token = cfg.Token
	}

	raw, err := client.GetText("/metrics")
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(raw)
	return err
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

// authedClient loads the config, checks for a usable token, and returns the
// config plus a client carrying it.
//
// Every authenticated command starts this way, so the "not signed in" and
// "session expired" messages are identical across all of them.
func authedClient() (Config, *Client, error) {
	cfg := loadConfig()
	if err := requireAuth(cfg); err != nil {
		return cfg, nil, err
	}
	client := NewClient(cfg.Server)
	client.Token = cfg.Token
	return cfg, client, nil
}

// promptLine reads a visible line from the terminal.
//
// It goes to stderr for output and reads from stdin, which is what lets
// `echo | keyring login` work while an interactive prompt still displays.
func promptLine(question string) (string, error) {
	fmt.Fprint(os.Stderr, question+" ")
	var answer string
	if _, err := fmt.Fscanln(os.Stdin, &answer); err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read input: %w", err)
	}
	return strings.TrimSpace(answer), nil
}

// promptSecret reads a password with echo off.
//
// term.ReadPassword is used rather than a stty call so this works without
// assuming a particular shell or that stty is on PATH — a secrets CLI is
// exactly the tool that gets run in a minimal container. When stdin is not a
// terminal (a pipe, or /dev/null) it falls back to a plain read rather than
// failing, so a scripted login still works; that path is not interactive and
// therefore has nothing to hide the input from.
func promptSecret(question string) (string, error) {
	fd := int(os.Stdin.Fd())
	fmt.Fprint(os.Stderr, question+" ")
	if term.IsTerminal(fd) {
		raw, err := term.ReadPassword(fd)
		// The newline the terminal suppressed has to be printed by hand,
		// or the next line of output starts on the password's line and
		// the shell prompt looks like it is continuing the password.
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	var answer string
	if _, err := fmt.Fscanln(os.Stdin, &answer); err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read input: %w", err)
	}
	return strings.TrimSpace(answer), nil
}

// isTransport reports whether an error means "could not talk to the server"
// as opposed to "the server said no".
func isTransport(err error) bool {
	var apiErr *APIError
	return !errors.As(err, &apiErr)
}
