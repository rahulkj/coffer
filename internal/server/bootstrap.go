package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/rahulkj/coffer/internal/auth"
	"github.com/rahulkj/coffer/internal/store"
)

// stderrWriter is where the one-time bootstrap credential is printed. It is
// a variable rather than os.Stderr directly so tests can capture the output
// instead of it landing in test logs.
var stderrWriter = os.Stderr

// timeNow is time.Now, indirection only so audit timestamps in tests can be
// made deterministic if ever needed.
var timeNow = func() time.Time { return time.Now() }

// Bootstrap ensures an initial admin exists.
//
// # The rule that matters
//
// It creates a user only when the users table is completely empty. A stale
// BootstrapPassword left in a Deployment after the first boot must never
// reset an existing account — that is how a "convenience" env var becomes a
// privilege-escalation path for anyone who can edit the manifest. The check
// is a count, not a username match, so renaming the admin does not re-arm
// it either.
//
// # Where the password comes from
//
// Three cases, in order:
//
//  1. BootstrapPassword set — create the admin with it, after the usual
//     strength check. Refused if it is weak, because this is the one
//     credential created without anyone sitting at a prompt to pick better.
//  2. No users and no password — generate a random one, print it once to
//     stderr, and create the account. The operator must then log in and
//     change it; there is no way to retrieve it afterwards, which is the
//     point.
//  3. Users already exist — do nothing, regardless of what is configured,
//     and log at Debug so a forgotten env var does not look like a problem.
//
// It never rotates, overwrites, or re-enables an existing account.
//
// # Why it prints to stderr rather than returning the password
//
// Returning it would put a credential into a struct that outlives the call
// and into every caller's log line. Printing once, at startup, means it
// exists in one place for one moment — the operator's scrollback — and
// nowhere the process can reach again.
func Bootstrap(ctx context.Context, st *store.Store, cfg Config, log *slog.Logger) (created bool, err error) {
	if log == nil {
		log = slog.Default()
	}
	if st == nil {
		return false, errors.New("bootstrap: nil store")
	}

	n, err := st.CountUsers(ctx)
	if err != nil {
		return false, fmt.Errorf("bootstrap: count users: %w", err)
	}
	if n > 0 {
		// Deliberately quiet. This is the normal steady state on every boot
		// after the first, and a warning here would be noise that trains
		// people to ignore warnings.
		log.Debug("users already exist; bootstrap skipped", "count", n)
		return false, nil
	}

	username := cfg.BootstrapAdmin
	if username == "" {
		username = "admin"
	}
	username, err = validateUsername(username)
	if err != nil {
		return false, fmt.Errorf("bootstrap: %w", err)
	}

	password := cfg.BootstrapPassword
	generated := false
	if password == "" {
		if password, err = auth.GeneratePassword(); err != nil {
			return false, fmt.Errorf("bootstrap: generate password: %w", err)
		}
		generated = true
	}
	if err := auth.CheckPasswordStrength(password); err != nil {
		// Refuse rather than proceed with a weak bootstrap credential. The
		// fix is to set a better COFFER_ADMIN_PASSWORD and restart, which
		// is cheap; a weak first admin is not recoverable without one.
		return false, fmt.Errorf("bootstrap: COFFER_ADMIN_PASSWORD is rejected: %w", err)
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		return false, fmt.Errorf("bootstrap: hash password: %w", err)
	}

	u := &store.User{
		ID:           newID(),
		Username:     username,
		PasswordHash: hash,
		Role:         store.RoleAdmin,
	}
	if err := st.CreateUser(ctx, u); err != nil {
		if errors.Is(err, store.ErrConflict) {
			// Someone created the user between our count and our insert.
			// That is a concurrent bootstrap, not a failure — the goal (an
			// admin exists) is already met.
			log.Debug("bootstrap: user appeared concurrently; skipped", "username", username)
			return false, nil
		}
		return false, fmt.Errorf("bootstrap: create admin: %w", err)
	}

	// A grant on everything, so the admin is not an admin who cannot reach
	// any path. Only the role gate would otherwise authorize them — the
	// role bypass in authorize() covers this, but an explicit grant makes
	// `keyring whoami` show something coherent.
	if err := st.ReplaceGrants(ctx, u.ID, []store.Grant{
		{Prefix: "/", CanRead: true, CanWrite: true},
	}); err != nil {
		// Roll back: an admin with no grants is a confusing half-state, and
		// the next boot would skip bootstrap and leave it that way forever.
		_ = st.DeleteUser(ctx, u.ID)
		return false, fmt.Errorf("bootstrap: apply grants: %w", err)
	}

	if generated {
		// Printed once, to stderr, with instructions. This is the only time
		// the value is available to anyone.
		fmt.Fprintf(stderrWriter, `
========================================================================
  Coffer bootstrap admin created

    username: %s
    password: %s

  This is shown ONCE and cannot be retrieved later. Change it now:

    keyring login --server <url> --user %s
    keyring users update %s --new-password <better-password>

========================================================================
`, username, password, username, username)
	} else {
		log.Warn("bootstrap admin created from COFFER_ADMIN_PASSWORD — change it after first login",
			"username", username)
	}

	if err := st.AppendAudit(ctx, store.AuditEntry{
		At: timeNow(), Actor: "bootstrap", Action: "user.create",
		Path: username, Outcome: "allow",
	}); err != nil {
		// Not fatal: the admin exists. But a gap at the very start of the
		// log is worth a loud line rather than silence.
		log.Error("bootstrap audit append failed", "err", err)
	}

	return true, nil
}
