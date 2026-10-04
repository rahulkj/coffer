package cli

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// followInterval is how often `audit --f` polls.
//
// One second: fast enough that watching a deployment feels live, slow enough
// that a session left open for an afternoon is 3,600 requests rather than
// 36,000. The audit endpoint reads a bounded window, so this is a small,
// constant load.
const followInterval = time.Second

// interrupted returns a channel that closes on SIGINT or SIGTERM.
//
// A fresh signal.NotifyContext per call, so the CLI's default behavior is
// restored as soon as the command returns — a long-lived notification would
// mean the SECOND Ctrl-C in a session was silently swallowed instead of
// killing the process, which is precisely when someone needs it to work.
func interrupted() <-chan struct{} {
	ctx, stop := signal.NotifyContext(
		// nolint:staticcheck // the parent never needs cancelling: the
		// caller stops consuming this channel when the command ends, and
		// stop() below restores the default disposition.
		context.Background(),
		os.Interrupt, syscall.SIGTERM,
	)
	// Restore the default handler immediately for the NEXT signal. The
	// context still fires for the first one; this only stops us from
	// having intercepted the signal machinery for the process's lifetime.
	// Registered via a deferred stop in the caller would be too late —
	// a second Ctrl-C during a long poll must not be eaten.
	go func() {
		<-ctx.Done()
		stop()
	}()
	return ctx.Done()
}

// timeAfter is time.After, named so the follow loop reads as waiting rather
// than as a timer setup.
func timeAfter(d time.Duration) <-chan time.Time { return time.After(d) }

// ---------------------------------------------------------------------------
// keygen
// ---------------------------------------------------------------------------

// cmdKeygen prints a new master key.
//
// # Why this exists as a command
//
// The master key is the one value with no recovery path: lose it and every
// secret in the store is unreadable, and a weak one makes the encryption a
// formality. Generating it requires 32 bytes from crypto/rand, which is not
// something to do with `openssl rand` in a shell alias and hope the encoding
// is right — base64 of 32 bytes is 44 characters with padding, and a key
// truncated to 32 *characters* of base64 is a different, weaker key that
// still works.
//
// # How it is meant to be used
//
//	keyring keygen                          # print a key to stdout
//	keyring keygen --out master.key         # write it to a file, 0600
//	keyring keygen --env                    # print export lines for a shell
//
// It never writes to the config file: the master key belongs to the server,
// not to a client session, and a CLI that quietly started storing it in
// ~/.config/coffer would put the crown jewels in the one place designed to
// be copied between machines.
func cmdKeygen(fs *flag.FlagSet, args []string) error {
	var (
		outPath = fs.String("out", "", "write the key to this file (0600) instead of stdout")
	fs.StringVar(outPath, "o", "", "same as --out")
		env     = fs.Bool("env", false, "print `export` lines for COFFER_MASTER_KEY")
	fs.BoolVar(env, "e", false, "same as --env")
		keyID   = fs.String("key-id", "", "also print the matching COFFER_ACTIVE_KEY_ID line")
	fs.StringVar(keyID, "k", "", "same as --key-id")
	)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("usage: keyring keygen [--out FILE] [--env] [--key-id k1]")
	}
	if *outPath != "" && *env {
		return usagef("--out and --env are mutually exclusive — pick a file or the environment")
	}

	key, err := GenerateKey()
	if err != nil {
		return err
	}

	id := *keyID
	if id == "" {
		id = "k1"
	}

	switch {
	case *outPath != "":
		if err := writeKeyFile(*outPath, key); err != nil {
			return err
		}
		out.Say("%s wrote a %d-byte key to %s (mode 0600)", green("✓"), len(key), bold(*outPath))
		out.Say("  point cofferd at it:  COFFER_MASTER_KEY=$(cat %s)", *outPath)
		return nil
	case *env:
		// The export form is what a .envrc or a systemd EnvironmentFile
		// wants, and printing both lines together removes the chance of
		// pairing a key with the wrong id — which fails at boot with an
		// error about a key that does not explain how it got mismatched.
		fmt.Printf("export COFFER_MASTER_KEY='%s'\n", encodeKey(key))
		fmt.Printf("export COFFER_ACTIVE_KEY_ID='%s'\n", id)
		return nil
	default:
		fmt.Println(encodeKey(key))
		return nil
	}
}

// GenerateKey returns 32 cryptographically random bytes.
//
// Separated from the formatting so it can be called by tests and by anything
// else that needs raw key material without shelling out.
func GenerateKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		// Only reachable if the OS entropy source fails, which on a
		// container without /dev/urandom is a real possibility. Saying
		// which file would have been involved is more useful than
		// "read: failed".
		return nil, fmt.Errorf("generate 32 random bytes (is /dev/urandom available?): %w", err)
	}
	return key, nil
}

// encodeKey renders key material as standard base64 with padding — the exact
// form crypto.NewRing expects on the server side.
//
// Standard (not URL-safe) alphabet, because the value is going into an
// environment variable or a file, neither of which has trouble with `+` and
// `/`, and using one alphabet here and another on the server would produce a
// key that decodes to the wrong bytes rather than an error.
func encodeKey(key []byte) string {
	return base64.StdEncoding.EncodeToString(key)
}

// writeKeyFile writes the key with the permissions such a file needs.
//
// The file is created 0600 and then re-chmodded, because os.WriteFile only
// applies the mode on creation: a file that already existed as 0644 — copied
// from a tarball, checked out with permissive umask — would otherwise keep
// its old mode while now holding a live master key.
//
// No parent directories are created. A key file's path is specified by a
// human who should notice a typo in it; auto-creating a directory tree at an
// unexpected location is how a key ends up somewhere world-readable by
// accident of where the command was run.
func writeKeyFile(path string, key []byte) error {
	content := encodeKey(key) + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return fmt.Errorf("write key to %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("lock down %s: %w", path, err)
	}
	return nil
}
