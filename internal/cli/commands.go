package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
)

// version is stamped at build time:
//
//	go build -ldflags "-X github.com/rahulkj/coffer/internal/cli.version=v1.2.3"
//
// A zero value means a local build, and every output that shows it prints
// "dev" rather than an empty string — an unlabelled version is worse than a
// placeholder, because it cannot be told from a rendering bug.
var version = "dev"

// command is one entry in the dispatch table.
type command struct {
	name    string
	summary string
	run     func(fs *flag.FlagSet, args []string) error
	// admin marks commands that only an administrator can use. The marker
	// exists to group them in `--help`, not to enforce anything client-side:
	// a client-side check would be a suggestion the server already enforces,
	// and pretending otherwise would leave a real gap the moment someone
	// sets COFFER_TOKEN by hand.
	admin bool
	// examples are shown when the command's own --help is requested, so a
	// person who types `keyring set -h` sees how to use `set` without
	// having to scroll through every command's examples at the top level.
	examples []string
}

var commands = []command{
	{"login", "authenticate and store a session", cmdLogin, false, []string{
		"keyring login --server https://coffer.internal --user alice",
		"keyring login -s https://coffer.internal -u alice -p 'secret'",
	}},
	{"logout", "revoke the stored session", cmdLogout, false, []string{
		"keyring logout",
		"keyring logout --keep-server",
	}},
	{"whoami", "who am I, and what am I granted", cmdWhoami, false, []string{
		"keyring whoami",
	}},
	{"status", "server health and this client's configuration", cmdStatus, false, []string{
		"keyring status",
	}},
	{"metrics", "print the server's Prometheus metrics", cmdMetrics, true, []string{
		"keyring metrics",
		"keyring metrics | grep '^coffer_http_requests_total'",
	}},
	{"tokens", "create and manage named API tokens for this account", cmdTokens, false, []string{
		"keyring tokens create --name ci-deploy --namespace prod --mode read --ttl 720h",
		"keyring tokens create --name ci-deploy --namespace prod   # default: read-only, never expires",
		"keyring tokens list",
		"keyring tokens revoke ci-deploy",
	}},
	{"completion", "print a shell completion script (bash, zsh or fish)", cmdCompletion, false, []string{
		"keyring completion bash >> ~/.bashrc",
		"keyring completion zsh > \"${fpath[1]}/_keyring\"",
	}},

	{"set", "save a secret at a path", cmdSet, false, []string{
		"keyring set services/api/db/password            # reads stdin",
		"keyring set services/api/db/password --value 'my-secret'",
		"keyring set services/api/db/password --file ./pwd.txt",
		"keyring set /prod/database --username app --password 'db-pass'",
		"keyring set /prod/database -u app -p 'db-pass'",
		"keyring set /tokens/api --generate --length 64   # generate the value instead of typing it",
		"keyring set /prod/db_url --value 'postgres://user:pass@host:5432/db'",
		"keyring set /prod/tls --field cert=cert.pem --field key=key.pem --field ca=ca.pem",
		"keyring set /prod/tls -f cert=cert.pem -f key=key.pem",
		"keyring set /prod/db --type database --url postgres://app@db:5432/app --password 'db-pass'",
		"keyring set /prod/registry --type registry --url harbor.example.com --username robot --password 'token'",
		"keyring set /prod/s3 --type s3 --bucket backups --access-key AKIA... --secret-key '...'",
		"keyring set /prod/ssh --type ssh --private-key @~/.ssh/id_ed25519 --public-key @~/.ssh/id_ed25519.pub",
	}},
	{"get", "fetch a secret by path", cmdGet, false, []string{
		"keyring get services/api/db/password --raw | psql ...",
		"keyring get /prod/database --field password",
		"keyring get /prod/database -f password",
		"keyring get /prod/database --key username",
		"keyring get /prod/tls --field cert",
		"keyring get /prod/database --quiet          # value only, no metadata footer",
		"keyring get /prod/database --versions 5     # the last five values",
	}},
	{"rm", "delete a secret by path", cmdRm, false, []string{
		"keyring rm /prod/tls --force",
		"keyring rm /prod/tls -y",
	}},
	{"ls", "list the secrets you can see", cmdLs, false, []string{
		"keyring ls /services --recursive",
		"keyring ls / -l",
		"keyring ls /prod --type database",
	}},
	{"find", "print the paths that match", cmdFind, false, []string{
		"keyring find /prod --type database",
		"keyring find / --name backup",
		"for p in $(keyring find /prod --type s3); do echo \"$p\"; done",
	}},

	{"passgen", "generate a password or a token", cmdPassgen, false, []string{
		"keyring passgen                                    # offline: print a password",
		"keyring passgen --length 64 --alphabet hex        # 64 hex characters, no server needed",
		"keyring passgen --store /tokens/api                # the SERVER mints it; it is never sent or shown",
		"keyring passgen --store /tokens/api --show         # ...and print it once",
		"keyring passgen --store /prod/db --username app    # stored as a username+password bundle",
		"keyring passgen --store /tokens/api --local        # generated here, sent as a PUT",
	}},
	{"namespace", "work in a namespace: list, create, use, members", cmdNamespace, false, []string{
		"keyring namespace use prod",
		"keyring get db/password --raw        # resolves under /prod/… while prod is current",
		"keyring --namespace prod get db/password --raw",
		"keyring namespaces create team_b --use",
	}},
	{"exec", "run a command with secrets in its environment", cmdExec, false, []string{
		"keyring exec --env DB_PASS=/prod/db/password --env API_KEY=api/key -- ./deploy.sh",
		"keyring exec --env TOKEN=api/token -- sh -c 'curl -H \"Authorization: Bearer $TOKEN\" …'",
	}},
	{"restore", "write an earlier version of a secret back as a new version", cmdRestore, false, []string{
		"keyring restore /prod/db/password --version 3",
		"keyring restore db/password --version 3 --force",
	}},
	{"rotate", "replace the value at an existing path", cmdRotate, false, []string{
		"keyring rotate /tokens/api --show                  # new password, same path",
		"keyring rotate /tokens/api --length 64",
		"keyring rotate /prod/db --show                     # rotates the password, keeps the username",
		"keyring rotate /prod/tls/wildcard                  # re-issues the stored certificate, params and all",
		"keyring rotate /prod/tls/wildcard --days 90        # ...with a different validity period",
		"keyring rotate /prod/tls/leaf --ca-path /prod/tls/ca   # re-sign with a CA held in Coffer",
	}},

	{"transit", "encrypt/decrypt/sign with keys that never leave the server", cmdTransit, false, []string{
		"keyring transit create /transit/prod/deploy-key --type aes",
		"printf 'payload' | keyring transit encrypt /transit/prod/deploy-key",
		"keyring transit decrypt /transit/prod/deploy-key --ciphertext 'v1:…'",
		"keyring transit sign /transit/prod/signing --message 'release-1.3.0'",
		"keyring transit rotate /transit/prod/deploy-key",
	}},
	{"database", "dynamic database credentials (ephemeral leased roles)", cmdDatabase, false, []string{
		"keyring database creds db/prod --ttl 1h",
		"DBPASS=$(keyring database creds db/prod --ttl 1h 2>/dev/null)",
	}},
	{"leases", "list, renew and revoke credential leases", cmdLeases, false, []string{
		"keyring leases list",
		"keyring leases renew <lease-id> --ttl 720h",
		"keyring leases revoke <lease-id> --force",
	}},
	{"export", "write every secret you can read to one document", cmdExport, false, []string{
		"keyring export --out backup.json --force          # a backup: 0600, plaintext",
		"keyring export --prefix /team_a --format yaml --out team_a.yaml --force",
		"keyring export --force > all-secrets.json          # stdout, for a pipe",
	}},
	{"import", "write a document's secrets into the store", cmdImport, false, []string{
		"keyring import --file backup.json --dry-run        # what would change",
		"keyring import --file backup.json --force          # a restore",
		"cat backup.yaml | keyring import --format yaml --force",
	}},

	{"users", "list, create, inspect and remove users", cmdUsers, true, []string{
		"keyring users create bob --role user --password 'initial-pass' --grant /team_b:read,write",
		"keyring users grant bob --grant /team_b:read",
		"keyring users update bob --new-password 'new-pass'",
		"keyring users delete bob --force",
	}},
	{"audit", "the access log: who did what, to which path", cmdAudit, true, []string{
		`keyring audit --limit 50 --json | jq '.entries[] | select(.outcome=="deny")'`,
		"keyring audit -a alice -d -l 20",
	}},
	{"keygen", "generate a master encryption key", cmdKeygen, false, []string{
		"keyring keygen --env",
		"keyring keygen -e",
	}},
	{"certgen", "generate a self-signed certificate", cmdCertgen, false, []string{
		"keyring certgen --cn *.example.com --dns *.example.com --dns example.com --days 365 --store /prod/tls/wildcard",
		"keyring certgen --cn api.example.com --dns api.example.com --ip 10.0.0.1 --out-cert cert.pem --out-key key.pem",
		"keyring certgen --cn *.example.com --ca-cert ca.pem --ca-key ca.key --store /prod/tls/leaf",
		"keyring certgen --cn *.example.com --ca-path /prod/tls/ca --store /prod/tls/leaf   # CA read from Coffer",
	}},
}

// Run executes keyring and returns the process exit code.
//
// It returns an int rather than calling os.Exit so that the whole CLI is
// testable: a test can drive a command, capture its output, and assert on
// the code, without a subprocess. os.Exit happens in exactly one place —
// cmd/keyring/main.go.
func Run(args []string) int {
	initColor()

	// Global flags may appear before or after the sub-command, so they are
	// pulled out first and the sub-command sees only its own.
	rest, global, err := extractGlobals(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s %v\n\n", red("error:"), err)
		return 2
	}
	if global.help {
		usage()
		return 0
	}
	if global.version {
		fmt.Println(version)
		return 0
	}
	// Reset rather than mutate: `out` is package-level, so a Run that only
	// ever set JSON when a flag was present would carry it into the next
	// call — which is invisible in production (one command per process)
	// and is exactly how a test that ran `ls --json` then `get --raw`
	// found a JSON document where a bare value belonged.
	out = Output{
		JSON: global.json || os.Getenv("COFFER_JSON") == "1",
	}
	if global.noColor {
		useColor = false
	}
	if global.server != "" {
		// Stated as an environment override rather than a field mutation,
		// so it reaches loadConfig the same way COFFER_SERVER does and
		// there is one precedence rule instead of two.
		_ = os.Setenv("COFFER_SERVER", strings.TrimRight(global.server, "/"))
	}
	if global.namespace != "" {
		// Same precedence trick as --server: --namespace, then
		// COFFER_NAMESPACE, then the stored current namespace.
		_ = os.Setenv("COFFER_NAMESPACE", strings.Trim(global.namespace, "/"))
	}

	if len(rest) == 0 {
		usage()
		return 0
	}

	name := rest[0]
	if name == "namespaces" {
		name = "namespace" // the plural reads naturally either way; one entry, two spellings
	}
	for _, c := range commands {
		if c.name != name {
			continue
		}
		fs := flag.NewFlagSet("keyring "+c.name, flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		fs.Usage = func() {
			fmt.Fprintf(os.Stderr, "Usage: keyring %s [flags]\n\n  %s\n\nFlags:\n", c.name, c.summary)
			fs.PrintDefaults()
			if len(c.examples) > 0 {
				fmt.Fprintf(os.Stderr, "\n%s:\n", bold("Examples"))
				for _, ex := range c.examples {
					fmt.Fprintf(os.Stderr, "  %s\n", ex)
				}
			}
		}
		// The command parses its own flags, AFTER defining them. Parsing
		// here instead would be a bug that only shows up on the second
		// word of an invocation: this flag set is still empty at this
		// point, so reorderArgs cannot tell a boolean from a
		// value-taking flag, and `keyring get path --raw` fails with
		// "flag provided but not defined" — which is exactly what it did
		// until a smoke test caught it.
		//
		// Exit codes still follow the same rule: 2 for a bad invocation,
		// 1 for a command that ran and was refused, 0 for success.
		err := c.run(fs, rest[1:])
		switch {
		case err == nil:
			return 0
		case isExitCodeError(err):
			return exitCodeOf(err)
		case errors.Is(err, flag.ErrHelp):
			// The flag package has already printed the usage text.
			return 0
		case isUsageError(err):
			fmt.Fprintf(os.Stderr, "%s %v\n", red("error:"), err)
			fs.Usage()
			return 2
		default:
			fmt.Fprintf(os.Stderr, "%s %v\n", red("error:"), err)
			return 1
		}
	}

	fmt.Fprintf(os.Stderr, "%s unknown command %q\n\n", red("error:"), name)
	usage()
	return 2
}

// usageError marks a failure that is the caller's invocation, not the
// command's execution. The exit code differs (2 vs 1) because scripts branch
// on it: 1 means "I tried and the server said no", 2 means "you did not ask
// for a real thing".
type usageError struct{ err error }

func (e *usageError) Error() string { return e.err.Error() }
func (e *usageError) Unwrap() error { return e.err }

func usagef(format string, args ...any) error {
	return &usageError{err: fmt.Errorf(format, args...)}
}

func isUsageError(err error) bool {
	var ue *usageError
	return errors.As(err, &ue)
}

func isExitCodeError(err error) bool {
	var ee *exitCodeError
	return errors.As(err, &ee)
}

func exitCodeOf(err error) int {
	var ee *exitCodeError
	if errors.As(err, &ee) {
		return ee.code
	}
	return 1
}

// usage prints the top-level help.
func usage() {
	fmt.Printf("%s %s\n\n", bold("keyring"), dim("the Coffer secrets command line"))
	fmt.Println("Usage:")
	fmt.Println("  keyring <command> [flags]")
	fmt.Println()

	fmt.Println(bold("Sessions:"))
	printCommands(func(c command) bool { return !c.admin && isSession(c.name) })
	fmt.Println()
	fmt.Println(bold("Secrets:"))
	printCommands(func(c command) bool { return isSecret(c.name) })
	fmt.Println()
	fmt.Println(bold("Administration:"))
	printCommands(func(c command) bool { return c.admin })

	fmt.Println()
	fmt.Println(bold("Global flags:"))
	fmt.Println("  --json           machine-readable output")
	fmt.Println("  --server URL     server to talk to (overrides the stored one)")
	fmt.Println("  --namespace NAME namespace for relative paths (before the sub-command)")
	fmt.Println("  --no-color       never colorize")
	fmt.Println("  --version        print the version")
	fmt.Println()
	fmt.Println(bold("Environment:"))
	fmt.Println("  COFFER_SERVER    server URL (overrides the stored one)")
	fmt.Println("  COFFER_TOKEN     bearer token, instead of logging in")
	fmt.Println("  COFFER_NAMESPACE namespace for relative paths (overrides the stored current one)")
	fmt.Println("  COFFER_METRICS_TOKEN  scrape token for `metrics`, instead of a session")
	fmt.Println("  COFFER_USERNAME  username for `login`, to skip the prompt")
	fmt.Println("  COFFER_PASSWORD  password for `login`, to skip the prompt")
	fmt.Println("  COFFER_CONFIG    path to the config file")
	fmt.Println("  COFFER_JSON=1    same as --json")
	fmt.Println("  COFFER_INSECURE=1  skip TLS verification (lab/self-signed only)")
	fmt.Println("  NO_COLOR=1       same as --no-color")
	fmt.Println()
	fmt.Println(dim("Run `keyring <command> --help` for command-specific examples."))
	fmt.Println()
	fmt.Println(dim("Config: " + configPath()))
}

func printCommands(keep func(command) bool) {
	for _, c := range commands {
		if keep(c) {
			fmt.Printf("  %-10s %s\n", c.name, dim(c.summary))
		}
	}
}

func isSession(name string) bool {
	switch name {
	case "login", "logout", "whoami", "status", "keygen", "passgen", "tokens", "completion":
		return true
	}
	return false
}

func isSecret(name string) bool {
	switch name {
	case "set", "get", "rm", "ls", "find", "certgen", "rotate", "export", "import", "namespace", "exec", "restore", "transit", "database", "leases":
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Argument plumbing
// ---------------------------------------------------------------------------

type globalFlags struct {
	json      bool
	noColor   bool
	server    string
	namespace string
	help      bool
	version   bool
}

// exitCodeError carries a child process's exit code (see `keyring exec`)
// through Run's error return without flattening it to 1: a wrapped
// command that failed with 3 is a different fact from one that failed
// with 2, and a script's `set -e` deserves the true one.
type exitCodeError struct{ code int }

func (e *exitCodeError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// extractGlobals pulls the flags that belong to `keyring` itself out of the
// argument list, so `keyring get x --server X` and `keyring --server X get x`
// behave the same.
func extractGlobals(args []string) ([]string, globalFlags, error) {
	var global globalFlags
	var rest []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "-h", "--help", "help":
			// Only a global help request when no sub-command has been
			// named yet. After one, `-h` belongs to it and must reach
			// the sub-command's own flag set, which has its own text.
			if len(rest) == 0 {
				global.help = true
			} else {
				rest = append(rest, arg)
			}
		case "-v", "--version", "version":
			if len(rest) == 0 {
				global.version = true
			} else {
				rest = append(rest, arg)
			}
		case "--json", "-j":
			global.json = true
		case "--no-color", "--no-colour", "-C":
			global.noColor = true
		case "--server":
			if i+1 >= len(args) {
				return nil, global, fmt.Errorf("%s needs a value, e.g. --server https://coffer.internal", arg)
			}
			global.server = args[i+1]
			i++
		case "--namespace":
			// Global only before the sub-command, like --url: after it,
			// the name belongs to the command (`tokens create
			// --namespace prod` is that token's scope, and swallowing it
			// here would set the working namespace instead). The
			// equality form rides along for the same reason.
			if len(rest) == 0 {
				if i+1 >= len(args) {
					return nil, global, fmt.Errorf("%s needs a value, e.g. --namespace prod", arg)
				}
				global.namespace = args[i+1]
				i++
			} else {
				rest = append(rest, arg)
			}
		case "--url":
			// `--url` is a global alias for --server only before the
			// sub-command. After it, the name belongs to the command:
			// `keyring set /prod/db --type database --url postgres://...`
			// is a database URL, and swallowing it here would silently
			// store a credential with no address.
			if len(rest) == 0 {
				if i+1 >= len(args) {
					return nil, global, fmt.Errorf("%s needs a value, e.g. --server https://coffer.internal", arg)
				}
				global.server = args[i+1]
				i++
			} else {
				rest = append(rest, arg)
			}
		default:
			if len(rest) == 0 && strings.HasPrefix(arg, "--namespace=") {
				global.namespace = strings.TrimPrefix(arg, "--namespace=")
				continue
			}
			rest = append(rest, arg)
		}
	}
	return rest, global, nil
}

// reorderArgs moves flags ahead of positional arguments.
//
// Go's flag package stops parsing at the first non-flag token, so
// `keyring get path --raw` would silently ignore --raw. Nobody expects that,
// so the flags are lifted to the front first. A flag's value travels with it
// unless the flag is boolean, which is what decides where a value ends.
func reorderArgs(fs *flag.FlagSet, args []string) []string {
	var flags, positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			// Everything after -- is positional, and the terminator is
			// KEPT in the output. Dropping it would mean a path like
			// `-prod` reached the flag parser as `-prod`, which it
			// reports as "flag provided but not defined" — so the one
			// mechanism for naming an awkward path would not work. The
			// flag package consumes `--` itself when it sees it.
			positional = append(positional, "--")
			positional = append(positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}

		name := strings.TrimLeft(arg, "-")
		inline := strings.Contains(name, "=")
		if inline {
			name = strings.SplitN(name, "=", 2)[0]
		}

		flags = append(flags, arg)
		if inline {
			continue
		}
		// A non-boolean flag consumes the next token as its value.
		if f := fs.Lookup(name); f != nil && !isBoolFlag(f) && i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return append(flags, positional...)
}

func isBoolFlag(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// parseFlags is what every command calls as its first statement, once its
// own flags are defined.
//
// It does two things the flag package does not do for you: it reorders flags
// ahead of positionals so `keyring get path --raw` works, and it turns a
// parse failure into a usageError so the process exits 2 rather than 1. The
// distinction matters to scripts — 2 means "you did not ask for a real
// thing", 1 means "you did, and something said no".
//
// flag.ErrHelp is passed through untouched so Run can return 0 for it: the
// flag package has already printed the usage text by then, and wrapping the
// error would print the command's failure line under its own help.
func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(reorderArgs(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usagef("%v", err)
	}
	return nil
}

// sortStrings is used where the server's ordering is not itself meaningful,
// so two runs of the same command produce identical bytes and a diff of their
// output is readable.
func sortStrings(s []string) {
	sort.Strings(s)
}
