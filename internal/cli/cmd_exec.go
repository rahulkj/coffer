package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ---------------------------------------------------------------------------
// exec, restore, completion
// ---------------------------------------------------------------------------

// cmdExec runs a command with secrets in its environment.
//
// It exists because the alternative — `TOKEN=$(keyring get … --raw)` in a
// script — puts the value in a shell variable that every child inherits,
// every `set -x` echoes, and every crash dump carries. Handing the value
// to exactly one child, through its environment, is narrower in every
// direction. The child's stdin/stdout/stderr are this process's, so
// keyring adds nothing to any of them and the command behaves as if run
// directly; its exit code is propagated unchanged (see exitCodeError),
// because a wrapper that flattened 3 into 1 would break the scripts it
// exists to serve.
func cmdExec(fs *flag.FlagSet, args []string) error {
	envs := newMultiFlag()
	fs.Var(envs, "env", "NAME=path, repeatable: put the secret at path into NAME in the child's environment")
	fs.Var(envs, "e", "same as --env")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	rest := fs.Args()
	// parseFlags' reorderArgs keeps a "--" terminator in the positional
	// list (so a path can be named -whatever); the flag package consumes
	// it when it is first, which is exactly where it sits here.
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	if len(rest) == 0 {
		return usagef("usage: keyring exec --env NAME=<path> -- <command> [args…]")
	}
	if len(envs.specs) == 0 {
		return usagef("keyring exec needs at least one --env NAME=<path> — without one it is a slower `sh -c`")
	}

	cfg, client, err := authedClient()
	if err != nil {
		return err
	}
	_ = cfg

	childEnv := os.Environ()
	seen := map[string]bool{}
	for _, spec := range envs.specs {
		name, rawPath, ok := strings.Cut(spec, "=")
		if !ok || name == "" || rawPath == "" {
			return usagef("--env entries look like NAME=<path> — got %q", spec)
		}
		if !validEnvName(name) {
			return usagef("--env name %q is not a valid environment variable name", name)
		}
		if seen[name] {
			return usagef("--env %s is given twice — the second value would silently replace the first", name)
		}
		seen[name] = true
		path, err := resolveArgPath(rawPath)
		if err != nil {
			return err
		}
		doc, err := fetchSecret(client, path)
		if err != nil {
			return explainSecretError(err, path, cfg.Server)
		}
		childEnv = append(childEnv, name+"="+doc.Value)
	}

	cmd := exec.Command(rest[0], rest[1:]...)
	cmd.Env = childEnv
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return &exitCodeError{code: exitErr.ExitCode()}
		}
		return fmt.Errorf("run %s: %w", rest[0], err)
	}
	return nil
}

func validEnvName(name string) bool {
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return len(name) > 0
}

// cmdRestore writes an earlier version's value back as a new version.
//
// It is a plain PUT of a fetched value, not a server-side rollback: the
// history stays intact, the restore is itself a new version with its own
// audit entry, and "what did restore write" is answerable from the
// version numbers alone. A server-side time-travel verb would need its
// own authorization story for no benefit over the write every caller
// already holds.
func cmdRestore(fs *flag.FlagSet, args []string) error {
	var (
		version = fs.Int("version", 0, "the version to restore (required)")
		force   = fs.Bool("force", false, "restore without confirmation")
	)
	fs.BoolVar(force, "y", false, "same as --force")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring restore <path> --version N [--force]")
	}
	if *version < 1 {
		return usagef("--version N is required and must be positive — `keyring get <path> --versions 5` lists them")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}

	cfg, client, err := authedClient()
	if err != nil {
		return err
	}

	// The version list is capped server-side at 100, which is also the
	// honest bound on "restore something ancient": past that, the value is
	// in an export, not in a form restore should reach for.
	versionsDoc, err := fetchVersions(client, path, 100)
	if err != nil {
		return explainSecretError(err, path, cfg.Server)
	}
	var found *secretDoc
	for i := range versionsDoc.Versions {
		if versionsDoc.Versions[i].Version == *version {
			found = &versionsDoc.Versions[i]
			break
		}
	}
	if found == nil {
		return fmt.Errorf("version %d of %s is not in its last %d versions — `keyring get %s --versions 5` shows what is available",
			*version, path, len(versionsDoc.Versions), path)
	}

	if _, err := confirmReplace(client, path, *force, "restore an earlier version"); err != nil {
		return err
	}
	saved, readable, err := putValue(client, path, found.Type, found.Value, found.Note, nil)
	if err != nil {
		return explainSecretError(err, path, cfg.Server)
	}
	if !readable {
		out.Say("%s restored %s from version %d (new version unknown — the server's acknowledgement was unreadable)",
			green("✓"), bold(path), *version)
		return nil
	}
	out.Say("%s restored %s %s from version %d", green("✓"), bold(path), dim(describeVersion(saved)), *version)
	out.Say("  %s", dim("the old value is a new version — history is preserved, nothing was rewound"))
	return nil
}

// fetchVersions reads a path's version history document.
func fetchVersions(client *Client, path string, limit int) (secretVersionsDoc, error) {
	var doc secretVersionsDoc
	q := fmt.Sprintf("?versions=%d", limit)
	raw, err := client.Get("/api/v1/secrets/"+escapePath(path)+q, nil)
	if err != nil {
		return doc, err
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return doc, fmt.Errorf("could not read the server's response: %w", err)
	}
	return doc, nil
}

// cmdCompletion prints a shell completion script.
//
// The script completes command names and the global flags; per-command
// flags are deliberately not enumerated. The flag sets are built inside
// each command's run function around live variables, so there is no table
// to generate from without restructuring every command — and a completion
// that named a flag the binary rejected would be worse than one that hot
// only promises the commands, which is the level a person typing
// `keyring <TAB>` actually needs.
func cmdCompletion(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring completion <bash|zsh|fish>")
	}
	// Hardcoded rather than read from the commands table: a function that
	// mentions the table cannot be referenced by the table's own
	// initializer without an initialization cycle, and a second table to
	// keep in step would drift exactly as a copied flag list would.
	names := []string{
		"login", "logout", "whoami", "status", "metrics", "tokens", "completion",
		"set", "get", "rm", "ls", "find", "namespace", "namespaces", "exec", "restore",
		"transit", "database", "leases",
		"passgen", "rotate", "export", "import",
		"users", "audit", "keygen", "certgen",
	}
	list := strings.Join(names, " ")
	switch strings.ToLower(fs.Arg(0)) {
	case "bash":
		fmt.Printf("# bash completion for keyring — generated by `keyring completion bash`\n")
		fmt.Printf("_keyring() {\n    local cur=\"${COMP_WORDS[COMP_CWORD]}\"\n    COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") )\n}\ncomplete -F _keyring keyring\n", list)
	case "zsh":
		fmt.Printf("#compdef keyring\n# zsh completion for keyring — generated by `keyring completion zsh`\n")
		fmt.Printf("_arguments '1:command:(%s)'\n", list)
	case "fish":
		fmt.Printf("# fish completion for keyring — generated by `keyring completion fish`\n")
		for _, n := range names {
			fmt.Printf("complete -c keyring -n '__fish_use_subcommand' -a %s\n", n)
		}
	default:
		return usagef("completion shell must be bash, zsh or fish, got %q", fs.Arg(0))
	}
	return nil
}
