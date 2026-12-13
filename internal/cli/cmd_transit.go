package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

// ---------------------------------------------------------------------------
// Transit engine client
//
// Encrypt/sign without ever holding the key: the server seals with its
// versioned key and returns only ciphertext/signature. Decrypt is the
// sensitive direction (plaintext comes back) and is audited server-side;
// encrypt needs write, decrypt needs read, mirroring the server gates.
// ---------------------------------------------------------------------------

type transitKeyDoc struct {
	Path           string `json:"path"`
	Type           string `json:"type"`
	CurrentVersion int    `json:"current_version"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
	CreatedBy      string `json:"created_by"`
}

func cmdTransit(fs *flag.FlagSet, args []string) error {
	if len(args) == 0 {
		return transitList(fs, nil)
	}
	switch args[0] {
	case "list", "ls":
		return transitList(fs, args[1:])
	case "create", "add", "new":
		return transitCreate(fs, args[1:])
	case "show", "get", "inspect":
		return transitShow(fs, args[1:])
	case "delete", "rm":
		return transitDelete(fs, args[1:])
	case "encrypt", "enc":
		return transitEncrypt(fs, args[1:])
	case "decrypt", "dec":
		return transitDecrypt(fs, args[1:])
	case "sign":
		return transitSign(fs, args[1:])
	case "verify":
		return transitVerify(fs, args[1:])
	case "rotate", "rewrap":
		return transitRotate(fs, args[1:])
	case "-h", "--help", "help":
		transitUsage()
		return nil
	default:
		transitUsage()
		return usagef("unknown transit sub-command %q", args[0])
	}
}

func transitUsage() {
	fmt.Fprint(os.Stderr, `Usage:
  keyring transit create <path> [--type aes|ed25519]
  keyring transit encrypt <path> [--plaintext TEXT | --file F | stdin] [--version N]
  keyring transit decrypt <path> --ciphertext TEXT
  keyring transit sign <path> [--message TEXT | --file F | stdin] [--version N]
  keyring transit verify <path> --message TEXT --signature TEXT
  keyring transit rotate <path>
  keyring transit list [--prefix P]
  keyring transit show <path>
  keyring transit delete <path> --force

Ciphertexts and signatures are versioned: v<version>:<base64>. Rotating
appends a key version; old versions keep decrypting/verifying.

Examples:
  keyring transit create /transit/prod/deploy-key --type aes
  printf 'payload' | keyring transit encrypt /transit/prod/deploy-key
  keyring transit decrypt /transit/prod/deploy-key --ciphertext 'v1:…'
  keyring transit create /transit/prod/signing --type ed25519
  keyring transit sign /transit/prod/signing --message 'release-1.3.0'

`)
}

// readTransitInput resolves a plaintext/message from flag, file, or stdin.
func readTransitInput(text, file, textName string) (string, error) {
	if text != "" {
		return text, nil
	}
	if file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", file, err)
		}
		return trimTrailingNewline(string(raw)), nil
	}
	if isTerminalStdin() {
		return "", usagef("no input — pass --%s TEXT, --file FILE, or pipe it on stdin", textName)
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read stdin: %w", err)
	}
	return trimTrailingNewline(string(raw)), nil
}

func transitCreate(fs *flag.FlagSet, args []string) error {
	typ := fs.String("type", "aes", "aes (encrypt/decrypt) or ed25519 (sign/verify)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring transit create <path> [--type aes|ed25519]")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Post("/api/v1/transit/keys", map[string]any{"path": path, "type": *typ})
	if err != nil {
		return explainSecretError(err, path, "")
	}
	out.Say("%s created %s transit key %s %s", green("✓"), *typ, bold(path), dim("version 1"))
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

func transitList(fs *flag.FlagSet, args []string) error {
	prefix := fs.String("prefix", "", "only keys under this prefix")
	fs.StringVar(prefix, "P", "", "same as --prefix")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("usage: keyring transit list [--prefix P]")
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	q := url.Values{}
	if *prefix != "" {
		resolved, err := resolvePrefixArg(*prefix)
		if err != nil {
			return err
		}
		q.Set("prefix", resolved)
	}
	raw, err := client.Get("/api/v1/transit/keys", q)
	if err != nil {
		return explainAdminError(err, "list transit keys")
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var payload struct {
		Keys []transitKeyDoc `json:"keys"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	t := NewTable("PATH", "TYPE", "VERSION", "UPDATED", "BY")
	t.Noun = "keys"
	t.Empty = "no transit keys you can read — create one with `keyring transit create <path>`"
	for _, k := range payload.Keys {
		t.Add(k.Path, k.Type, fmt.Sprint(k.CurrentVersion), utcStamp(k.UpdatedAt), dash(k.CreatedBy))
	}
	out.Emit(nil, t)
	return nil
}

func transitShow(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring transit show <path>")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Get("/api/v1/transit/keys/"+escapePath(path), nil)
	if err != nil {
		return explainSecretError(err, path, "")
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var k transitKeyDoc
	if err := json.Unmarshal(raw, &k); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	w := labelWidth("path", "type", "version", "created", "updated", "created by")
	labeled(w, "path", bold(k.Path))
	labeled(w, "type", k.Type)
	labeled(w, "version", fmt.Sprint(k.CurrentVersion))
	labeled(w, "created", utcStamp(k.CreatedAt))
	labeled(w, "updated", utcStamp(k.UpdatedAt))
	if k.CreatedBy != "" {
		labeled(w, "created by", k.CreatedBy)
	}
	out.Say("  %s", dim("key material never leaves the server — there is nothing to show but this metadata"))
	return nil
}

func transitDelete(fs *flag.FlagSet, args []string) error {
	force := fs.Bool("force", false, "delete without asking")
	fs.BoolVar(force, "y", false, "same as --force")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring transit delete <path> --force")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}
	if !*force {
		question := fmt.Sprintf("delete transit key %q? everything encrypted under it becomes undecryptable, forever. [y/N] ", path)
		if err := confirmChange(question, "deleting a transit key"); err != nil {
			return err
		}
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Delete("/api/v1/transit/keys/" + escapePath(path))
	if err != nil {
		return explainSecretError(err, path, "")
	}
	out.Say("%s deleted transit key %s", green("✓"), bold(path))
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

func transitEncrypt(fs *flag.FlagSet, args []string) error {
	var (
		plaintext = fs.String("plaintext", "", "plaintext to encrypt (default: --file or stdin)")
		file      = fs.String("file", "", "read plaintext from this file")
		version   = fs.Int("version", 0, "key version to encrypt under (default: latest)")
	)
	fs.StringVar(file, "i", "", "same as --file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring transit encrypt <path> [--plaintext TEXT | --file F | stdin] [--version N]")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}
	text, err := readTransitInput(*plaintext, *file, "plaintext")
	if err != nil {
		return err
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	body := map[string]any{"path": path, "plaintext": text}
	if *version > 0 {
		body["key_version"] = *version
	}
	raw, err := client.Post("/api/v1/transit/encrypt", body)
	if err != nil {
		return explainSecretError(err, path, "")
	}
	var resp struct {
		Ciphertext string `json:"ciphertext"`
		KeyVersion int    `json:"key_version"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	out.Raw(resp.Ciphertext)
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

func transitDecrypt(fs *flag.FlagSet, args []string) error {
	ciphertext := fs.String("ciphertext", "", "v<version>:<base64> ciphertext to decrypt (or stdin)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring transit decrypt <path> --ciphertext TEXT")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}
	ct := *ciphertext
	if ct == "" {
		got, err := readTransitInput("", "", "ciphertext")
		if err != nil {
			return err
		}
		ct = strings.TrimSpace(got)
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Post("/api/v1/transit/decrypt", map[string]any{"path": path, "ciphertext": ct})
	if err != nil {
		return explainSecretError(err, path, "")
	}
	var resp struct {
		Plaintext  string `json:"plaintext"`
		KeyVersion int    `json:"key_version"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	out.Raw(resp.Plaintext)
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

func transitSign(fs *flag.FlagSet, args []string) error {
	var (
		message = fs.String("message", "", "message to sign (default: --file or stdin)")
		file    = fs.String("file", "", "read the message from this file")
		version = fs.Int("version", 0, "key version to sign with (default: latest)")
	)
	fs.StringVar(file, "i", "", "same as --file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring transit sign <path> [--message TEXT | --file F | stdin] [--version N]")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}
	text, err := readTransitInput(*message, *file, "message")
	if err != nil {
		return err
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	body := map[string]any{"path": path, "message": text}
	if *version > 0 {
		body["key_version"] = *version
	}
	raw, err := client.Post("/api/v1/transit/sign", body)
	if err != nil {
		return explainSecretError(err, path, "")
	}
	var resp struct {
		Signature  string `json:"signature"`
		KeyVersion int    `json:"key_version"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	out.Raw(resp.Signature)
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

func transitVerify(fs *flag.FlagSet, args []string) error {
	var (
		message   = fs.String("message", "", "the message that was signed")
		file      = fs.String("file", "", "read the message from this file")
		signature = fs.String("signature", "", "v<version>:<base64> signature to verify")
	)
	fs.StringVar(file, "i", "", "same as --file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring transit verify <path> --message TEXT --signature TEXT")
	}
	if *signature == "" {
		return usagef("--signature is required")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}
	text, err := readTransitInput(*message, *file, "message")
	if err != nil {
		return err
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Post("/api/v1/transit/verify", map[string]any{
		"path": path, "message": text, "signature": *signature,
	})
	if err != nil {
		return explainSecretError(err, path, "")
	}
	var resp struct {
		Valid      bool `json:"valid"`
		KeyVersion int  `json:"key_version"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	if !resp.Valid {
		return fmt.Errorf("signature is invalid for this message under key version %d", resp.KeyVersion)
	}
	out.Say("%s signature valid (key version %d)", green("✓"), resp.KeyVersion)
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

func transitRotate(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring transit rotate <path>")
	}
	path, err := resolveArgPath(fs.Arg(0))
	if err != nil {
		return err
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Post("/api/v1/transit/rotate", map[string]any{"path": path})
	if err != nil {
		return explainSecretError(err, path, "")
	}
	var k transitKeyDoc
	_ = json.Unmarshal(raw, &k)
	out.Say("%s rotated %s %s", green("✓"), bold(path), dim(fmt.Sprintf("now version %d — older versions still decrypt/verify", k.CurrentVersion)))
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}
