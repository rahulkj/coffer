package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"strings"

	"github.com/rahulkj/coffer/internal/credtype"
)

// cmdFind searches the secrets the caller can see.
//
// `ls` answers "what is here" as a table, which is what a person wants when
// browsing. `find` answers "which paths match" as one path per line on
// stdout, which is what a script wants:
//
//	for p in $(keyring find /prod --type database); do ...
//
// Values never appear here. The listing endpoint has no field for one, and
// this command does not fetch each path to look for one — a search that
// silently decrypted every secret it walked past would turn a cheap index
// lookup into a bulk disclosure.
func cmdFind(fs *flag.FlagSet, args []string) error {
	var (
		path     = fs.String("path", "", "prefix to search under (default: /)")
		typeName = fs.String("type", "", "only show secrets of this type")
		name     = fs.String("name", "", "only show paths containing this substring (case-insensitive)")
		quiet    = fs.Bool("quiet", false, "print paths only, with no count")
	)
	fs.StringVar(path, "p", "", "same as --path")
	fs.StringVar(typeName, "t", "", "same as --type")
	fs.BoolVar(quiet, "q", false, "same as --quiet")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return usagef("usage: keyring find [prefix] [--type T] [--name SUBSTR] [--quiet]")
	}

	p := *path
	if fs.NArg() == 1 {
		if p != "" {
			return usagef("give the prefix either as an argument or with --path, not both")
		}
		p = fs.Arg(0)
	}
	if p == "" {
		p = "/"
	}
	normalized, err := normalizePrefix(p)
	if err != nil {
		return err
	}

	q := url.Values{}
	q.Set("prefix", normalized)
	q.Set("recursive", "true")
	if *typeName != "" {
		t, err := credtype.Parse(*typeName)
		if err != nil {
			return usagef("%v", err)
		}
		q.Set("type", string(t))
	}

	cfg, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Get("/api/v1/secrets", q)
	if err != nil {
		return explainSecretError(err, normalized, cfg.Server)
	}
	var payload struct {
		Secrets []secretMeta `json:"secrets"`
		Count   int          `json:"count"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}

	needle := strings.ToLower(strings.TrimSpace(*name))
	matched := payload.Secrets[:0]
	for _, s := range payload.Secrets {
		if needle != "" && !strings.Contains(strings.ToLower(s.Path), needle) {
			continue
		}
		matched = append(matched, s)
	}

	if out.JSON {
		// The name filter is client-side, so the raw server response is not
		// the answer when --name was given. Re-encode the filtered set
		// rather than emitting paths the caller asked not to see.
		if needle == "" {
			out.Emit(raw, nil)
			return nil
		}
		filtered, err := json.Marshal(struct {
			Secrets []secretMeta `json:"secrets"`
			Count   int          `json:"count"`
		}{Secrets: matched, Count: len(matched)})
		if err != nil {
			return fmt.Errorf("encode filtered results: %w", err)
		}
		out.Emit(filtered, nil)
		return nil
	}

	for _, s := range matched {
		fmt.Println(s.Path)
	}

	// The count is commentary, so it goes to stderr: `find > file` must be a
	// list of paths and nothing else.
	if !*quiet && !out.Quiet {
		if len(matched) == 0 {
			out.Say("%s", noResultsMessage(normalized))
		} else {
			out.Say("%s %d path%s", dim("·"), len(matched), plural(len(matched)))
		}
	}
	return nil
}
