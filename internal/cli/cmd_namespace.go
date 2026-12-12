package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// ---------------------------------------------------------------------------
// Namespaces
//
// `keyring namespace` is two things sharing a noun: the server registry
// (create/list/members — an operation on the tenant) and the local working
// namespace (`use` — an operation on this config file that needs no
// server). The split is stated in each sub-command's help because
// `namespace use prod` succeeding offline does not mean prod exists, and
// pretending those are the same fact is how a script starts writing to a
// namespace nobody created.
// ---------------------------------------------------------------------------

type namespaceDoc struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Disabled    bool   `json:"disabled"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
	CreatedBy   string `json:"created_by,omitempty"`
	MemberRole  string `json:"member_role,omitempty"`
	SecretCount int    `json:"secret_count"`
	Members     []struct {
		Namespace string `json:"namespace"`
		UserID    string `json:"user_id"`
		Username  string `json:"username"`
		Role      string `json:"role"`
	} `json:"members,omitempty"`
}

func cmdNamespace(fs *flag.FlagSet, args []string) error {
	if len(args) == 0 {
		return namespacesList(fs, nil)
	}
	switch args[0] {
	case "list", "ls":
		return namespacesList(fs, args[1:])
	case "use":
		return namespaceUse(fs, args[1:])
	case "create", "add", "new":
		return namespacesCreate(fs, args[1:])
	case "show", "get", "inspect":
		return namespacesShow(fs, args[1:])
	case "delete", "rm", "remove":
		return namespacesDelete(fs, args[1:])
	case "members":
		return namespaceMembers(fs, args[1:])
	case "-h", "--help", "help":
		namespaceUsage()
		return nil
	default:
		namespaceUsage()
		return usagef("unknown namespace sub-command %q", args[0])
	}
}

func namespaceUsage() {
	fmt.Fprint(os.Stderr, `Usage:
  keyring namespace use <name|none|->     set the current namespace (local only)
  keyring namespace list                  registered namespaces and your membership
  keyring namespace create <name> [--description TEXT] [--use]
  keyring namespace show <name>           one namespace, with members
  keyring namespace delete <name> [--purge] [--force]
  keyring namespace members add <ns> <user> [--role reader|writer|admin]
  keyring namespace members remove <ns> <user>
  keyring namespace members list <ns>

While a namespace is current, relative paths resolve under it:
  keyring namespace use prod
  keyring get db/password --raw           # /prod/db/password

`)
}

func namespacesList(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("usage: keyring namespace list")
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Get("/api/v1/namespaces", nil)
	if err != nil {
		return explainAdminError(err, "list namespaces")
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var payload struct {
		Namespaces []namespaceDoc `json:"namespaces"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	current := currentNamespace()
	t := NewTable("NAMESPACE", "ROLE", "SECRETS", "STATE")
	t.Noun = "namespaces"
	t.Empty = "no namespaces registered — create one with `keyring namespace create <name>` (paths written without one keep working under their grants)"
	for _, ns := range payload.Namespaces {
		name := ns.Name
		if name == current {
			name += " " + green("(current)")
		}
		role := dash(ns.MemberRole)
		state := green("enabled")
		if ns.Disabled {
			state = red("disabled")
		}
		t.Add(name, role, fmt.Sprint(ns.SecretCount), state)
	}
	out.Emit(nil, t)
	return nil
}

// namespaceUse sets the local current namespace. It never talks to the
// server: choosing where relative paths land is a local working-folder
// decision, and requiring a round trip to change it would make the common
// case (switching between two namespaces you already use) depend on the
// server being up.
func namespaceUse(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring namespace use <name|none|->")
	}
	target := fs.Arg(0)
	cfg := loadConfig()

	switch target {
	case "none", "off":
		if cfg.Namespace == "" {
			out.Say("%s no current namespace", dim("·"))
			return nil
		}
		cfg.PreviousNamespace = cfg.Namespace
		cfg.Namespace = ""
		if err := saveConfig(cfg); err != nil {
			return err
		}
		out.Say("%s current namespace cleared — relative paths are root-relative again", green("✓"))
		return nil
	case "-":
		if cfg.PreviousNamespace == "" {
			return usagef("no previous namespace to go back to")
		}
		cfg.Namespace, cfg.PreviousNamespace = cfg.PreviousNamespace, cfg.Namespace
		if err := saveConfig(cfg); err != nil {
			return err
		}
		out.Say("%s namespace %s", green("✓"), bold(cfg.Namespace))
		return nil
	}

	name, err := validateNamespaceName(target)
	if err != nil {
		return err
	}
	if cfg.Namespace == name {
		out.Say("%s already in namespace %s", dim("·"), bold(name))
		out.Say("  %s", dim("relative paths resolve under /"+name+"/"))
		return nil
	}
	cfg.PreviousNamespace = cfg.Namespace
	cfg.Namespace = name
	if err := saveConfig(cfg); err != nil {
		return err
	}
	out.Say("%s namespace %s", green("✓"), bold(name))
	out.Say("  %s", dim("relative paths now resolve under /"+name+"/ — `keyring get db/password` reads /"+name+"/db/password"))
	return nil
}

func namespacesCreate(fs *flag.FlagSet, args []string) error {
	var (
		description = fs.String("description", "", "free-text description of the namespace")
		use         = fs.Bool("use", false, "make it the current namespace afterwards")
	)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring namespace create <name> [--description TEXT] [--use]")
	}
	name, err := validateNamespaceName(fs.Arg(0))
	if err != nil {
		return err
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	body := map[string]any{"name": name}
	if *description != "" {
		body["description"] = *description
	}
	raw, err := client.Post("/api/v1/namespaces", body)
	if err != nil {
		return explainAdminError(err, "create namespace "+name)
	}
	out.Say("%s created namespace %s", green("✓"), bold(name))
	if out.JSON {
		out.Emit(raw, nil)
	}
	if *use {
		cfg := loadConfig()
		cfg.PreviousNamespace = cfg.Namespace
		cfg.Namespace = name
		if err := saveConfig(cfg); err != nil {
			return err
		}
		out.Say("  %s", dim("current namespace is now "+name))
	}
	return nil
}

func namespacesShow(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring namespace show <name>")
	}
	name, err := validateNamespaceName(fs.Arg(0))
	if err != nil {
		return err
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Get("/api/v1/namespaces/"+url.PathEscape(name), nil)
	if err != nil {
		return explainAdminError(err, "show namespace "+name)
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var ns namespaceDoc
	if err := json.Unmarshal(raw, &ns); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	w := labelWidth("namespace", "description", "state", "secrets", "your role", "created", "created by")
	labeled(w, "namespace", bold(ns.Name))
	if ns.Description != "" {
		labeled(w, "description", ns.Description)
	}
	state := green("enabled")
	if ns.Disabled {
		state = red("disabled")
	}
	labeled(w, "state", state)
	labeled(w, "secrets", fmt.Sprint(ns.SecretCount))
	if ns.MemberRole != "" {
		labeled(w, "your role", ns.MemberRole)
	}
	labeled(w, "created", utcStamp(ns.CreatedAt))
	if ns.CreatedBy != "" {
		labeled(w, "created by", ns.CreatedBy)
	}
	if len(ns.Members) > 0 {
		fmt.Println()
		t := NewTable("USER", "ROLE")
		t.Noun = "members"
		for _, m := range ns.Members {
			t.Add(m.Username, m.Role)
		}
		t.Print()
	}
	return nil
}

func namespacesDelete(fs *flag.FlagSet, args []string) error {
	var (
		force = fs.Bool("force", false, "delete without asking")
		purge = fs.Bool("purge", false, "also delete every secret in the namespace")
	)
	fs.BoolVar(force, "y", false, "same as --force")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring namespace delete <name> [--purge] [--force]")
	}
	name, err := validateNamespaceName(fs.Arg(0))
	if err != nil {
		return err
	}
	if !*force {
		question := fmt.Sprintf("delete namespace %q? [y/N] ", name)
		if *purge {
			question = fmt.Sprintf("delete namespace %q AND every secret in it? this cannot be undone. [y/N] ", name)
		}
		if err := confirmChange(question, "deleting a namespace"); err != nil {
			return err
		}
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	path := "/api/v1/namespaces/" + url.PathEscape(name)
	if *purge {
		path += "?purge=true"
	}
	raw, err := client.Delete(path)
	if err != nil {
		return explainAdminError(err, "delete namespace "+name)
	}
	out.Say("%s deleted namespace %s", green("✓"), bold(name))
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

func namespaceMembers(fs *flag.FlagSet, args []string) error {
	if len(args) == 0 {
		namespaceUsage()
		return usagef("usage: keyring namespace members <add|remove|list> …")
	}
	switch args[0] {
	case "add":
		return membersAdd(fs, args[1:])
	case "remove", "rm":
		return membersRemove(fs, args[1:])
	case "list", "ls":
		return membersList(fs, args[1:])
	default:
		return usagef("unknown members sub-command %q (want add, remove or list)", args[0])
	}
}

func membersAdd(fs *flag.FlagSet, args []string) error {
	role := fs.String("role", "reader", "reader, writer or admin")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return usagef("usage: keyring namespace members add <namespace> <user> [--role reader|writer|admin]")
	}
	switch strings.ToLower(*role) {
	case "reader", "writer", "admin":
	default:
		return usagef("--role must be reader, writer or admin, got %q", *role)
	}
	ns, err := validateNamespaceName(fs.Arg(0))
	if err != nil {
		return err
	}
	user := fs.Arg(1)
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Post("/api/v1/namespaces/"+url.PathEscape(ns)+"/members", map[string]any{
		"user": user, "role": strings.ToLower(*role),
	})
	if err != nil {
		return explainAdminError(err, "add member to "+ns)
	}
	out.Say("%s added %s to namespace %s as %s", green("✓"), bold(user), bold(ns), *role)
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

func membersRemove(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return usagef("usage: keyring namespace members remove <namespace> <user>")
	}
	ns, err := validateNamespaceName(fs.Arg(0))
	if err != nil {
		return err
	}
	user := fs.Arg(1)
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Delete("/api/v1/namespaces/" + url.PathEscape(ns) + "/members/" + url.PathEscape(user))
	if err != nil {
		return explainAdminError(err, "remove member from "+ns)
	}
	out.Say("%s removed %s from namespace %s", green("✓"), bold(user), bold(ns))
	if out.JSON {
		out.Emit(raw, nil)
	}
	return nil
}

func membersList(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("usage: keyring namespace members list <namespace>")
	}
	ns, err := validateNamespaceName(fs.Arg(0))
	if err != nil {
		return err
	}
	_, client, err := authedClient()
	if err != nil {
		return err
	}
	raw, err := client.Get("/api/v1/namespaces/"+url.PathEscape(ns)+"/members", nil)
	if err != nil {
		return explainAdminError(err, "list members of "+ns)
	}
	if out.JSON {
		out.Emit(raw, nil)
		return nil
	}
	var payload struct {
		Members []struct {
			Username string `json:"username"`
			Role     string `json:"role"`
		} `json:"members"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("could not read the server's response: %w", err)
	}
	t := NewTable("USER", "ROLE")
	t.Noun = "members"
	t.Empty = "no members"
	for _, m := range payload.Members {
		t.Add(m.Username, m.Role)
	}
	out.Emit(nil, t)
	return nil
}
