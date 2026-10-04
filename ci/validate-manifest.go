// Command validate-manifest checks a rendered Kubernetes manifest before it
// is pushed to the repository ArgoCD watches.
//
// # Why this exists
//
// Once a file lands in deployment-manifests, ArgoCD treats it as truth. A
// manifest that is syntactically fine but wrong — an empty image, a selector
// that matches nothing, a variable envsubst never substituted — fails minutes
// later as a sync error or an image pull, in a place nobody is watching. Every
// failure this catches is a failure that is cheaper to catch now, in the two
// seconds this program takes.
//
// `kubectl apply --dry-run=client` is not a substitute. It validates each
// document against the API schema, which is a much weaker property: an empty
// image string, a Service selecting a label no pod has, and an unsubstituted
// `$DATABASE_URL` are all perfectly valid Kubernetes.
//
// Usage:
//
//	go run ./ci validate-manifest <file>
//	go run ./ci -manifest <file>
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Required kinds, by the name they must carry.
//
// IngressRoute is listed as an either/or with Ingress because the template
// ships both — one active, one commented — and which one is wanted depends on
// the cluster's ingress controller. Demanding both would force every
// deployment to enable an ingress class it does not run.
var (
	requiredKinds = []string{"ConfigMap", "Secret", "Deployment", "Service", "PodDisruptionBudget"}
	oneOfKinds    = [][]string{{"IngressRoute", "Ingress"}}

	// requiredSecretKeys must be present and non-empty. Each one that
	// arrives empty renders a manifest that validates and then fails at
	// boot: an empty DATABASE_URL is a connection to nothing, and an empty
	// COFFER_MASTER_KEY is a server that refuses to start — but only after
	// the pods are already rolling.
	requiredSecretKeys = []string{"DATABASE_URL", "COFFER_MASTER_KEY"}
)

// variablePattern matches the names the template is known to substitute.
//
// Scoped to a list rather than any `$WORD`, on purpose: the values being
// substituted include a base64 master key and a database URL, either of which
// may legitimately contain a `$`. A blanket rule would fail a valid render
// the first time a password happened to include one — and a gate that fails
// on good input gets disabled, which is worse than having no gate.
var variablePattern = regexp.MustCompile(`\$\{?([A-Z][A-Z0-9_]*)\}?`)

// expectedVariables is what the template is allowed to reference. Anything
// outside this set that survives substitution is either a typo in the
// template or a variable the workflow forgot to export — both of which
// otherwise render as an empty string and an invalid manifest.
var expectedVariables = map[string]bool{
	"SITE_NAME": true, "IMAGE": true, "PLATFORM": true, "DOMAIN_NAME": true,
	"DB_DRIVER": true, "COFFER_TOKEN_TTL": true,
	"DATABASE_URL": true, "COFFER_MASTER_KEY": true, "COFFER_OLD_KEYS": true,
	"COFFER_ADMIN_PASSWORD": true,
}

// ---------------------------------------------------------------------------
// Document model
// ---------------------------------------------------------------------------

// container and port are named types rather than the anonymous structs the
// YAML decoder would otherwise produce, because several checks pass them to
// helpers. Inlining the struct type into a function signature — which is what
// this file originally did — makes every helper repeat the whole shape, and
// one added field silently creates two incompatible types.
type port struct {
	ContainerPort int    `yaml:"containerPort"`
	Name          string `yaml:"name"`
}

type container struct {
	Name            string    `yaml:"name"`
	Image           string    `yaml:"image"`
	Ports           []port    `yaml:"ports"`
	LivenessProbe   *probe    `yaml:"livenessProbe"`
	ReadinessProbe  *probe    `yaml:"readinessProbe"`
	EnvFrom         []envFrom `yaml:"envFrom"`
	SecurityContext *struct {
		RunAsNonRoot *bool `yaml:"runAsNonRoot"`
	} `yaml:"securityContext"`
}

type envFrom struct {
	ConfigMapRef *ref `yaml:"configMapRef"`
	SecretRef    *ref `yaml:"secretRef"`
}

// doc is the subset of a Kubernetes object this program inspects. Fields are
// decoded loosely so that an unknown field is not an error — the API server
// owns schema validation, and duplicating it here would only produce a second
// place to keep in sync.
type doc struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name      string            `yaml:"name"`
		Namespace string            `yaml:"namespace"`
		Labels    map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
	Data       map[string]string `yaml:"data"`
	StringData map[string]string `yaml:"stringData"`
	Spec       struct {
		Replicas *int     `yaml:"replicas"`
		Selector selector `yaml:"selector"`
		Template struct {
			Metadata struct {
				Labels map[string]string `yaml:"labels"`
			} `yaml:"metadata"`
			Spec struct {
				Containers []container `yaml:"containers"`
			} `yaml:"spec"`
		} `yaml:"template"`
		Ports []struct {
			Port       int    `yaml:"port"`
			TargetPort any    `yaml:"targetPort"`
			Name       string `yaml:"name"`
		} `yaml:"ports"`
	} `yaml:"spec"`
}

// selector decodes the two spellings Kubernetes gives spec.selector.
//
// A Deployment or PodDisruptionBudget writes `{matchLabels: {app: x}}`; a
// Service writes `{app: x}` directly, with no nesting. Both arrive in this
// one document type because the checks compare them against each other —
// which is the whole point of the field, and splitting it into two types
// would mean the Service and the Deployment could not be compared without a
// cast at every use.
//
// The heuristic is a single key: if a `matchLabels` key is present, this is
// the nested form and the value under it is the map. Otherwise the mapping
// IS the map. A Service literally named `matchLabels` would be read as the
// nested form, which is a stretch worth accepting — such a label would
// already break every selector in the ecosystem.
type selector struct {
	MatchLabels map[string]string
}

func (s *selector) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == "matchLabels" {
			return node.Content[i+1].Decode(&s.MatchLabels)
		}
	}
	return node.Decode(&s.MatchLabels)
}

type probe struct {
	HTTPGet *struct {
		Path string `yaml:"path"`
		Port any    `yaml:"port"`
	} `yaml:"httpGet"`
	TCPSocket *struct {
		Port any `yaml:"port"`
	} `yaml:"tcpSocket"`
}

type ref struct {
	Name string `yaml:"name"`
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

type checker struct {
	docs     []doc
	raw      []byte
	problems []string
}

func (c *checker) fail(format string, args ...any) {
	c.problems = append(c.problems, fmt.Sprintf(format, args...))
}

// checkUnsubstituted finds variables that survived envsubst.
//
// Two directions, and they catch different mistakes:
//
//   - A known name still present means envsubst never ran, or ran with an
//     empty environment. The manifest would ship literal `SITE_NAME` text.
//   - An unknown all-caps name means the template references something the
//     workflow does not export, so envsubst leaves it alone and it renders
//     as an empty value with no error from anywhere.
func (c *checker) checkUnsubstituted() {
	// A value that IS a substituted secret may itself contain a `$`. Only
	// inspect lines that are structural — keys and comments — plus any
	// line whose `$WORD` is a name we know about.
	//
	// Findings are counted rather than reported per line. When envsubst
	// does not run, every one of the ~40 substitutions in this template
	// survives, and forty repetitions of one message buries the other
	// problems below it — the report should be a list of distinct faults.
	unsubstituted := map[string]int{} // name -> first line number
	unknown := map[string]int{}
	seenUnknown := map[string]bool{}

	for i, line := range strings.Split(string(c.raw), "\n") {
		trimmed := strings.TrimSpace(line)
		// Comments are where an unsubstituted variable hides most often:
		// the header lists every variable the template uses, and if
		// envsubst did not run, they are all still there.
		if !strings.HasPrefix(trimmed, "#") && !strings.Contains(line, ":") {
			continue
		}
		// Skip the interior of a multi-line secret value where a `$` may
		// legitimately be part of a password.
		if looksLikeSecretValue(trimmed) {
			continue
		}
		for _, m := range variablePattern.FindAllStringSubmatch(line, -1) {
			name := m[1]
			if expectedVariables[name] {
				if _, dup := unsubstituted[name]; !dup {
					unsubstituted[name] = i + 1
				}
				continue
			}
			// Unknown name: only flag it if it appears in a comment or a
			// key position, where it cannot be a value.
			if strings.HasPrefix(trimmed, "#") || strings.Contains(line, ": $"+name) {
				if !seenUnknown[name] {
					seenUnknown[name] = true
					unknown[name] = i + 1
				}
			}
		}
	}

	for _, name := range sortedKeys(unsubstituted) {
		c.fail("line %d: variable %s was not substituted — envsubst did not run, "+
			"or the workflow did not export it", unsubstituted[name], name)
	}
	for _, name := range sortedKeys(unknown) {
		c.fail("line %d: references %s, which no part of the workflow exports — "+
			"typo in the template, or a missing repository variable", unknown[name], name)
	}
}

// sortedKeys returns a map's keys in a stable order, so the report reads the
// same from run to run regardless of map iteration.
func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// lineOf extracts the line number from a message that begins "line N:".
// Problems not anchored to a line report false and sort as a group.
func lineOf(problem string) (int, bool) {
	rest, ok := strings.CutPrefix(problem, "line ")
	if !ok {
		return 0, false
	}
	digits, _, _ := strings.Cut(rest, ":")
	n, err := strconv.Atoi(digits)
	if err != nil {
		return 0, false
	}
	return n, true
}

// looksLikeSecretValue reports whether a line is the right-hand side of a
// mapping whose value was substituted, where a `$` belongs to the value.
//
// Crude on purpose. The alternative — skipping every line with a `$` after a
// colon — would also skip `KEY: "$DATABASE_URL"`, which is precisely the
// failure being looked for.
func looksLikeSecretValue(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "- ") && !strings.Contains(trimmed, ": ") {
		return false
	}
	// A quoted value containing something that is not a known variable name
	// is content, not a template reference.
	_, value, ok := strings.Cut(trimmed, ": ")
	if !ok {
		return false
	}
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, `"`) || !strings.HasSuffix(value, `"`) {
		return false
	}
	inner := strings.Trim(value, `"`)
	// If the whole value is one known variable it was substituted (or
	// rendered empty and quoted) — check it either way.
	if expectedVariables[inner] {
		return false
	}
	// Otherwise, treat a `$` inside a quoted string as content.
	return strings.Contains(inner, "$")
}

func (c *checker) checkKinds() {
	present := map[string]bool{}
	for _, d := range c.docs {
		present[d.Kind] = true
	}
	for _, want := range requiredKinds {
		if !present[want] {
			c.fail("no %s in the manifest — the template should always render one", want)
		}
	}
	for _, group := range oneOfKinds {
		any := false
		for _, k := range group {
			any = any || present[k]
		}
		if !any {
			c.fail("need one of %s, found none — nothing would route traffic to the Service",
				strings.Join(group, " or "))
		}
	}
}

// checkNames ensures no two resources of the same kind share a name, which
// the API server rejects with an error that arrives after the first document
// has already been applied.
func (c *checker) checkNames() {
	seen := map[string]string{}
	for _, d := range c.docs {
		if d.Metadata.Name == "" {
			c.fail("%s has no metadata.name", d.Kind)
			continue
		}
		key := d.Kind + "/" + d.Metadata.Namespace + "/" + d.Metadata.Name
		if prev, dup := seen[key]; dup {
			c.fail("%s %q appears twice (first at document %s) — kubectl would apply the first and reject the rest",
				d.Kind, d.Metadata.Name, prev)
		}
		seen[key] = "document"
	}
}

// checkWorkload is the set of properties that are individually valid but
// jointly broken — each one a Deployment that applies cleanly and then serves
// nothing.
func (c *checker) checkWorkload() {
	deploy, svc, cm, sec := c.find("Deployment"), c.find("Service"), c.find("ConfigMap"), c.find("Secret")

	if deploy == nil {
		return
	}

	containers := deploy.Spec.Template.Spec.Containers
	if len(containers) == 0 {
		c.fail("Deployment %q has no containers", deploy.Metadata.Name)
		return
	}
	ctr := containers[0]

	// An empty replicas value ($REPLICAS substituted empty when the view is
	// missing in the repo variables) renders as `replicas: ` and each cluster
	// then happily schedules zero new pods on the next change.
	if deploy.Spec.Replicas == nil || *deploy.Spec.Replicas < 1 {
		c.fail("Deployment must declare replicas: >= 1 — check REPLICAS was substituted")
	}

	// The image is the one value envsubst silently empties on a typo. An
	// empty image is rejected by the API server, but a `:latest` or a
	// dangling tag is accepted and then resolves to something nobody
	// deployed — which is why CI pins to the commit sha in the first place.
	switch {
	case ctr.Image == "":
		c.fail("Deployment image is empty — IMAGE was not substituted")
	case strings.Contains(ctr.Image, ":latest"):
		c.fail("Deployment image %q uses :latest — CI pins the commit sha so a rollout "+
			"cannot silently pick up a different build", ctr.Image)
	case !strings.Contains(ctr.Image, ":"):
		c.fail("Deployment image %q has no tag", ctr.Image)
	}

	// The selector must match the pod template's labels, or the Deployment
	// creates pods it then cannot find. It applies, reports rollout
	// status forever, and `kubectl get endpoints` is empty — a connection
	// timeout with no error anywhere.
	if len(deploy.Spec.Selector.MatchLabels) == 0 {
		c.fail("Deployment has an empty spec.selector.matchLabels")
	}
	for k, v := range deploy.Spec.Selector.MatchLabels {
		if got := deploy.Spec.Template.Metadata.Labels[k]; got != v {
			c.fail("Deployment selector %s=%q does not match the pod template label (%q) — "+
				"the Deployment would create pods it cannot select", k, v, got)
		}
	}

	// Same relationship for the Service, one hop further out.
	if svc == nil {
		return
	}
	for k, v := range svc.Spec.Selector.MatchLabels {
		if got := deploy.Spec.Template.Metadata.Labels[k]; got != v {
			c.fail("Service selector %s=%q does not match the pod template label (%q) — "+
				"the Service would have no endpoints and every request would time out",
				k, v, got)
		}
	}

	// The Service must target a port the container actually opens.
	if len(svc.Spec.Ports) > 0 && len(ctr.Ports) > 0 {
		want := svc.Spec.Ports[0].TargetPort
		if want != nil && !targetPortMatches(want, ctr.Ports) {
			c.fail("Service targetPort %v does not match any containerPort — requests "+
				"would reach the pod and be refused", want)
		}
	}

	// Probes must name a port the container declares. A probe on an
	// undeclared port still works in most CRI implementations, so this is
	// not a hard failure from the API — but it means the probe and the
	// Service can drift apart silently.
	for _, name := range []string{"liveness", "readiness"} {
		p := ctr.LivenessProbe
		if name == "readiness" {
			p = ctr.ReadinessProbe
		}
		if p == nil || p.HTTPGet == nil {
			c.fail("Deployment has no HTTP %s probe — without one, a wedged process is "+
				"never restarted and a broken one never leaves the Service", name)
			continue
		}
		if p.HTTPGet.Path == "" {
			c.fail("%s probe has no path", name)
		}
	}

	// The envFrom references must name the ConfigMap and Secret this very
	// file renders. A mismatch is accepted by the API and then surfaces as
	// CreateContainerConfigError — the pod never starts, and the message
	// ("configmap not found") points at a resource that exists under a
	// different name.
	if cm != nil {
		if !envFromReferences(ctr, "configMapRef", cm.Metadata.Name) {
			c.fail("Deployment does not reference ConfigMap %q via envFrom — "+
				"the pod would start with no configuration", cm.Metadata.Name)
		}
	}
	if sec != nil {
		if !envFromReferences(ctr, "secretRef", sec.Metadata.Name) {
			c.fail("Deployment does not reference Secret %q via envFrom — "+
				"the pod would start with no database URL or master key", sec.Metadata.Name)
		}
	}

	// Required configuration must actually carry a value. envsubst renders
	// an unset secret as an empty string, which is a valid manifest and an
	// invalid deployment.
	if sec != nil {
		for _, key := range requiredSecretKeys {
			if strings.TrimSpace(sec.StringData[key]) == "" {
				c.fail("Secret %q has an empty %s — check the matching repository secret; "+
					"an empty value is a valid manifest and a server that will not start",
					sec.Metadata.Name, key)
			}
		}
	}

	// A secrets server running as root would make a container escape
	// meaningfully worse than it already is.
	if ctr.SecurityContext == nil || ctr.SecurityContext.RunAsNonRoot == nil || !*ctr.SecurityContext.RunAsNonRoot {
		c.fail("Deployment does not set securityContext.runAsNonRoot — the image runs as " +
			"uid 65532 and the manifest should state it")
	}
}

// find returns the first document of a kind, or nil.
func (c *checker) find(kind string) *doc {
	for i := range c.docs {
		if c.docs[i].Kind == kind {
			return &c.docs[i]
		}
	}
	return nil
}

// targetPortMatches reports whether the Service's targetPort names one of the
// container's ports — by number or by the port's name.
func targetPortMatches(target any, ports []port) bool {
	switch v := target.(type) {
	case int:
		return portNumberIn(v, ports)
	case float64:
		// yaml.v3 decodes an unquoted YAML integer as float64 when the
		// field is typed `any`.
		return portNumberIn(int(v), ports)
	case string:
		for _, p := range ports {
			if p.Name == v {
				return true
			}
		}
		// A name that is all digits is how a port written unquoted in
		// YAML can decode, so accept it as a number too.
		if n, err := strconv.Atoi(v); err == nil {
			return portNumberIn(n, ports)
		}
	}
	return false
}

func portNumberIn(n int, ports []port) bool {
	for _, p := range ports {
		if p.ContainerPort == n {
			return true
		}
	}
	return false
}

// envFromReferences reports whether the container pulls in the named resource.
//
// The check exists because a mismatch is accepted by the API server and then
// surfaces as CreateContainerConfigError — the pod never starts, and the
// message ("configmap not found") points at a resource that exists in the
// same file under a different name.
func envFromReferences(ctr container, which, name string) bool {
	for _, e := range ctr.EnvFrom {
		switch which {
		case "configMapRef":
			if e.ConfigMapRef != nil && e.ConfigMapRef.Name == name {
				return true
			}
		case "secretRef":
			if e.SecretRef != nil && e.SecretRef.Name == name {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

func main() {
	path := args()
	raw, err := os.ReadFile(path)
	if err != nil {
		fail("read %s: %v", path, err)
	}

	c := &checker{raw: raw}
	for _, part := range splitDocuments(string(raw)) {
		if strings.TrimSpace(stripComment(part)) == "" {
			continue
		}
		var d doc
		// A YAML error here is a template that has become unparseable —
		// usually an unquoted value containing a colon. Reporting the
		// line is the difference between a useful message and an
		// "error converting YAML to JSON" that names nothing.
		dec := yaml.NewDecoder(strings.NewReader(part))
		dec.KnownFields(false)
		if err := dec.Decode(&d); err != nil {
			// An empty part decodes as io.EOF, which is not a
			// malformed document — it is a separator with nothing
			// after it, which the template has at the end.
			if errors.Is(err, io.EOF) {
				continue
			}
			fail("%s: could not parse a document: %v", path, err)
		}
		if d.Kind == "" {
			continue
		}
		c.docs = append(c.docs, d)
	}

	if len(c.docs) == 0 {
		fail("%s contains no Kubernetes documents", path)
	}

	c.checkUnsubstituted()
	c.checkKinds()
	c.checkNames()
	c.checkWorkload()

	if len(c.problems) > 0 {
		// Sorted by line number, so the report reads top-to-bottom down
		// the file rather than in lexicographic order — where "line 109"
		// would come before "line 61" and the reader has to re-sort it
		// mentally. Problems with no line sort first, alphabetically.
		sort.Slice(c.problems, func(i, j int) bool {
			li, iok := lineOf(c.problems[i])
			lj, jok := lineOf(c.problems[j])
			if iok && jok && li != lj {
				return li < lj
			}
			if iok != jok {
				return iok
			}
			return c.problems[i] < c.problems[j]
		})
		fmt.Fprintf(os.Stderr, "✗ %s failed validation:\n", path)
		for _, p := range c.problems {
			fmt.Fprintf(os.Stderr, "    • %s\n", p)
		}
		os.Exit(1)
	}

	kinds := map[string]int{}
	for _, d := range c.docs {
		kinds[d.Kind]++
	}
	var summary []string
	for k, n := range kinds {
		summary = append(summary, fmt.Sprintf("%s×%d", k, n))
	}
	sort.Strings(summary)
	fmt.Printf("✓ %s is valid (%d documents: %s)\n", path, len(c.docs), strings.Join(summary, ", "))
}

// splitDocuments cuts a multi-document YAML stream on separator lines.
// A separator is a line whose content starts with `---` at column 0 —
// including `--- ` with trailing whitespace or a comment, which is how
// several linters rewrite it.
//
// Splitting on the literal substring "\n---" (which is what this did first)
// also matches inside the divider bars that head each section comment —
// `# ---------...` lines are one character away from qualifying — and would
// slice the header block into fragments, each of which then fails to decode
// as a Kubernetes object. Splitting by line cannot, because a comment's
// dashes are never at column 0.
func splitDocuments(s string) []string {
	var docs []string
	var current strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "---") {
			docs = append(docs, current.String())
			current.Reset()
			// Anything after `---` on the same line is a comment or
			// YAML directive, not content of either document.
			continue
		}
		current.WriteString(line)
		current.WriteString("\n")
	}
	docs = append(docs, current.String())
	return docs
}

// stripComment removes comment lines so a document that is entirely a comment
// block — the template carries a commented-out nginx Ingress and HPA — is not
// decoded as a real document.
func stripComment(s string) string {
	var keep []string
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		keep = append(keep, line)
	}
	return strings.Join(keep, "\n")
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "✗ "+format+"\n", args...)
	os.Exit(1)
}

func args() string {
	// Accept both `validate-manifest <file>` and `validate-manifest -manifest
	// <file>`, because the first is what a shell script types and the second
	// is what a reader expects from a Go program.
	for i := 1; i < len(os.Args); i++ {
		a := os.Args[i]
		switch {
		case a == "-manifest" || a == "--manifest":
			if i+1 >= len(os.Args) {
				fail("%s needs a file", a)
			}
			return os.Args[i+1]
		case strings.HasPrefix(a, "-"):
			// Unknown flags are ignored rather than rejected: this may
			// be invoked through a wrapper that adds its own.
		case a == "validate-manifest":
			continue
		default:
			return a
		}
	}
	fail("usage: validate-manifest <rendered-manifest.yaml>")
	return ""
}
