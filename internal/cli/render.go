package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// Output decides how a command's result reaches the terminal, so the command
// bodies stay free of print statements.
//
// The split matters for a secrets CLI in one specific way: `keyring get`
// writes the secret to stdout, and nothing else may ever be written there. If
// a command mixed its table and its secret onto the same stream, then
// `keyring get path > file` would capture decoration alongside the value and
// the file would be wrong in a way nobody notices until it is used. Keeping
// all human-facing output behind Emit — and routing it to stderr where it is
// diagnostic — is what makes redirection safe.
type Output struct {
	JSON bool
	// Quiet suppresses the confirmation line a mutating command would
	// otherwise print, for callers that only care about the exit code.
	Quiet bool
}

var out = Emit()

// Emit is the zero Output, used as the package default.
func Emit() Output { return Output{} }

// Raw prints a value to stdout with no decoration and no trailing content
// beyond a single newline.
//
// This is the path `keyring get` uses for the secret itself. It does not go
// through Emit: JSON mode would wrap the value in an object, which is right
// for a table of metadata and wrong for a value that is about to be piped
// into another program. `--json` on `get` opts in explicitly, so a script
// that forgets it still gets the bare value rather than an object it did not
// ask for.
func (o Output) Raw(s string) {
	fmt.Println(s)
}

// Emit renders a raw JSON document or a table, per the current mode.
func (o Output) Emit(raw json.RawMessage, table *Table) {
	if o.JSON {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, raw, "", "  "); err == nil {
			fmt.Println(pretty.String())
		} else {
			fmt.Println(string(raw))
		}
		return
	}
	if table == nil {
		return
	}
	table.Print()
}

// Say prints a human-facing line to STDERR when not in JSON mode.
//
// To stderr rather than stdout because it is commentary, not data: a shell
// that captured it would corrupt whatever the command's real output was
// feeding. In JSON mode it is suppressed outright, since a JSON consumer has
// nowhere to put a prose sentence.
func (o Output) Say(format string, args ...any) {
	if o.JSON || o.Quiet {
		return
	}
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

// Table is a fixed-width renderer that sizes columns to their content, so one
// long path does not push every other column off the screen.
type Table struct {
	Headers []string
	Rows    [][]string
	// Right holds the indices of columns to right-align — numbers and
	// versions, which otherwise ragged-left look miscounted.
	Right []int
	// Noun is what the footer counts ("3 secrets"). Falls back to the first
	// header, which reads badly when that header is "PATH".
	Noun string
	// Empty is printed when there are no rows. Every caller supplies one,
	// because "(nothing to show)" is ambiguous between "you have no
	// access" and "there is nothing here", and those two mean very
	// different things in a permissions system.
	Empty string
}

// NewTable creates a table with the given column headers.
func NewTable(headers ...string) *Table {
	return &Table{Headers: headers}
}

// Add appends a row. Short rows are padded, long rows are truncated to the
// header count so a caller bug cannot widen the table.
func (t *Table) Add(cells ...string) {
	row := make([]string, len(t.Headers))
	for i := range row {
		if i < len(cells) {
			row[i] = cells[i]
		}
	}
	t.Rows = append(t.Rows, row)
}

// AddRight marks the given column indices as right-aligned.
func (t *Table) AddRight(indices ...int) {
	t.Right = indices
}

// Print renders the table to stdout.
func (t *Table) Print() {
	if len(t.Rows) == 0 {
		if t.Empty != "" {
			fmt.Println(t.Empty)
		} else {
			fmt.Println("(nothing to show)")
		}
		return
	}

	right := map[int]bool{}
	for _, i := range t.Right {
		right[i] = true
	}

	widths := make([]int, len(t.Headers))
	for i, h := range t.Headers {
		widths[i] = width(h)
	}
	for _, row := range t.Rows {
		for i, cell := range row {
			if w := width(cell); w > widths[i] {
				widths[i] = w
			}
		}
	}

	line := func(cells []string) {
		var b strings.Builder
		for i, cell := range cells {
			pad := widths[i] - width(cell)
			if right[i] {
				b.WriteString(strings.Repeat(" ", pad))
				b.WriteString(cell)
			} else {
				b.WriteString(cell)
				if i < len(cells)-1 {
					b.WriteString(strings.Repeat(" ", pad))
				}
			}
			if i < len(cells)-1 {
				b.WriteString("  ")
			}
		}
		fmt.Println(strings.TrimRight(b.String(), " "))
	}

	line(t.Headers)
	// A separator under the header so a wide table, or one wrapped by a
	// narrow terminal, keeps its columns apart. It is a rule of dashes the
	// width of the first column only: a full-width rule would be mistaken
	// for a table border, and one column's worth is enough to anchor the
	// eye back to the left edge when a row wraps.
	fmt.Println(strings.Repeat("-", widths[0]))
	for _, row := range t.Rows {
		line(row)
	}

	noun := t.footer()
	fmt.Printf("%d %s\n", len(t.Rows), noun)
}

// footer renders the count line: "3 secrets", "1 entry".
//
// Split out from Print because it is the part worth asserting on directly.
// A footer that reads "1 secrets" is a small thing that makes every other
// number on the screen look like it came from the same template bug.
func (t *Table) footer() string {
	noun := t.Noun
	if noun == "" && len(t.Headers) > 0 {
		noun = strings.ToLower(t.Headers[0]) + "s"
	}
	if len(t.Rows) == 1 {
		switch {
		case strings.HasSuffix(noun, "ies"):
			noun = strings.TrimSuffix(noun, "ies") + "y"
		case strings.HasSuffix(noun, "s") && !strings.HasSuffix(noun, "ss"):
			noun = strings.TrimSuffix(noun, "s")
		}
	}
	return noun
}

// width measures a string in terminal columns, ignoring ANSI escapes.
//
// Without the escape-aware measurement, a colored cell is counted as its
// escape sequences plus its text, every column is padded too wide, and the
// table visibly drifts right on the rows that happen to be colored.
func width(s string) int {
	return len([]rune(stripANSI(s)))
}

func stripANSI(s string) string {
	if !strings.Contains(s, "\x1b[") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && s[j] != 'm' {
				j++
			}
			i = j + 1
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Color
// ---------------------------------------------------------------------------

// useColor is off until initColor decides the output is a terminal.
//
// The default being "off" is deliberate. Color is a presentation detail, and
// a CLI whose default is escape codes will eventually be piped into something
// that parses it. Starting from plain text and opting in means the failure
// mode is "no color", never "corrupted output".
var useColor = false

func initColor() {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("COFFER_NO_COLOR") != "" {
		return
	}
	info, err := os.Stdout.Stat()
	if err != nil {
		return
	}
	useColor = info.Mode()&os.ModeCharDevice != 0
}

func color(code, text string) string {
	if !useColor {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func dim(s string) string    { return color("2", s) }
func bold(s string) string   { return color("1", s) }
func red(s string) string    { return color("31", s) }
func green(s string) string  { return color("32", s) }
func yellow(s string) string { return color("33", s) }

// actionColor maps an audit verb to the color it scans for.
//
// Only four groups, and they are chosen so that a column of entries read at
// a glance separates into "something was read", "something changed",
// "something was minted or replaced", and "someone was denied". Denials are
// red because on an incident timeline the failed attempts are the ones being
// counted.
//
// Generation and rotation get their own suffix so that the entries answering
// "when did this credential change" are findable by verb — the answer is in
// the word, not in the path or the timestamp.
func actionColor(action, outcome string) string {
	if outcome == "deny" {
		return red(action)
	}
	switch {
	case strings.HasSuffix(action, ".read"), action == "auth.login", action == "auth.logout":
		return dim(action)
	case strings.HasSuffix(action, ".write"), strings.HasSuffix(action, ".delete"),
		strings.HasSuffix(action, ".generate"), strings.HasSuffix(action, ".rotate"),
		strings.HasPrefix(action, "user."):
		return yellow(action)
	default:
		return action
	}
}

// statusColor colors the outcome column of the audit log.
func statusColor(outcome string) string {
	switch outcome {
	case "allow", "ok":
		return green(outcome)
	case "deny", "error":
		return red(outcome)
	default:
		return outcome
	}
}

// utcStamp renders an instant the way a log is read: second precision, UTC.
//
// Second precision because an audit line that carries microseconds reads as
// noise until something is being correlated, and UTC because the alternative
// — a local zone that silently shifts when the reader's laptop moves — is
// exactly the property you cannot have in a timeline.
func utcStamp(instant string) string {
	if instant == "" {
		return dim("—")
	}
	t, err := time.Parse(time.RFC3339, instant)
	if err != nil {
		return instant
	}
	return t.UTC().Format("2006-01-02 15:04:05Z")
}
