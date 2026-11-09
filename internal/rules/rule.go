// Package rules holds the rule registry and one file per rule.
package rules

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ebourgess/quadsec/internal/quadlet"
	"github.com/ebourgess/quadsec/internal/unitfile"
)

// Severity of a finding. The names match SARIF levels.
type Severity int

const (
	Note Severity = iota
	Warning
	Error
)

func (s Severity) String() string {
	switch s {
	case Error:
		return "error"
	case Warning:
		return "warning"
	}
	return "note"
}

// ParseSeverity parses "note", "warning" or "error".
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(s) {
	case "note":
		return Note, true
	case "warning":
		return Warning, true
	case "error":
		return Error, true
	}
	return Note, false
}

// Kind is a Quadlet unit kind.
type Kind = unitfile.Kind

// Rule describes one check.
type Rule struct {
	ID, Name, Summary, Rationale, Remediation string
	Severity                                  Severity // default; a check may raise or lower it per finding
	Kinds                                     []Kind   // unit kinds the rule applies to
	Refs                                      []string // man pages and hardening guides
	Deprecated                                bool     // retired rules keep their ID forever
	Check                                     func(*quadlet.Spec) []Finding
}

// Finding is one problem at a file and line.
type Finding struct {
	RuleID   string
	Severity Severity
	Message  string
	File     string
	Line     int
}

// AppliesTo reports whether the rule checks units of kind k.
func (r Rule) AppliesTo(k Kind) bool {
	for _, rk := range r.Kinds {
		if rk == k {
			return true
		}
	}
	return false
}

var registry = map[string]Rule{}

func register(r Rule) {
	if _, dup := registry[r.ID]; dup {
		panic("duplicate rule " + r.ID)
	}
	registry[r.ID] = r
}

// All returns every rule, sorted by ID.
func All() []Rule {
	out := make([]Rule, 0, len(registry))
	for _, r := range registry {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get looks a rule up by ID (case-insensitive).
func Get(id string) (Rule, bool) {
	r, ok := registry[strings.ToUpper(id)]
	return r, ok
}

// Run applies every rule that covers the unit's kind.
func Run(s *quadlet.Spec) []Finding {
	var out []Finding
	for _, r := range All() {
		if r.Check == nil || r.Deprecated || !r.AppliesTo(s.Kind) {
			continue
		}
		out = append(out, r.Check(s)...)
	}
	return out
}

// Sort orders findings by file, line and rule ID.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
}

// at reports a finding at the entry that set v.
func at(id string, sev Severity, v quadlet.Val, format string, a ...any) Finding {
	return Finding{RuleID: id, Severity: sev, Message: fmt.Sprintf(format, a...), File: v.File, Line: v.Line}
}

// atEntry reports a finding at a unit-file entry.
func atEntry(id string, sev Severity, e unitfile.Entry, format string, a ...any) Finding {
	return Finding{RuleID: id, Severity: sev, Message: fmt.Sprintf(format, a...), File: e.File, Line: e.Line}
}

// missing reports a finding about an absent setting, at the main section header.
func missing(id string, sev Severity, s *quadlet.Spec, format string, a ...any) Finding {
	file, line := s.Missing()
	return Finding{RuleID: id, Severity: sev, Message: fmt.Sprintf(format, a...), File: file, Line: line}
}

// base returns the part of a value before its first colon ("auto:size=1" -> "auto").
func base(v string) string {
	b, _, _ := strings.Cut(v, ":")
	return b
}

const (
	refCaps  = "https://man7.org/linux/man-pages/man7/capabilities.7.html"
	refOWASP = "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html"
)

// quadletRef links a key in podman-systemd.unit(5).
func quadletRef(anchor string) string {
	return "https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html#" + anchor
}

// runRef links an option in podman-run(1).
func runRef(anchor string) string {
	return "https://docs.podman.io/en/latest/markdown/podman-run.1.html#" + anchor
}

var (
	container = unitfile.KindContainer
	pod       = unitfile.KindPod
	build     = unitfile.KindBuild
	volume    = unitfile.KindVolume
	kube      = unitfile.KindKube
	image     = unitfile.KindImage
)
