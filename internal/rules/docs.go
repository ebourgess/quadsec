package rules

import (
	"embed"
	"fmt"
	"strings"
)

//go:generate go run ../tools/gendocs -root ../..

// Snippets for the rule pages live in docs/QSxxx.txt: a bad example, a line
// with only "---", then a good example.
//
//go:embed docs/*.txt
var snippets embed.FS

// Snippets returns the bad and good example for a rule, if it has any.
func Snippets(id string) (bad, good string) {
	data, err := snippets.ReadFile("docs/" + id + ".txt")
	if err != nil {
		return "", ""
	}
	bad, good, _ = strings.Cut(string(data), "\n---\n")
	return strings.TrimSpace(bad), strings.TrimSpace(good)
}

func kindList(r Rule) string {
	names := make([]string, len(r.Kinds))
	for i, k := range r.Kinds {
		names[i] = "." + string(k)
	}
	return strings.Join(names, ", ")
}

// HelpMarkdown is the short help shown by code-scanning tools.
func HelpMarkdown(r Rule) string {
	return fmt.Sprintf("**Why it matters:** %s\n\n**How to fix:** %s", r.Rationale, r.Remediation)
}

// DocPage renders the documentation page of a rule as Markdown.
func DocPage(r Rule) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s: %s\n\n%s\n\n", r.ID, r.Name, r.Summary)
	if r.Deprecated {
		b.WriteString("> This rule is deprecated and no longer reported.\n\n")
	}
	fmt.Fprintf(&b, "- **Default severity:** %s\n- **Applies to:** %s\n\n", r.Severity, kindList(r))
	fmt.Fprintf(&b, "## Why it matters\n\n%s\n\n", r.Rationale)
	bad, good := Snippets(r.ID)
	if bad != "" {
		fmt.Fprintf(&b, "## Bad\n\n```ini\n%s\n```\n\n", bad)
	}
	if good != "" {
		fmt.Fprintf(&b, "## Good\n\n```ini\n%s\n```\n\n", good)
	}
	fmt.Fprintf(&b, "## How to fix\n\n%s\n\n", r.Remediation)
	if r.ID != InvalidIgnoreID {
		fmt.Fprintf(&b, "## How to suppress\n\nPut a comment on the line directly above the offending key (or above the section header, for findings about a missing key):\n\n```ini\n# quadsec:ignore %[1]s -- reason\n```\n\nOr suppress it for the whole unit, including drop-ins:\n\n```ini\n# quadsec:ignore-file %[1]s -- reason\n```\n\nTo turn the rule off everywhere, run `quadsec --disable %[1]s`.\n\n", r.ID)
	}
	if len(r.Refs) > 0 {
		b.WriteString("## References\n\n")
		for _, ref := range r.Refs {
			fmt.Fprintf(&b, "- <%s>\n", ref)
		}
	}
	if r.Check != nil {
		b.WriteString("\nWhat this rule is based on, and which parts are quadsec's own judgment, is documented in [SOURCES.md](../SOURCES.md).\n")
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// MarkdownTable renders the rule table used in the README.
func MarkdownTable() string {
	var b strings.Builder
	b.WriteString("| ID | Name | Severity | Applies to | Summary |\n|---|---|---|---|---|\n")
	for _, r := range All() {
		fmt.Fprintf(&b, "| [%s](docs/rules/%s.md) | %s | %s | %s | %s |\n", r.ID, r.ID, r.Name, r.Severity, kindList(r), r.Summary)
	}
	return b.String()
}
