// Package report formats findings as text, JSON, SARIF and GitHub annotations.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/ebourgess/quadsec/internal/rules"
)

// Result is what a lint run produced.
type Result struct {
	Version     string
	Mode        string // "rootful", "rootless" or "mixed"
	ModeAssumed bool   // no unit path revealed its mode, so rootful was assumed
	Files       int
	Findings    []rules.Finding // sorted by file, line and rule
}

// Formats lists the supported --format values.
var Formats = []string{"text", "json", "sarif", "github"}

// Write renders res in the given format.
func Write(w io.Writer, format string, res Result, color bool) error {
	switch format {
	case "text":
		return Text(w, res, color)
	case "json":
		return JSON(w, res)
	case "sarif":
		return SARIF(w, res)
	case "github":
		return GitHub(w, res)
	}
	return fmt.Errorf("unknown format %q", format)
}

func count(fs []rules.Finding) (errors, warnings, notes int) {
	for _, f := range fs {
		switch f.Severity {
		case rules.Error:
			errors++
		case rules.Warning:
			warnings++
		default:
			notes++
		}
	}
	return
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

var colors = map[rules.Severity]string{rules.Error: "\x1b[31m", rules.Warning: "\x1b[33m", rules.Note: "\x1b[36m"}

// Text writes "path:line: severity[QSxxx] message" lines and a summary.
func Text(w io.Writer, res Result, color bool) error {
	var b strings.Builder
	for _, f := range res.Findings {
		tag := fmt.Sprintf("%s[%s]", f.Severity, f.RuleID)
		if color {
			tag = colors[f.Severity] + tag + "\x1b[0m"
		}
		fmt.Fprintf(&b, "%s:%d: %s %s\n", f.File, f.Line, tag, f.Message)
	}
	e, wn, n := count(res.Findings)
	mode := res.Mode
	if res.ModeAssumed {
		mode += ", assumed"
	}
	fmt.Fprintf(&b, "%s, %s, %s, %s (mode: %s)\n", plural(res.Files, "file"), plural(e, "error"), plural(wn, "warning"), plural(n, "note"), mode)
	_, err := io.WriteString(w, b.String())
	return err
}

type jsonFinding struct {
	Rule     string `json:"rule"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	File     string `json:"file"`
	Line     int    `json:"line"`
}

type jsonSummary struct {
	Files    int `json:"files"`
	Errors   int `json:"errors"`
	Warnings int `json:"warnings"`
	Notes    int `json:"notes"`
}

type jsonReport struct {
	Version     string        `json:"version"`
	Mode        string        `json:"mode"`
	ModeAssumed bool          `json:"modeAssumed"`
	Findings    []jsonFinding `json:"findings"`
	Summary     jsonSummary   `json:"summary"`
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// JSON writes the machine-readable report documented in the README.
func JSON(w io.Writer, res Result) error {
	out := jsonReport{Version: res.Version, Mode: res.Mode, ModeAssumed: res.ModeAssumed, Findings: []jsonFinding{}}
	for _, f := range res.Findings {
		r, _ := rules.Get(f.RuleID)
		out.Findings = append(out.Findings, jsonFinding{f.RuleID, r.Name, f.Severity.String(), f.Message, f.File, f.Line})
	}
	e, wn, n := count(res.Findings)
	out.Summary = jsonSummary{res.Files, e, wn, n}
	return writeJSON(w, out)
}

var githubCommands = map[rules.Severity]string{rules.Error: "error", rules.Warning: "warning", rules.Note: "notice"}

var (
	githubData     = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	githubProperty = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
)

// GitHub writes workflow commands that become annotations on a pull request.
func GitHub(w io.Writer, res Result) error {
	var b strings.Builder
	for _, f := range res.Findings {
		r, _ := rules.Get(f.RuleID)
		fmt.Fprintf(&b, "::%s file=%s,line=%d,title=%s::%s\n", githubCommands[f.Severity],
			githubProperty.Replace(f.File), f.Line, githubProperty.Replace(f.RuleID+" "+r.Name), githubData.Replace(f.Message))
	}
	_, err := io.WriteString(w, b.String())
	return err
}
