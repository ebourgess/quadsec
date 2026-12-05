// Package cli implements the quadsec command line: flag parsing,
// subcommands and exit codes.
package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ebourgess/quadsec/internal/ignore"
	"github.com/ebourgess/quadsec/internal/quadlet"
	"github.com/ebourgess/quadsec/internal/report"
	"github.com/ebourgess/quadsec/internal/rules"
	"github.com/ebourgess/quadsec/internal/unitfile"
)

// Set with -ldflags "-X ..." by goreleaser.
var (
	version = "1.0.0"
	commit  = "none"
	date    = "unknown"
)

// Exit codes.
const (
	ExitOK       = 0 // no findings at or above --fail-on
	ExitFindings = 1 // findings at or above --fail-on
	ExitError    = 2 // usage error, I/O error, or no lintable files
)

// Stdin is read when a path argument is "-".
var Stdin io.Reader = os.Stdin

const usage = `quadsec - security and hardening linter for Podman Quadlet unit files

Usage:
  quadsec [check] [flags] PATH...   lint unit files or directories ("-" reads stdin)
  quadsec rules [--format text|json|markdown]
  quadsec explain QSxxx
  quadsec version

Flags for check:
      --format FORMAT          text, json, sarif or github (default text)
  -o, --output FILE            write the report to FILE instead of stdout
      --fail-on SEVERITY       error, warning, note or none (default warning)
      --min-severity SEVERITY  hide findings below error, warning or note (default note)
      --mode MODE              auto, rootful or rootless (default auto)
      --disable IDS            comma-separated rule IDs to turn off
      --enable-only IDS        comma-separated rule IDs to run exclusively
      --no-dropins             do not merge drop-in files
      --no-selinux             the hosts do not use SELinux: turn off QS010 and QS011
      --require-ignore-reason  report ignore comments that lack a "-- reason"
      --stdin-filename NAME    file name to assume for stdin, e.g. web.container
      --no-color               never colour the output (NO_COLOR is honoured too)
      --debug                  print skipped (malformed) lines to stderr

Exit codes: 0 no findings at or above --fail-on, 1 findings, 2 usage or I/O error.
`

// Run executes quadsec with os.Args-style arguments and returns the exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	args = args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "check":
			return check(args[1:], stdout, stderr)
		case "rules":
			return listRules(args[1:], stdout, stderr)
		case "explain":
			return explain(args[1:], stdout, stderr)
		case "version", "--version":
			fmt.Fprintf(stdout, "quadsec %s (commit %s, built %s)\n", version, commit, date)
			return ExitOK
		case "help", "-h", "--help":
			fmt.Fprint(stdout, usage)
			return ExitOK
		}
	}
	return check(args, stdout, stderr)
}

type config struct {
	format, output, failOn, minSeverity, mode string
	disable, enableOnly, stdinFilename        string
	noDropins, noSELinux, requireReason       bool
	noColor, debug                            bool
}

func fail(stderr io.Writer, format string, a ...any) int {
	fmt.Fprintf(stderr, "quadsec: "+format+"\n", a...)
	return ExitError
}

// parseInterspersed parses flags that may appear before, between or after
// positional arguments. Everything after "--" is positional.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for i, a := range args {
		if a == "--" {
			args, rest = args[:i], args[i+1:]
			break
		}
	}
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return append(positional, rest...), nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

func parseIDs(list string) (map[string]bool, error) {
	ids := map[string]bool{}
	for _, id := range strings.Split(list, ",") {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id == "" {
			continue
		}
		if _, ok := rules.Get(id); !ok {
			return nil, fmt.Errorf("unknown rule %s", id)
		}
		ids[id] = true
	}
	return ids, nil
}

func check(args []string, stdout, stderr io.Writer) int {
	var c config
	fs := flag.NewFlagSet("quadsec", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.format, "format", "text", "")
	fs.StringVar(&c.output, "output", "", "")
	fs.StringVar(&c.output, "o", "", "")
	fs.StringVar(&c.failOn, "fail-on", "warning", "")
	fs.StringVar(&c.minSeverity, "min-severity", "note", "")
	fs.StringVar(&c.mode, "mode", "auto", "")
	fs.StringVar(&c.disable, "disable", "", "")
	fs.StringVar(&c.enableOnly, "enable-only", "", "")
	fs.StringVar(&c.stdinFilename, "stdin-filename", "", "")
	fs.BoolVar(&c.noDropins, "no-dropins", false, "")
	fs.BoolVar(&c.noSELinux, "no-selinux", false, "")
	fs.BoolVar(&c.requireReason, "require-ignore-reason", false, "")
	fs.BoolVar(&c.noColor, "no-color", false, "")
	fs.BoolVar(&c.debug, "debug", false, "")
	paths, err := parseInterspersed(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return ExitOK
	}
	if err != nil {
		return fail(stderr, "%v (see quadsec --help)", err)
	}

	validFormat := false
	for _, f := range report.Formats {
		validFormat = validFormat || f == c.format
	}
	if !validFormat {
		return fail(stderr, "invalid --format %q: want %s", c.format, strings.Join(report.Formats, ", "))
	}
	failOn, ok := rules.ParseSeverity(c.failOn)
	if !ok && c.failOn != "none" {
		return fail(stderr, "invalid --fail-on %q: want error, warning, note or none", c.failOn)
	}
	minSeverity, ok := rules.ParseSeverity(c.minSeverity)
	if !ok {
		return fail(stderr, "invalid --min-severity %q: want error, warning or note", c.minSeverity)
	}
	mode, _, ok := quadlet.ParseMode(c.mode)
	if !ok {
		return fail(stderr, "invalid --mode %q: want auto, rootful or rootless", c.mode)
	}
	disabled, err := parseIDs(c.disable)
	if err != nil {
		return fail(stderr, "--disable: %v", err)
	}
	enabledOnly, err := parseIDs(c.enableOnly)
	if err != nil {
		return fail(stderr, "--enable-only: %v", err)
	}
	if len(paths) == 0 {
		fmt.Fprint(stderr, usage)
		return fail(stderr, "no paths given")
	}

	// Load every unit.
	var specs []*quadlet.Spec
	var filePaths []string
	for _, p := range paths {
		if p != "-" {
			filePaths = append(filePaths, p)
			continue
		}
		if !quadlet.Lintable(c.stdinFilename) {
			return fail(stderr, "reading stdin needs --stdin-filename with a Quadlet extension (e.g. web.container)")
		}
		u, err := unitfile.Parse(c.stdinFilename, Stdin)
		if err != nil {
			return fail(stderr, "stdin: %v", err)
		}
		m := mode
		if m == quadlet.ModeUnknown {
			m = quadlet.DetectMode(c.stdinFilename)
		}
		specs = append(specs, quadlet.NewSpec(u, m, c.noSELinux))
	}
	units, skipped, err := quadlet.Discover(filePaths)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	// A .conf file that is not a drop-in of a unit (say nginx.conf handed over
	// by pre-commit) is not an error.
	strayConf := 0
	for _, s := range skipped {
		if filepath.Ext(s) == ".conf" {
			strayConf++
			if !c.debug {
				continue
			}
		}
		fmt.Fprintf(stderr, "quadsec: skipping %s: not a Quadlet unit file\n", s)
	}
	for _, p := range units {
		spec, err := quadlet.Load(p, quadlet.Options{Dropins: !c.noDropins, Mode: mode, NoSELinux: c.noSELinux})
		if err != nil {
			return fail(stderr, "%v", err)
		}
		specs = append(specs, spec)
	}
	if len(specs) == 0 && (strayConf == 0 || strayConf != len(paths)) {
		return fail(stderr, "no lintable files found")
	}

	// Lint.
	res := report.Result{Version: version, Files: len(specs)}
	modes := map[string]bool{}
	seen := map[rules.Finding]bool{}
	exit := ExitOK
	for _, spec := range specs {
		modes[spec.Mode.String()] = true
		res.ModeAssumed = res.ModeAssumed || spec.Mode == quadlet.ModeUnknown
		if c.debug {
			for _, sk := range spec.Unit.Skipped {
				fmt.Fprintf(stderr, "quadsec: %s:%d: skipped line: %s\n", sk.File, sk.Line, sk.Reason)
			}
		}
		for _, f := range lint(spec, c.requireReason) {
			if disabled[f.RuleID] || (len(enabledOnly) > 0 && !enabledOnly[f.RuleID]) || seen[f] {
				continue
			}
			// A drop-in shared by several units is reported once.
			seen[f] = true
			if c.failOn != "none" && f.Severity >= failOn {
				exit = ExitFindings
			}
			if f.Severity >= minSeverity {
				res.Findings = append(res.Findings, f)
			}
		}
	}
	rules.Sort(res.Findings)
	switch len(modes) {
	case 0:
		res.Mode = mode.String()
	case 1:
		for m := range modes {
			res.Mode = m
		}
	default:
		res.Mode = "mixed"
	}

	// Report.
	if c.output == "" {
		if err := report.Write(stdout, c.format, res, useColor(c, stdout)); err != nil {
			return fail(stderr, "%v", err)
		}
		return exit
	}
	var buf bytes.Buffer
	if err := report.Write(&buf, c.format, res, false); err != nil {
		return fail(stderr, "%v", err)
	}
	if err := os.WriteFile(c.output, buf.Bytes(), 0o644); err != nil {
		return fail(stderr, "%v", err)
	}
	return exit
}

// lint runs the rules on one unit and applies its ignore comments.
func lint(spec *quadlet.Spec, requireReason bool) []rules.Finding {
	known := func(id string) bool { _, ok := rules.Get(id); return ok }
	ig := ignore.Build(spec.Unit, known, requireReason)
	var out []rules.Finding
	for _, f := range rules.Run(spec) {
		if !ig.Suppressed(f.RuleID, f.File, f.Line) {
			out = append(out, f)
		}
	}
	for _, p := range ig.Problems {
		out = append(out, rules.Finding{RuleID: rules.InvalidIgnoreID, Severity: rules.Warning, Message: p.Message, File: p.File, Line: p.Line})
	}
	return out
}

func useColor(c config, stdout io.Writer) bool {
	if c.noColor || c.format != "text" || os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := stdout.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func listRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("quadsec rules", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	format := fs.String("format", "text", "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return fail(stderr, "usage: quadsec rules [--format text|json|markdown]")
	}
	switch *format {
	case "text":
		for _, r := range rules.All() {
			fmt.Fprintf(stdout, "%s  %-7s  %-33s %s\n", r.ID, r.Severity, r.Name, r.Summary)
		}
	case "markdown":
		fmt.Fprint(stdout, rules.MarkdownTable())
	case "json":
		type jsonRule struct {
			ID          string   `json:"id"`
			Name        string   `json:"name"`
			Severity    string   `json:"severity"`
			Kinds       []string `json:"kinds"`
			Summary     string   `json:"summary"`
			Rationale   string   `json:"rationale"`
			Remediation string   `json:"remediation"`
			References  []string `json:"references"`
			Deprecated  bool     `json:"deprecated"`
			URL         string   `json:"url"`
		}
		out := []jsonRule{}
		for _, r := range rules.All() {
			kinds := make([]string, len(r.Kinds))
			for i, k := range r.Kinds {
				kinds[i] = string(k)
			}
			refs := append([]string{}, r.Refs...)
			out = append(out, jsonRule{r.ID, r.Name, r.Severity.String(), kinds, r.Summary, r.Rationale, r.Remediation, refs, r.Deprecated, report.RuleURL(r.ID)})
		}
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return fail(stderr, "%v", err)
		}
	default:
		return fail(stderr, "invalid --format %q: want text, json or markdown", *format)
	}
	return ExitOK
}

func explain(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		return fail(stderr, "usage: quadsec explain QSxxx")
	}
	r, ok := rules.Get(args[0])
	if !ok {
		return fail(stderr, "unknown rule %s (see quadsec rules)", args[0])
	}
	fmt.Fprint(stdout, rules.DocPage(r))
	return ExitOK
}
