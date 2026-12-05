package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/ebourgess/quadsec/internal/testutil"
)

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "quadsec-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binary = filepath.Join(dir, "quadsec")
	build := exec.Command("go", "build", "-o", binary, "github.com/ebourgess/quadsec/cmd/quadsec")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "go build: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// run executes the binary from the repository root.
func run(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(binary, args...)
	cmd.Dir = testutil.Root(t)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = append(os.Environ(), "NO_COLOR=1")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

var ruleRe = regexp.MustCompile(`\[(QS\d{3})\]`)

func ruleIDs(out string) []string {
	var ids []string
	for _, m := range ruleRe.FindAllStringSubmatch(out, -1) {
		ids = append(ids, m[1])
	}
	sort.Strings(ids)
	return ids
}

func TestExamples(t *testing.T) {
	out, _, code := run(t, "", "examples/bad.container")
	if code != 1 {
		t.Errorf("bad.container: exit %d, want 1", code)
	}
	// Section 8 of the spec: exactly these, and no QS010.
	want := "QS002 QS002 QS003 QS004 QS005 QS006 QS008 QS009 QS011 QS012 QS013 QS014 QS015 QS016 QS017 QS018 QS019"
	if got := strings.Join(ruleIDs(out), " "); got != want {
		t.Errorf("bad.container rules:\n got %s\nwant %s", got, want)
	}
	if !strings.Contains(out, "examples/bad.container:7: error[QS009] Podman socket bind-mounted (/run/podman/podman.sock)") {
		t.Errorf("unexpected QS009 line:\n%s", out)
	}
	if !strings.HasSuffix(out, "1 file, 6 errors, 6 warnings, 5 notes (mode: rootful, assumed)\n") {
		t.Errorf("unexpected summary:\n%s", out)
	}

	out, _, code = run(t, "", "check", "examples/good.container")
	if code != 0 || out != "1 file, 0 errors, 0 warnings, 0 notes (mode: rootful, assumed)\n" {
		t.Errorf("good.container: exit %d, output %q", code, out)
	}
}

func TestNoSecretInAnyFormat(t *testing.T) {
	for _, format := range []string{"text", "json", "sarif", "github"} {
		out, stderr, _ := run(t, "", "--format", format, "examples/bad.container")
		if strings.Contains(out+stderr, "hunter2") {
			t.Errorf("%s output leaks the secret value", format)
		}
		if !strings.Contains(out, "DB_PASSWORD") {
			t.Errorf("%s output should name the variable", format)
		}
	}
}

func TestExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"examples/good.container"}, 0},
		{[]string{"examples/bad.container"}, 1},
		{[]string{"examples/bad.container", "--fail-on", "none"}, 0},
		{[]string{"--fail-on=error", "examples/bad.container"}, 1},
		// Notes only: fails on note, passes on warning.
		{[]string{"--enable-only", "QS003,QS005", "examples/bad.container"}, 0},
		{[]string{"--enable-only", "QS003,QS005", "--fail-on", "note", "examples/bad.container"}, 1},
		// --min-severity hides findings but does not change the exit code.
		{[]string{"--enable-only", "QS003", "--fail-on", "note", "--min-severity", "error", "examples/bad.container"}, 1},
		{[]string{"examples/"}, 1},
		{[]string{}, 2},
		{[]string{"does-not-exist.container"}, 2},
		{[]string{"go.mod"}, 2},
		{[]string{"internal"}, 2},
		{[]string{"--format", "xml", "examples"}, 2},
		{[]string{"--fail-on", "fatal", "examples"}, 2},
		{[]string{"--min-severity", "none", "examples"}, 2},
		{[]string{"--mode", "root", "examples"}, 2},
		{[]string{"--disable", "QS999", "examples"}, 2},
		{[]string{"--enable-only", "nope", "examples"}, 2},
		{[]string{"--no-such-flag", "examples"}, 2},
		{[]string{"-"}, 2},
		{[]string{"-", "--stdin-filename", "x.txt"}, 2},
		{[]string{"-o", "no-such-dir/out.txt", "examples/good.container"}, 2},
		{[]string{"explain"}, 2},
		{[]string{"explain", "QS999"}, 2},
		{[]string{"rules", "--format", "xml"}, 2},
		{[]string{"rules", "extra"}, 2},
		{[]string{"--help"}, 0},
		{[]string{"check", "-h"}, 0},
		{[]string{"help"}, 0},
	}
	for _, c := range cases {
		if _, stderr, code := run(t, "", c.args...); code != c.want {
			t.Errorf("quadsec %v: exit %d, want %d (stderr: %s)", c.args, code, c.want, stderr)
		}
	}
}

func TestDisableAndMinSeverity(t *testing.T) {
	out, _, _ := run(t, "", "--disable", "QS009,qs002", "examples/bad.container")
	if ids := strings.Join(ruleIDs(out), " "); strings.Contains(ids, "QS009") || strings.Contains(ids, "QS002") || !strings.Contains(ids, "QS008") {
		t.Errorf("--disable: %s", ids)
	}
	out, _, _ = run(t, "", "--enable-only", "QS009", "examples/bad.container")
	if ids := strings.Join(ruleIDs(out), " "); ids != "QS009" {
		t.Errorf("--enable-only: %s", ids)
	}
	out, _, _ = run(t, "", "--min-severity", "error", "examples/bad.container")
	if strings.Contains(out, "warning[") || strings.Contains(out, "note[") || !strings.Contains(out, "6 errors, 0 warnings, 0 notes") {
		t.Errorf("--min-severity error:\n%s", out)
	}
}

func TestStdin(t *testing.T) {
	unit := "[Container]\nImage=docker.io/library/nginx:1.27\nPodmanArgs=--privileged\n"
	out, _, code := run(t, unit, "--enable-only", "QS001", "--stdin-filename", "web.container", "-")
	if code != 1 || !strings.HasPrefix(out, "web.container:3: error[QS001]") {
		t.Errorf("stdin: exit %d, output %q", code, out)
	}
	// The assumed file name also drives mode detection.
	out, _, _ = run(t, unit, "--stdin-filename", "/home/me/.config/containers/systemd/web.container", "-")
	if !strings.Contains(out, "(mode: rootless)") {
		t.Errorf("stdin mode: %q", out)
	}
}

func TestOutputFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	out, _, code := run(t, "", "--format", "json", "--output", path, "examples/bad.container")
	if code != 1 || out != "" {
		t.Errorf("exit %d, stdout %q", code, out)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Version  string
		Mode     string
		Findings []struct {
			Rule, Name, Severity, Message, File string
			Line                                int
		}
		Summary struct{ Files, Errors, Warnings, Notes int }
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Mode != "rootful" || len(rep.Findings) != 17 || rep.Summary.Errors != 6 || rep.Summary.Files != 1 || rep.Version == "" {
		t.Errorf("report = %+v", rep)
	}
	if f := rep.Findings[0]; f.Rule == "" || f.Name == "" || f.Severity == "" || f.Message == "" || f.File != "examples/bad.container" || f.Line == 0 {
		t.Errorf("finding = %+v", f)
	}
}

func TestModeFlag(t *testing.T) {
	out, _, _ := run(t, "", "--mode", "rootless", "examples/bad.container")
	if !strings.Contains(out, "note[QS015]") || !strings.Contains(out, "(mode: rootless)") {
		t.Errorf("--mode rootless:\n%s", out)
	}
	out, _, _ = run(t, "", "--mode=rootful", "examples/bad.container")
	if !strings.Contains(out, "warning[QS015]") || !strings.Contains(out, "(mode: rootful)") {
		t.Errorf("--mode rootful:\n%s", out)
	}
}

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIgnoreComments(t *testing.T) {
	dir := t.TempDir()
	unit := write(t, dir, "web.container", `# quadsec:ignore-file QS018 -- one-shot job
# quadsec:ignore QS003, QS004, QS005, QS015, QS019 -- demo
[Container]
Image=docker.io/library/nginx:1.27
# quadsec:ignore QS013 -- public web server
PublishPort=80:80
PublishPort=443:443
# quadsec:ignore QS099 -- typo
# quadsec:ignore QS001
PodmanArgs=--privileged
`)
	out, _, code := run(t, "", unit)
	if got := strings.Join(ruleIDs(out), " "); got != "QS000 QS013" || code != 1 {
		t.Errorf("rules = %s, exit %d\n%s", got, code, out)
	}
	if !strings.Contains(out, "web.container:7: note[QS013]") || !strings.Contains(out, "web.container:8: warning[QS000] ignore comment names unknown rule QS099") {
		t.Errorf("unexpected output:\n%s", out)
	}
	out, _, _ = run(t, "", "--require-ignore-reason", unit)
	if got := strings.Join(ruleIDs(out), " "); got != "QS000 QS000 QS013" || !strings.Contains(out, "web.container:9: warning[QS000] ignore comment has no reason") {
		t.Errorf("--require-ignore-reason: %s\n%s", got, out)
	}
	out, _, code = run(t, "", "--disable", "QS000,QS013", unit)
	if len(ruleIDs(out)) != 0 || code != 0 {
		t.Errorf("--disable QS000: exit %d\n%s", code, out)
	}
}

func TestDropins(t *testing.T) {
	dir := t.TempDir()
	base := "[Container]\nImage=docker.io/library/nginx:1.27\n"
	web := write(t, dir, "web.container", base)
	write(t, dir, "api.container", base)
	shared := write(t, dir, "container.d/10-shared.conf", "[Container]\nAddCapability=SYS_ADMIN\n")
	own := write(t, dir, "web.container.d/20-own.conf", "[Container]\n# quadsec:ignore-file QS018 -- from a drop-in\nPodmanArgs=--privileged\n")

	out, _, _ := run(t, "", "--min-severity", "error", dir)
	// Findings point at the drop-in, and a shared drop-in is reported once.
	if strings.Count(out, shared+":2: error[QS002]") != 1 || !strings.Contains(out, own+":3: error[QS001]") {
		t.Errorf("drop-in findings:\n%s", out)
	}
	if !strings.Contains(out, "2 files, 2 errors") {
		t.Errorf("summary:\n%s", out)
	}
	out, _, _ = run(t, "", web)
	if strings.Contains(out, "QS018") {
		t.Errorf("ignore-file in a drop-in should cover the merged unit:\n%s", out)
	}
	out, _, _ = run(t, "", "--no-dropins", web)
	if strings.Contains(out, "QS001") || strings.Contains(out, "QS002") || !strings.Contains(out, "QS018") {
		t.Errorf("--no-dropins:\n%s", out)
	}
	// A drop-in passed directly (e.g. by pre-commit) lints the unit it belongs to.
	out, stderr, _ := run(t, "", own)
	if !strings.Contains(out, own+":3: error[QS001]") || !strings.Contains(out, "1 file,") {
		t.Errorf("drop-in argument:\n%s%s", out, stderr)
	}
}

func TestNoSELinuxAndDebug(t *testing.T) {
	dir := t.TempDir()
	unit := write(t, dir, "web.container", "[Container]\nVolume=/srv/data:/data\nVolume=%h:/home:Z\nthis line is malformed\n")
	out, stderr, _ := run(t, "", unit)
	if !strings.Contains(out, "QS010") || !strings.Contains(out, "QS011") || stderr != "" {
		t.Errorf("default:\n%s%s", out, stderr)
	}
	out, stderr, _ = run(t, "", "--no-selinux", "--debug", unit)
	if strings.Contains(out, "QS010") || strings.Contains(out, "QS011") {
		t.Errorf("--no-selinux:\n%s", out)
	}
	if !strings.Contains(stderr, "web.container:4: skipped line") {
		t.Errorf("--debug stderr: %q", stderr)
	}
}

func TestMixedModesAndSkippedFiles(t *testing.T) {
	dir := t.TempDir()
	a := write(t, dir, ".config/containers/systemd/a.container", "[Container]\n")
	b := write(t, dir, "b.container", "[Container]\n")
	txt := write(t, dir, "notes.txt", "hello\n")
	out, stderr, _ := run(t, "", a, b, txt)
	if !strings.Contains(out, "2 files") || !strings.Contains(out, "(mode: mixed, assumed)") {
		t.Errorf("mixed modes:\n%s", out)
	}
	if !strings.Contains(stderr, "skipping "+txt) {
		t.Errorf("stderr = %q", stderr)
	}
	// Only stray .conf files (pre-commit passes every *.conf): nothing to do.
	conf := write(t, dir, "nginx/nginx.conf", "worker_processes 1;\n")
	if out, stderr, code := run(t, "", conf); code != 0 || stderr != "" || !strings.HasPrefix(out, "0 files, 0 errors") {
		t.Errorf("stray .conf: exit %d, %q %q", code, out, stderr)
	}
	if _, _, code := run(t, "", conf, txt); code != 2 {
		t.Errorf("stray .conf plus a non-unit file: exit %d, want 2", code)
	}
	// Arguments after "--" are paths even if they look like flags.
	if _, _, code := run(t, "", "--fail-on", "none", "--", b); code != 0 {
		t.Errorf("-- handling: exit %d", code)
	}
}

func TestSubcommands(t *testing.T) {
	out, _, code := run(t, "", "version")
	if code != 0 || !strings.HasPrefix(out, "quadsec 1.0.0 (commit none, built unknown)") {
		t.Errorf("version: %d %q", code, out)
	}
	out, _, code = run(t, "", "rules")
	if code != 0 || strings.Count(out, "\n") != 22 || !strings.Contains(out, "QS008  error    sensitive-host-path-mounted") {
		t.Errorf("rules: %d\n%s", code, out)
	}
	out, _, _ = run(t, "", "rules", "--format", "markdown")
	if !strings.HasPrefix(out, "| ID | Name |") || !strings.Contains(out, "[QS021](docs/rules/QS021.md)") {
		t.Errorf("rules markdown:\n%s", out)
	}
	out, _, _ = run(t, "", "rules", "--format", "json")
	var list []struct{ ID, Name, Severity, URL string }
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list) != 22 || list[1].ID != "QS001" || list[1].Severity != "error" || list[1].URL == "" {
		t.Errorf("rules json: %v %+v", err, list)
	}
	out, _, code = run(t, "", "explain", "qs011")
	if code != 0 || !strings.HasPrefix(out, "# QS011: selinux-relabel-system-path") || !strings.Contains(out, "## How to fix") {
		t.Errorf("explain: %d\n%s", code, out)
	}
}
