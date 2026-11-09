package rules

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ebourgess/quadsec/internal/quadlet"
	"github.com/ebourgess/quadsec/internal/testutil"
	"github.com/ebourgess/quadsec/internal/unitfile"
)

var wantRe = regexp.MustCompile(`^\s*[#;]\s*want:\s*(QS\d{3})\s*$`)

func fixtures(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("%v", err)
	}
	var out []string
	for _, e := range entries {
		if quadlet.Lintable(e.Name()) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

func load(t *testing.T, path string) *quadlet.Spec {
	t.Helper()
	s, err := quadlet.Load(path, quadlet.Options{Dropins: true})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestFixtures checks every rule against testdata/rules/QSxxx/{bad,good}.
func TestFixtures(t *testing.T) {
	root := filepath.Join(testutil.Root(t), "testdata", "rules")
	for _, r := range All() {
		if r.Check == nil {
			continue
		}
		t.Run(r.ID, func(t *testing.T) {
			bad := fixtures(t, filepath.Join(root, r.ID, "bad"))
			good := fixtures(t, filepath.Join(root, r.ID, "good"))
			if len(bad) < 2 || len(good) < 2 {
				t.Fatalf("need at least 2 bad and 2 good fixtures, have %d and %d", len(bad), len(good))
			}
			for _, path := range bad {
				s := load(t, path)
				if !r.AppliesTo(s.Kind) {
					t.Errorf("%s: rule does not apply to .%s units", path, s.Kind)
				}
				lines := map[int]bool{}
				for _, f := range Run(s) {
					if f.RuleID == r.ID {
						lines[f.Line] = true
						if f.File != path || f.Message == "" {
							t.Errorf("%s: bad finding %+v", path, f)
						}
					}
				}
				if len(lines) == 0 {
					t.Errorf("%s: expected %s, got none", path, r.ID)
				}
				data, _ := os.ReadFile(path)
				for i, line := range strings.Split(string(data), "\n") {
					if m := wantRe.FindStringSubmatch(line); m != nil && m[1] == r.ID && !lines[i+2] {
						t.Errorf("%s: want %s at line %d, got lines %v", path, r.ID, i+2, lines)
					}
				}
			}
			for _, path := range good {
				for _, f := range Run(load(t, path)) {
					if f.RuleID == r.ID {
						t.Errorf("%s: unexpected %s: %s", path, r.ID, f.Message)
					}
				}
			}
		})
	}
}

func spec(t *testing.T, name, src string, mode quadlet.Mode, noSELinux bool) *quadlet.Spec {
	t.Helper()
	u, err := unitfile.Parse(name, strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	return quadlet.NewSpec(u, mode, noSELinux)
}

func find(fs []Finding, id string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.RuleID == id {
			out = append(out, f)
		}
	}
	return out
}

func TestSeverities(t *testing.T) {
	cases := []struct {
		name, src, id string
		mode          quadlet.Mode
		want          []Severity
	}{
		{"a.container", "[Container]\nAddCapability=SYS_ADMIN NET_RAW CHOWN\n", "QS002", 0, []Severity{Error, Warning}},
		{"a.container", "[Container]\nVolume=/etc:/etc\nVolume=/home:/h:ro\n", "QS008", 0, []Severity{Error, Warning}},
		{"a.container", "[Container]\nVolume=/run/podman/podman.sock:/s:ro\n", "QS009", 0, []Severity{Error}},
		{"a.container", "[Container]\nNetwork=host\nPodmanArgs=--pid=host --ipc=host --uts=host --userns=host\n", "QS012", 0, []Severity{Warning, Error, Warning, Note, Warning}},
		{"a.container", "[Container]\nUserNS=host\n", "QS012", quadlet.ModeRootless, nil},
		{"a.container", "[Container]\n", "QS015", quadlet.ModeRootful, []Severity{Warning}},
		{"a.container", "[Container]\n", "QS015", quadlet.ModeRootless, []Severity{Note}},
		{"a.container", "[Container]\nImage=quay.io/a/b\n", "QS017", 0, []Severity{Warning}},
		{"a.container", "[Container]\nImage=quay.io/a/b:latest\nAutoUpdate=registry\n", "QS017", 0, []Severity{Note}},
		{"a.container", "[Container]\nUnmask=ALL\nUnmask=/proc/kcore:/tmp/x\n", "QS020", 0, []Severity{Error, Warning}},
		{"a.container", "[Container]\nAddDevice=/dev/kmem\nAddDevice=/dev/fuse\nAddDevice=/dev/vda1:/dev/x\n", "QS021", 0, []Severity{Error, Warning, Error}},
	}
	for _, c := range cases {
		got := find(Run(spec(t, c.name, c.src, c.mode, false)), c.id)
		if len(got) != len(c.want) {
			t.Errorf("%s %q: got %d findings %+v, want %d", c.id, c.src, len(got), got, len(c.want))
			continue
		}
		for i, f := range got {
			if f.Severity != c.want[i] {
				t.Errorf("%s %q: finding %d is %s, want %s", c.id, c.src, i, f.Severity, c.want[i])
			}
		}
	}
}

func TestNoSELinuxDisablesLabelRules(t *testing.T) {
	src := "[Container]\nVolume=/srv/data:/data\nVolume=%h:/home:Z\n"
	on := Run(spec(t, "a.container", src, 0, false))
	if len(find(on, "QS010")) != 1 || len(find(on, "QS011")) != 1 {
		t.Errorf("expected QS010 and QS011: %+v", on)
	}
	off := Run(spec(t, "a.container", src, 0, true))
	if len(find(off, "QS010"))+len(find(off, "QS011")) != 0 {
		t.Errorf("--no-selinux should disable QS010 and QS011: %+v", off)
	}
}

func TestSecretNeverEchoed(t *testing.T) {
	src := "[Container]\nEnvironment=DB_PASSWORD=hunter2 \"API_KEY=two words\"\nPodmanArgs=-e TOKEN=tok123 --env=MY_SECRET=shh\n"
	fs := Run(spec(t, "a.container", src, 0, false))
	if n := len(find(fs, "QS014")); n != 4 {
		t.Errorf("want 4 QS014 findings, got %d", n)
	}
	for _, f := range fs {
		for _, secret := range []string{"hunter2", "two words", "tok123", "shh"} {
			if strings.Contains(f.Message, secret) {
				t.Errorf("message leaks %q: %s", secret, f.Message)
			}
		}
	}
}

func TestSpecifierExpansionByMode(t *testing.T) {
	// %E is /etc for system units and ~/.config for user units.
	src := "[Container]\nVolume=%E:/cfg\n"
	if len(find(Run(spec(t, "a.container", src, quadlet.ModeRootful, false)), "QS008")) != 1 {
		t.Error("rootful specifier E should be the sensitive /etc")
	}
	if len(find(Run(spec(t, "a.container", src, quadlet.ModeRootless, false)), "QS008")) != 0 {
		t.Error("rootless specifier E is ~/.config, not sensitive")
	}
}

func TestParseImage(t *testing.T) {
	cases := []struct {
		in        string
		ok        bool
		name, tag string
		digest    bool
		qualified bool
	}{
		{"nginx", true, "nginx", "", false, false},
		{"nginx:1.27", true, "nginx", "1.27", false, false},
		{"library/nginx:1.27", true, "library/nginx", "1.27", false, false},
		{"docker.io/library/nginx:1.27", true, "docker.io/library/nginx", "1.27", false, true},
		{"localhost/app", true, "localhost/app", "", false, true},
		{"localhost:5000/app", true, "localhost:5000/app", "", false, true},
		{"docker://quay.io/a/b:v1", true, "quay.io/a/b", "v1", false, true},
		{"quay.io/a/b:v1@sha256:abc", true, "quay.io/a/b", "v1", true, true},
		{"app.image", false, "", "", false, false},
		{"app.build", false, "", "", false, false},
		{"oci-archive:/x.tar", false, "", "", false, false},
		{"quay.io/a/b:%i", false, "", "", false, false},
		{"", false, "", "", false, false},
	}
	for _, c := range cases {
		ref, ok := parseImage(c.in)
		if ok != c.ok || ref.Name != c.name || ref.Tag != c.tag || (ref.Digest != "") != c.digest || ref.Qualified != c.qualified {
			t.Errorf("parseImage(%q) = %+v, %v", c.in, ref, ok)
		}
	}
}

func TestPublishesAll(t *testing.T) {
	cases := map[string]bool{
		"80": true, "8080:80": true, "8080:80/udp": true, "0.0.0.0:8080:80": true, ":8080:80": true, "[::]:8080:80": true, "[]:8080:80": true,
		"127.0.0.1:8080:80": false, "127.0.0.1::80": false, "[::1]:8080:80/tcp": false, "[::1": false, "fe80::1:8080:80": false,
	}
	for in, want := range cases {
		if got := publishesAll(in); got != want {
			t.Errorf("publishesAll(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestRegistry(t *testing.T) {
	all := All()
	if len(all) != 22 {
		t.Fatalf("want QS000 plus 21 rules, have %d", len(all))
	}
	for i, r := range all {
		if want := "QS0" + string(rune('0'+i/10)) + string(rune('0'+i%10)); r.ID != want {
			t.Errorf("rule %d has ID %s, want %s", i, r.ID, want)
		}
		if r.Name == "" || r.Summary == "" || r.Rationale == "" || r.Remediation == "" || len(r.Kinds) == 0 {
			t.Errorf("%s: incomplete metadata", r.ID)
		}
		if bad, good := Snippets(r.ID); bad == "" || good == "" {
			t.Errorf("%s: missing docs snippet in internal/rules/docs", r.ID)
		}
		page := DocPage(r)
		for _, want := range []string{"# " + r.ID, "## Why it matters", "## Bad", "## Good", "## How to fix"} {
			if !strings.Contains(page, want) {
				t.Errorf("%s: doc page lacks %q", r.ID, want)
			}
		}
		if !strings.Contains(MarkdownTable(), "["+r.ID+"]") || HelpMarkdown(r) == "" {
			t.Errorf("%s: missing from table or help", r.ID)
		}
	}
	if _, ok := Get("qs008"); !ok {
		t.Error("Get should be case-insensitive")
	}
	if _, ok := Get("QS999"); ok {
		t.Error("QS999 should not exist")
	}
	if bad, good := Snippets("QS999"); bad != "" || good != "" {
		t.Error("unknown rule should have no snippets")
	}
}

func TestSeverityParsing(t *testing.T) {
	for _, s := range []Severity{Note, Warning, Error} {
		if got, ok := ParseSeverity(strings.ToUpper(s.String())); !ok || got != s {
			t.Errorf("round trip of %s failed", s)
		}
	}
	if _, ok := ParseSeverity("fatal"); ok {
		t.Error("fatal is not a severity")
	}
}

func TestSort(t *testing.T) {
	fs := []Finding{{RuleID: "QS002", File: "b", Line: 1}, {RuleID: "QS002", File: "a", Line: 9}, {RuleID: "QS001", File: "a", Line: 9}, {RuleID: "QS009", File: "a", Line: 2}}
	Sort(fs)
	got := ""
	for _, f := range fs {
		got += f.File + f.RuleID + " "
	}
	if got != "aQS009 aQS001 aQS002 bQS002 " {
		t.Errorf("order = %s", got)
	}
}

func TestDeprecatedAndDuplicate(t *testing.T) {
	register(Rule{ID: "QS998", Kinds: []Kind{container}, Deprecated: true, Check: func(*quadlet.Spec) []Finding {
		return []Finding{{RuleID: "QS998"}}
	}})
	defer delete(registry, "QS998")
	if len(find(Run(spec(t, "a.container", "[Container]\n", 0, false)), "QS998")) != 0 {
		t.Error("deprecated rule should not run")
	}
	if !strings.Contains(DocPage(registry["QS998"]), "deprecated") {
		t.Error("doc page should mark deprecated rules")
	}
	defer func() {
		if recover() == nil {
			t.Error("duplicate registration should panic")
		}
	}()
	register(Rule{ID: "QS998"})
}

// TestDocSnippets keeps the examples on the rule pages honest: the bad
// snippet must trigger its rule and the good one must not.
func TestDocSnippets(t *testing.T) {
	for _, r := range All() {
		if r.Check == nil {
			continue
		}
		bad, good := Snippets(r.ID)
		if len(find(Run(spec(t, "doc.container", bad+"\n", 0, false)), r.ID)) == 0 {
			t.Errorf("%s: bad snippet does not trigger the rule", r.ID)
		}
		if fs := find(Run(spec(t, "doc.container", good+"\n", 0, false)), r.ID); len(fs) != 0 {
			t.Errorf("%s: good snippet triggers the rule: %+v", r.ID, fs)
		}
	}
}
