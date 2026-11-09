package unitfile

import (
	"errors"
	"strings"
	"testing"

	_ "github.com/ebourgess/quadsec/internal/testutil"
)

func parse(t *testing.T, s string) *Unit {
	t.Helper()
	u, err := Parse("test.container", strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func values(u *Unit, section, key string) []string {
	var out []string
	for _, e := range u.Values(section, key) {
		out = append(out, e.Value)
	}
	return out
}

func eq(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestBasic(t *testing.T) {
	u := parse(t, "[Container]\n  Image = nginx  \nVolume=a:/a\nVolume=b:/b\n")
	if u.Kind != KindContainer {
		t.Errorf("kind = %q", u.Kind)
	}
	e, ok := u.Last("Container", "Image")
	if !ok || e.Value != "nginx" || e.Line != 2 || e.File != "test.container" {
		t.Errorf("Image = %+v, %v", e, ok)
	}
	eq(t, values(u, "Container", "Volume"), []string{"a:/a", "b:/b"})
	if _, ok := u.Last("Container", "Missing"); ok {
		t.Error("Missing should not be set")
	}
	if len(u.Sections) != 1 || u.Sections[0].Line != 1 {
		t.Errorf("sections = %+v", u.Sections)
	}
}

func TestContinuation(t *testing.T) {
	u := parse(t, "[Container]\nExec=a \\\n  b \\\n# comment inside\n; another\n  c\nImage=x\n")
	e, _ := u.Last("Container", "Exec")
	if e.Value != "a    b    c" || e.Line != 2 {
		t.Errorf("Exec = %q at line %d", e.Value, e.Line)
	}
	if e, _ := u.Last("Container", "Image"); e.Line != 7 {
		t.Errorf("Image line = %d", e.Line)
	}
	if len(u.Comments) != 2 || u.Comments[0].Line != 4 || u.Comments[0].Text != "comment inside" {
		t.Errorf("comments = %+v", u.Comments)
	}
}

func TestContinuationAtEOF(t *testing.T) {
	u := parse(t, "[Container]\nExec=a \\")
	if e, _ := u.Last("Container", "Exec"); e.Value != "a" {
		t.Errorf("Exec = %q", e.Value)
	}
}

func TestReset(t *testing.T) {
	u := parse(t, "[Container]\nVolume=a:/a\nVolume=\nVolume=b:/b\nUser=1\nUser=\n")
	eq(t, values(u, "Container", "Volume"), []string{"b:/b"})
	if _, ok := u.Last("Container", "User"); ok {
		t.Error("User should be reset")
	}
}

func TestRepeatedSections(t *testing.T) {
	u := parse(t, "[Container]\nVolume=a:/a\n[Service]\nRestart=always\n[Container]\nVolume=b:/b\n")
	eq(t, values(u, "Container", "Volume"), []string{"a:/a", "b:/b"})
	eq(t, values(u, "Service", "Restart"), []string{"always"})
}

func TestCRLFAndBOM(t *testing.T) {
	u := parse(t, "\xef\xbb\xbf[Container]\r\nImage=nginx\r\nExec=a \\\r\n b\r\n")
	if e, _ := u.Last("Container", "Image"); e.Value != "nginx" {
		t.Errorf("Image = %q", e.Value)
	}
	if e, _ := u.Last("Container", "Exec"); e.Value != "a   b" {
		t.Errorf("Exec = %q", e.Value)
	}
}

func TestComments(t *testing.T) {
	u := parse(t, "# hash\n  ; semi\n[Container]\nImage=nginx # not a comment\nExec=a ; b\n")
	if len(u.Comments) != 2 || u.Comments[1].Text != "semi" || u.Comments[1].Line != 2 {
		t.Errorf("comments = %+v", u.Comments)
	}
	if e, _ := u.Last("Container", "Image"); e.Value != "nginx # not a comment" {
		t.Errorf("Image = %q", e.Value)
	}
	if e, _ := u.Last("Container", "Exec"); e.Value != "a ; b" {
		t.Errorf("Exec = %q", e.Value)
	}
}

func TestMalformedSkipped(t *testing.T) {
	u := parse(t, "Orphan=1\n[Container]\ngarbage\n=novalue\nImage=x\n")
	if len(u.Skipped) != 3 {
		t.Errorf("skipped = %+v", u.Skipped)
	}
	if len(u.Entries) != 1 {
		t.Errorf("entries = %+v", u.Entries)
	}
}

func TestBool(t *testing.T) {
	for _, s := range []string{"1", "yes", "true", "on", "TRUE", "On"} {
		u := parse(t, "[Container]\nReadOnly="+s+"\n")
		if v, set, e := u.Bool("Container", "ReadOnly"); !v || !set || e.Line != 2 {
			t.Errorf("%q: %v %v", s, v, set)
		}
	}
	for _, s := range []string{"0", "no", "false", "off"} {
		u := parse(t, "[Container]\nReadOnly="+s+"\n")
		if v, set, _ := u.Bool("Container", "ReadOnly"); v || !set {
			t.Errorf("%q: %v %v", s, v, set)
		}
	}
	u := parse(t, "[Container]\nReadOnly=maybe\n")
	if _, set, _ := u.Bool("Container", "ReadOnly"); set {
		t.Error("invalid boolean reported as set")
	}
	if _, set, _ := u.Bool("Container", "Nope"); set {
		t.Error("absent key reported as set")
	}
}

func TestMerge(t *testing.T) {
	u := parse(t, "[Container]\nVolume=a:/a\nImage=x\n")
	d, _ := Parse("d/10.conf", strings.NewReader("# c\n[Container]\nVolume=\nVolume=b:/b\nImage=y\nbad\n"))
	u.Merge(d)
	eq(t, values(u, "Container", "Volume"), []string{"b:/b"})
	e, _ := u.Last("Container", "Image")
	if e.Value != "y" || e.File != "d/10.conf" || e.Line != 5 {
		t.Errorf("Image = %+v", e)
	}
	if len(u.Comments) != 1 || len(u.Skipped) != 1 || len(u.Sections) != 2 {
		t.Errorf("merge lost metadata: %+v", u)
	}
}

func TestKindFromPath(t *testing.T) {
	cases := map[string]Kind{"a.container": KindContainer, "x/b.pod": KindPod, "c.build": KindBuild, "d.volume": KindVolume,
		"e.kube": KindKube, "f.network": KindNetwork, "g.image": KindImage, "h.artifact": KindArtifact, "i.conf": KindUnknown, "j": KindUnknown}
	for p, want := range cases {
		if got := KindFromPath(p); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestReadError(t *testing.T) {
	if _, err := Parse("x.container", failReader{}); err == nil {
		t.Error("expected error")
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"", "[Container]\nImage=nginx\n", "\xef\xbb\xbf[A]\r\nK=v \\\r\n# c\r\n w\r\n", "K=\\", "[", "=", "[A]\nK=\nK=1\n;x\n", "\\\n\\\n\\",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		u, err := Parse("fuzz.container", strings.NewReader(s))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range u.Entries {
			if e.Key == "" || e.Line < 1 {
				t.Fatalf("bad entry %+v", e)
			}
			u.Values(e.Section, e.Key)
			u.Bool(e.Section, e.Key)
		}
	})
}
