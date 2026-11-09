package ignore

import (
	"strings"
	"testing"

	_ "github.com/ebourgess/quadsec/internal/testutil"
	"github.com/ebourgess/quadsec/internal/unitfile"
)

func known(id string) bool { return id == "QS013" || id == "QS018" || id == "QS008" }

func build(t *testing.T, src string, requireReason bool) *Set {
	t.Helper()
	u, err := unitfile.Parse("a.container", strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	return Build(u, known, requireReason)
}

func TestLineIgnore(t *testing.T) {
	s := build(t, `[Container]
# quadsec:ignore QS013,QS018 -- public service
PublishPort=80:80
PublishPort=81:81
; quadsec:ignore qs008
# an unrelated comment in between
Volume=/etc:/etc
`, false)
	if !s.Suppressed("QS013", "a.container", 3) || !s.Suppressed("QS018", "a.container", 3) {
		t.Error("line 3 should be suppressed")
	}
	if s.Suppressed("QS013", "a.container", 4) {
		t.Error("line 4 should not be suppressed")
	}
	if s.Suppressed("QS013", "other.container", 3) {
		t.Error("other file should not be suppressed")
	}
	if !s.Suppressed("QS008", "a.container", 7) {
		t.Error("ignore should skip comment lines down to the entry")
	}
	if len(s.Problems) != 0 {
		t.Errorf("problems = %+v", s.Problems)
	}
}

func TestFileIgnore(t *testing.T) {
	s := build(t, "[Container]\nImage=x\n# quadsec:ignore-file QS018 -- batch job\n", false)
	if !s.Suppressed("QS018", "a.container", 1) || !s.Suppressed("QS018", "dropin.conf", 99) {
		t.Error("file-wide ignore should apply everywhere")
	}
	if s.Suppressed("QS013", "a.container", 1) {
		t.Error("QS013 is not ignored")
	}
}

func TestProblems(t *testing.T) {
	cases := []struct {
		src           string
		requireReason bool
		want          string
	}{
		{"# quadsec:ignore QS999 -- typo\n", false, "unknown rule QS999"},
		{"# quadsec:ignore -- nothing\n", false, "names no rule ID"},
		{"# quadsec:ignore\n", false, "names no rule ID"},
		{"# quadsec:ignore QS013\n", true, "no reason"},
		{"# quadsec:ignore QS013 --   \n", true, "no reason"},
		{"# quadsec:ignore-line QS013 -- x\n", false, "unrecognised directive"},
	}
	for _, c := range cases {
		s := build(t, c.src+"[Container]\n", c.requireReason)
		if len(s.Problems) != 1 || !strings.Contains(s.Problems[0].Message, c.want) || s.Problems[0].Line != 1 {
			t.Errorf("%q: problems = %+v, want %q", c.src, s.Problems, c.want)
		}
	}
	if s := build(t, "# quadsec:ignore QS013\n# just a comment\n[Container]\n", false); len(s.Problems) != 0 {
		t.Errorf("unexpected problems: %+v", s.Problems)
	}
	if s := build(t, "# quadsec:ignore QS013 -- ok\n[Container]\n", true); len(s.Problems) != 0 {
		t.Errorf("unexpected problems: %+v", s.Problems)
	}
}
