package docgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ebourgess/quadsec/internal/testutil"
)

const hint = "run `go generate ./...`"

// TestDocsDrift fails when docs/rules/*.md or the README rules table no
// longer match the rule metadata.
func TestDocsDrift(t *testing.T) {
	root := testutil.Root(t)
	pages := Pages()
	for rel, want := range pages {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Errorf("%v (%s)", err, hint)
		} else if string(got) != want {
			t.Errorf("%s is out of date (%s)", rel, hint)
		}
	}
	entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(RuleDir)))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if _, ok := pages[RuleDir+"/"+e.Name()]; !ok {
			t.Errorf("%s/%s does not belong to any rule; delete it", RuleDir, e.Name())
		}
	}
	readme, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := Readme(string(readme))
	if err != nil {
		t.Fatal(err)
	}
	if want != string(readme) {
		t.Errorf("the rules table in README.md is out of date (%s)", hint)
	}
}

func TestReadme(t *testing.T) {
	if _, err := Readme("no markers here"); err == nil {
		t.Error("expected an error without markers")
	}
	got, err := Readme("intro\n" + TableStart + "\nstale\n" + TableEnd + "\noutro\n")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "stale") || !strings.Contains(got, "| [QS001](docs/rules/QS001.md) |") ||
		!strings.HasPrefix(got, "intro\n") || !strings.HasSuffix(got, TableEnd+"\noutro\n") {
		t.Errorf("got:\n%s", got)
	}
}
