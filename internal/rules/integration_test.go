//go:build integration

package rules

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ebourgess/quadsec/internal/quadlet"
	"github.com/ebourgess/quadsec/internal/testutil"
)

const quadletBinary = "/usr/libexec/podman/quadlet"

// Units that the fixtures refer to by name.
var stubs = map[string]string{
	"web.pod":       "[Pod]\n",
	"app.network":   "[Network]\n",
	"data.volume":   "[Volume]\n",
	"app.image":     "[Image]\nImage=docker.io/library/nginx:1.27\n",
	"app.build":     "[Build]\nImageTag=localhost/app:1\nFile=Containerfile\nSetWorkingDirectory=unit\n",
	"Containerfile": "FROM scratch\n",
	"app.yaml":      "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n",
}

// TestGoodFixturesAreValidQuadlet runs `quadlet -dryrun` on every good
// fixture to prove that hardened examples are still valid Quadlet.
func TestGoodFixturesAreValidQuadlet(t *testing.T) {
	if _, err := os.Stat(quadletBinary); err != nil {
		// CI sets QUADSEC_REQUIRE_QUADLET so a missing generator cannot pass silently.
		if os.Getenv("QUADSEC_REQUIRE_QUADLET") != "" {
			t.Fatalf("%s not found", quadletBinary)
		}
		t.Skipf("%s not found", quadletBinary)
	}
	fixtures, err := filepath.Glob(filepath.Join(testutil.Root(t), "testdata", "rules", "QS*", "good", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range fixtures {
		if !quadlet.Lintable(path) {
			continue
		}
		dir := t.TempDir()
		for name, content := range stubs {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// A distinct name, so the fixture never replaces a stub.
		if err := os.WriteFile(filepath.Join(dir, "fixture-"+filepath.Base(path)), data, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(quadletBinary, "-dryrun")
		cmd.Env = append(os.Environ(), "QUADLET_UNIT_DIRS="+dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: quadlet -dryrun: %v\n%s", path, err, out)
		}
	}
}
