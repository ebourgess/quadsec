package report

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ebourgess/quadsec/internal/quadlet"
	"github.com/ebourgess/quadsec/internal/rules"
	"github.com/ebourgess/quadsec/internal/testutil"
)

// result lints examples/bad.container from the repository root.
func result(t *testing.T) Result {
	t.Helper()
	t.Chdir(testutil.Root(t))
	path := filepath.Join("examples", "bad.container")
	spec, err := quadlet.Load(path, quadlet.Options{Dropins: true})
	if err != nil {
		t.Fatal(err)
	}
	fs := rules.Run(spec)
	rules.Sort(fs)
	return Result{Version: "1.2.3", Mode: "rootful", ModeAssumed: true, Files: 1, Findings: fs}
}

func render(t *testing.T, format string, res Result) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, format, res, false); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestGolden(t *testing.T) {
	res := result(t)
	for _, format := range Formats {
		t.Run(format, func(t *testing.T) {
			got := render(t, format, res)
			if strings.Contains(got, "hunter2") {
				t.Errorf("%s output leaks the secret value", format)
			}
			testutil.Golden(t, filepath.Join("testdata", "golden", "bad.container."+format), got)
		})
	}
}

func TestUnknownFormat(t *testing.T) {
	if err := Write(&bytes.Buffer{}, "xml", Result{}, false); err == nil {
		t.Error("expected an error")
	}
}

func TestTextColorAndPlurals(t *testing.T) {
	res := Result{Mode: "rootless", Files: 2, Findings: []rules.Finding{
		{RuleID: "QS001", Severity: rules.Error, Message: "m", File: "a.container", Line: 3},
	}}
	var b bytes.Buffer
	if err := Text(&b, res, true); err != nil {
		t.Fatal(err)
	}
	want := "a.container:3: \x1b[31merror[QS001]\x1b[0m m\n2 files, 1 error, 0 warnings, 0 notes (mode: rootless)\n"
	if b.String() != want {
		t.Errorf("got %q", b.String())
	}
}

func TestEmptyReports(t *testing.T) {
	res := Result{Version: "1.2.3", Mode: "rootful", Files: 1}
	var rep struct {
		Findings []any
		Summary  map[string]int
	}
	out := render(t, "json", res)
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Findings == nil || rep.Summary["files"] != 1 {
		t.Errorf("json: %v\n%s", err, out)
	}
	if out := render(t, "sarif", res); !strings.Contains(out, `"results": []`) {
		t.Errorf("sarif results must be an empty array, not null:\n%s", out)
	}
	if out := render(t, "github", res); out != "" {
		t.Errorf("github: %q", out)
	}
}

func TestGitHubEscaping(t *testing.T) {
	res := Result{Findings: []rules.Finding{{RuleID: "QS001", Severity: rules.Note, Message: "50% done\nnext", File: "a,b:c.container", Line: 1}}}
	got := render(t, "github", res)
	want := "::notice file=a%2Cb%3Ac.container,line=1,title=QS001 privileged-container::50%25 done%0Anext\n"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// TestSARIFRequiredFields checks by hand the properties that the SARIF 2.1.0
// schema and GitHub code scanning require (no JSON-schema validator in the
// standard library).
func TestSARIFRequiredFields(t *testing.T) {
	res := result(t)
	abs, err := filepath.Abs(filepath.Join("examples", "bad.container"))
	if err != nil {
		t.Fatal(err)
	}
	res.Findings = append(res.Findings,
		rules.Finding{RuleID: "QS001", Severity: rules.Error, Message: "absolute path", File: abs, Line: 0},
		rules.Finding{RuleID: "QS001", Severity: rules.Note, Message: "odd name", File: "./my units/a b.container", Line: 2})
	var log struct {
		Schema  string `json:"$schema"`
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name, Version, InformationURI string
					Rules                         []struct {
						ID, Name             string
						ShortDescription     struct{ Text string }
						FullDescription      struct{ Text string }
						Help                 struct{ Text, Markdown string }
						HelpURI              string
						DefaultConfiguration struct{ Level string }
						Properties           struct {
							Tags             []string
							SecuritySeverity string `json:"security-severity"`
						}
					}
				}
			}
			Results []struct {
				RuleID    string
				RuleIndex *int
				Level     string
				Message   struct{ Text string }
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI, URIBaseID string }
						Region           struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(render(t, "sarif", res)), &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || !strings.Contains(log.Schema, "sarif-2.1.0") || len(log.Runs) != 1 {
		t.Fatalf("bad header: %q %q", log.Version, log.Schema)
	}
	run := log.Runs[0]
	d := run.Tool.Driver
	if d.Name != "quadsec" || d.Version != "1.2.3" || d.InformationURI != RepoURL || len(d.Rules) != len(rules.All()) {
		t.Errorf("bad driver: %s %s %s, %d rules", d.Name, d.Version, d.InformationURI, len(d.Rules))
	}
	levels := map[string]string{"error": "8.0", "warning": "5.0", "note": "2.0"}
	for _, r := range d.Rules {
		if r.ID == "" || r.Name == "" || r.ShortDescription.Text == "" || r.FullDescription.Text == "" || r.Help.Text == "" ||
			!strings.Contains(r.Help.Markdown, "How to fix") || r.HelpURI != RepoURL+"/blob/main/docs/rules/"+r.ID+".md" {
			t.Errorf("rule %s: incomplete descriptor %+v", r.ID, r)
		}
		if len(r.Properties.Tags) != 1 || r.Properties.Tags[0] != "security" || levels[r.DefaultConfiguration.Level] != r.Properties.SecuritySeverity {
			t.Errorf("rule %s: bad properties %+v (level %q)", r.ID, r.Properties, r.DefaultConfiguration.Level)
		}
	}
	if len(run.Results) != len(res.Findings) {
		t.Fatalf("%d results, want %d", len(run.Results), len(res.Findings))
	}
	for i, r := range run.Results {
		if r.RuleIndex == nil || *r.RuleIndex >= len(d.Rules) || d.Rules[*r.RuleIndex].ID != r.RuleID {
			t.Errorf("result %d: ruleIndex does not point at %s", i, r.RuleID)
		}
		if levels[r.Level] == "" || r.Message.Text == "" || len(r.Locations) != 1 {
			t.Errorf("result %d: incomplete %+v", i, r)
			continue
		}
		loc := r.Locations[0].PhysicalLocation
		if loc.ArtifactLocation.URIBaseID != "%SRCROOT%" || loc.Region.StartLine < 1 ||
			strings.HasPrefix(loc.ArtifactLocation.URI, "/") || strings.Contains(loc.ArtifactLocation.URI, `\`) {
			t.Errorf("result %d: bad location %+v", i, loc)
		}
	}
	n := len(run.Results)
	if uri := run.Results[n-2].Locations[0].PhysicalLocation.ArtifactLocation.URI; uri != "examples/bad.container" {
		t.Errorf("absolute path should become repository-relative, got %q", uri)
	}
	if uri := run.Results[n-1].Locations[0].PhysicalLocation.ArtifactLocation.URI; uri != "my%20units/a%20b.container" {
		t.Errorf("URI should be cleaned and escaped, got %q", uri)
	}
}
