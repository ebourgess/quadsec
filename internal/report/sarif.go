package report

import (
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/ebourgess/quadsec/internal/rules"
)

const (
	// RepoURL is the project home page.
	RepoURL     = "https://github.com/ebourgess/quadsec"
	sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"
)

// RuleURL returns the documentation page of a rule.
func RuleURL(id string) string { return RepoURL + "/blob/main/docs/rules/" + id + ".md" }

type sarifText struct {
	Text string `json:"text"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifHelp      `json:"help"`
	HelpURI              string         `json:"helpUri"`
	DefaultConfiguration map[string]any `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
		Region           struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Name           string      `json:"name"`
			Version        string      `json:"version"`
			InformationURI string      `json:"informationUri"`
			Rules          []sarifRule `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

var securitySeverity = map[rules.Severity]string{rules.Error: "8.0", rules.Warning: "5.0", rules.Note: "2.0"}

// sarifURI makes a path repository-relative (to the working directory) and
// URL-encodes it.
func sarifURI(p string) string {
	if filepath.IsAbs(p) {
		if wd, err := os.Getwd(); err == nil {
			if rel, err := filepath.Rel(wd, p); err == nil && !strings.HasPrefix(rel, "..") {
				p = rel
			}
		}
	}
	p = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(p)), "./")
	return (&url.URL{Path: p}).EscapedPath()
}

// SARIF writes a SARIF 2.1.0 log suitable for GitHub code scanning.
func SARIF(w io.Writer, res Result) error {
	var run sarifRun
	run.Tool.Driver.Name = "quadsec"
	run.Tool.Driver.Version = res.Version
	run.Tool.Driver.InformationURI = RepoURL
	index := map[string]int{}
	for _, r := range rules.All() {
		index[r.ID] = len(run.Tool.Driver.Rules)
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID:                   r.ID,
			Name:                 r.Name,
			ShortDescription:     sarifText{r.Summary},
			FullDescription:      sarifText{r.Rationale},
			Help:                 sarifHelp{Text: r.Rationale + "\n\nHow to fix: " + r.Remediation, Markdown: rules.HelpMarkdown(r)},
			HelpURI:              RuleURL(r.ID),
			DefaultConfiguration: map[string]any{"level": r.Severity.String()},
			Properties:           map[string]any{"tags": []string{"security"}, "security-severity": securitySeverity[r.Severity]},
		})
	}
	run.Results = []sarifResult{}
	for _, f := range res.Findings {
		var loc sarifLocation
		loc.PhysicalLocation.ArtifactLocation = sarifArtifactLocation{URI: sarifURI(f.File), URIBaseID: "%SRCROOT%"}
		loc.PhysicalLocation.Region.StartLine = max(f.Line, 1)
		run.Results = append(run.Results, sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: index[f.RuleID],
			Level:     f.Severity.String(),
			Message:   sarifText{f.Message},
			Locations: []sarifLocation{loc},
		})
	}
	return writeJSON(w, sarifLog{Schema: sarifSchema, Version: "2.1.0", Runs: []sarifRun{run}})
}
