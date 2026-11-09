package rules

import "github.com/ebourgess/quadsec/internal/unitfile"

// InvalidIgnoreID is reported by the suppression layer, not by a Check.
const InvalidIgnoreID = "QS000"

func init() {
	register(Rule{
		ID:          InvalidIgnoreID,
		Name:        "invalid-ignore",
		Summary:     "A quadsec:ignore comment is malformed, names an unknown rule, or lacks a required reason.",
		Rationale:   "A suppression with a typo in the rule ID silently suppresses nothing, and a suppression without a reason cannot be reviewed later.",
		Remediation: "Use `# quadsec:ignore QSxxx -- reason` on the line directly above the key, or `# quadsec:ignore-file QSxxx -- reason` anywhere in the file, with rule IDs from `quadsec rules`.",
		Severity:    Warning,
		Kinds:       unitfile.Kinds,
	})
}
