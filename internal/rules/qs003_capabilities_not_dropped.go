package rules

import "github.com/ebourgess/quadsec/internal/quadlet"

func init() {
	register(Rule{
		ID:          "QS003",
		Name:        "capabilities-not-dropped",
		Summary:     "The container keeps Podman's default capability set.",
		Rationale:   "Podman's default set still includes capabilities most services never use (CHOWN, DAC_OVERRIDE, SETUID, ...). Dropping them all limits what a compromised process can do.",
		Remediation: "Set `DropCapability=all`, then add back only what the workload needs with `AddCapability=`.",
		Severity:    Note,
		Kinds:       []Kind{container},
		Refs:        []string{quadletRef("dropcapability"), refCaps},
		Check: func(s *quadlet.Spec) []Finding {
			for _, v := range s.Get("cap-drop") {
				if v.Value == "ALL" {
					return nil
				}
			}
			return []Finding{missing("QS003", Note, s, "capabilities are not dropped; set DropCapability=all and add back only what is needed with AddCapability=")}
		},
	})
}
