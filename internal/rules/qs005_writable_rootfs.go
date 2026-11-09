package rules

import "github.com/ebourgess/quadsec/internal/quadlet"

func init() {
	register(Rule{
		ID:          "QS005",
		Name:        "writable-root-filesystem",
		Summary:     "The container's root filesystem is writable.",
		Rationale:   "A read-only root filesystem stops an attacker from dropping or modifying binaries and configuration inside the container.",
		Remediation: "Set `ReadOnly=true`. For writable scratch space use `ReadOnlyTmpfs=true` (the default with ReadOnly), `Tmpfs=/path`, or a volume.",
		Severity:    Note,
		Kinds:       []Kind{container},
		Refs:        []string{quadletRef("readonly-defaults-to-false"), refOWASP},
		Check: func(s *quadlet.Spec) []Finding {
			vals := s.Get("read-only")
			for _, v := range vals {
				if v.Value == "true" {
					return nil
				}
			}
			const msg = "root filesystem is writable; set ReadOnly=true and use Tmpfs= or a volume for scratch space"
			if len(vals) > 0 {
				return []Finding{at("QS005", Note, vals[len(vals)-1], msg)}
			}
			return []Finding{missing("QS005", Note, s, msg)}
		},
	})
}
