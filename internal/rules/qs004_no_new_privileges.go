package rules

import (
	"strings"

	"github.com/ebourgess/quadsec/internal/quadlet"
)

func init() {
	register(Rule{
		ID:          "QS004",
		Name:        "no-new-privileges-disabled",
		Summary:     "Processes in the container can gain privileges through setuid binaries.",
		Rationale:   "Without no-new-privileges, a process can raise its privileges by executing setuid or file-capability binaries. Quadlet's default for `NoNewPrivileges=` is false.",
		Remediation: "Set `NoNewPrivileges=true`.",
		Severity:    Warning,
		Kinds:       []Kind{container},
		Refs:        []string{quadletRef("nonewprivileges-defaults-to-false"), refOWASP},
		Check: func(s *quadlet.Spec) []Finding {
			for _, v := range s.Get("security-opt") {
				if strings.HasPrefix(v.Value, "no-new-privileges") && !strings.HasSuffix(v.Value, "=false") {
					return nil
				}
			}
			const msg = "NoNewPrivileges is not enabled: processes can gain privileges through setuid binaries; set NoNewPrivileges=true"
			if e, ok := s.Last("NoNewPrivileges"); ok {
				return []Finding{atEntry("QS004", Warning, e, msg)}
			}
			return []Finding{missing("QS004", Warning, s, msg)}
		},
	})
}
