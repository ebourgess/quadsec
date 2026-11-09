package rules

import (
	"strings"

	"github.com/ebourgess/quadsec/internal/quadlet"
)

func init() {
	register(Rule{
		ID:          "QS006",
		Name:        "selinux-separation-disabled",
		Summary:     "SELinux separation is disabled or replaced by an unconfined type.",
		Rationale:   "SELinux is what keeps a container that escapes its namespaces from reading the rest of the host. `label=disable` and the `spc_t` / `unconfined_t` types remove that barrier entirely.",
		Remediation: "Remove `SecurityLabelDisable=true` and unconfined `SecurityLabelType=` values. Relabel bind mounts with `:z` or `:Z` instead, or write a narrow policy with udica.",
		Severity:    Error,
		Kinds:       []Kind{container, pod, build},
		Refs:        []string{quadletRef("securitylabeldisable"), quadletRef("securitylabeltype"), runRef("security-opt-option")},
		Check: func(s *quadlet.Spec) []Finding {
			var out []Finding
			for _, v := range s.Get("security-opt") {
				typ, isType := strings.CutPrefix(v.Value, "label=type:")
				switch {
				case v.Value == "label=disable":
					out = append(out, at("QS006", Error, v, "SELinux separation disabled (%s); relabel bind mounts with :z or :Z instead", v.Source))
				case isType && (typ == "spc_t" || typ == "unconfined_t"):
					out = append(out, at("QS006", Error, v, "container runs with the unconfined SELinux type %s (%s); use the default container_t or a custom policy", typ, v.Source))
				}
			}
			return out
		},
	})
}
