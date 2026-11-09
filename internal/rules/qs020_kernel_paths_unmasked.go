package rules

import (
	"path"
	"strings"

	"github.com/ebourgess/quadsec/internal/quadlet"
)

func init() {
	register(Rule{
		ID:          "QS020",
		Name:        "kernel-paths-unmasked",
		Summary:     "Kernel interfaces under /proc or /sys are unmasked.",
		Rationale:   "Podman masks paths such as /proc/kcore, /proc/keys and /sys/firmware because they leak kernel and host information or allow tampering with the host. `Unmask=ALL` removes every mask and also makes the read-only kernel paths writable.",
		Remediation: "Remove `Unmask=`. If one path is really needed, unmask only that path and suppress this rule with a reason.",
		Severity:    Error,
		Kinds:       []Kind{container},
		Refs:        []string{refQuadlet, refRun},
		Check: func(s *quadlet.Spec) []Finding {
			var out []Finding
			for _, e := range s.Values("Unmask") {
				for _, p := range strings.Split(e.Value, ":") {
					p = strings.TrimSpace(p)
					if strings.EqualFold(p, "ALL") {
						out = append(out, atEntry("QS020", Error, e, "Unmask=ALL exposes every masked kernel path under /proc and /sys to the container; remove it"))
					} else if c := path.Clean(p); quadlet.Under(c, "/proc") || quadlet.Under(c, "/sys") {
						out = append(out, atEntry("QS020", Warning, e, "kernel path %s is unmasked: it can leak or change host kernel state; remove it unless required", p))
					}
				}
			}
			return out
		},
	})
}
