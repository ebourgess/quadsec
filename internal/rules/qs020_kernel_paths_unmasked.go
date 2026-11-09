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
		Remediation: "Remove `Unmask=` (and `--security-opt unmask=`). If one path is really needed, unmask only that path and suppress this rule with a reason.",
		Severity:    Error,
		Kinds:       []Kind{container},
		Refs:        []string{quadletRef("unmask"), runRef("security-opt-option")},
		Check: func(s *quadlet.Spec) []Finding {
			vals := make([]quadlet.Val, 0, len(s.Values("Unmask")))
			for _, e := range s.Values("Unmask") {
				vals = append(vals, quadlet.Val{Value: e.Value, File: e.File, Line: e.Line})
			}
			for _, v := range s.Get("security-opt") {
				if paths, ok := strings.CutPrefix(v.Value, "unmask="); ok {
					v.Value = paths
					vals = append(vals, v)
				}
			}
			var out []Finding
			for _, v := range vals {
				for _, p := range strings.Split(v.Value, ":") {
					p = strings.TrimSpace(p)
					if strings.EqualFold(p, "ALL") {
						out = append(out, at("QS020", Error, v, "Unmask=ALL exposes every masked kernel path under /proc and /sys to the container; remove it"))
					} else if c := path.Clean(p); quadlet.Under(c, "/proc") || quadlet.Under(c, "/sys") {
						out = append(out, at("QS020", Warning, v, "kernel path %s is unmasked: it can leak or change host kernel state; remove it unless required", p))
					}
				}
			}
			return out
		},
	})
}
