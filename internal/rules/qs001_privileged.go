package rules

import "github.com/ebourgess/quadsec/internal/quadlet"

func init() {
	register(Rule{
		ID:          "QS001",
		Name:        "privileged-container",
		Summary:     "The container runs with --privileged.",
		Rationale:   "--privileged grants every capability, exposes all host devices and turns off seccomp, AppArmor and SELinux confinement. A process in such a container is effectively root on the host.",
		Remediation: "Remove `--privileged` from `PodmanArgs=`. Grant only what the workload needs with `AddCapability=` and `AddDevice=`.",
		Severity:    Error,
		Kinds:       []Kind{container, build},
		Refs:        []string{runRef("privileged"), refOWASP},
		Check: func(s *quadlet.Spec) []Finding {
			var out []Finding
			for _, v := range s.Get("privileged") {
				if v.Value != "false" {
					out = append(out, at("QS001", Error, v, "container runs with --privileged: all capabilities, all devices and no confinement; grant only the capabilities and devices it needs"))
				}
			}
			return out
		},
	})
}
