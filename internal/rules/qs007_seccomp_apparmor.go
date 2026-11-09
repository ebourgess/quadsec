package rules

import "github.com/ebourgess/quadsec/internal/quadlet"

func init() {
	register(Rule{
		ID:          "QS007",
		Name:        "seccomp-or-apparmor-unconfined",
		Summary:     "The seccomp or AppArmor profile is set to unconfined.",
		Rationale:   "The default seccomp profile blocks the system calls most often used in kernel exploits and container escapes; AppArmor confines file and capability use. Running unconfined removes that layer.",
		Remediation: "Remove `SeccompProfile=unconfined` / `AppArmor=unconfined`. If the default profile blocks a needed system call, ship a custom profile that allows just that call.",
		Severity:    Error,
		Kinds:       []Kind{container},
		Refs:        []string{quadletRef("seccompprofile"), quadletRef("apparmor"), runRef("security-opt-option")},
		Check: func(s *quadlet.Spec) []Finding {
			var out []Finding
			for _, v := range s.Get("security-opt") {
				switch v.Value {
				case "seccomp=unconfined":
					out = append(out, at("QS007", Error, v, "seccomp filtering disabled (%s); use the default profile or a custom one", v.Source))
				case "apparmor=unconfined":
					out = append(out, at("QS007", Error, v, "AppArmor confinement disabled (%s); use the default profile or a custom one", v.Source))
				}
			}
			return out
		},
	})
}
