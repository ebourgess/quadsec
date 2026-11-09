package rules

import "github.com/ebourgess/quadsec/internal/quadlet"

func init() {
	register(Rule{
		ID:          "QS015",
		Name:        "runs-as-root",
		Summary:     "The container process runs as root.",
		Rationale:   "Under rootful Podman, root in the container is the host's root, held back only by capabilities, seccomp and SELinux: any kernel or runtime bug becomes a host compromise. Under rootless Podman, container root maps to the user that owns the unit, which is far less severe but still more than most services need.",
		Remediation: "Set `User=` to a non-root UID the image supports. For rootful units, also consider `UserNS=auto` so the container gets its own UID range.",
		Severity:    Warning,
		Kinds:       []Kind{container},
		Refs:        []string{quadletRef("user"), quadletRef("userns"), refOWASP},
		Check: func(s *quadlet.Spec) []Finding {
			users := s.Get("user")
			for _, u := range users {
				if b := base(u.Value); b != "" && b != "0" && b != "root" {
					return nil
				}
			}
			// Root inside its own user namespace is not root on the host.
			for _, v := range s.Get("userns") {
				switch base(v.Value) {
				case "auto", "nomap", "keep-id":
					return nil
				}
			}
			sev, msg := Warning, "container runs as root in the host's user namespace; set User= to a non-root UID or isolate it with UserNS=auto"
			if s.Mode.Rootless() {
				sev, msg = Note, "container runs as root, which maps to the unprivileged user that owns the unit; set User= to drop privileges further"
			}
			if len(users) > 0 {
				return []Finding{at("QS015", sev, users[len(users)-1], "%s", msg)}
			}
			return []Finding{missing("QS015", sev, s, "%s", msg)}
		},
	})
}
