package rules

import "github.com/ebourgess/quadsec/internal/quadlet"

// noRelabel reports whether p is a host path that should not be relabelled,
// so suggesting :z or :Z for it would be bad advice. QS008 and QS011 cover
// the dangerous ones.
func noRelabel(p string) bool {
	if systemPath(p) || sensitivePath(p) {
		return true
	}
	for _, t := range []string{"/dev", "/etc", "/usr", "/boot", "/proc", "/sys", "/run", "/var/run", "/var/log", "/bin", "/sbin", "/lib", "/lib64"} {
		if quadlet.Under(p, t) {
			return true
		}
	}
	return false
}

func init() {
	register(Rule{
		ID:          "QS010",
		Name:        "bind-mount-missing-selinux-label",
		Summary:     "A bind mount has no SELinux relabel option.",
		Rationale:   "On SELinux hosts a container cannot access a bind-mounted host directory unless its content is labelled for containers. Without `:z` or `:Z` the mount fails with permission errors, which often ends with SELinux being switched off for the whole container.",
		Remediation: "Add `:Z` (private to this container) or `:z` (shared between containers) to the volume options, or `relabel=private|shared` for `Mount=`. Never relabel system paths (see QS011). Pass `--no-selinux` when linting for hosts without SELinux.",
		Severity:    Warning,
		Kinds:       []Kind{container, pod, build},
		Refs:        []string{quadletRef("volume"), runRef("volume-v-source-volume-host-dir-container-dir-options")},
		Check: func(s *quadlet.Spec) []Finding {
			if s.NoSELinux || s.SELinuxDisabled() {
				return nil
			}
			var out []Finding
			for _, b := range s.Binds {
				if _, isSocket := runtimeSocket(b); isSocket || b.Relabel != "" || noRelabel(b.Path) {
					continue
				}
				out = append(out, at("QS010", Warning, b.Val, "bind mount %s has no SELinux label option: add :Z (private) or :z (shared) so the container can access it without disabling SELinux", b.Source))
			}
			return out
		},
	})
}
