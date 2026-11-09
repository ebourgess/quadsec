package rules

import "github.com/ebourgess/quadsec/internal/quadlet"

var systemPaths = []string{"/", "/etc", "/usr", "/var", "/home", home, "/root", "/run", "/tmp", "/boot", "/opt"}

// systemPath reports whether p equals, or is a parent of, a path that must
// never be relabelled.
func systemPath(p string) bool {
	for _, sp := range systemPaths {
		if quadlet.Under(sp, p) {
			return true
		}
	}
	return false
}

func init() {
	register(Rule{
		ID:          "QS011",
		Name:        "selinux-relabel-system-path",
		Summary:     "`:z` or `:Z` is used on a system path or a whole home directory.",
		Rationale:   "The relabel options recursively change the SELinux label of the host directory. On a system path this breaks the host: services can no longer read their files. For example `:Z` on `%h` relabels your whole home directory, including `~/.ssh`, and locks your own login out of SSH.",
		Remediation: "Mount a dedicated subdirectory (for example `%h/app/data:/data:Z`) instead of the system path, and run `restorecon -R` on any path that was already relabelled.",
		Severity:    Error,
		Kinds:       []Kind{container, pod, build},
		Refs:        []string{quadletRef("volume"), runRef("volume-v-source-volume-host-dir-container-dir-options")},
		Check: func(s *quadlet.Spec) []Finding {
			if s.NoSELinux {
				return nil
			}
			var out []Finding
			for _, b := range s.Binds {
				if b.Relabel != "" && systemPath(b.Path) {
					out = append(out, at("QS011", Error, b.Val, "SELinux relabel (:%s) of system path %s: relabelling it can break the host (e.g. lock you out of SSH); mount a dedicated subdirectory instead", b.Relabel, showPath(b.Source, b.Path)))
				}
			}
			return out
		},
	})
}
