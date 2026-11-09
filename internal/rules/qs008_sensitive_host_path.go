package rules

import (
	"strings"

	"github.com/ebourgess/quadsec/internal/quadlet"
)

const home = quadlet.HomePlaceholder

var (
	sensitiveExact = []string{"/", "/etc", "/root", "/home", "/boot", "/usr", "/var", "/var/lib", "/proc", "/sys", "/dev",
		"/run", "/var/run", "/var/log", home}
	sensitiveTrees = []string{"/etc/ssh", "/etc/shadow", "/etc/pki", "/etc/ssl/private", "/root", home + "/.ssh",
		home + "/.gnupg", home + "/.config/containers", "/var/lib/containers", home + "/.local/share/containers"}
	harmlessTrees = []string{"/etc/localtime", "/etc/timezone", "/etc/hosts", "/etc/resolv.conf", "/etc/ssl/certs",
		"/etc/pki/ca-trust/extracted"}
)

// sensitivePath reports whether an expanded host path is too sensitive to mount.
func sensitivePath(p string) bool {
	for _, h := range harmlessTrees {
		if quadlet.Under(p, h) {
			return false
		}
	}
	for _, e := range sensitiveExact {
		if p == e {
			return true
		}
	}
	for _, t := range sensitiveTrees {
		if quadlet.Under(p, t) {
			return true
		}
	}
	return strings.HasPrefix(p, "/etc/sudoers")
}

// showPath prints a source and, if it differs, what it expands to.
func showPath(source, expanded string) string {
	if source == expanded {
		return source
	}
	return source + " (" + expanded + ")"
}

func init() {
	finding := func(v quadlet.Val, source, expanded string, readOnly bool) Finding {
		if readOnly {
			return at("QS008", Warning, v, "sensitive host path %s bind-mounted read-only: the container can read host secrets and configuration; mount a narrower path", showPath(source, expanded))
		}
		return at("QS008", Error, v, "sensitive host path %s bind-mounted read-write: the container can read and modify the host; mount a narrower path, read-only if possible", showPath(source, expanded))
	}
	register(Rule{
		ID:          "QS008",
		Name:        "sensitive-host-path-mounted",
		Summary:     "A sensitive host path is bind-mounted into the container.",
		Rationale:   "Mounting system directories, home directories, SSH or GnuPG keys, or container storage hands the container the host's secrets and, when writable, the means to change the host (for example by editing /etc or authorized_keys).",
		Remediation: "Mount the narrowest directory the workload needs, add `:ro` where it only reads, or use a named volume (`name.volume`) instead of a host path.",
		Severity:    Error,
		Kinds:       []Kind{container, pod, build, volume},
		Refs:        []string{quadletRef("volume"), quadletRef("mount"), refOWASP},
		Check: func(s *quadlet.Spec) []Finding {
			var out []Finding
			for _, b := range s.Binds {
				if _, isSocket := runtimeSocket(b); !isSocket && sensitivePath(b.Path) {
					out = append(out, finding(b.Val, b.Source, b.Path, b.ReadOnly))
				}
			}
			if s.Kind != volume {
				return out
			}
			dev, ok := s.Last("Device")
			if !ok || !quadlet.IsBindSource(dev.Value) {
				return out
			}
			isBind, readOnly := false, false
			if t, ok := s.Last("Type"); ok && t.Value == "bind" {
				isBind = true
			}
			for _, o := range s.Values("Options") {
				for _, opt := range strings.Split(o.Value, ",") {
					switch strings.TrimSpace(opt) {
					case "bind", "rbind":
						isBind = true
					case "ro":
						readOnly = true
					}
				}
			}
			if p := quadlet.ExpandPath(dev.Value, s.Mode); isBind && sensitivePath(p) {
				out = append(out, finding(quadlet.Val{File: dev.File, Line: dev.Line}, dev.Value, p, readOnly))
			}
			return out
		},
	})
}
