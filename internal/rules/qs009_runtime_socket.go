package rules

import (
	"path"

	"github.com/ebourgess/quadsec/internal/quadlet"
)

var (
	socketFiles = map[string]string{"docker.sock": "Docker", "podman.sock": "Podman", "containerd.sock": "containerd", "crio.sock": "CRI-O"}
	socketDirs  = map[string]string{"/run/podman": "Podman", "/var/run/podman": "Podman", "/var/run/docker": "Docker",
		quadlet.RuntimePlaceholder + "/podman": "Podman"}
)

// runtimeSocket reports whether a bind exposes a container runtime socket,
// and which runtime it belongs to.
func runtimeSocket(b quadlet.Bind) (runtime string, ok bool) {
	if r, ok := socketFiles[path.Base(b.Path)]; ok {
		return r + " socket", true
	}
	if r, ok := socketDirs[b.Path]; ok {
		return r + " socket directory", true
	}
	return "", false
}

func init() {
	register(Rule{
		ID:          "QS009",
		Name:        "container-runtime-socket-mounted",
		Summary:     "A container runtime socket is bind-mounted into the container.",
		Rationale:   "Whoever can talk to the Podman, Docker, containerd or CRI-O socket can start a privileged container with the host filesystem mounted. That is root-equivalent access to the host (or to the user account, for a rootless socket), and mounting the socket read-only does not help: the API is still fully usable.",
		Remediation: "Do not mount the socket. If a tool really needs the API, put a socket proxy with an API allowlist in between and expose only the endpoints it needs.",
		Severity:    Error,
		Kinds:       []Kind{container, pod, build},
		Refs:        []string{quadletRef("volume"), refOWASP},
		Check: func(s *quadlet.Spec) []Finding {
			var out []Finding
			for _, b := range s.Binds {
				if name, ok := runtimeSocket(b); ok {
					out = append(out, at("QS009", Error, b.Val, "%s bind-mounted (%s): grants root-equivalent control of the host; use a socket proxy with an API allowlist", name, b.Source))
				}
			}
			return out
		},
	})
}
