package rules

import "github.com/ebourgess/quadsec/internal/quadlet"

func init() {
	namespaces := []struct {
		setting, what, why string
		sev                Severity
	}{
		{"network", "network", "the container can reach services bound to localhost and sniff host traffic", Warning},
		{"pid", "PID", "the container can see and signal every host process", Error},
		{"ipc", "IPC", "the container can access host shared memory", Warning},
		{"uts", "UTS", "the container can change the host name", Note},
		{"userns", "user", "root in the container is root on the host", Warning},
	}
	register(Rule{
		ID:          "QS012",
		Name:        "host-namespace-shared",
		Summary:     "The container shares a host namespace (network, PID, IPC, UTS or user).",
		Rationale:   "Namespaces are the core of container isolation. The host network namespace exposes localhost-only services and abstract sockets; the host PID namespace exposes every process (and, with ptrace, their memory); host IPC exposes shared memory; the host user namespace (rootful) makes container root the real root.",
		Remediation: "Remove `Network=host` and the `--pid=host`, `--ipc=host`, `--uts=host`, `--userns=host` arguments. Publish only the ports that are needed, or join a `.network` unit.",
		Severity:    Warning,
		Kinds:       []Kind{container, pod, kube, build},
		Refs:        []string{quadletRef("network"), quadletRef("userns"), runRef("pid-mode"), runRef("ipc-ipc"), runRef("uts-mode"), refOWASP},
		Check: func(s *quadlet.Spec) []Finding {
			_, inPod := s.Last("Pod")
			var out []Finding
			for _, ns := range namespaces {
				// A container in a pod uses the pod's network: lint the pod instead.
				if ns.setting == "network" && s.Kind == container && inPod {
					continue
				}
				if ns.setting == "userns" && s.Mode.Rootless() {
					continue
				}
				for _, v := range s.Get(ns.setting) {
					if base(v.Value) == "host" {
						out = append(out, at("QS012", ns.sev, v, "host %s namespace shared (%s): %s", ns.what, v.Source, ns.why))
					}
				}
			}
			return out
		},
	})
}
