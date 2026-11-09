package rules

import (
	"strings"

	"github.com/ebourgess/quadsec/internal/quadlet"
)

// publishesAll reports whether a [ip:][hostPort:]containerPort[/proto]
// publish spec binds to every interface.
func publishesAll(v string) bool {
	v = strings.TrimSpace(v)
	if i := strings.LastIndex(v, "/"); i >= 0 {
		v = v[:i]
	}
	if strings.HasPrefix(v, "[") {
		end := strings.Index(v, "]")
		if end < 0 {
			return false
		}
		ip := v[1:end]
		return ip == "" || ip == "::" || ip == "0:0:0:0:0:0:0:0"
	}
	parts := strings.Split(v, ":")
	switch {
	case len(parts) < 3:
		return true
	case len(parts) > 3:
		return false
	}
	return parts[0] == "" || parts[0] == "0.0.0.0"
}

func init() {
	register(Rule{
		ID:          "QS013",
		Name:        "port-published-all-interfaces",
		Summary:     "A port is published on all host interfaces.",
		Rationale:   "A published port without a host IP listens on every interface, so a service meant to sit behind a reverse proxy or a tunnel can be reached directly from the network. Container engines add their own packet-filter rules for published ports; for Docker these are documented to bypass firewall front-ends such as UFW, so do not rely on the host firewall to close the port.",
		Remediation: "Bind to loopback when the service sits behind a reverse proxy or Cloudflare Tunnel: `PublishPort=127.0.0.1:8080:80`. If the port is meant to be public, suppress this rule with a reason.",
		Severity:    Note,
		Kinds:       []Kind{container, pod, kube},
		Refs:        []string{quadletRef("publishport"), runRef("publish-p-hostip-hostport-containerport-protocol")},
		Check: func(s *quadlet.Spec) []Finding {
			var out []Finding
			for _, v := range s.Get("publish") {
				if publishesAll(v.Value) {
					out = append(out, at("QS013", Note, v, "port %s is published on all interfaces; bind it to 127.0.0.1 if it sits behind a reverse proxy or tunnel", v.Value))
				}
			}
			return out
		},
	})
}
