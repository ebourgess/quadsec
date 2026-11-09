package rules

import "github.com/ebourgess/quadsec/internal/quadlet"

var capSeverity = map[string]Severity{
	"ALL": Error, "SYS_ADMIN": Error, "SYS_MODULE": Error, "SYS_PTRACE": Error, "SYS_RAWIO": Error, "SYS_BOOT": Error,
	"DAC_READ_SEARCH": Error, "BPF": Error, "PERFMON": Error, "MAC_ADMIN": Error, "MAC_OVERRIDE": Error, "SYSLOG": Error,
	"NET_ADMIN": Warning, "NET_RAW": Warning, "SYS_TIME": Warning, "SYS_RESOURCE": Warning, "MKNOD": Warning,
	"LINUX_IMMUTABLE": Warning, "AUDIT_CONTROL": Warning,
}

func init() {
	register(Rule{
		ID:          "QS002",
		Name:        "dangerous-capability",
		Summary:     "A capability that weakens or breaks container isolation is added.",
		Rationale:   "Capabilities such as SYS_ADMIN, SYS_MODULE, SYS_PTRACE or BPF allow a container to escape its confinement or take over the host kernel (error). Others such as NET_ADMIN or NET_RAW widen the attack surface (warning).",
		Remediation: "Remove the capability from `AddCapability=` or `--cap-add`. Start from `DropCapability=all` and add back only narrow capabilities such as `NET_BIND_SERVICE`.",
		Severity:    Error,
		Kinds:       []Kind{container, build},
		Refs:        []string{quadletRef("addcapability"), runRef("cap-add-capability"), refCaps},
		Check: func(s *quadlet.Spec) []Finding {
			var out []Finding
			for _, v := range s.Get("cap-add") {
				sev, ok := capSeverity[v.Value]
				if !ok {
					continue
				}
				msg := "capability CAP_%s added: it widens the attack surface; remove it unless the workload needs it"
				if sev == Error {
					msg = "dangerous capability CAP_%s added: it can be used to escape the container; remove it"
				}
				out = append(out, at("QS002", sev, v, msg, v.Value))
			}
			return out
		},
	})
}
