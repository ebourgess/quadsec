package rules

import "github.com/ebourgess/quadsec/internal/quadlet"

func init() {
	register(Rule{
		ID:          "QS019",
		Name:        "no-memory-limit",
		Summary:     "The container has no memory limit.",
		Rationale:   "A container without a memory limit can exhaust the host's memory, by accident (a leak) or on purpose (denial of service), and take other services down with it.",
		Remediation: "Set `Memory=` in `[Container]` (for example `Memory=512m`) or `MemoryMax=` in `[Service]`.",
		Severity:    Note,
		Kinds:       []Kind{container},
		Refs:        []string{quadletRef("memory"), "https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html"},
		Check: func(s *quadlet.Spec) []Finding {
			if len(s.Get("memory")) > 0 {
				return nil
			}
			if _, ok := s.Unit.Last("Service", "MemoryMax"); ok {
				return nil
			}
			return []Finding{missing("QS019", Note, s, "no memory limit; set Memory= in [Container] or MemoryMax= in [Service]")}
		},
	})
}
