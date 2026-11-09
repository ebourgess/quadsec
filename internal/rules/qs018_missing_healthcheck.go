package rules

import "github.com/ebourgess/quadsec/internal/quadlet"

func init() {
	register(Rule{
		ID:          "QS018",
		Name:        "missing-healthcheck",
		Summary:     "The container has no health check.",
		Rationale:   "Without a health check, systemd only knows whether the process is alive, not whether the service works. A hung or compromised service keeps running unnoticed.",
		Remediation: "Add `HealthCmd=` with a cheap probe. Combine it with `HealthOnFailure=kill` and `Restart=on-failure` in `[Service]` so an unhealthy container heals itself.",
		Severity:    Note,
		Kinds:       []Kind{container},
		Refs:        []string{quadletRef("healthcmd"), "https://docs.podman.io/en/latest/markdown/podman-healthcheck-run.1.html"},
		Check: func(s *quadlet.Spec) []Finding {
			const msg = "no health check; add HealthCmd= (with HealthOnFailure=kill and Restart= for self-healing)"
			e, ok := s.Last("HealthCmd")
			switch {
			case !ok:
				return []Finding{missing("QS018", Note, s, msg)}
			case e.Value == "none":
				return []Finding{atEntry("QS018", Note, e, msg)}
			}
			return nil
		},
	})
}
