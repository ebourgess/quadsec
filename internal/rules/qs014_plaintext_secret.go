package rules

import (
	"regexp"
	"strings"

	"github.com/ebourgess/quadsec/internal/quadlet"
	"github.com/ebourgess/quadsec/internal/unitfile"
)

var secretKey = regexp.MustCompile(`(?i)(pass(word)?|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential|auth)`)

// secretEnv reports whether an environment assignment looks like a literal secret.
func secretEnv(key, value string) bool {
	if value == "" || !secretKey.MatchString(key) {
		return false
	}
	upper := strings.ToUpper(key)
	if strings.HasSuffix(upper, "_FILE") || strings.HasSuffix(upper, "_PATH") {
		return false
	}
	// Feature toggles such as AUTH_ENABLED=true are not secrets.
	_, isBool := unitfile.ParseBool(value)
	return !isBool
}

func init() {
	register(Rule{
		ID:          "QS014",
		Name:        "plaintext-secret-in-environment",
		Summary:     "A secret-looking environment variable is set in plain text.",
		Rationale:   "Unit files are usually world-readable, end up in Git, and their environment shows in `systemctl show`, `podman inspect` and /proc. A password or token written there is effectively public to everyone on the host and in the repository history.",
		Remediation: "Store the value with `podman secret create NAME -` and reference it with `Secret=NAME,type=env,target=VAR` (or mount it as a file and use the image's `*_FILE` variable). Rotate any secret that was already committed.",
		Severity:    Warning,
		Kinds:       []Kind{container, build},
		Refs:        []string{quadletRef("environment"), quadletRef("secret"), "https://docs.podman.io/en/latest/markdown/podman-secret-create.1.html"},
		Check: func(s *quadlet.Spec) []Finding {
			var out []Finding
			for _, v := range s.Get("env") {
				key, value, _ := strings.Cut(v.Value, "=")
				if secretEnv(key, value) {
					// The value is never echoed.
					out = append(out, at("QS014", Warning, quadlet.Val{File: v.File, Line: v.Line}, "secret-looking variable %s=*** set in plain text in %s; use `podman secret create` and Secret=name,type=env,target=%s", key, v.Source, key))
				}
			}
			return out
		},
	})
}
