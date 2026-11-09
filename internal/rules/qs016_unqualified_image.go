package rules

import (
	"strings"

	"github.com/ebourgess/quadsec/internal/quadlet"
)

func init() {
	register(Rule{
		ID:          "QS016",
		Name:        "unqualified-image-name",
		Summary:     "The image name does not include a registry.",
		Rationale:   "A short name such as `nginx` is resolved through the unqualified-search registries in registries.conf, so the image can come from a registry you did not intend, and an attacker who controls an earlier registry in the search order can spoof it. `AutoUpdate=registry` also requires a fully-qualified name.",
		Remediation: "Write the registry explicitly, for example `Image=docker.io/library/nginx:1.27` instead of `Image=nginx:1.27`.",
		Severity:    Warning,
		Kinds:       []Kind{container, image, build},
		Refs:        []string{quadletRef("image"), "https://github.com/containers/image/blob/main/docs/containers-registries.conf.5.md"},
		Check: func(s *quadlet.Spec) []Finding {
			key := "Image"
			if s.Kind == build {
				key = "ImageTag"
			}
			entries := s.Values(key)
			if s.Kind != build && len(entries) > 1 {
				entries = entries[len(entries)-1:]
			}
			var out []Finding
			for _, e := range entries {
				ref, ok := parseImage(e.Value)
				if !ok || ref.Qualified {
					continue
				}
				example := "docker.io/" + ref.Name
				if s.Kind == build {
					example = "localhost/" + ref.Name
				} else if !strings.Contains(ref.Name, "/") {
					example = "docker.io/library/" + ref.Name
				}
				out = append(out, atEntry("QS016", Warning, e, "image name %q is not fully qualified: short names can resolve to an unintended registry; name the registry explicitly (e.g. %s)", e.Value, example))
			}
			return out
		},
	})
}
