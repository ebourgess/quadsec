package rules

import "github.com/ebourgess/quadsec/internal/quadlet"

func init() {
	register(Rule{
		ID:          "QS017",
		Name:        "mutable-image-tag",
		Summary:     "The image has no tag or uses the mutable `latest` tag.",
		Rationale:   "`latest` (or no tag at all) means the content of the image changes whenever it is pulled: restarts are not reproducible, rollbacks are hard, and a compromised upstream tag is deployed without review.",
		Remediation: "Pin a version tag (`:1.27`) or, for full immutability, a digest (`@sha256:...`). With `AutoUpdate=registry` a floating tag is intentional; prefer a minor-version tag so updates stay within one release line.",
		Severity:    Warning,
		Kinds:       []Kind{container, image},
		Refs:        []string{quadletRef("image"), quadletRef("autoupdate"), "https://docs.podman.io/en/latest/markdown/podman-auto-update.1.html"},
		Check: func(s *quadlet.Spec) []Finding {
			e, ok := s.Last("Image")
			if !ok {
				return nil
			}
			ref, ok := parseImage(e.Value)
			if !ok || ref.Digest != "" || (ref.Tag != "" && ref.Tag != "latest") {
				return nil
			}
			if au, ok := s.Last("AutoUpdate"); ok && au.Value == "registry" {
				return []Finding{atEntry("QS017", Note, e, "image follows a floating tag with AutoUpdate=registry; consider pinning a minor version (e.g. :1.27) so updates stay within one release line")}
			}
			if ref.Tag == "" {
				return []Finding{atEntry("QS017", Warning, e, "image has no tag, which means the mutable \":latest\"; pin a version or digest")}
			}
			return []Finding{atEntry("QS017", Warning, e, "image uses mutable tag \":latest\"; pin a version or digest")}
		},
	})
}
