package rules

import "strings"

// imageRef is a parsed container image reference.
type imageRef struct {
	Name      string // without tag and digest
	Tag       string
	Digest    string
	Qualified bool // the first component is a registry host
}

var transports = []string{"oci:", "oci-archive:", "docker-archive:", "docker-daemon:", "dir:", "containers-storage:", "sif:"}

// parseImage parses an Image= value. ok is false for references quadsec does
// not judge: other Quadlet units (*.image, *.build), non-registry transports
// and values built from specifiers or variables.
func parseImage(v string) (ref imageRef, ok bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "docker://")
	if v == "" || strings.HasSuffix(v, ".image") || strings.HasSuffix(v, ".build") || strings.ContainsAny(v, "%$") {
		return ref, false
	}
	for _, t := range transports {
		if strings.HasPrefix(v, t) {
			return ref, false
		}
	}
	v, ref.Digest, _ = strings.Cut(v, "@")
	slash := strings.LastIndex(v, "/")
	if colon := strings.LastIndex(v, ":"); colon > slash {
		v, ref.Tag = v[:colon], v[colon+1:]
	}
	ref.Name = v
	if first, _, hasSlash := strings.Cut(v, "/"); hasSlash {
		ref.Qualified = strings.ContainsAny(first, ".:") || first == "localhost"
	}
	return ref, true
}
