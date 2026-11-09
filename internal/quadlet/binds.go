package quadlet

import (
	"path"
	"strings"
)

// Placeholders used when expanding specifiers, so output is deterministic.
const (
	HomePlaceholder    = "/home/<user>"
	RuntimePlaceholder = "/run/user/<uid>"
)

// Bind is a host path mounted into the container, from Volume=, Mount= or
// their PodmanArgs equivalents.
type Bind struct {
	Val
	Source   string   // as written, e.g. "%h/data"
	Path     string   // expanded and cleaned for matching, e.g. "/home/<user>/data"
	Dest     string   // path inside the container
	Options  []string // mount options
	ReadOnly bool
	Relabel  string // "z", "Z" or ""
}

const specifiers = "htSCELTV"

// IsBindSource reports whether a volume source is a host path rather than a
// named volume.
func IsBindSource(src string) bool {
	if src == "" || strings.HasSuffix(src, ".volume") {
		return false
	}
	switch src[0] {
	case '/', '.', '~':
		return true
	case '%':
		return len(src) > 1 && strings.IndexByte(specifiers, src[1]) >= 0
	}
	return false
}

// ExpandPath expands systemd specifiers and ~ for matching only, and
// normalises /home/NAME and /run/user/UID to their placeholders.
func ExpandPath(src string, mode Mode) string {
	home := func(rootful, rootless string) string {
		if mode.Rootless() {
			return HomePlaceholder + rootless
		}
		return rootful
	}
	p := src
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = HomePlaceholder + p[1:]
	}
	p = strings.NewReplacer(
		"%%", "%",
		"%h", HomePlaceholder,
		"%t", RuntimePlaceholder,
		"%S", home("/var/lib", "/.local/state"),
		"%C", home("/var/cache", "/.cache"),
		"%E", home("/etc", "/.config"),
		"%L", home("/var/log", "/.local/state/log"),
		"%T", "/tmp",
		"%V", "/var/tmp",
	).Replace(p)
	if !strings.HasPrefix(p, "/") {
		return p
	}
	p = path.Clean(p)
	parts := strings.Split(p, "/")
	if len(parts) >= 3 && parts[1] == "home" {
		parts[2] = "<user>"
	}
	if len(parts) >= 4 && parts[1] == "run" && parts[2] == "user" {
		parts[3] = "<uid>"
	}
	return strings.Join(parts, "/")
}

// Under reports whether p equals base or lies below it.
func Under(p, base string) bool {
	if base == "/" {
		return strings.HasPrefix(p, "/")
	}
	return p == base || strings.HasPrefix(p, base+"/")
}

func (s *Spec) binds() []Bind {
	var out []Bind
	for _, v := range s.Get("volume") {
		parts := strings.Split(v.Value, ":")
		if len(parts) < 2 || !IsBindSource(parts[0]) {
			continue
		}
		b := Bind{Val: v, Source: parts[0], Path: ExpandPath(parts[0], s.Mode), Dest: parts[1]}
		if len(parts) > 2 {
			b.Options = strings.Split(parts[2], ",")
		}
		for _, o := range b.Options {
			switch o {
			case "ro", "readonly":
				b.ReadOnly = true
			case "z", "Z":
				b.Relabel = o
			}
		}
		out = append(out, b)
	}
	for _, v := range s.Get("mount") {
		b := Bind{Val: v}
		typ := ""
		for _, f := range strings.Split(v.Value, ",") {
			k, val, hasVal := strings.Cut(strings.TrimSpace(f), "=")
			b.Options = append(b.Options, f)
			switch k {
			case "type":
				typ = val
			case "src", "source":
				b.Source = val
			case "dst", "destination", "target":
				b.Dest = val
			case "ro", "readonly":
				b.ReadOnly = !hasVal || val == "true" || val == "1"
			case "z", "Z":
				b.Relabel = k
			case "relabel":
				switch val {
				case "shared":
					b.Relabel = "z"
				case "private":
					b.Relabel = "Z"
				}
			}
		}
		if (typ != "bind" && typ != "glob") || b.Source == "" {
			continue
		}
		b.Path = ExpandPath(b.Source, s.Mode)
		out = append(out, b)
	}
	return out
}
