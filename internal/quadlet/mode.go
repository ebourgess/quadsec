package quadlet

import (
	"path/filepath"
	"strings"
)

// Mode says whether a unit runs under rootful or rootless Podman.
type Mode int

const (
	// ModeUnknown is treated as rootful, the stricter case.
	ModeUnknown Mode = iota
	ModeRootful
	ModeRootless
)

// Rootless reports whether the unit is known to be rootless.
func (m Mode) Rootless() bool { return m == ModeRootless }

// String returns the effective mode: unknown is reported as rootful.
func (m Mode) String() string {
	if m == ModeRootless {
		return "rootless"
	}
	return "rootful"
}

// ParseMode parses a --mode value. "auto" yields ModeUnknown and ok.
func ParseMode(s string) (m Mode, auto, ok bool) {
	switch s {
	case "auto":
		return ModeUnknown, true, true
	case "rootful":
		return ModeRootful, false, true
	case "rootless":
		return ModeRootless, false, true
	}
	return ModeUnknown, false, false
}

// DetectMode guesses the mode from where the unit file lives.
func DetectMode(path string) Mode {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	p := filepath.ToSlash(path)
	for _, s := range []string{"/.config/containers/systemd/", "/etc/containers/systemd/users/", "/usr/share/containers/systemd/users/"} {
		if strings.Contains(p, s) {
			return ModeRootless
		}
	}
	for _, s := range []string{"/etc/containers/systemd/", "/usr/share/containers/systemd/", "/run/containers/systemd/"} {
		if strings.HasPrefix(p, s) {
			return ModeRootful
		}
	}
	return ModeUnknown
}
