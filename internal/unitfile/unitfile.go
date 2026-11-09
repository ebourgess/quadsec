// Package unitfile parses systemd-style unit files as described in
// systemd.syntax(7), keeping the file and line of every entry.
package unitfile

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
)

// Kind is the Quadlet unit type, derived from the file extension.
type Kind string

const (
	KindUnknown   Kind = ""
	KindContainer Kind = "container"
	KindPod       Kind = "pod"
	KindBuild     Kind = "build"
	KindVolume    Kind = "volume"
	KindKube      Kind = "kube"
	KindNetwork   Kind = "network"
	KindImage     Kind = "image"
	KindArtifact  Kind = "artifact"
)

// Kinds lists every Quadlet unit kind.
var Kinds = []Kind{KindContainer, KindPod, KindBuild, KindVolume, KindKube, KindNetwork, KindImage, KindArtifact}

// KindFromPath returns the unit kind for a file name, or KindUnknown.
func KindFromPath(path string) Kind {
	ext := strings.TrimPrefix(filepath.Ext(path), ".")
	for _, k := range Kinds {
		if string(k) == ext {
			return k
		}
	}
	return KindUnknown
}

// Entry is one Key=Value assignment and where it came from.
type Entry struct {
	Section, Key, Value string
	File                string
	Line                int
}

// Comment is a full-line comment, without its leading marker.
type Comment struct {
	Text string
	File string
	Line int
}

// Section records where a [Section] header appeared.
type Section struct {
	Name string
	File string
	Line int
}

// Skipped describes a line the tolerant parser could not use.
type Skipped struct {
	File   string
	Line   int
	Reason string
}

// Unit is a parsed unit file, possibly merged with drop-ins.
type Unit struct {
	Path     string
	Kind     Kind
	Entries  []Entry
	Comments []Comment
	Sections []Section
	Skipped  []Skipped
}

func isComment(trimmed string) bool {
	return strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";")
}

// Parse reads a unit file. It is tolerant: malformed lines are recorded in
// Unit.Skipped and otherwise ignored. The only error is a read error.
func Parse(path string, r io.Reader) (*Unit, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	u := &Unit{Path: path, Kind: KindFromPath(path)}
	lines := strings.Split(string(data), "\n")
	comment := func(i int, trimmed string) {
		u.Comments = append(u.Comments, Comment{Text: strings.TrimSpace(trimmed[1:]), File: path, Line: i + 1})
	}
	section := ""
	for i := 0; i < len(lines); i++ {
		cur := strings.TrimSuffix(lines[i], "\r")
		trimmed := strings.TrimSpace(cur)
		if trimmed == "" {
			continue
		}
		if isComment(trimmed) {
			comment(i, trimmed)
			continue
		}
		start := i + 1
		var b strings.Builder
		for strings.HasSuffix(cur, "\\") {
			b.WriteString(cur[:len(cur)-1])
			b.WriteByte(' ')
			cur = ""
			for i+1 < len(lines) {
				i++
				next := strings.TrimSuffix(lines[i], "\r")
				if t := strings.TrimSpace(next); isComment(t) {
					comment(i, t)
					continue
				}
				cur = next
				break
			}
		}
		b.WriteString(cur)
		line := strings.TrimSpace(b.String())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			u.Sections = append(u.Sections, Section{Name: section, File: path, Line: start})
			continue
		}
		eq := strings.IndexByte(line, '=')
		switch {
		case eq <= 0:
			u.Skipped = append(u.Skipped, Skipped{File: path, Line: start, Reason: "not a Key=Value assignment"})
		case section == "":
			u.Skipped = append(u.Skipped, Skipped{File: path, Line: start, Reason: "assignment outside of a section"})
		default:
			u.Entries = append(u.Entries, Entry{
				Section: section,
				Key:     strings.TrimSpace(line[:eq]),
				Value:   strings.TrimSpace(line[eq+1:]),
				File:    path,
				Line:    start,
			})
		}
	}
	return u, nil
}

// Merge appends a drop-in on top of u. Later entries override or extend
// earlier ones through Values and Last.
func (u *Unit) Merge(dropin *Unit) {
	u.Entries = append(u.Entries, dropin.Entries...)
	u.Comments = append(u.Comments, dropin.Comments...)
	u.Sections = append(u.Sections, dropin.Sections...)
	u.Skipped = append(u.Skipped, dropin.Skipped...)
}

// Values returns every assignment of key in section with list semantics:
// an empty assignment resets the list built so far.
func (u *Unit) Values(section, key string) []Entry {
	var out []Entry
	for _, e := range u.Entries {
		if e.Section != section || e.Key != key {
			continue
		}
		if e.Value == "" {
			out = nil
			continue
		}
		out = append(out, e)
	}
	return out
}

// Last returns the final assignment of key in section (last one wins).
func (u *Unit) Last(section, key string) (Entry, bool) {
	v := u.Values(section, key)
	if len(v) == 0 {
		return Entry{}, false
	}
	return v[len(v)-1], true
}

// ParseBool parses a systemd boolean.
func ParseBool(s string) (val, ok bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "yes", "true", "on":
		return true, true
	case "0", "no", "false", "off":
		return false, true
	}
	return false, false
}

// Bool returns the last assignment of key as a systemd boolean. set is false
// when the key is absent or not a valid boolean.
func (u *Unit) Bool(section, key string) (val, set bool, e Entry) {
	e, ok := u.Last(section, key)
	if !ok {
		return false, false, Entry{}
	}
	val, set = ParseBool(e.Value)
	return val, set, e
}
