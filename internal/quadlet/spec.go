package quadlet

import (
	"strings"

	"github.com/ebourgess/quadsec/internal/unitfile"
)

// Val is one normalised setting with the provenance of the entry that set it.
type Val struct {
	Value  string
	Source string // how it was written, e.g. "AddCapability=SYS_ADMIN" or "PodmanArgs --cap-add SYS_ADMIN"
	File   string
	Line   int
}

// Spec is the effective configuration of one unit (base file plus drop-ins).
// Settings from dedicated keys and from PodmanArgs= are normalised into the
// same lists, so rules see them the same way.
type Spec struct {
	Unit      *unitfile.Unit
	Path      string
	Kind      unitfile.Kind
	Mode      Mode
	NoSELinux bool // --no-selinux: the host does not use SELinux
	Binds     []Bind

	settings map[string][]Val
}

var sectionNames = map[unitfile.Kind]string{
	unitfile.KindContainer: "Container",
	unitfile.KindPod:       "Pod",
	unitfile.KindBuild:     "Build",
	unitfile.KindVolume:    "Volume",
	unitfile.KindKube:      "Kube",
	unitfile.KindNetwork:   "Network",
	unitfile.KindImage:     "Image",
	unitfile.KindArtifact:  "Artifact",
}

// keySettings maps dedicated keys that carry a value straight through.
var keySettings = []struct{ key, name string }{
	{"Network", "network"},
	{"UserNS", "userns"},
	{"Volume", "volume"},
	{"Mount", "mount"},
	{"AddDevice", "device"},
	{"PublishPort", "publish"},
	{"User", "user"},
	{"Memory", "memory"},
}

// NewSpec builds the effective spec for a parsed (and merged) unit.
func NewSpec(u *unitfile.Unit, mode Mode, noSELinux bool) *Spec {
	s := &Spec{Unit: u, Path: u.Path, Kind: u.Kind, Mode: mode, NoSELinux: noSELinux, settings: map[string][]Val{}}
	switch s.Kind {
	case unitfile.KindContainer, unitfile.KindPod, unitfile.KindBuild, unitfile.KindKube:
		s.normalise()
	}
	s.Binds = s.binds()
	return s
}

func (s *Spec) add(name, value, source string, e unitfile.Entry) {
	s.settings[name] = append(s.settings[name], Val{Value: value, Source: source, File: e.File, Line: e.Line})
}

func (s *Spec) normalise() {
	for _, ks := range keySettings {
		for _, e := range s.Values(ks.key) {
			s.add(ks.name, e.Value, ks.key+"="+e.Value, e)
		}
	}
	for _, kc := range []struct{ key, name string }{{"AddCapability", "cap-add"}, {"DropCapability", "cap-drop"}} {
		for _, e := range s.Values(kc.key) {
			for _, c := range strings.Fields(e.Value) {
				s.add(kc.name, NormCap(c), kc.key+"="+c, e)
			}
		}
	}
	for _, e := range s.Values("Environment") {
		for _, kv := range Split(e.Value) {
			s.add("env", kv, "Environment=", e)
		}
	}
	if v, set, e := s.Bool("ReadOnly"); set {
		s.add("read-only", boolString(v), "ReadOnly="+e.Value, e)
	}
	if v, set, e := s.Bool("SecurityLabelDisable"); set && v {
		s.add("security-opt", "label=disable", "SecurityLabelDisable="+e.Value, e)
	}
	if v, set, e := s.Bool("NoNewPrivileges"); set && v {
		s.add("security-opt", "no-new-privileges", "NoNewPrivileges="+e.Value, e)
	}
	for _, ko := range []struct{ key, opt string }{{"SecurityLabelType", "label=type:"}, {"SeccompProfile", "seccomp="}, {"AppArmor", "apparmor="}} {
		if e, ok := s.Last(ko.key); ok {
			s.add("security-opt", ko.opt+e.Value, ko.key+"="+e.Value, e)
		}
	}
	for _, e := range s.Values("PodmanArgs") {
		for _, f := range parseArgs(Split(e.Value)) {
			v := f.value
			switch f.name {
			case "cap-add", "cap-drop":
				for _, c := range strings.Split(v, ",") {
					s.add(f.name, NormCap(c), "PodmanArgs "+f.display, e)
				}
				continue
			case "security-opt":
				v = normSecurityOpt(v)
			case "env":
				// Never carry a possible secret value into a display string.
				s.add(f.name, v, "PodmanArgs --env", e)
				continue
			}
			s.add(f.name, v, "PodmanArgs "+f.display, e)
		}
	}
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// NormCap upper-cases a capability name and strips the CAP_ prefix.
func NormCap(c string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
}

// normSecurityOpt rewrites the legacy "label:disable" form to "label=disable".
func normSecurityOpt(v string) string {
	if i := strings.IndexAny(v, "=:"); i >= 0 && v[i] == ':' {
		return v[:i] + "=" + v[i+1:]
	}
	return v
}

// Section returns the name of the unit's main section, e.g. "Container".
func (s *Spec) Section() string { return sectionNames[s.Kind] }

// Values returns the list value of a key in the main section.
func (s *Spec) Values(key string) []unitfile.Entry { return s.Unit.Values(s.Section(), key) }

// Last returns the last assignment of a key in the main section.
func (s *Spec) Last(key string) (unitfile.Entry, bool) { return s.Unit.Last(s.Section(), key) }

// Bool returns a boolean key of the main section.
func (s *Spec) Bool(key string) (val, set bool, e unitfile.Entry) {
	return s.Unit.Bool(s.Section(), key)
}

// Get returns the normalised values of a setting, e.g. "cap-add", "network"
// or "security-opt", from both dedicated keys and PodmanArgs.
func (s *Spec) Get(name string) []Val { return s.settings[name] }

// Missing returns where to report a setting that is absent: the main section
// header of the base unit file, or line 1.
func (s *Spec) Missing() (file string, line int) {
	for _, sec := range s.Unit.Sections {
		if sec.Name == s.Section() && sec.File == s.Path {
			return sec.File, sec.Line
		}
	}
	return s.Path, 1
}

// SELinuxDisabled reports whether the unit turns off SELinux separation.
func (s *Spec) SELinuxDisabled() bool {
	for _, v := range s.Get("security-opt") {
		if v.Value == "label=disable" {
			return true
		}
	}
	return false
}
