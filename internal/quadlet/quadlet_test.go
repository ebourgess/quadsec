package quadlet

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ebourgess/quadsec/internal/testutil"
	"github.com/ebourgess/quadsec/internal/unitfile"
)

func TestSplit(t *testing.T) {
	cases := map[string][]string{
		"":                           nil,
		"  a  b\tc ":                 {"a", "b", "c"},
		`"a b" 'c d' e\ f`:           {"a b", "c d", "e f"},
		`K="v \"q\"" 'it''s' ""`:     {`K=v "q"`, "its", ""},
		`--env "A=1 2" --x='y z' \\`: {"--env", "A=1 2", "--x=y z", `\`},
		`"unterminated quote`:        {"unterminated quote"},
		`trailing\`:                  {`trailing\`},
	}
	for in, want := range cases {
		if got := Split(in); !reflect.DeepEqual(got, want) {
			t.Errorf("Split(%q) = %q, want %q", in, got, want)
		}
	}
}

func newSpec(t *testing.T, name, src string, mode Mode) *Spec {
	t.Helper()
	u, err := unitfile.Parse(name, strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	return NewSpec(u, mode, false)
}

func vals(s *Spec, name string) []string {
	var out []string
	for _, v := range s.Get(name) {
		out = append(out, v.Value)
	}
	return out
}

func TestNormalisation(t *testing.T) {
	s := newSpec(t, "a.container", `[Container]
AddCapability=cap_sys_admin NET_RAW
DropCapability=all
Network=host
UserNS=auto
User=1000
Memory=1g
ReadOnly=yes
NoNewPrivileges=true
SecurityLabelDisable=true
SecurityLabelType=spc_t
SeccompProfile=unconfined
AppArmor=unconfined
Volume=/a:/a
Mount=type=bind,src=/b,dst=/b
AddDevice=/dev/fuse
PublishPort=80:80
Environment=A=1 "B=2 3"
PodmanArgs=--privileged --cap-add=CAP_BPF,mknod --cap-drop NET_RAW --security-opt label:disable --security-opt=seccomp=unconfined
PodmanArgs=--net host --pid=host --ipc host --uts=host --cgroupns=host --userns keep-id
PodmanArgs=-v /c:/c --volume=/d:/d -v/e:/e --mount type=bind,source=/f,target=/f --device /dev/sda
PodmanArgs=-e C=3 --env=D=4 -p 81:81 --publish=82:82 -u 0 --user=1 --read-only=false -m 1g --memory 2g
PodmanArgs=--unknown value --cpus=2 -x -- positional --memory
`, ModeUnknown)
	want := map[string][]string{
		"privileged":   {"true"},
		"cap-add":      {"SYS_ADMIN", "NET_RAW", "BPF", "MKNOD"},
		"cap-drop":     {"ALL", "NET_RAW"},
		"security-opt": {"label=disable", "no-new-privileges", "label=type:spc_t", "seccomp=unconfined", "apparmor=unconfined", "label=disable", "seccomp=unconfined"},
		"network":      {"host", "host"},
		"pid":          {"host"},
		"ipc":          {"host"},
		"uts":          {"host"},
		"cgroupns":     {"host"},
		"userns":       {"auto", "keep-id"},
		"volume":       {"/a:/a", "/c:/c", "/d:/d", "/e:/e"},
		"mount":        {"type=bind,src=/b,dst=/b", "type=bind,source=/f,target=/f"},
		"device":       {"/dev/fuse", "/dev/sda"},
		"env":          {"A=1", "B=2 3", "C=3", "D=4"},
		"publish":      {"80:80", "81:81", "82:82"},
		"user":         {"1000", "0", "1"},
		"read-only":    {"true", "false"},
		"memory":       {"1g", "1g", "2g"},
	}
	for name, w := range want {
		if got := vals(s, name); !reflect.DeepEqual(got, w) {
			t.Errorf("%s = %q, want %q", name, got, w)
		}
	}
	if !s.SELinuxDisabled() {
		t.Error("SELinux should be reported as disabled")
	}
	// Provenance: every PodmanArgs value points at its entry.
	for _, v := range s.Get("pid") {
		if v.File != "a.container" || v.Line != 20 || v.Source != "PodmanArgs --pid=host" {
			t.Errorf("pid provenance = %+v", v)
		}
	}
	if v := s.Get("ipc")[0]; v.Source != "PodmanArgs --ipc host" {
		t.Errorf("ipc source = %q", v.Source)
	}
	for _, v := range s.Get("env") {
		if strings.ContainsAny(v.Source, "1234") {
			t.Errorf("env source must not contain the value: %q", v.Source)
		}
	}
	if len(s.Binds) != 6 {
		t.Errorf("binds = %+v", s.Binds)
	}
}

func TestOtherKindsAreNotNormalised(t *testing.T) {
	s := newSpec(t, "a.volume", "[Volume]\nUser=0\nDevice=/dev/sda\n", ModeUnknown)
	if len(s.Get("user")) != 0 || s.SELinuxDisabled() {
		t.Error("volume units have no container settings")
	}
	if s.Section() != "Volume" {
		t.Errorf("section = %q", s.Section())
	}
	if e, ok := s.Last("Device"); !ok || e.Value != "/dev/sda" {
		t.Error("Last should read the main section")
	}
}

func TestBinds(t *testing.T) {
	s := newSpec(t, "a.container", `[Container]
Volume=/srv/data:/data:ro,Z
Volume=%h/app:/app:z
Volume=named:/n
Volume=data.volume:/d
Volume=/anonymous
Volume=./rel:/rel
Mount=type=bind,source=/srv/x,destination=/x,readonly,relabel=private
Mount=type=bind,src=/srv/y,target=/y,ro=false,relabel=shared
Mount=type=glob,src=/srv/z*,dst=/z,Z
Mount=type=volume,src=named,dst=/v
Mount=type=tmpfs,dst=/t
`, ModeUnknown)
	type b struct {
		src, path, dest string
		ro              bool
		relabel         string
	}
	var got []b
	for _, x := range s.Binds {
		got = append(got, b{x.Source, x.Path, x.Dest, x.ReadOnly, x.Relabel})
	}
	want := []b{
		{"/srv/data", "/srv/data", "/data", true, "Z"},
		{"%h/app", "/home/<user>/app", "/app", false, "z"},
		{"./rel", "./rel", "/rel", false, ""},
		{"/srv/x", "/srv/x", "/x", true, "Z"},
		{"/srv/y", "/srv/y", "/y", false, "z"},
		{"/srv/z*", "/srv/z*", "/z", false, "Z"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("binds:\n got %+v\nwant %+v", got, want)
	}
	if s.Binds[0].Line != 2 || s.Binds[3].Line != 8 {
		t.Errorf("bind lines = %d, %d", s.Binds[0].Line, s.Binds[3].Line)
	}
}

func TestExpandPath(t *testing.T) {
	cases := []struct {
		in   string
		mode Mode
		want string
	}{
		{"%h", ModeUnknown, "/home/<user>"},
		{"%h/.ssh/", ModeRootless, "/home/<user>/.ssh"},
		{"~", ModeUnknown, "/home/<user>"},
		{"~/x", ModeUnknown, "/home/<user>/x"},
		{"/home/alice/data", ModeUnknown, "/home/<user>/data"},
		{"/home", ModeUnknown, "/home"},
		{"%t/podman/podman.sock", ModeUnknown, "/run/user/<uid>/podman/podman.sock"},
		{"/run/user/1000/podman", ModeUnknown, "/run/user/<uid>/podman"},
		{"%S/app", ModeRootful, "/var/lib/app"},
		{"%S/app", ModeRootless, "/home/<user>/.local/state/app"},
		{"%C", ModeUnknown, "/var/cache"},
		{"%C", ModeRootless, "/home/<user>/.cache"},
		{"%E/x", ModeUnknown, "/etc/x"},
		{"%E/x", ModeRootless, "/home/<user>/.config/x"},
		{"%L", ModeUnknown, "/var/log"},
		{"%L", ModeRootless, "/home/<user>/.local/state/log"},
		{"%T/x", ModeUnknown, "/tmp/x"},
		{"%V", ModeUnknown, "/var/tmp"},
		{"/etc/../etc//ssh/", ModeUnknown, "/etc/ssh"},
		{"/srv/100%%", ModeUnknown, "/srv/100%"},
		{"./rel", ModeUnknown, "./rel"},
	}
	for _, c := range cases {
		if got := ExpandPath(c.in, c.mode); got != c.want {
			t.Errorf("ExpandPath(%q, %v) = %q, want %q", c.in, c.mode, got, c.want)
		}
	}
}

func TestIsBindSourceAndUnder(t *testing.T) {
	for src, want := range map[string]bool{"/a": true, "./a": true, "~/a": true, "%h": true, "%t/x": true, "%i": false, "%": false,
		"named": false, "data.volume": false, "/srv/x.volume": false, "": false} {
		if got := IsBindSource(src); got != want {
			t.Errorf("IsBindSource(%q) = %v", src, got)
		}
	}
	for _, c := range []struct {
		p, base string
		want    bool
	}{{"/etc", "/etc", true}, {"/etc/ssh", "/etc", true}, {"/etcetera", "/etc", false}, {"/x", "/", true}, {"/", "/", true}, {"/", "/etc", false}} {
		if got := Under(c.p, c.base); got != c.want {
			t.Errorf("Under(%q, %q) = %v", c.p, c.base, got)
		}
	}
}

func TestDetectMode(t *testing.T) {
	cases := map[string]Mode{
		"/home/alice/.config/containers/systemd/web.container":   ModeRootless,
		"/etc/containers/systemd/users/1000/web.container":       ModeRootless,
		"/etc/containers/systemd/users/web.container":            ModeRootless,
		"/usr/share/containers/systemd/users/web.container":      ModeRootless,
		"/etc/containers/systemd/web.container":                  ModeRootful,
		"/usr/share/containers/systemd/sub/web.container":        ModeRootful,
		"/run/containers/systemd/web.container":                  ModeRootful,
		"/srv/repo/quadlets/web.container":                       ModeUnknown,
		"relative/web.container":                                 ModeUnknown,
		"/srv/backup/etc/containers/systemd/web.container":       ModeUnknown,
		"/srv/dotfiles/.config/containers/systemd/web.container": ModeRootless,
	}
	for p, want := range cases {
		if got := DetectMode(filepath.FromSlash(p)); got != want {
			t.Errorf("DetectMode(%q) = %v, want %v", p, got, want)
		}
	}
	if ModeUnknown.String() != "rootful" || ModeRootful.String() != "rootful" || ModeRootless.String() != "rootless" {
		t.Error("unknown mode must be reported as rootful")
	}
	if ModeUnknown.Rootless() || !ModeRootless.Rootless() {
		t.Error("Rootless is wrong")
	}
	for in, want := range map[string]Mode{"auto": ModeUnknown, "rootful": ModeRootful, "rootless": ModeRootless} {
		if m, auto, ok := ParseMode(in); !ok || m != want || auto != (in == "auto") {
			t.Errorf("ParseMode(%q) = %v, %v, %v", in, m, auto, ok)
		}
	}
	if _, _, ok := ParseMode("root"); ok {
		t.Error("ParseMode should reject unknown modes")
	}
}

func TestDropinDirs(t *testing.T) {
	cases := map[string][]string{
		"web.container":         {"container.d", "web.container.d"},
		"foo-bar-baz.container": {"container.d", "foo-.container.d", "foo-bar-.container.d", "foo-bar-baz.container.d"},
		"foo-.pod":              {"pod.d", "foo-.pod.d"},
		"app@.container":        {"container.d", "app@.container.d"},
		"app@blue.container":    {"container.d", "app@.container.d", "app@blue.container.d"},
		"my-app@blue.container": {"container.d", "my-.container.d", "my-app@.container.d", "my-app@blue.container.d"},
	}
	for name, want := range cases {
		if got := DropinDirs(name); !reflect.DeepEqual(got, want) {
			t.Errorf("DropinDirs(%q) = %q, want %q", name, got, want)
		}
	}
}

func dropinDir(t *testing.T) string {
	return filepath.Join(testutil.Root(t), "testdata", "dropins")
}

func TestDropinPrecedence(t *testing.T) {
	dir := dropinDir(t)
	s, err := Load(filepath.Join(dir, "foo-bar.container"), Options{Dropins: true})
	if err != nil {
		t.Fatal(err)
	}
	// container.d < foo-.container.d < foo-bar.container.d, applied in name order.
	if got := vals(s, "env"); !reflect.DeepEqual(got, []string{"LEVEL=container"}) {
		t.Errorf("env = %q", got)
	}
	// Same file name in two directories: only the higher-priority one is read.
	if got := vals(s, "memory"); !reflect.DeepEqual(got, []string{"128m", "2g"}) {
		t.Errorf("memory = %q (container.d/50-override.conf must be masked)", got)
	}
	if e, _ := s.Last("Memory"); e.File != filepath.Join(dir, "foo-.container.d", "50-override.conf") || e.Line != 2 {
		t.Errorf("Memory provenance = %+v", e)
	}
	// Key= in a drop-in resets what the base unit set.
	if got := vals(s, "publish"); !reflect.DeepEqual(got, []string{"8080:80"}) {
		t.Errorf("publish = %q", got)
	}
	// Values added by a drop-in point at the drop-in file and line.
	if len(s.Binds) != 2 {
		t.Fatalf("binds = %+v", s.Binds)
	}
	if b := s.Binds[1]; b.File != filepath.Join(dir, "foo-bar.container.d", "20-socket.conf") || b.Line != 3 {
		t.Errorf("socket bind provenance = %s:%d", b.File, b.Line)
	}
	if file, line := s.Missing(); file != s.Path || line != 1 {
		t.Errorf("Missing() = %s:%d, want the base unit's section header", file, line)
	}

	plain, err := Load(filepath.Join(dir, "foo-bar.container"), Options{Dropins: false})
	if err != nil {
		t.Fatal(err)
	}
	if len(plain.Binds) != 1 || !reflect.DeepEqual(vals(plain, "publish"), []string{"127.0.0.1:8080:80"}) {
		t.Error("--no-dropins must lint the base unit only")
	}
}

func TestTemplateInstanceDropins(t *testing.T) {
	dir := dropinDir(t)
	tmpl, err := Load(filepath.Join(dir, "app@.container"), Options{Dropins: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := vals(tmpl, "env"); !reflect.DeepEqual(got, []string{"LEVEL=container", "FROM=template"}) {
		t.Errorf("template env = %q", got)
	}
	if len(tmpl.Get("privileged")) != 0 || len(tmpl.Get("user")) != 1 {
		t.Error("instance drop-ins must not apply to the template")
	}
	inst, err := Load(filepath.Join(dir, "app@blue.container"), Options{Dropins: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := vals(inst, "env"); !reflect.DeepEqual(got, []string{"LEVEL=container", "FROM=template"}) {
		t.Errorf("instance env = %q", got)
	}
	if len(inst.Get("privileged")) != 1 || len(inst.Get("user")) != 0 {
		t.Error("instance drop-in should add --privileged and reset User=")
	}
}

func TestDiscover(t *testing.T) {
	dir := t.TempDir()
	files := []string{
		"a.container", "b.pod", "c.build", "d.volume", "e.kube", "f.network", "g.image", "h.artifact",
		"notes.txt", "sub/deep/x.container",
		"a.container.d/10.conf", "container.d/00.conf", "a.container.d/trap.container",
		".hidden/y.container", "vendor/z.container", "orphan.d/10.conf",
	}
	for _, f := range files {
		p := filepath.Join(dir, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("[Container]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rel := func(paths []string) []string {
		var out []string
		for _, p := range paths {
			r, _ := filepath.Rel(dir, p)
			out = append(out, filepath.ToSlash(r))
		}
		return out
	}
	units, skipped, err := Discover([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.container", "b.pod", "c.build", "d.volume", "e.kube", "f.network", "g.image", "h.artifact", "sub/deep/x.container"}
	if got := rel(units); !reflect.DeepEqual(got, want) || len(skipped) != 0 {
		t.Errorf("walk = %q (skipped %q), want %q", got, skipped, want)
	}

	// Explicit files: units are kept (and de-duplicated), drop-ins resolve to
	// their units, anything else is skipped.
	units, skipped, err = Discover([]string{
		filepath.Join(dir, "b.pod"), filepath.Join(dir, "b.pod"),
		filepath.Join(dir, "a.container.d", "10.conf"),
		filepath.Join(dir, "container.d", "00.conf"),
		filepath.Join(dir, "orphan.d", "10.conf"),
		filepath.Join(dir, "notes.txt"),
		filepath.Join(dir, ".hidden"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := rel(units), []string{"b.pod", "a.container", ".hidden/y.container"}; !reflect.DeepEqual(got, want) {
		t.Errorf("explicit = %q, want %q", got, want)
	}
	if got, want := rel(skipped), []string{"orphan.d/10.conf", "notes.txt"}; !reflect.DeepEqual(got, want) {
		t.Errorf("skipped = %q, want %q", got, want)
	}

	if _, _, err := Discover([]string{filepath.Join(dir, "missing")}); err == nil {
		t.Error("missing path should be an error")
	}
	if _, err := Load(filepath.Join(dir, "missing.container"), Options{}); err == nil {
		t.Error("loading a missing unit should fail")
	}
}
