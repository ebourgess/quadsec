package rules

import (
	"path"
	"strings"

	"github.com/ebourgess/quadsec/internal/quadlet"
)

// dangerousDevice reports whether a host device gives raw access to memory,
// I/O ports or a whole disk.
func dangerousDevice(dev string) bool {
	switch dev {
	case "/dev/mem", "/dev/kmem", "/dev/port":
		return true
	}
	for _, p := range []string{"/dev/sd", "/dev/nvme", "/dev/vd", "/dev/xvd"} {
		if strings.HasPrefix(dev, p) {
			return true
		}
	}
	return false
}

func init() {
	register(Rule{
		ID:          "QS021",
		Name:        "host-device-exposed",
		Summary:     "A host device is passed into the container.",
		Rationale:   "Device nodes bypass filesystem permissions and namespaces. Raw disks (/dev/sd*, /dev/nvme*, ...) and /dev/mem, /dev/kmem or /dev/port give direct access to the host's data and memory (error); any other device widens the kernel attack surface (warning).",
		Remediation: "Remove `AddDevice=` / `--device` unless the workload needs the hardware. Never pass raw disks or memory devices; mount a filesystem path instead. Suppress with a reason for devices that are required (for example a GPU or /dev/fuse).",
		Severity:    Warning,
		Kinds:       []Kind{container, build},
		Refs:        []string{quadletRef("adddevice"), runRef("device-host-device-container-device-permissions")},
		Check: func(s *quadlet.Spec) []Finding {
			var out []Finding
			for _, v := range s.Get("device") {
				// A leading "-" marks the device as optional.
				dev := base(strings.TrimPrefix(v.Value, "-"))
				if strings.HasPrefix(dev, "/") {
					dev = path.Clean(dev)
				}
				if dangerousDevice(dev) {
					out = append(out, at("QS021", Error, v, "host device %s exposed: raw access to host memory or disks bypasses all container isolation; remove it", dev))
				} else {
					out = append(out, at("QS021", Warning, v, "host device %s exposed to the container; remove it unless the workload needs the hardware", dev))
				}
			}
			return out
		},
	})
}
