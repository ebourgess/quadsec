package quadlet

// Options control how a unit is loaded into a Spec.
type Options struct {
	Dropins   bool
	Mode      Mode // ModeUnknown means detect from the path
	NoSELinux bool
}

// Load parses the unit at path, merges its drop-ins and builds its Spec.
func Load(path string, o Options) (*Spec, error) {
	u, err := LoadUnit(path, o.Dropins)
	if err != nil {
		return nil, err
	}
	mode := o.Mode
	if mode == ModeUnknown {
		mode = DetectMode(path)
	}
	return NewSpec(u, mode, o.NoSELinux), nil
}
