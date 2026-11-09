// Package quadlet turns Quadlet unit files into a Spec that rules can query:
// discovery, drop-in merging, mode detection and PodmanArgs normalisation.
package quadlet

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ebourgess/quadsec/internal/unitfile"
)

// Lintable reports whether path has a Quadlet unit extension.
func Lintable(path string) bool {
	return unitfile.KindFromPath(path) != unitfile.KindUnknown
}

// Discover expands files and directories into the unit files to lint.
// Directories are walked recursively, skipping drop-in (.d), hidden and
// vendor directories. A drop-in .conf file given explicitly resolves to the
// units next to its directory that it applies to. Explicit files that are not
// Quadlet units are returned in skipped.
func Discover(paths []string) (units, skipped []string, err error) {
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			units = append(units, p)
		}
	}
	for _, root := range paths {
		info, err := os.Stat(root)
		if err != nil {
			return nil, nil, err
		}
		if !info.IsDir() {
			switch {
			case Lintable(root):
				add(root)
			case filepath.Ext(root) == ".conf":
				owners := dropinOwners(root)
				if len(owners) == 0 {
					skipped = append(skipped, root)
				}
				for _, o := range owners {
					add(o)
				}
			default:
				skipped = append(skipped, root)
			}
			continue
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := d.Name()
			if d.IsDir() {
				if p != root && (strings.HasPrefix(name, ".") || name == "vendor" || strings.HasSuffix(name, ".d")) {
					return filepath.SkipDir
				}
				return nil
			}
			if Lintable(p) {
				add(p)
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}
	return units, skipped, nil
}

// dropinOwners returns the units a drop-in file applies to.
func dropinOwners(conf string) []string {
	dropinDir := filepath.Base(filepath.Dir(conf))
	unitDir := filepath.Dir(filepath.Dir(conf))
	entries, err := os.ReadDir(unitDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !Lintable(e.Name()) {
			continue
		}
		for _, d := range DropinDirs(e.Name()) {
			if d == dropinDir {
				out = append(out, filepath.Join(unitDir, e.Name()))
				break
			}
		}
	}
	return out
}

// DropinDirs returns the drop-in directory names for a unit file name, in
// increasing priority. For foo-bar.container: container.d, foo-.container.d,
// foo-bar.container.d. A template instance foo@inst.container also gets
// foo@.container.d just below its own directory.
func DropinDirs(unitName string) []string {
	ext := filepath.Ext(unitName)
	base := strings.TrimSuffix(unitName, ext)
	dirs := []string{strings.TrimPrefix(ext, ".") + ".d"}
	prefix, instance, isTemplate := strings.Cut(base, "@")
	for i := 0; i < len(prefix); i++ {
		if prefix[i] == '-' && prefix[:i+1] != base {
			dirs = append(dirs, prefix[:i+1]+ext+".d")
		}
	}
	if isTemplate && instance != "" {
		dirs = append(dirs, prefix+"@"+ext+".d")
	}
	return append(dirs, unitName+".d")
}

// LoadUnit parses the unit at path and, when dropins is set, merges the
// drop-in files found next to it.
func LoadUnit(path string, dropins bool) (*unitfile.Unit, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	u, err := unitfile.Parse(path, f)
	if err != nil || !dropins {
		return u, err
	}
	byName := map[string]string{}
	for _, d := range DropinDirs(filepath.Base(path)) {
		matches, _ := filepath.Glob(filepath.Join(filepath.Dir(path), d, "*.conf"))
		for _, m := range matches {
			byName[filepath.Base(m)] = m
		}
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		df, err := os.Open(byName[n])
		if err != nil {
			return nil, err
		}
		d, err := unitfile.Parse(byName[n], df)
		df.Close()
		if err != nil {
			return nil, err
		}
		u.Merge(d)
	}
	return u, nil
}
