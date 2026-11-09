// Package ignore handles quadsec:ignore suppression comments.
package ignore

import (
	"fmt"
	"strings"

	"github.com/ebourgess/quadsec/internal/unitfile"
)

// Problem is an invalid ignore comment, reported as QS000.
type Problem struct {
	File    string
	Line    int
	Message string
}

type lineKey struct {
	file string
	line int
}

// Set holds the suppressions of one merged unit.
type Set struct {
	file     map[string]bool
	line     map[lineKey]map[string]bool
	Problems []Problem
}

// Build collects the ignore comments of a unit and its drop-ins.
//
//	# quadsec:ignore QS013,QS018 -- reason       suppresses the entry on the next line
//	# quadsec:ignore-file QS018 -- reason        suppresses for the whole merged unit
//
// known reports whether a rule ID exists; unknown IDs become Problems, as do
// comments without a reason when requireReason is set.
func Build(u *unitfile.Unit, known func(id string) bool, requireReason bool) *Set {
	s := &Set{file: map[string]bool{}, line: map[lineKey]map[string]bool{}}
	isComment := map[lineKey]bool{}
	for _, c := range u.Comments {
		isComment[lineKey{c.File, c.Line}] = true
	}
	for _, c := range u.Comments {
		rest, ok := strings.CutPrefix(c.Text, "quadsec:ignore")
		if !ok {
			continue
		}
		fileWide := false
		if r, ok := strings.CutPrefix(rest, "-file"); ok {
			fileWide, rest = true, r
		}
		problem := func(format string, a ...any) {
			s.Problems = append(s.Problems, Problem{File: c.File, Line: c.Line, Message: fmt.Sprintf(format, a...)})
		}
		if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
			problem("unrecognised directive %q; use quadsec:ignore or quadsec:ignore-file", "quadsec:ignore"+strings.Fields(rest)[0])
			continue
		}
		idPart, reason, _ := strings.Cut(rest, "--")
		ids := strings.FieldsFunc(idPart, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
		if len(ids) == 0 {
			problem("ignore comment names no rule ID")
			continue
		}
		if requireReason && strings.TrimSpace(reason) == "" {
			problem("ignore comment has no reason; add one after \" -- \"")
		}
		// The comment applies to the first non-comment line below it.
		target := lineKey{c.File, c.Line + 1}
		for isComment[target] {
			target.line++
		}
		for _, id := range ids {
			id = strings.ToUpper(id)
			if !known(id) {
				problem("ignore comment names unknown rule %s", id)
				continue
			}
			if fileWide {
				s.file[id] = true
				continue
			}
			if s.line[target] == nil {
				s.line[target] = map[string]bool{}
			}
			s.line[target][id] = true
		}
	}
	return s
}

// Suppressed reports whether a finding of ruleID at file:line is ignored.
func (s *Set) Suppressed(ruleID, file string, line int) bool {
	return s.file[ruleID] || s.line[lineKey{file, line}][ruleID]
}
