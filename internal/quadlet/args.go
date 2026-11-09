package quadlet

import "strings"

// Split tokenizes s like a small shell: whitespace separates words, single
// quotes are literal, double quotes allow backslash escapes, and a backslash
// outside quotes escapes the next character. An unterminated quote runs to
// the end of the string.
func Split(s string) []string {
	var out []string
	var b strings.Builder
	inWord := false
	var quote rune
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			} else {
				b.WriteRune(c)
			}
		case quote == '"':
			switch {
			case c == '"':
				quote = 0
			case c == '\\' && i+1 < len(rs):
				i++
				b.WriteRune(rs[i])
			default:
				b.WriteRune(c)
			}
		case c == '\'' || c == '"':
			quote = c
			inWord = true
		case c == '\\' && i+1 < len(rs):
			i++
			b.WriteRune(rs[i])
			inWord = true
		case c == ' ' || c == '\t' || c == '\n':
			if inWord {
				out = append(out, b.String())
				b.Reset()
				inWord = false
			}
		default:
			b.WriteRune(c)
			inWord = true
		}
	}
	if inWord {
		out = append(out, b.String())
	}
	return out
}

type flagDef struct {
	name string // canonical setting name
	bool bool   // takes no value
}

var longFlags = map[string]flagDef{
	"--privileged":   {"privileged", true},
	"--read-only":    {"read-only", true},
	"--cap-add":      {"cap-add", false},
	"--cap-drop":     {"cap-drop", false},
	"--security-opt": {"security-opt", false},
	"--network":      {"network", false},
	"--net":          {"network", false},
	"--pid":          {"pid", false},
	"--ipc":          {"ipc", false},
	"--uts":          {"uts", false},
	"--cgroupns":     {"cgroupns", false},
	"--userns":       {"userns", false},
	"--volume":       {"volume", false},
	"--mount":        {"mount", false},
	"--device":       {"device", false},
	"--env":          {"env", false},
	"--publish":      {"publish", false},
	"--user":         {"user", false},
	"--memory":       {"memory", false},
}

var shortFlags = map[byte]string{'v': "volume", 'e': "env", 'p': "publish", 'u': "user", 'm': "memory"}

type parsedFlag struct {
	name, value, display string
}

// parseArgs extracts the flags quadsec understands from a PodmanArgs token
// list, accepting both --flag=value and --flag value.
func parseArgs(tokens []string) []parsedFlag {
	var out []parsedFlag
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if strings.HasPrefix(t, "--") {
			flag, val, hasVal := strings.Cut(t, "=")
			def, ok := longFlags[flag]
			if !ok {
				continue
			}
			switch {
			case def.bool:
				if !hasVal {
					val = "true"
				}
				val = strings.ToLower(val)
			case !hasVal:
				if i+1 >= len(tokens) {
					continue
				}
				i++
				val = tokens[i]
				t += " " + val
			}
			out = append(out, parsedFlag{def.name, val, t})
			continue
		}
		if len(t) < 2 || t[0] != '-' {
			continue
		}
		name, ok := shortFlags[t[1]]
		if !ok {
			continue
		}
		val := strings.TrimPrefix(t[2:], "=")
		if len(t) == 2 {
			if i+1 >= len(tokens) {
				continue
			}
			i++
			val = tokens[i]
			t += " " + val
		}
		out = append(out, parsedFlag{name, val, t})
	}
	return out
}
