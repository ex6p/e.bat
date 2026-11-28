package main

import (
	"os"
	"strings"
)

// vars holds shell-like variables (e.g. wordlist, target).
var vars = map[string]string{}

// commonWordlists are probed at startup to auto-set $wordlist.
var commonWordlists = []string{
	"/usr/share/wordlists/rockyou.txt",
	"/usr/share/wordlists/rockyou.txt.gz",
	"/usr/share/seclists/Discovery/Web-Content/common.txt",
	"/usr/share/wordlists/dirb/common.txt",
	"/usr/share/wordlists/fasttrack.txt",
}

func initDefaults() {
	for _, p := range commonWordlists {
		if _, err := os.Stat(p); err == nil {
			vars["wordlist"] = p
			return
		}
	}
}

// expand substitutes $name and ${name} using vars. Unknown vars are left intact.
func expand(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '$' {
			b.WriteByte(s[i])
			i++
			continue
		}
		// ${name}
		if i+1 < len(s) && s[i+1] == '{' {
			if end := strings.IndexByte(s[i+2:], '}'); end >= 0 {
				name := s[i+2 : i+2+end]
				if v, ok := vars[name]; ok {
					b.WriteString(v)
				} else {
					b.WriteString(s[i : i+2+end+1])
				}
				i = i + 2 + end + 1
				continue
			}
		}
		// $name
		j := i + 1
		for j < len(s) && (isAlnum(s[j]) || s[j] == '_') {
			j++
		}
		if j > i+1 {
			name := s[i+1 : j]
			if v, ok := vars[name]; ok {
				b.WriteString(v)
			} else {
				b.WriteString(s[i:j])
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func isAlnum(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// parseAssign recognizes a shell-style "name=value" assignment.
// Returns ok=false for anything that is not a plain assignment (e.g. "a==b").
func parseAssign(line string) (name, val string, ok bool) {
	i := strings.IndexByte(line, '=')
	if i <= 0 {
		return "", "", false
	}
	name = line[:i]
	if !isAlnum(name[0]) || name[0] >= '0' && name[0] <= '9' {
		return "", "", false
	}
	for k := 1; k < len(name); k++ {
		if !isAlnum(name[k]) {
			return "", "", false
		}
	}
	if strings.HasPrefix(line[i:], "==") {
		return "", "", false
	}
	return name, line[i+1:], true
}

// expandTemplate replaces {name} placeholders with variable values.
// Unknown placeholders are left intact.
func expandTemplate(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '{' {
			if end := strings.IndexByte(s[i+1:], '}'); end >= 0 {
				name := s[i+1 : i+1+end]
				if v, ok := vars[name]; ok {
					b.WriteString(v)
				} else {
					b.WriteString(s[i : i+1+end+1])
				}
				i = i + 1 + end + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// findTool locates a tool by name, command, or "category/tool" path.
func findTool(q string) (Tool, bool) {
	ql := strings.ToLower(q)
	if i := strings.IndexByte(ql, '/'); i > 0 {
		cat, name := ql[:i], ql[i+1:]
		for _, c := range Registry {
			if strings.ToLower(c.Name) != cat {
				continue
			}
			for _, t := range c.Tools {
				if strings.ToLower(t.Name) == name || strings.ToLower(t.Cmd) == name {
					return t, true
				}
			}
			for _, t := range c.Tools {
				if strings.Contains(strings.ToLower(t.Name), name) {
					return t, true
				}
			}
		}
	}
	for _, c := range Registry {
		for _, t := range c.Tools {
			if strings.ToLower(t.Name) == ql || strings.ToLower(t.Cmd) == ql {
				return t, true
			}
		}
	}
	for _, c := range Registry {
		for _, t := range c.Tools {
			if strings.Contains(strings.ToLower(t.Name), ql) {
				return t, true
			}
		}
	}
	return Tool{}, false
}

// findCategory returns a category by exact (case-insensitive) name.
func findCategory(q string) (Category, bool) {
	ql := strings.ToLower(q)
	for _, c := range Registry {
		if strings.ToLower(c.Name) == ql {
			return c, true
		}
	}
	return Category{}, false
}
