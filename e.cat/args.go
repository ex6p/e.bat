package main

import (
	"strconv"
	"strings"
	"time"
)

var valueFlags = map[byte]bool{'p': true, 'w': true, 'e': true, 'c': true, 'i': true, 'o': true, 'L': true}
var valueLongFlags = map[string]bool{"--min-rate": true, "--max-rate": true}

func duration(sec int) time.Duration {
	if sec <= 0 {
		return 0
	}
	return time.Duration(sec) * time.Second
}

// expandShortFlags expands clustered short flags: -lvnp4444 -> -l -v -n -p 4444
func expandShortFlags(args []string) []string {
	var out []string
	for _, a := range args {
		if len(a) > 2 && a[0] == '-' && a[1] != '-' {
			body := a[1:]
			if valueFlags[body[0]] {
				out = append(out, "-"+string(body[0]), body[1:])
				continue
			}
			for i := 0; i < len(body); i++ {
				c := body[i]
				if valueFlags[c] {
					if i+1 < len(body) {
						out = append(out, "-"+string(c), body[i+1:])
					} else {
						out = append(out, "-"+string(c))
					}
					break
				}
				out = append(out, "-"+string(c))
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

// reorderArgs moves every flag (with its value) in front of positional args.
func reorderArgs(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) > 1 && a[0] == '-' && a != "--" {
			flags = append(flags, a)
			if !strings.HasPrefix(a, "--") && len(a) == 2 && valueFlags[a[1]] {
				if i+1 < len(args) {
					flags = append(flags, args[i+1])
					i++
				}
			} else if strings.HasPrefix(a, "--") && valueLongFlags[a] {
				if i+1 < len(args) {
					flags = append(flags, args[i+1])
					i++
				}
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

// extractRedirects turns `< file` / `> file` into -i/-o.
func extractRedirects(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "<" || a == ">" {
			if i+1 < len(args) {
				if a == "<" {
					out = append(out, "-i", args[i+1])
				} else {
					out = append(out, "-o", args[i+1])
				}
				i++
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

func parsePortSpec(s string) []int {
	var ports []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			ab := strings.SplitN(part, "-", 2)
			lo, _ := strconv.Atoi(strings.TrimSpace(ab[0]))
			hi, _ := strconv.Atoi(strings.TrimSpace(ab[1]))
			for p := lo; p <= hi; p++ {
				ports = append(ports, p)
			}
			continue
		}
		if p, err := strconv.Atoi(part); err == nil {
			ports = append(ports, p)
		}
	}
	return ports
}

// parseCmd splits a command string honouring quotes and backslash escapes.
func parseCmd(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	esc := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		if esc {
			cur.WriteRune(r)
			esc = false
			continue
		}
		switch {
		case r == '\\' && quote != '\'':
			esc = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
		case r == ' ' || r == '\t':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}
