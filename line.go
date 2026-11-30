package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"unicode/utf8"
)

// errCanceled signals Ctrl+C (cancel the current line, keep the shell alive).
var errCanceled = errors.New("canceled")

// makeRaw switches the terminal to raw mode; returns a restore func.
func makeRaw() (restore func(), err error) {
	noop := func() {}
	cmd := exec.Command("stty", "-g")
	cmd.Stdin = os.Stdin
	out, err := cmd.Output()
	if err != nil {
		return noop, err
	}
	saved := strings.TrimSpace(string(out))
	set := exec.Command("stty", "raw", "-echo", "-ixon")
	set.Stdin = os.Stdin
	if err := set.Run(); err != nil {
		return noop, err
	}
	return func() {
		r := exec.Command("stty", saved)
		r.Stdin = os.Stdin
		r.Run()
	}, nil
}

func readByte() (byte, error) {
	var b [1]byte
	n, err := os.Stdin.Read(b[:])
	if n == 1 {
		return b[0], nil
	}
	return 0, err
}

// visibleLen returns the printable width of s, ignoring ANSI escape sequences.
func visibleLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			i++
			if i < len(s) && (s[i] == '[' || s[i] == 'O') {
				i++
				for i < len(s) && !(s[i] >= '@' && s[i] <= '~') {
					i++
				}
				if i < len(s) {
					i++
				}
			}
			continue
		}
		_, sz := utf8.DecodeRuneInString(s[i:])
		if sz < 1 {
			sz = 1
		}
		n++
		i += sz
	}
	return n
}

// isCommand reports whether name is a builtin, alias, or installed tool.
func isCommand(name string) bool {
	switch name {
	case "help", "?", "tools", "search", "use", "options", "info", "run", "exploit",
		"back", "install", "setup", "log", "logs", "save", "load", "sessions", "session", "set", "show",
		"unset", "cd", "pwd", "workdir", "wd", "which", "ls", "dir", "clear", "cls", "exit", "quit",
		"b64", "hex", "rot13", "xor", "urlenc", "urldec", "md5", "sha1", "sha256",
		"entropy", "findflag", "revshell", "listen", "upty", "recon", "report",
		"db", "scope", "proxychains", "alias", "history", "calc", "base",
		"check", "man", "serve", "update", "notify", "config", "su", "sudo", "msfvenom", "jwt", "crack", "bash", "sh", "shell", "decomp":
		return true
	}
	if _, ok := aliases[name]; ok {
		return true
	}
	if _, ok := findTool(name); ok {
		return true
	}
	return installed(name)
}

// highlight colors the first token green when it is a known command (no red).
func highlight(runes []rune) string {
	line := string(runes)
	if line == "" {
		return ""
	}
	// split first token
	idx := strings.IndexByte(line, ' ')
	first := line
	rest := ""
	if idx >= 0 {
		first = line[:idx]
		rest = line[idx:]
	}
	col := ""
	if isCommand(first) {
		col = cGreen
	}
	if col == "" {
		return first + rest
	}
	return col + first + cReset + rest
}

func completionCandidates(prefix string) []string {
	set := map[string]bool{}
	add := func(v string) {
		if v != "" {
			set[v] = true
		}
	}

	// path-aware completion
	if strings.Contains(prefix, "/") {
		i := strings.LastIndexByte(prefix, '/')
		dir := prefix[:i+1]
		base := prefix[i+1:]
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				name := e.Name()
				if strings.HasPrefix(name, base) {
					if e.IsDir() {
						add(dir + name + "/")
					} else {
						add(dir + name)
					}
				}
			}
		}
	} else {
		for _, c := range completionNames() {
			if strings.HasPrefix(c, prefix) {
				add(c)
			}
		}
		if entries, err := os.ReadDir("."); err == nil {
			for _, e := range entries {
				name := e.Name()
				if strings.HasPrefix(name, prefix) {
					if e.IsDir() {
						add(name + "/")
					} else {
						add(name)
					}
				}
			}
		}
	}

	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		di, dj := strings.HasSuffix(out[i], "/"), strings.HasSuffix(out[j], "/")
		if di != dj {
			return di
		}
		return out[i] < out[j]
	})
	return out
}

func completionNames() []string {
	names := []string{
		"help", "tools", "search", "use", "options", "info", "run", "exploit", "back",
		"install", "setup", "log", "logs", "save", "load", "sessions", "set", "show", "unset",
		"cd", "pwd", "workdir", "wd", "which", "ls", "dir", "clear", "exit", "quit",
		"b64", "hex", "rot13", "xor", "urlenc", "urldec", "md5", "sha1", "sha256",
		"entropy", "findflag", "revshell", "listen", "upty", "recon", "report",
		"db", "scope", "proxychains", "alias", "history", "calc", "base",
		"check", "man", "serve", "update", "notify", "config", "su", "sudo", "msfvenom", "jwt", "crack", "bash", "sh", "shell",
		"e.cat", "catch", "e.ford", "eford", "shells", "send", "push",
		"e.map", "emap",
		"e.ping", "eping",
		"e.gofuzzy", "gofuzzy",
		"e.wget", "wget",
		"e.shell", "e.ssh",
	}
	for k := range aliases {
		names = append(names, k)
	}
	for _, c := range Registry {
		names = append(names, strings.ToLower(c.Name))
		for _, t := range c.Tools {
			names = append(names, t.Name)
			names = append(names, strings.ToLower(c.Name)+"/"+t.Name)
		}
	}
	return names
}

// pathSuggestion returns the remainder to complete a filesystem path prefix.
func pathSuggestion(prefix string) string {
	i := strings.LastIndexByte(prefix, '/')
	if i < 0 {
		return ""
	}
	dir := prefix[:i+1]
	base := prefix[i+1:]
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var matches []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), base) {
			matches = append(matches, e.Name())
		}
	}
	if len(matches) == 0 {
		return ""
	}
	if len(matches) == 1 {
		m := matches[0]
		if st, err := os.Stat(dir + m); err == nil && st.IsDir() {
			m += "/"
		}
		return m[len(base):]
	}
	cp := matches[0]
	for _, m := range matches[1:] {
		for !strings.HasPrefix(m, cp) && len(cp) > 0 {
			cp = cp[:len(cp)-1]
		}
	}
	if len(cp) <= len(base) {
		return ""
	}
	return cp[len(base):]
}

// ghostSuggestion returns the fish-style remainder for the current buffer.
func ghostSuggestion(buf string) string {
	if buf == "" {
		return ""
	}
	for i := len(history) - 1; i >= 0; i-- {
		if h := history[i]; strings.HasPrefix(h, buf) && len(h) > len(buf) {
			return h[len(buf):]
		}
	}
	if strings.Contains(buf, "/") {
		if s := pathSuggestion(buf); s != "" {
			return s
		}
	}
	prefix := buf
	if lt := strings.LastIndexByte(buf, ' '); lt >= 0 {
		prefix = buf[lt+1:]
	}
	if cands := completionCandidates(prefix); len(cands) == 1 && cands[0] != prefix {
		return cands[0][len(prefix):]
	}
	return ""
}

func menuLabel(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if visibleLen(s) <= max {
		return s
	}
	if i := strings.LastIndexByte(s, '/'); i >= 0 && i+1 < len(s) {
		base := s[i+1:]
		dir := s[:i+1]
		if visibleLen(base) <= max {
			keep := max - visibleLen(base)
			if keep < 3 {
				keep = 3
			}
			return dir[len(dir)-keep:] + base
		}
		if max <= 1 {
			return "…"
		}
		return "…" + base[len(base)-max+1:]
	}
	if max <= 1 {
		return "…"
	}
	return "…" + s[len(s)-max+1:]
}

func truncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// readLine is the raw-mode line editor with history, completion and highlight.
// Falls back to plain input when stdin is not a tty.
func readLine(promptStr string) (string, error) {
	restore, err := makeRaw()
	if err != nil {
		fmt.Print(promptStr)
		var buf []byte
		var one [1]byte
		for {
			n, rerr := os.Stdin.Read(one[:])
			if n > 0 {
				if one[0] == '\n' {
					break
				}
				if one[0] != '\r' {
					buf = append(buf, one[0])
				}
			}
			if rerr != nil {
				break
			}
		}
		return string(buf), err
	}
	defer restore()

	var buf []rune
	pos := 0
	histIdx := len(history)
	var saved string
	menuOpen := false
	menuItems := []string{}
	menuIdx := 0
	menuHead := ""
	menuCols := 1
	menuScroll := 0

	pv := visibleLen(promptStr)
	menuW := termWidth()

	render := func() {
		var out strings.Builder
		out.WriteString("\r\033[J")
		out.WriteString(promptStr)
		out.WriteString(highlight(buf))
		if pos == len(buf) && !menuOpen {
			if sug := ghostSuggestion(string(buf)); sug != "" {
				out.WriteString(cDim + sug + cReset)
			}
		}
		if menuOpen && len(menuItems) > 0 {
			n := len(menuItems)
			cell := 30
			maxW := 0
			for _, it := range menuItems {
				if w := visibleLen(it); w > maxW {
					maxW = w
				}
			}
			if maxW+3 > cell && maxW+3 <= 50 {
				cell = maxW + 3
			}
			cols := menuW / cell
			if cols < 1 {
				cols = 1
			}
			if cols > 3 {
				cols = 3
			}
			rows := (n + cols - 1) / cols
			if rows > 6 {
				rows = 6
			}
			if rows < 1 {
				rows = 1
			}
			if menuIdx < menuScroll*cols {
				menuScroll = menuIdx / cols
			}
			if menuIdx >= (menuScroll+rows)*cols {
				menuScroll = menuIdx/cols - rows + 1
			}
			if menuScroll < 0 {
				menuScroll = 0
			}
			start := menuScroll * cols
			if start > n {
				start = 0
				menuScroll = 0
			}
			menuCols = cols
			for r := 0; r < rows; r++ {
				out.WriteString("\r\n\033[K")
				for c := 0; c < cols; c++ {
					i := start + r*cols + c
					if i >= n {
						break
					}
					it := menuLabel(menuItems[i], cell-3)
					if i == menuIdx {
						out.WriteString(cCyan + cBold + "❯ " + it + cReset)
					} else {
						out.WriteString(cDim + "  " + it + cReset)
					}
					pad := cell - visibleLen(it) - 2
					for k := 0; k < pad; k++ {
						out.WriteString(" ")
					}
				}
			}
			fmt.Fprintf(&out, "\033[%dA", rows)
		}
		col := pv + pos + 1
		fmt.Fprintf(&out, "\033[%dG", col)
		fmt.Print(out.String())
	}

	startMenu := func() {
		cur := string(buf)
		lt := strings.LastIndexByte(cur, ' ')
		prefix := cur
		head := ""
		if lt >= 0 {
			head = cur[:lt+1]
			prefix = cur[lt+1:]
		}
		cands := completionCandidates(prefix)
		if len(cands) == 1 {
			buf = []rune(head + cands[0])
			pos = len(buf)
			menuOpen = false
			render()
			return
		}
		if len(cands) > 1 {
			menuOpen = true
			menuItems = cands
			menuIdx = 0
			menuScroll = 0
			menuHead = head
			render()
		}
	}
	acceptMenu := func() {
		if menuIdx < 0 || menuIdx >= len(menuItems) {
			return
		}
		buf = []rune(menuHead + menuItems[menuIdx])
		pos = len(buf)
		menuOpen = false
		render()
	}
	closeMenu := func() {
		if menuOpen {
			menuOpen = false
			render()
		}
	}

	insert := func(r rune) {
		closeMenu()
		buf = append(buf, 0)
		copy(buf[pos+1:], buf[pos:])
		buf[pos] = r
		pos++
	}

	render()
	for {
		b, err := readByte()
		if err != nil {
			fmt.Print("\r\033[J")
			return string(buf), err
		}
		switch b {
		case '\r', '\n':
			if menuOpen {
				acceptMenu()
				break
			}
			fmt.Print("\r\033[J" + promptStr + string(buf) + "\r\n")
			return string(buf), nil
		case 0x03: // Ctrl+C
			fmt.Print("\r\033[J" + promptStr + "\r\n")
			return "", errCanceled
		case 0x04: // Ctrl+D
			if len(buf) == 0 {
				fmt.Print("\r\033[J\r\n")
				return "", io.EOF
			}
			if pos < len(buf) {
				buf = append(buf[:pos], buf[pos+1:]...)
				render()
			}
		case 0x7f, 0x08: // Backspace
			closeMenu()
			if pos > 0 {
				buf = append(buf[:pos-1], buf[pos:]...)
				pos--
			}
			render()
		case 0x01: // Ctrl+A
			closeMenu()
			pos = 0
			render()
		case 0x05: // Ctrl+E
			closeMenu()
			pos = len(buf)
			render()
		case 0x15: // Ctrl+U
			closeMenu()
			buf = buf[pos:]
			pos = 0
			render()
		case 0x0b: // Ctrl+K
			closeMenu()
			buf = buf[:pos]
			render()
		case '\t': // completion / menu
			if menuOpen {
				menuIdx = (menuIdx + 1) % len(menuItems)
				render()
			} else {
				startMenu()
			}
		case 0x1b: // escape sequence
			b2, e2 := readByte()
			if e2 != nil {
				break
			}
			if b2 != '[' && b2 != 'O' {
				if menuOpen {
					menuOpen = false
					render()
				}
				break
			}
			if b2 == '[' || b2 == 'O' {
				b3, e3 := readByte()
				if e3 != nil {
					break
				}
				switch b3 {
				case 'Z': // shift-tab
					if menuOpen {
						menuIdx = (menuIdx - 1 + len(menuItems)) % len(menuItems)
						render()
					}
				case 'A': // up
					if menuOpen {
						step := menuCols
						if step < 1 {
							step = 1
						}
						menuIdx = (menuIdx - step + len(menuItems)) % len(menuItems)
						render()
						break
					}
					if histIdx > 0 {
						if histIdx == len(history) {
							saved = string(buf)
						}
						histIdx--
						buf = []rune(history[histIdx])
						pos = len(buf)
						render()
					}
				case 'B': // down
					if menuOpen {
						step := menuCols
						if step < 1 {
							step = 1
						}
						menuIdx = (menuIdx + step) % len(menuItems)
						render()
						break
					}
					if histIdx < len(history) {
						histIdx++
						if histIdx == len(history) {
							buf = []rune(saved)
						} else {
							buf = []rune(history[histIdx])
						}
						pos = len(buf)
						render()
					}
				case 'C': // right: menu next, ghost, else move
					if menuOpen {
						menuIdx = (menuIdx + 1) % len(menuItems)
						render()
						break
					}
					if pos < len(buf) {
						pos++
						render()
					} else if sug := ghostSuggestion(string(buf)); sug != "" {
						buf = append(buf, []rune(sug)...)
						pos = len(buf)
						render()
					}
				case 'D': // left
					if menuOpen {
						menuIdx = (menuIdx - 1 + len(menuItems)) % len(menuItems)
						render()
						break
					}
					if pos > 0 {
						pos--
						render()
					}
				case 'H': // home
					closeMenu()
					pos = 0
					render()
				case 'F': // end
					closeMenu()
					pos = len(buf)
					render()
				case '3': // delete
					closeMenu()
					readByte() // '~'
					if pos < len(buf) {
						buf = append(buf[:pos], buf[pos+1:]...)
						render()
					}
				}
			}
		default:
			if b >= 32 && b < 127 {
				insert(rune(b))
				render()
			}
		}
	}
}
