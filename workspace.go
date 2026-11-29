package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// sessionState is the isolated state of one workspace/session.
type sessionState struct {
	Vars   map[string]string
	Module string
	Dir    string
}

var (
	sessions   = map[string]*sessionState{}
	curSession = "default"
)

func sessionDir(name string) string { return filepath.Join(sessionsDir(), name) }

func loadSessionDisk(name string) *sessionState {
	st := &sessionState{Vars: map[string]string{}}
	dir := sessionDir(name)
	if data, err := os.ReadFile(filepath.Join(dir, "vars")); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			if i := strings.IndexByte(sc.Text(), '='); i > 0 {
				st.Vars[sc.Text()[:i]] = sc.Text()[i+1:]
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "module")); err == nil {
		st.Module = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(dir, "cwd")); err == nil {
		st.Dir = strings.TrimSpace(string(b))
	}
	if st.Dir == "" {
		st.Dir, _ = os.Getwd()
	}
	return st
}

func saveSessionDisk(name string, st *sessionState) {
	dir := sessionDir(name)
	os.MkdirAll(dir, 0o755)
	var b strings.Builder
	for k, v := range st.Vars {
		b.WriteString(k + "=" + v + "\n")
	}
	os.WriteFile(filepath.Join(dir, "vars"), []byte(b.String()), 0o644)
	os.WriteFile(filepath.Join(dir, "module"), []byte(st.Module), 0o644)
	os.WriteFile(filepath.Join(dir, "cwd"), []byte(st.Dir), 0o644)
}

func captureState() *sessionState {
	st := &sessionState{Vars: map[string]string{}}
	for k, v := range vars {
		st.Vars[k] = v
	}
	if current != nil {
		st.Module = current.Name
	}
	st.Dir, _ = os.Getwd()
	return st
}

func applyState(st *sessionState) {
	vars = map[string]string{}
	for k, v := range st.Vars {
		vars[k] = v
	}
	current = nil
	if st.Module != "" {
		if t, ok := findTool(st.Module); ok {
			current = &t
			for _, p := range t.Params {
				if _, ok := vars[p.Name]; !ok && p.Default != "" {
					vars[p.Name] = p.Default
				}
			}
		}
	}
	if st.Dir != "" {
		if err := os.Chdir(st.Dir); err != nil {
			warn("session %q: cwd %q missing, staying in %s", curSession, st.Dir, mustGetwd())
		}
	}
}

func mustGetwd() string { d, _ := os.Getwd(); return d }

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// initSession loads the startup session (default, or E_BAT_SESSION for a root
// re-exec), keeping autodetected defaults.
func initSession() {
	ensureWorkDirs()
	name := "default"
	if s := os.Getenv("E_BAT_SESSION"); s != "" {
		name = s
	}
	curSession = name
	st, ok := sessions[name]
	if !ok {
		if _, err := os.Stat(sessionDir(name)); err == nil {
			st = loadSessionDisk(name)
		} else {
			st = &sessionState{Vars: map[string]string{}}
			for k, v := range vars { // keep defaults (e.g. wordlist)
				st.Vars[k] = v
			}
			st.Dir = mustGetwd()
		}
	}
	sessions[name] = st
	applyState(st)
}

// switchSession saves the current state and loads the target (creating it if new).
func switchSession(name string) {
	if name == "" || name == curSession {
		if name == curSession {
			info("already in session %s", curSession)
		}
		return
	}
	// persist current
	cur := captureState()
	sessions[curSession] = cur
	saveSessionDisk(curSession, cur)

	// load target
	st, ok := sessions[name]
	if !ok {
		if _, err := os.Stat(sessionDir(name)); err == nil {
			st = loadSessionDisk(name)
		} else {
			st = &sessionState{Vars: map[string]string{}, Dir: mustGetwd()}
		}
	}
	curSession = name
	sessions[name] = st
	applyState(st)
	info("session %s | module=%s | vars=%d | dir=%s", name, orDash(st.Module), len(vars), mustGetwd())
}

func sessionNames() []string {
	set := map[string]bool{curSession: true}
	entries, _ := os.ReadDir(sessionsDir())
	for _, e := range entries {
		if e.IsDir() {
			set[e.Name()] = true
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func cmdSessions() {
	names := sessionNames()
	fmt.Printf("%sSessions:%s\n", cBold, cReset)
	for _, n := range names {
		st, ok := sessions[n]
		if !ok {
			st = loadSessionDisk(n)
		}
		dir := st.Dir
		if n == curSession {
			dir = mustGetwd()
		}
		mark := " "
		if n == curSession {
			mark = "*"
		}
		fmt.Printf(" %s %-10s module=%-10s vars=%-2d dir=%s\n", mark, cBold+n+cReset, orDash(st.Module), len(st.Vars), dir)
	}
	fmt.Printf("%sSwitch:%s session <name> | s1..s9 | session new <name> | session kill <name>\n", cDim, cReset)
}

func cmdSession(args []string) {
	if len(args) < 1 {
		cmdSessions()
		return
	}
	switch args[0] {
	case "id":
		fmt.Println(curSession)
	case "ls", "list":
		cmdSessions()
	case "new":
		if len(args) < 2 {
			warn("usage: session new <name>")
			return
		}
		name := args[1]
		sessions[name] = &sessionState{Vars: map[string]string{}, Dir: mustGetwd()}
		saveSessionDisk(name, sessions[name])
		switchSession(name)
	case "kill", "rm":
		if len(args) < 2 {
			warn("usage: session kill <name>")
			return
		}
		name := args[1]
		os.RemoveAll(sessionDir(name))
		delete(sessions, name)
		if curSession == name {
			// switch to default without saving the killed session
			curSession = "default"
			st, ok := sessions["default"]
			if !ok {
				if _, err := os.Stat(sessionDir("default")); err == nil {
					st = loadSessionDisk("default")
				} else {
					st = &sessionState{Vars: map[string]string{}, Dir: mustGetwd()}
				}
			}
			sessions["default"] = st
			applyState(st)
		}
		info("session %s killed.", name)
	default:
		switchSession(args[0])
	}
}

func cmdSave(args []string) {
	name := curSession
	if len(args) >= 1 && args[0] != "" {
		name = args[0]
	}
	st := captureState()
	sessions[name] = st
	saveSessionDisk(name, st)
	info("session %q saved (module=%s, vars=%d).", name, orDash(st.Module), len(st.Vars))
}

func cmdLoad(args []string) {
	if len(args) < 1 {
		warn("usage: load <name>")
		return
	}
	switchSession(args[0])
}

// isQuickSession reports whether s is s1..s9.
func isQuickSession(s string) bool {
	return len(s) == 2 && s[0] == 's' && s[1] >= '1' && s[1] <= '9'
}
