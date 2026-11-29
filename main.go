package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
)

const version = "0.2.0"

// current is the active module (Metasploit-style), or nil.
var current *Tool

// userName returns the current login name.
func userName() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "user"
}

// hostName returns the short hostname.
func hostName() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "host"
	}
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	return h
}

// shortCwd abbreviates long paths to ../last/two and shortens $HOME to ~.
func shortCwd() string {
	wd := mustGetwd()
	home, _ := os.UserHomeDir()
	if home != "" && (wd == home || strings.HasPrefix(wd, home+"/")) {
		wd = "~" + strings.TrimPrefix(wd, home)
	}
	trimmed := strings.Trim(wd, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) > 2 {
		return "../" + parts[len(parts)-2] + "/" + parts[len(parts)-1]
	}
	if wd == "" {
		return "/"
	}
	return wd
}

// promptString builds the prompt: user@host:dir e.bat[sess]$ >.
func promptString() string {
	sig := "$"
	if os.Geteuid() == 0 {
		sig = "#"
	}
	loc := fmt.Sprintf("%s:%s", userName(), shortCwd())
	tag := ""
	if c2Mode {
		tag = "[!] "
	} else if curSession != "default" {
		tag = "[" + curSession + "] "
	}
	if currentModule != nil {
		return fmt.Sprintf("%s%s%s(%s)%s >%s ", tag, loc, cBold+cGreen, moduleShortName(currentModule.Path), sig, cReset)
	}
	if current != nil {
		return fmt.Sprintf("%s%s%s(%s)%s >%s ", tag, loc, cBold+cGreen, current.Name, sig, cReset)
	}
	return fmt.Sprintf("%s%s%s%s >%s ", tag, loc, cBold+cGreen, sig, cReset)
}

// processLine runs one command line (shared by the REPL and the web UI).
// Returns exit=true if the shell should terminate.
func processLine(line string) (exit bool) {
	if expanded, ok := expandHistory(line); ok {
		line = expanded
	}
	if expanded, ok := expandAlias(line); ok {
		line = expanded
	}
	if c2Mode && isPowerCommand(line) {
		warn("blocked in c2 session: %s", line)
		return false
	}
	// shell-style "name=value" sets a variable (shortest form).
	if name, val, ok := parseAssign(line); ok {
		vars[name] = val
		info("%s=%s", name, val)
		return false
	}
	historyAdd(line)
	// trailing '&' runs the command in the background
	if strings.HasSuffix(line, "&") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "&"))
		if handled, _ := dispatch(line); handled {
			warn("cannot background a builtin; use 'bg run' for a module")
			return false
		}
		logLine("$ (bg) %s", line)
		runBg(line)
		return false
	}
	// '!' forces the system command, bypassing builtins (name collisions).
	if strings.HasPrefix(line, "!") {
		logLine("$ %s", line)
		if rerr := runLine(strings.TrimPrefix(line, "!")); rerr != nil {
			if msg := formatErr(rerr); msg != "" {
				errp("%s", msg)
			}
		}
		return false
	}
	if handled, ex := dispatch(line); handled {
		return ex
	}
	logLine("$ %s", line)
	if proxychainsOn && installed("proxychains") {
		line = "proxychains -q " + line
	}
	if rerr := runLine(line); rerr != nil {
		if msg := formatErr(rerr); msg != "" {
			errp("%s", msg)
		}
	}
	return false
}

const logoArt = "         _           _   __  \n" +
	"        | |         | |  \\ \\ \n" +
	"   ___  | |__   __ _| |_(_) |\n" +
	"  / _ \\ | '_ \\ / _` | __| | |\n" +
	" |  __/_| |_) | (_| | |_ _| |\n" +
	"  \\___(_)_.__/ \\__,_|\\__(_) |\n" +
	"                         /_/ "

// printLogo prints the built-in logo with a green gradient.
func printLogo() {
	lines := strings.Split(logoArt, "\n")
	shades := []string{
		"\x1b[38;5;46m", "\x1b[38;5;42m", "\x1b[38;5;40m",
		"\x1b[38;5;36m", "\x1b[38;5;34m", "\x1b[38;5;32m",
	}
	for i, l := range lines {
		fmt.Print(shades[i%len(shades)] + l + "\x1b[0m\n")
	}
}

// printBanner shows the logo and a 3-line quick hint at startup.
func printBanner() {
	if c2Mode {
		fmt.Printf("%se.bat %s%s — c2 session (pseudo-ssh)%s\n", cBold+cGreen, version, cReset, cReset)
		return
	}
	printLogo()
	fmt.Printf("%se.bat %s%s — interactive CTF shell\n", cBold+cGreen, version, cReset)
	fmt.Printf("%shelp%s commands | %stools%s modules | %suse <tool>%s load | %ss1..s9%s sessions\n", cGreen, cReset, cGreen, cReset, cGreen, cReset, cGreen, cReset)
	fmt.Printf("%sname=value%s set var | %sbg/fg%s background (detach %sCtrl+G%s) | %s!cmd%s system\n", cGreen, cReset, cGreen, cReset, cBold, cReset, cGreen, cReset)
}

// repl is the interactive CTF shell.
func repl() {
	initDefaults()
	loadAliases()
	loadHistory()
	initSession()
	printBanner()
	for {
		for _, n := range drainJobNotes() {
			info("%s", n)
		}
		line, err := readLine(promptString())
		if err == errCanceled { // Ctrl+C: cancel line, stay in shell
			continue
		}
		if err != nil && line == "" { // EOF (Ctrl-D)
			fmt.Println()
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if processLine(line) {
			return
		}
	}
}

func main() {
	// Ctrl+C must never kill the framework: catch and ignore SIGINT.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		for range sig {
		}
	}()

	var (
		showVer  bool
		infoFlag bool
		toolsFlg bool
		webFlag  bool
		webPort  int
		setupFlg bool
		c2Flag   bool
		runCmd   string
	)
	flag.BoolVar(&showVer, "version", false, "print version")
	flag.BoolVar(&showVer, "v", false, "print version (short)")
	flag.BoolVar(&infoFlag, "info", false, "print info")
	flag.BoolVar(&infoFlag, "i", false, "print info (short)")
	flag.BoolVar(&toolsFlg, "tools", false, "list known tools")
	flag.BoolVar(&webFlag, "web", false, "start the web interface")
	flag.IntVar(&webPort, "web-port", 8080, "web interface port")
	flag.BoolVar(&setupFlg, "setup", false, "install all required tools")
	flag.BoolVar(&c2Flag, "c2", false, "internal: pseudo-ssh c2 session")
	flag.StringVar(&runCmd, "run", "", "internal: run one command line and exit")
	flag.Parse()

	loadConfig()
	if c2Flag {
		c2Mode = true
	}

	switch {
	case showVer:
		fmt.Printf("e.bat %s\n", version)
	case infoFlag:
		fmt.Printf("e.bat %s — interactive CTF shell. Type 'help' inside.\n", version)
	case toolsFlg:
		cmdTools()
	case setupFlg:
		initDefaults()
		loadAliases()
		loadHistory()
		initSession()
		cmdSetup([]string{"all"})
	case webFlag:
		webMode = true
		startWeb(webPort)
	case runCmd != "":
		initDefaults()
		loadAliases()
		loadHistory()
		initSession()
		processLine(runCmd)
	default:
		repl()
	}
	os.Exit(0)
}
