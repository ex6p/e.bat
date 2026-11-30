package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"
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

// promptString builds a fish-style prompt while keeping POSIX command execution.
func promptString() string {
	sig := "❯❯❯"
	sigCol := cGreen
	if os.Geteuid() == 0 {
		sig = "#"
		sigCol = cRed
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "host"
	}
	loc := fmt.Sprintf("%s%s%s@%s%s%s %s%s%s", cGreen, userName(), cReset, cBlue, host, cReset, cCyan, shortCwd(), cReset)
	tag := ""
	if curSession != "default" {
		tag = cMagenta + "[" + curSession + "]" + cReset + " "
	}
	if currentModule != nil {
		return fmt.Sprintf("%s%s %s(%s)%s %s%s%s ", tag, loc, cBold+cGreen, moduleShortName(currentModule.Path), cReset, sigCol, sig, cReset)
	}
	if current != nil {
		return fmt.Sprintf("%s%s %s(%s)%s %s%s%s ", tag, loc, cBold+cGreen, current.Name, cReset, sigCol, sig, cReset)
	}
	return fmt.Sprintf("%s%s %s%s%s ", tag, loc, sigCol, sig, cReset)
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

const logoArt = `            ___.           __   
   ____     \_ |__ _____ _/  |_ 
_/ __ \     | __ \\__  \\   __\
\  ___/     | \_\ \/ __ \|  |  
 \___  > /\ |___  (____  /__|  
     \/  \/     \/     \/      `

// printLogo prints the built-in logo with a green gradient.
func printLogo() {
	lines := strings.Split(logoArt, "\n")
	shades := []string{
		"\x1b[38;5;65m", "\x1b[38;5;66m", "\x1b[38;5;67m",
		"\x1b[38;5;68m", "\x1b[38;5;71m", "\x1b[38;5;72m",
		"\x1b[38;5;73m", "\x1b[38;5;74m",
	}
	for i, l := range lines {
		fmt.Print(shades[i%len(shades)] + l + "\x1b[0m\n")
	}
}

// printBanner shows the logo and a 3-line quick hint at startup.
func printBanner() {
	printLogo()
	fmt.Printf("%se.bat %s%s — interactive CTF shell\n", cBold+cGreen, version, cReset)
	fmt.Printf("%shelp%s commands | %stools%s modules | %suse <tool>%s load | %ss1..s9%s sessions\n", cGreen, cReset, cGreen, cReset, cGreen, cReset, cGreen, cReset)
	fmt.Printf("%sname=value%s set var | %sbg/fg%s background (detach %sCtrl+G%s) | %s!cmd%s system\n", cGreen, cReset, cGreen, cReset, cBold, cReset, cGreen, cReset)
	var tips []string
	if cfg.Lang == "ru" {
		tips = []string{
			"Tab — дополнение и меню выбора, Enter — запуск.",
			"Стрелка вправо принимает серую подсказку.",
			"Ctrl+G отвязывает команду в фон, bg/fg — управление.",
			"e.map -sV / -sL / -sn — быстрый разведывательный скан.",
			"e.lse — локальный enum, e.pspy — процессы в реальном времени.",
			"Сессии s1..s9 изолированы: name=value и cd не текут между ними.",
			"!cmd выполняет системную команду прямо из e.bat.",
			"Tab по пути открывает меню файлов и каталогов.",
		}
	} else {
		tips = []string{
			"Tab completes and opens the picker; Enter runs the command.",
			"Right arrow accepts the dim suggestion.",
			"Ctrl+G detaches a command to the background; bg/fg manage it.",
			"e.map -sV / -sL / -sn for quick recon scans.",
			"e.lse for local enum, e.pspy for live process watching.",
			"Sessions s1..s9 are isolated: vars and cd do not leak.",
			"!cmd runs a system command directly from e.bat.",
			"Tab on a path opens the file and directory picker.",
		}
	}
	fmt.Printf("%s%s%s\n", cDim, tips[int(time.Now().UnixNano())%len(tips)], cReset)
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
		runCmd   string
		lseFlg   bool
		pspyFlg  bool
		genDocs  bool
	)
	flag.BoolVar(&showVer, "version", false, "print version")
	flag.BoolVar(&showVer, "v", false, "print version (short)")
	flag.BoolVar(&infoFlag, "info", false, "print info")
	flag.BoolVar(&infoFlag, "i", false, "print info (short)")
	flag.BoolVar(&toolsFlg, "tools", false, "list known tools")
	flag.BoolVar(&webFlag, "web", false, "start the web interface")
	flag.IntVar(&webPort, "web-port", 8080, "web interface port")
	flag.BoolVar(&setupFlg, "setup", false, "install all required tools")
	flag.StringVar(&runCmd, "run", "", "internal: run one command line and exit")
	flag.BoolVar(&lseFlg, "lse", false, "run Linux Smart Enumeration and exit")
	flag.BoolVar(&pspyFlg, "pspy", false, "monitor processes and exit")
	flag.BoolVar(&genDocs, "gen-docs", false, "generate docs/tools.json from the registry")
	flag.Parse()

	loadConfig()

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
	case lseFlg:
		cmdLSE(nil)
	case pspyFlg:
		cmdPspy(nil)
	case genDocs:
		if err := generateDocs("docs/tools.json"); err != nil {
			errp("%v", err)
		}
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
