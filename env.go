package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ---- aliases ----

var aliases = map[string]string{}

func aliasesPath() string { return filepath.Join(eBatConfig(), "aliases") }

func loadAliases() {
	data, err := os.ReadFile(aliasesPath())
	if err != nil {
		seedAliases()
		return
	}
	for _, l := range strings.Split(string(data), "\n") {
		if i := strings.IndexByte(l, '='); i > 0 {
			aliases[l[:i]] = l[i+1:]
		}
	}
}

// seedAliases installs a few convenience aliases on first run.
func seedAliases() {
	defaults := map[string]string{
		"ping": "e.ping",
		"scan": "e.map",
		"ncat": "e.cat",
	}
	for k, v := range defaults {
		aliases[k] = v
	}
	saveAliases()
}

func saveAliases() {
	os.MkdirAll(eBatConfig(), 0o755)
	var b strings.Builder
	for k, v := range aliases {
		b.WriteString(k + "=" + v + "\n")
	}
	os.WriteFile(aliasesPath(), []byte(b.String()), 0o644)
}

func expandAlias(line string) (string, bool) {
	f := fields(line)
	if len(f) == 0 {
		return "", false
	}
	v, ok := aliases[f[0]]
	if !ok {
		return "", false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), f[0]))
	if rest != "" {
		return v + " " + rest, true
	}
	return v, true
}

func cmdAlias(args []string) {
	if len(args) < 1 {
		if len(aliases) == 0 {
			fmt.Println(cDim + "(no aliases)" + cReset)
			return
		}
		fmt.Printf("%sAliases:%s\n", cBold, cReset)
		for k, v := range aliases {
			fmt.Printf("  %s=%s\n", cBold+k+cReset, v)
		}
		return
	}
	if args[0] == "-d" || args[0] == "remove" || args[0] == "rm" || args[0] == "delete" {
		if len(args) < 2 {
			warn("usage: alias remove <name>")
			return
		}
		name := args[1]
		if _, ok := aliases[name]; !ok {
			warn("no such alias: %s", name)
			return
		}
		delete(aliases, name)
		saveAliases()
		info("removed alias %s.", name)
		return
	}
	if args[0] == "add" {
		args = args[1:]
		if len(args) < 1 {
			warn("usage: alias add <name>=<command>")
			return
		}
	}
	if len(args) < 1 {
		warn("usage: alias add <name>=<command> | alias remove <name> | alias")
		return
	}
	i := strings.IndexByte(strings.Join(args, " "), '=')
	if i <= 0 {
		warn("usage: alias add <name>=<command> | alias remove <name>")
		return
	}
	joined := strings.Join(args, " ")
	name := joined[:i]
	aliases[name] = strings.TrimSpace(joined[i+1:])
	saveAliases()
	info("alias %s=%s (saved).", name, aliases[name])
}

// ---- proxychains ----

var proxychainsOn bool

func cmdProxychains(args []string) {
	if len(args) < 1 {
		if proxychainsOn {
			info("proxychains ON")
		} else {
			info("proxychains OFF")
		}
		return
	}
	switch args[0] {
	case "on", "start":
		proxychainsOn = true
		info("proxychains ON (external commands go through it).")
	case "off", "stop":
		proxychainsOn = false
		info("proxychains OFF.")
	default:
		warn("usage: proxychains on|off")
	}
}

// ---- calc / base ----

var calcRe = regexp.MustCompile(`^[0-9+\-*/%() ]+$`)

func cmdCalc(args []string) {
	expr := strings.TrimSpace(strings.Join(args, " "))
	if !calcRe.MatchString(expr) || expr == "" {
		warn("usage: calc <arithmetic, e.g. 2*(3+4)>")
		return
	}
	out, err := exec.Command("sh", "-c", "echo $(( "+expr+" ))").Output()
	if err != nil {
		errp("calc: %v", err)
		return
	}
	fmt.Println(strings.TrimSpace(string(out)))
}

func cmdBase(args []string) {
	if len(args) < 1 {
		warn("usage: base <number> [from_base]")
		return
	}
	from := 10
	if len(args) >= 2 {
		if b, err := strconv.Atoi(args[1]); err == nil {
			from = b
		}
	}
	n, err := strconv.ParseInt(args[0], from, 64)
	if err != nil {
		errp("base: %v", err)
		return
	}
	fmt.Printf("dec: %d\nhex: 0x%x\noct: 0o%o\nbin: 0b%b\n", n, n, n, n)
}

// ---- check / man / serve / update ----

func cmdCheck() {
	var missing []string
	seen := map[string]bool{}
	for _, c := range Registry {
		for _, t := range c.Tools {
			if seen[t.Cmd] {
				continue
			}
			seen[t.Cmd] = true
			if !toolInstalled(t) {
				missing = append(missing, t.Name)
			}
		}
	}
	if len(missing) == 0 {
		info("all known tools are installed.")
		return
	}
	warn("missing %d tool(s): %s", len(missing), strings.Join(missing, ", "))
	fmt.Printf("%sInstall them:%s install %s\n", cDim, cReset, strings.Join(missing, " "))
}

func cmdMan(args []string) {
	if len(args) < 1 {
		warn("usage: man <tool>")
		return
	}
	tool := args[0]
	if !installed(tool) {
		errp("man: %q not installed", tool)
		return
	}
	logLine("$ %s --help", tool)
	runLine(tool + " --help || " + tool + " -h")
}

func cmdServe(args []string) {
	port := "8000"
	if len(args) >= 1 {
		port = args[0]
	}
	line := "python3 -m http.server " + port
	fmt.Printf("%s[ serve ]%s %s\n\n", cBold+cGreen, cReset, cDim+line+cReset)
	logLine("$ %s", line)
	runLine(line)
}

func cmdUpdate() {
	dir := filepath.Dir(mustExe())
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		errp("update: no git repo next to the binary (%s).", dir)
		return
	}
	fmt.Printf("%s[ update ]%s git pull + go build\n\n", cBold+cGreen, cReset)
	if err := runLine("git -C " + dir + " pull --ff-only"); err != nil {
		errp("update: pull failed: %s", formatErr(err))
		return
	}
	cmd := exec.Command("go", "build", "-o", mustExe(), ".")
	cmd.Dir = dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		errp("update: build failed: %s", formatErr(err))
		return
	}
	info("updated.")
}

func mustExe() string {
	p, err := os.Executable()
	if err != nil {
		return "e.bat"
	}
	return p
}

// ---- su / root e.bat ----

// cmdSu re-launches e.bat as another user (default root), preserving the
// current session through E_BAT_SESSION. Exiting the inner e.bat returns here.
func cmdSu(args []string) {
	target := "root"
	for _, a := range args {
		if a == "" || strings.HasPrefix(a, "-") {
			continue
		}
		target = a
	}
	exe := mustExe()
	var cmd *exec.Cmd
	if os.Geteuid() != 0 && installed("sudo") {
		cmd = exec.Command("sudo", "-u", target, "-i", exe)
	} else {
		cmd = exec.Command("su", "-", target, "-c", exe)
	}
	cmd.Env = append(os.Environ(), "E_BAT_SESSION="+curSession)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Dir = mustGetwd()
	info("spawning e.bat as %s (session %s). exit to return.", target, curSession)
	if err := cmd.Run(); err != nil {
		errp("su: %s", formatErr(err))
	}
}

// ---- msfvenom / jwt ----

func cmdMsfvenom(args []string) {
	if len(args) < 1 {
		warn("usage: msfvenom <payload> [lhost] [lport] [format]")
		return
	}
	payload := args[0]
	lhost := vars["lhost"]
	lport := vars["lport"]
	format := "exe"
	if len(args) >= 2 {
		lhost = args[1]
	}
	if len(args) >= 3 {
		lport = args[2]
	}
	if len(args) >= 4 {
		format = args[3]
	}
	if lhost == "" || lport == "" {
		warn("set lhost/lport first (or pass them): set lhost 10.0.0.5; set lport 4444")
		return
	}
	out := payload + "." + format
	line := fmt.Sprintf("msfvenom -p %s LHOST=%s LPORT=%s -f %s -o %s", payload, lhost, lport, format, out)
	fmt.Printf("%s[ msfvenom ]%s %s\n\n", cBold+cGreen, cReset, cDim+line+cReset)
	logLine("$ %s", line)
	runLine(line)
}

func cmdJWT(args []string) {
	if len(args) < 1 {
		warn("usage: jwt <token>")
		return
	}
	parts := strings.Split(args[0], ".")
	if len(parts) < 2 {
		errp("jwt: not a JWT")
		return
	}
	dec := func(s string) string {
		if m := len(s) % 4; m != 0 {
			s += strings.Repeat("=", 4-m)
		}
		b, err := base64.URLEncoding.DecodeString(s)
		if err != nil {
			return "(decode error)"
		}
		var out map[string]any
		if json.Unmarshal(b, &out) == nil {
			p, _ := json.MarshalIndent(out, "", "  ")
			return string(p)
		}
		return string(b)
	}
	fmt.Printf("%sHeader:%s\n%s\n\n%sPayload:%s\n%s\n", cBold, cReset, dec(parts[0]), cBold, cReset, dec(parts[1]))
}

// ---- history ----

var history []string

func historyPath() string { return filepath.Join(eBatConfig(), "history") }

func loadHistory() {
	f, err := os.Open(historyPath())
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if l := sc.Text(); l != "" {
			history = append(history, l)
		}
	}
}

func historyAdd(line string) {
	history = append(history, line)
	if f, err := os.OpenFile(historyPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		f.WriteString(line + "\n")
		f.Close()
	}
}

func cmdHistory() {
	if len(history) == 0 {
		fmt.Println(cDim + "(history empty)" + cReset)
		return
	}
	for i, l := range history {
		fmt.Printf("  %3d  %s\n", i+1, l)
	}
	fmt.Printf("%sReuse:%s !! (last) or !N (number)\n", cDim, cReset)
}

var histNumRe = regexp.MustCompile(`^!(\d+)$`)

// expandHistory resolves !! and !N to a previous command.
func expandHistory(line string) (string, bool) {
	if line == "!!" {
		if len(history) > 0 {
			return history[len(history)-1], true
		}
		return "", false
	}
	if m := histNumRe.FindStringSubmatch(line); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 1 && n <= len(history) {
			return history[n-1], true
		}
	}
	return "", false
}
