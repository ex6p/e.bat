package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

const helpText = `Core:
  help                 show this help
  tools                list known tools (✓ installed, ✗ missing)
  search <query>       search tools by name/description
  set <name> <value>   set a variable (e.g. set wordlist /path/to/wordlist)
  show [name]          show variables (or one variable)
  unset <name>         remove a variable
  cd [path]            change working directory
  pwd                  print working directory
  ls [path]            list directory
  clear                clear screen
  exit | quit          leave the shell

Modules (Metasploit-style):
  use <tool>           select a module and load its options
  options              show current module options (alias: show options)
  info                 show current module info
  set <opt> <value>    fill an option so you don't retype it
  run | exploit        build the command from options and run it
  back                 leave the current module

Install:
  install              list installable tools
  install <tool> ...   install via package manager / AUR / GitHub source

Sessions (isolated workspaces: own vars, module, cwd):
  sessions                 list sessions (* = current)
  session <name>           switch to (create if new)
  session new <name>       create an empty session and switch
  session kill <name>      delete a session
  s1 .. s9                 quick switch to session s1..s9
  save [name]              save current session now
  load <name>              switch to <name>

Logs:
  log on [name]        start logging commands+output to a file
  log off              stop logging
  logs                 list log files
  report [name]        generate a markdown report from the log

CTF utilities:
  b64 [-d] <text>      base64 encode/decode
  hex [-d] <text>      hex encode/decode
  rot13 <text>         rot13
  xor <key> <text>     xor (prints hex + raw)
  urlenc / urldec <t>  URL encode/decode
  md5|sha1|sha256 <f|t>  hash a file or string
  entropy <file>       Shannon entropy
  findflag <re> [path] search files for a regex (flag hunting)

Offensive helpers:
  revshell <lhost> <lport> [type]   print reverse shell payloads
  listen <port>                     start an nc listener
  recon <target>                    nmap+gobuster+nikto into ./recon/<target>
  use exploit/... | scanner/...     Metasploit-style module (search/info/options/run/back)
  msfvenom <payload> [lhost] [lport] [fmt]  build a payload
  jwt <token>                       decode a JWT
  crack -w <wordlist> <hash>        detect type + crack (john/hashcat); --show to preview
  proxychains on|off                route external commands via proxychains
  scope [add|del|clear] <x>         target scope guard for recon

Productivity:
  alias name=cmd | alias -d name    command aliases
  history | !! | !N                 command history / recall
  calc <expr> | base <n> [from]     arithmetic / base conversion
  check | man <tool> | serve [port] | update
  bash | sh | shell                 system shell (detach: Ctrl+G / Ctrl+K / Ctrl+])
  !cmd                              force the system command (bypass builtins)

Background jobs (keep the shell responsive):
  <cmd> &            run a command in the background (e.g. ffuf ... &)
  bg <cmd...>        run in background; "bg run" backgrounds the module
  jobs               list jobs
  out [id]           show captured output of a job
  fg [id]            attach to a job (live output, input forwarded); detach: Ctrl+G
  kill <id>          kill a background job (system kill: !kill)

Any other input is executed as a shell command.
If a system command has the same name as a builtin (e.g. ls, cd, set),
prefix it with ! to force the system one:  !ls -la
Variables: set with name=value (shortest), set k v, or set k=v; read $name/${name}:
  target=10.10.10.5
  nmap $target -p-
  gobuster dir -u http://$target -w $wordlist`

func cmdHelp() { fmt.Println(helpText) }

func cmdSet(args []string) {
	if len(args) < 2 {
		warn("usage: set <name> <value>")
		return
	}
	name := args[0]
	vars[name] = strings.Join(args[1:], " ")
}

func cmdShow(args []string) {
	if len(args) == 0 {
		if current != nil || currentModule != nil {
			cmdOptions()
			return
		}
		printVars()
		return
	}
	if args[0] == "options" {
		cmdOptions()
		return
	}
	if args[0] == "payloads" {
		printPayloads()
		return
	}
	if args[0] == "targets" {
		fmt.Println(cDim + "(no targets defined for this module)" + cReset)
		return
	}
	if v, ok := vars[args[0]]; ok {
		fmt.Printf("%s=%s\n", args[0], v)
	} else {
		warn("variable %q is not set", args[0])
	}
}

func printVars() {
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		fmt.Println(cDim + "(no variables set)" + cReset)
		return
	}
	for _, k := range keys {
		fmt.Printf("%s=%s\n", cBold+k+cReset, vars[k])
	}
}

func cmdUnset(args []string) {
	if len(args) < 1 {
		warn("usage: unset <name>")
		return
	}
	delete(vars, args[0])
}

func cmdCd(args []string) {
	target := "."
	if len(args) >= 1 {
		target = expand(args[0])
	}
	home, _ := os.UserHomeDir()
	if target == "~" {
		target = home
	}
	if err := os.Chdir(target); err != nil {
		errp("cd: %v", err)
		return
	}
	if st, ok := sessions[curSession]; ok {
		st.Dir = mustGetwd()
	}
}

func cmdPwd() {
	wd, _ := os.Getwd()
	fmt.Println(wd)
}

func cmdLs(args []string) {
	target := "."
	if len(args) >= 1 {
		target = expand(args[0])
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		errp("ls: %v", err)
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() {
			fmt.Printf("%s%s/%s\n", cCyan, name, cReset)
		} else {
			fmt.Println(name)
		}
	}
}

func cmdTools() {
	fmt.Printf("%sKnown tools:%s\n", cBold, cReset)
	for _, c := range Registry {
		fmt.Printf("\n%s%s%s\n", cBold+cCyan, c.Name, cReset)
		for _, t := range c.Tools {
			st := cGreen + "✓" + cReset
			if !installed(t.Cmd) {
				st = cDim + "✗" + cReset
			}
			fmt.Printf("  %s %-14s %s%s\n", st, t.Name, cDim, t.Desc+cReset)
		}
	}
}

func cmdSearch(args []string) {
	if len(args) < 1 {
		warn("usage: search <query>")
		return
	}
	q := strings.ToLower(strings.Join(args, " "))
	fmt.Printf("\n%sResults for %q:%s\n", cBold, q, cReset)
	found := 0
	for _, c := range Registry {
		for _, t := range c.Tools {
			if strings.Contains(strings.ToLower(t.Name+" "+t.Desc+" "+c.Name), q) {
				st := cGreen + "✓" + cReset
				if !installed(t.Cmd) {
					st = cDim + "✗" + cReset
				}
				fmt.Printf("  %s %s/%s %s%s\n", st, c.Name, t.Name, cDim, t.Desc+cReset)
				found++
			}
		}
	}
	if found == 0 {
		fmt.Println(cDim + "nothing found" + cReset)
	}
	fmt.Printf("\n%sModules:%s\n", cBold, cReset)
	mf := 0
	for _, m := range Modules {
		if strings.Contains(strings.ToLower(m.Path+" "+m.Type+" "+m.Desc), q) {
			fmt.Printf("  %-9s %-40s %s%s\n", m.Type, m.Path, cDim, m.Desc+cReset)
			mf++
		}
	}
	if mf == 0 && found == 0 {
		fmt.Println(cDim + "nothing found" + cReset)
	}
}

// ---- Metasploit-style modules ----

func cmdUse(args []string) {
	if len(args) < 1 {
		fmt.Printf("%sModules:%s\n", cBold, cReset)
		for _, c := range Registry {
			for _, t := range c.Tools {
				st := cGreen + "✓" + cReset
				if !installed(t.Cmd) {
					st = cDim + "✗" + cReset
				}
				fmt.Printf("  %s %s/%s %s%s\n", st, c.Name, t.Name, cDim, t.Desc+cReset)
			}
		}
		return
	}
	q := strings.Join(args, " ")
	if m, ok := findModule(q); ok { // Metasploit-style module
		loadModule(m)
		return
	}
	if cat, ok := findCategory(q); ok { // "use web" lists a category
		fmt.Printf("%s%s:%s\n", cBold, cat.Name, cReset)
		for _, t := range cat.Tools {
			st := cGreen + "✓" + cReset
			if !installed(t.Cmd) {
				st = cDim + "✗" + cReset
			}
			fmt.Printf("  %s %s/%s %s%s\n", st, cat.Name, t.Name, cDim, t.Desc+cReset)
		}
		return
	}
	t, ok := findTool(q)
	if !ok {
		warn("unknown module: %q", q)
		return
	}
	current = &t
	// load defaults for options that are not already set
	for _, p := range t.Params {
		if _, ok := vars[p.Name]; !ok && p.Default != "" {
			vars[p.Name] = p.Default
		}
	}
	info("module %s loaded. Type 'options' to review, 'run' to execute.", t.Name)
	cmdOptions()
}

func cmdOptions() {
	if current == nil && currentModule == nil {
		warn("no module loaded. Use 'use <tool>' first.")
		return
	}
	var params []Param
	var name string
	if currentModule != nil {
		params = currentModule.Options
		name = currentModule.Path
	} else {
		params = current.Params
		name = current.Name
	}
	fmt.Printf("\n%sModule options: %s%s\n\n", cBold, name, cReset)
	fmt.Printf("  %-3s %-14s %-10s %s\n", cDim+"#", "Name", "Current", "Description"+cReset)
	missing := 0
	for i, p := range params {
		val, ok := vars[p.Name]
		cur := val
		if !ok || cur == "" {
			cur = cRed + "(unset)" + cReset
			if p.Required {
				missing++
			}
		}
		req := ""
		if p.Required {
			req = cYellow + "required" + cReset
		}
		fmt.Printf("  %-3d %-14s %-10s %s %s\n", i+1, cBold+p.Name+cReset, cur, p.Desc, req)
	}
	if len(params) == 0 {
		fmt.Println(cDim + "  (this module has no options; just 'run')" + cReset)
	}
	if missing > 0 {
		fmt.Printf("\n%s%d required option(s) unset.%s\n", cYellow, missing, cReset)
	}
	fmt.Println()
}

func cmdInfo() {
	if currentModule != nil {
		m := currentModule
		fmt.Printf("\n%s%s%s — %s\n", cBold+cCyan, m.Path, cReset, m.Desc)
		fmt.Printf("  type: %s | rank: %s\n", m.Type, m.Rank)
		fmt.Printf("  options: %d\n", len(m.Options))
		fmt.Printf("  cmd: %s\n\n", m.Cmd)
		return
	}
	if current == nil {
		warn("no module loaded. Use 'use <tool>' first.")
		return
	}
	fmt.Printf("\n%s%s%s — %s\n", cBold+cCyan, current.Name, cReset, current.Desc)
	fmt.Printf("  command: %s", current.Cmd)
	if len(current.Fixed) > 0 {
		fmt.Printf(" %s", strings.Join(current.Fixed, " "))
	}
	fmt.Println()
	if current.Template != "" {
		fmt.Printf("  template: %s\n", current.Template)
	}
	if len(current.Params) > 0 {
		fmt.Printf("  options: %d\n", len(current.Params))
	}
	fmt.Println()
}

func cmdRun() {
	if currentModule != nil {
		runModule(currentModule)
		return
	}
	if current == nil {
		warn("no module loaded. Use 'use <tool>' first.")
		return
	}
	// enforce required options
	var missing []string
	for _, p := range current.Params {
		if p.Required {
			if v, ok := vars[p.Name]; !ok || v == "" {
				missing = append(missing, p.Name)
			}
		}
	}
	if len(missing) > 0 {
		errp("missing required option(s): %s", strings.Join(missing, ", "))
		pauseHint()
		return
	}
	line := buildModuleCmd(*current)
	fmt.Printf("%s[ run ]%s %s\n\n", cBold+cGreen, cReset, cDim+line+cReset)
	if err := runLine(line); err != nil {
		if msg := formatErr(err); msg != "" {
			errp("%s", msg)
		}
	}
}

func buildModuleCmd(t Tool) string {
	if t.Template != "" {
		return expandTemplate(t.Template)
	}
	parts := append([]string{t.Cmd}, t.Fixed...)
	for _, p := range t.Params {
		v, ok := vars[p.Name]
		if !ok || v == "" {
			continue
		}
		if p.Bool {
			if v != "0" && !strings.EqualFold(v, "false") {
				parts = append(parts, p.Flag)
			}
			continue
		}
		if p.Flag != "" {
			parts = append(parts, p.Flag)
		}
		parts = append(parts, v)
	}
	return strings.Join(parts, " ")
}

func cmdBack() {
	if currentModule != nil {
		info("module %s unloaded.", currentModule.Path)
		currentModule = nil
		return
	}
	if current == nil {
		return
	}
	info("module %s unloaded.", current.Name)
	current = nil
}

func pauseHint() {
	if webMode {
		return
	}
	fmt.Print(cDim + "Press Enter... " + cReset)
	stdin.ReadString('\n')
}

// dispatch handles builtins. Returns handled=true if the line was a builtin,
// and exit=true if the shell should terminate.
func dispatch(line string) (handled bool, exit bool) {
	f := fields(line)
	if len(f) == 0 {
		return false, false
	}
	cmd := f[0]
	args := f[1:]
	if isQuickSession(cmd) { // s1..s9 quick switch
		switchSession(cmd)
		return true, false
	}
	switch cmd {
	case "help", "?":
		cmdHelp()
	case "tools":
		cmdTools()
	case "search":
		cmdSearch(args)
	case "use":
		cmdUse(args)
	case "options":
		cmdOptions()
	case "info":
		cmdInfo()
	case "run", "exploit":
		cmdRun()
	case "back":
		cmdBack()
	case "install":
		cmdInstall(args)
	case "log":
		cmdLog(args)
	case "logs":
		cmdLogs()
	case "save":
		cmdSave(args)
	case "load":
		cmdLoad(args)
	case "sessions":
		cmdSessions()
	case "session":
		cmdSession(args)
	case "b64":
		cmdB64(args)
	case "hex":
		cmdHex(args)
	case "rot13":
		cmdRot13(args)
	case "xor":
		cmdXor(args)
	case "urlenc":
		cmdURL(args)
	case "urldec":
		cmdURL(append([]string{"-d"}, args...))
	case "md5":
		hashFileOrString(args, "md5")
	case "sha1":
		hashFileOrString(args, "sha1")
	case "sha256":
		hashFileOrString(args, "sha256")
	case "entropy":
		cmdEntropy(args)
	case "findflag":
		cmdFindFlag(args)
	case "revshell":
		cmdRevshell(args)
	case "listen":
		cmdListen(args)
	case "recon":
		cmdRecon(args)
	case "report":
		cmdReport(args)
	case "db":
		cmdDB(args)
	case "scope":
		cmdScope(args)
	case "proxychains":
		cmdProxychains(args)
	case "alias":
		cmdAlias(args)
	case "history":
		cmdHistory()
	case "calc":
		cmdCalc(args)
	case "base":
		cmdBase(args)
	case "check":
		cmdCheck()
	case "man":
		cmdMan(args)
	case "serve":
		cmdServe(args)
	case "update":
		cmdUpdate()
	case "msfvenom":
		cmdMsfvenom(args)
	case "jwt":
		cmdJWT(args)
	case "crack":
		cmdCrack(args)
	case "bash", "sh", "shell":
		cmdBash(args)
	case "jobs":
		cmdJobs()
	case "out":
		cmdOut(args)
	case "bg":
		cmdBg(args)
	case "fg":
		cmdFg(args)
	case "kill":
		cmdKill(args)
	case "set":
		cmdSet(args)
	case "show":
		cmdShow(args)
	case "unset":
		cmdUnset(args)
	case "cd":
		cmdCd(args)
	case "pwd":
		cmdPwd()
	case "ls", "dir":
		cmdLs(args)
	case "clear", "cls":
		clearScreen()
	case "exit", "quit":
		return true, true
	default:
		return false, false
	}
	return true, false
}
