package main

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return len(s) > 0
}

func isShellRef(s string) bool {
	return strings.HasPrefix(s, "sh") && len(s) > 2 && allDigits(s[2:])
}

func shellRefID(s string) int {
	id, _ := strconv.Atoi(strings.TrimPrefix(s, "sh"))
	return id
}

const helpTextEN = `Core:
  help                 show this help
  tools                list known tools (✓ installed, ✗ missing)
  search <query>       search tools by name/description
  set <name> <value>   set a variable (e.g. set wordlist /path/to/wordlist)
  show [name]          show variables (or one variable)
  unset <name>         remove a variable
  cd [path]            change working directory
  pwd                  print working directory
  workdir | wd         show ~/.e.bat (all files: logs, recon, reports, decomp)
  which <tool>         print resolved path of a tool (aliases + Ghidra)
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
  setup                interactive installer (y/N, with descriptions)
  setup all | -y       install all required tools without prompts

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
  e.cat ...                         native netcat/ncat alternative (stdlib only)
    e.cat <host> <port>             TCP client
    e.cat -l [-p port]              multi-accept listener (keeps port open)
    e.cat -u ...                    UDP mode
    e.cat -U <socket> -l            unix-socket listener
    e.cat -z <host> <port|list|range>  zero-I/O port scan (1-1000, 80,443)
    e.cat -e <cmd> | -c <cmd>       bind/reverse exec on connect (/bin/sh -c)
    e.cat -L <host:port> -l -p <p>  TCP port forwarder
    e.cat --broker -l -p <p>        chat relay between clients
    e.cat --tty -l -p <p>           auto-stabilize incoming shell
    e.cat --help                    full flag reference
    flags: -l -p -u -U -z -w <s> -v -n -k -s <src> -4 -6 -N -q -i <f> -o <f>
    clusters: -lvnp4444, -zv host 80 (flags before/after positionals)
  catch <port>                      shorthand for e.cat -l -p <port>
  e.ford -L [bind:]p:host:port      TCP/UDP port forward
  e.ford -D [bind:]port             SOCKS5 proxy
  e.shell user@host [ssh flags]     ssh wrapper (compatible with ssh)
  e.lse [-l 0|1|2] [-s sec]         Linux Smart Enumeration
  e.pspy [-i ms] [-c n] [-d sec]     process snooping
  sh | shells                       list connected shells (sh1, sh2, ...)
  shN | fg shN                      attach to shell N (raw; Ctrl+C to socket, Ctrl+G detach)
  out shN                           show shell N output buffer
  send shN <cmd>                     write a command to shell N without attaching
  push shN <file> [remote]          serve a file over HTTP and curl it on the target
  kill shN                          close shell N
  upty [id]                         upgrade a dry bg shell to a TTY (python/script/perl/exec)
  recon <target>                    nmap+gobuster+nikto into ./recon/<target>
  nmap <flags> <target> [--save[=f]]   nmap wrapper (raw output, optional save)
  e.map <target> [flags]            native nmap-like scanner (stdlib only)
    -p <spec> --top-ports <n> -F    ports (22,80,1-1000 | -p- | top)
    -sT (default) -sU -sV           TCP connect / UDP / service+version
    -Pn -n -6 --open -v -T<n>       discovery, DNS, IPv6, timing
    -oN <file> -oX <file>           save normal / XML output
    targets: 10.10.10.5 | 10.10.10.0/24 | 10.10.10.1-20
  e.ping <host> [flags]             native ping (raw ICMP, TCP fallback)
    -c <n> -i <sec> -W <sec> -w <sec> -s <bytes> -n -4 -6 -f -q
  e.gofuzzy -u <host> -w <wl> [flags]   GoFuzzy core (FUZZ anywhere, stdlib)
    -m POST -d data -H 'K: V' -x .php -hc 404 -hl/-hh/-hw/-hr -t 8 -to 10000 -o f -of txt|csv|json
    -request <file>  fuzz FUZZ inside a raw HTTP request file
  e.wget <url> [flags]                native wget-like downloader (stdlib)
    -O <file> -P <dir> -i <urls> -c -q -U <ua> -T <sec> -t <n> --spider -r -l <n>
  use exploit/... | scanner/...     Metasploit-style module (search/info/options/run/back)
  msfvenom <payload> [lhost] [lport] [fmt]  build a payload
  jwt <token>                       decode a JWT
  crack -w <wordlist> <hash>        detect type + crack (john/hashcat); --show to preview
  decomp <binary> [-o out.c]        Ghidra headless decompile to C (bg job)
  proxychains on|off                route external commands via proxychains
  scope [add|del|clear] <x>         target scope guard for recon

Productivity:
  alias add name=cmd | alias remove name | alias   command aliases (saved to file, auto-loaded)
  history | !! | !N                 command history / recall
  calc <expr> | base <n> [from]     arithmetic / base conversion
  check | man <tool> | serve [port] | update
  notify on|off|test                desktop notifications on job/recon completion
  config [set <key> <value>|reload] config file (lang/color/notify) at ~/.e.bat/e.bat.conf
  bash | sh | shell                 system shell (detach: Ctrl+G / Ctrl+K / Ctrl+])
  su | sudo -i                      re-launch e.bat as root (prompt #, keeps session)
  !cmd                              force the system command (bypass builtins)

Background jobs (per-session; keep the shell responsive):
  <cmd> &            run a command in the background (e.g. ffuf ... &)
  bg <cmd...>        run in background; "bg run" backgrounds the module
  jobs [all|-k]      list this session's jobs (all = every session; -k = clear finished)
  out [id]           show captured output of a job
  fg [id]            attach to a job (live output, input forwarded); detach: Ctrl+G
  upty [id]          upgrade a dry bg shell to a TTY (python/script/perl/exec)
  kill <id>          kill a background job (system kill: !kill)

Any other input is executed as a shell command.
If a system command has the same name as a builtin (e.g. ls, cd, set),
prefix it with ! to force the system one:  !ls -la
Variables: set with name=value (shortest), set k v, or set k=v; read $name/${name}:
  target=10.10.10.5
  nmap $target -p-
  gobuster dir -u http://$target -w $wordlist`

const helpTextRU = `Основное:
  help                 эта справка
  tools                список инструментов (✓ установлен, ✗ нет)
  search <запрос>      поиск инструментов по имени/описанию
  set <имя> <знач>     задать переменную (напр. set wordlist /путь/к/словарю)
  show [имя]           показать переменные (или одну)
  unset <имя>          удалить переменную
  cd [путь]            сменить каталог
  pwd                  текущий каталог
  workdir | wd         показать ~/.e.bat (все файлы: логи, recon, отчёты, decomp)
  which <инструмент>   путь к инструменту (псевдонимы + Ghidra)
  ls [путь]            список файлов
  clear                очистить экран
  exit | quit          выход

Модули (в стиле Metasploit):
  use <инструмент>     выбрать модуль и загрузить опции
  options              опции текущего модуля (псевдоним: show options)
  info                 инфо о модуле
  set <опция> <знач>   заполнить опцию
  run | exploit        собрать команду из опций и запустить
  back                 выйти из модуля

Установка:
  install              список устанавливаемых инструментов
  install <инструм>..  установка через пакетный менеджер / AUR / GitHub
  setup                интерактивная установка (y/N, с описанием)
  setup all | -y       установить всё необходимое без вопросов

Сессии (изолированные: свои vars, модуль, cwd):
  sessions                 список сессий (* = текущая)
  session <имя>            переключиться (создать если нет)
  session new <имя>        создать пустую сессию
  session kill <имя>       удалить сессию
  s1 .. s9                 быстрый переход
  save [имя]               сохранить сессию
  load <имя>               переключиться

Логи:
  log on [имя]         начать логирование команд+вывода
  log off              остановить
  logs                 список логов
  report [имя]         markdown-отчёт из лога

CTF:
  b64 [-d] <текст>     base64
  hex [-d] <текст>     hex
  rot13 <текст>        rot13
  xor <ключ> <текст>   xor (hex + raw)
  urlenc / urldec <т>  URL
  md5|sha1|sha256 <ф>  хеш файла/строки
  entropy <файл>       энтропия Шеннона
  findflag <re> [путь] поиск флага по regex

Атака:
  revshell <lhost> <lport> [тип]   reverse shell
  listen <порт>                    nc-листенер
  e.cat ...                        нативный аналог netcat/ncat (только stdlib)
    e.cat <host> <port>            TCP-клиент
    e.cat -l [-p порт]             мульти-листенер (порт не закрывается)
    e.cat -u ...                   UDP
    e.cat -U <сокет> -l            unix-сокет
    e.cat -z <host> <порт|список|диапазон>  скан портов без I/O (1-1000)
    e.cat -e <cmd> | -c <cmd>      bind/reverse exec при коннекте (/bin/sh -c)
    e.cat -L <host:port> -l -p <p> TCP-проброс порта
    e.cat --broker -l -p <p>       чат-релей между клиентами
    e.cat --tty -l -p <p>          авто-стабилизация входящего шелла
    e.cat --help                   полный список флагов
    флаги: -l -p -u -U -z -w <с> -v -n -k -s <src> -4 -6 -N -q -i <ф> -o <ф>
    склейки: -lvnp4444, -zv host 80 (флаги до/после позиционных)
  catch <порт>                     сокращение для e.cat -l -p <порт>
  e.ford -L [bind:]p:host:port     TCP/UDP проброс порта
  e.ford -D [bind:]порт            SOCKS5-прокси
  e.lse [-l 0|1|2] [-s sec]        Linux Smart Enumeration
  e.pspy [-i ms] [-c n] [-d sec]    мониторинг процессов
  sh | shells                      список подключённых шеллов (sh1, sh2, ...)
  shN | fg shN                     подключиться к шеллу N (raw; Ctrl+C в сокет, Ctrl+G отцепить)
  out shN                          буфер вывода шелла N
  send shN <команда>                записать команду в шелл N без входа
  push shN <файл> [remote]         раздать файл по HTTP и скачать на цели
  kill shN                         закрыть шелл N
  upty [id]                        апгрейд сухого фонового шелла до TTY (python/script/perl/exec)
  recon <цель>                     nmap+gobuster+nikto в ~/.e.bat/recon/<цель>
  nmap <флаги> <цель> [--save[=ф]] обёртка nmap
  e.map <цель> [флаги]             нативный nmap-подобный сканер (stdlib)
    -p <spec> --top-ports <n> -F    порты (22,80,1-1000 | -p- | top)
    -sT (по умолч.) -sU -sV         TCP connect / UDP / сервис+версия
    -Pn -n -6 --open -v -T<n>       обнаружение, DNS, IPv6, тайминг
    -oN <файл> -oX <файл>           сохранить normal / XML
    цели: 10.10.10.5 | 10.10.10.0/24 | 10.10.10.1-20
  e.ping <хост> [флаги]            нативный пинг (raw ICMP, fallback TCP)
    -c <n> -i <сек> -W <сек> -w <сек> -s <байт> -n -4 -6 -f -q
  e.gofuzzy -u <host> -w <wl> [флаги]   ядро GoFuzzy (FUZZ в любом месте, stdlib)
    -m POST -d data -H 'K: V' -x .php -hc 404 -hl/-hh/-hw/-hr -t 8 -to 10000 -o f -of txt|csv|json
    -request <файл>  фазить FUZZ внутри сырого HTTP-запроса
  e.wget <url> [флаги]                нативный wget-подобный загрузчик (stdlib)
    -O <файл> -P <папка> -i <файл> -c -q -U <ua> -T <сек> -t <n> --spider -r -l <n>
  use exploit/... | scanner/...    модуль в стиле Metasploit
  msfvenom <payload> [lhost] [lport] [fmt]
  jwt <токен>                      декод JWT
  crack -w <словарь> <хеш>         детект типа + john/hashcat; --show
  decomp <бинар> [-o out.c]        Ghidra headless → C (фон)
  proxychains on|off
  scope [add|del|clear] <x>

Продуктивность:
  alias add name=cmd | alias remove name | alias   алиасы (сохраняются в файл, авто-загрузка)
  history | !! | !N
  calc <выражение> | base <n> [from]
  check | man <инструм> | serve [порт] | update
  notify on|off|test                 системные уведомления
  config [set <ключ> <знач>|reload]  конфиг (lang/color/notify)
  bash | sh | shell                  системный шелл (отвязка: Ctrl+G)
  su | sudo -i                       перезапустить e.bat под root (промпт #, сессия сохраняется)
  !cmd                               системная команда в обход builtins

Фоновые задачи (по сессиям; шелл отзывчив):
  <cmd> &            запуск в фоне
  bg <cmd...>        фон; "bg run" — модуль
  jobs [all|-k]      задачи этой сессии (all = все сессии; -k = убрать завершённые)
  out [id]           вывод задачи
  fg [id]            присоединиться (отвязка Ctrl+G)
  upty [id]          апгрейд сухого фонового шелла до TTY (python/script/perl/exec)
  kill <id>          убить задачу

Любой другой ввод выполняется как shell-команда.
Переменные: name=value, set k v, set k=v; чтение $name/${name}.`

// helpText is the active help (selected by cfg.Lang via applyLang).
var helpText = helpTextEN

// applyLang selects the help language from cfg.Lang.
func applyLang() {
	if cfg.Lang == "ru" {
		helpText = helpTextRU
	} else {
		helpText = helpTextEN
	}
}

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
	w := termWidth()
	for _, c := range Registry {
		fmt.Printf("\n%s%s%s\n", cBold+cCyan, c.Name, cReset)
		printGrid(toolCells(c.Tools), w)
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
				if !toolInstalled(t) {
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
		w := termWidth()
		for _, c := range Registry {
			fmt.Printf("\n%s%s%s\n", cBold+cCyan, c.Name, cReset)
			printGrid(toolCells(c.Tools), w)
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
		printGrid(toolCells(cat.Tools), termWidth())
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
	info("docs: %s", toolDocsURL(t.Name))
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
	info("docs: %s", toolDocsURL(current.Name))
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
	if strings.HasPrefix(cmd, "sh") && len(cmd) > 2 && allDigits(cmd[2:]) {
		if id, err := strconv.Atoi(cmd[2:]); err == nil {
			cmdShellAttach(id)
			return true, false
		}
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
	case "notify":
		cmdNotify(args)
	case "config":
		cmdConfig(args)
	case "setup":
		cmdSetup(args)
	case "upty":
		cmdUpty(args)
	case "su":
		cmdSu(args)
	case "sudo":
		if len(args) >= 1 && (args[0] == "-i" || args[0] == "su") {
			cmdSu(nil)
		} else {
			return false, false // let the system handle "sudo <cmd>"
		}
	case "msfvenom":
		cmdMsfvenom(args)
	case "jwt":
		cmdJWT(args)
	case "crack":
		cmdCrack(args)
	case "nmap":
		cmdNmap(args)
	case "e.map", "emap":
		info("docs: %s", toolDocsURL("e.map"))
		cmdEMap(args)
	case "e.ping", "eping":
		info("docs: %s", toolDocsURL("e.ping"))
		cmdEPing(args)
	case "e.gofuzzy", "gofuzzy":
		info("docs: %s", toolDocsURL("e.gofuzzy"))
		cmdEGofuzzy(args)
	case "e.wget", "wget":
		info("docs: %s", toolDocsURL("e.wget"))
		cmdEWget(args)
	case "decomp":
		cmdDecomp(args)
	case "bash", "sh", "shell":
		cmdBash(args)
	case "e.cat", "ecat":
		info("docs: %s", toolDocsURL("e.cat"))
		cmdEcat(args)
	case "e.ford", "eford":
		info("docs: %s", toolDocsURL("e.ford"))
		cmdEFord(args)
	case "e.shell", "e.ssh", "shell-ssh":
		cmdSSH(args)
	case "e.lse", "lse":
		info("docs: %s", toolDocsURL("e.lse"))
		cmdLSE(args)
	case "e.pspy", "pspy":
		info("docs: %s", toolDocsURL("e.pspy"))
		cmdPspy(args)
	case "catch":
		info("docs: %s", toolDocsURL("e.cat"))
		cmdCatch(args)
	case "shells":
		cmdShells(args)
	case "send":
		cmdShellSend(args)
	case "push":
		cmdPush(args)
	case "jobs":
		cmdJobs(args)
	case "out":
		if len(args) >= 1 && isShellRef(args[0]) {
			cmdShellOut(args)
		} else {
			cmdOut(args)
		}
	case "bg":
		cmdBg(args)
	case "fg":
		if len(args) >= 1 && isShellRef(args[0]) {
			cmdShellAttach(shellRefID(args[0]))
		} else {
			cmdFg(args)
		}
	case "kill":
		if len(args) >= 1 && isShellRef(args[0]) {
			cmdShellKill(args)
		} else {
			cmdKill(args)
		}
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
	case "workdir", "wd":
		cmdWorkdir(args)
	case "which":
		cmdWhich(args)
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
