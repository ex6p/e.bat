<div align="center">

<img src="logo.png" width="180" alt="e.bat">

# e.bat

**One static Go binary. A full CTF / red-team shell.**

[![Go](https://img.shields.io/badge/Go-1.21%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20PTY-2f9e44?style=flat-square&logo=linux&logoColor=white)](https://www.kernel.org)
[![License](https://img.shields.io/badge/license-MIT-a7c080?style=flat-square)](LICENSE)
[![Tools](https://img.shields.io/badge/native%20tools-e.cat%20e.map%20e.ping%20e.pspy-db7f3f?style=flat-square)](https://github.com/ex6p/e.bat)
[![Web UI](https://img.shields.io/badge/web%20UI-builtin-83c092?style=flat-square)](https://github.com/ex6p/e.bat)

`REPL` · `sessions` · `PTY jobs` · `modules` · `web UI` · `native e.* tools`

</div>

---

## Netcat that actually gives you a TTY

`e.cat` is not a netcat clone that prints a pipe. It allocates a **real PTY**, so a reverse shell feels exactly like SSH:

```text
e.bat$ > catch 4444
e.bat$ > sh1
[*] attached sh1 (Ctrl+G detach)
www-data@osboxes:/home/www-data$ python3 -c 'import pty;pty.spawn("/bin/bash")'
www-data@osboxes:/home/www-data$ ^Z
[1]+  Stopped
www-data@osboxes:/home/www-data$ stty raw -echo; fg
www-data@osboxes:/home/www-data$ reset
www-data@osboxes:/home/www-data$ ssh-keygen
```

Full job control, `Ctrl+C`, `Ctrl+Z`, `fg`, interactive editors, `su`, `sudo -i`, `vi`, `top` — all work.

---

## Why e.bat

| | |
|---|---|
| **Single binary** | No Python, no runtime packages, no `go.sum` noise. |
| **Native tools** | `e.cat`, `e.map`, `e.ping`, `e.pspy`, `e.gofuzzy`, `e.wget`, `e.ford` — stdlib only. |
| **Real PTY** | Background shells keep their TTY; detach and reattach without losing state. |
| **Isolated sessions** | `s1..s9`, each with its own vars, module, cwd and jobs. |
| **Metasploit-style modules** | `use`, `options`, `run`, `back`, `search`, `show payloads`. |
| **Web UI** | Same engine in the browser: Console, Modules, Sessions, Jobs, Vars, Files, Docs, RevShell. |

---

## Native tools

| Command | Replaces | Highlights |
|---|---|---|
| `e.cat` / `catch` | nc / ncat | TCP/UDP, `-lvnp`, `-z`, `-e/-c`, `-L`, `--broker`, `--tty`, `-i/-o`, unix sockets, **real PTY shells** |
| `e.map` / `emap` | nmap | connect/UDP, `-sV`, CIDR/ranges, `--top-ports`, `-oN/-oX`, HTTP probe |
| `e.ping` / `eping` | ping | raw ICMP, TCP fallback |
| `e.pspy` / `pspy` | pspy | `/proc` process snooping, 1 ms default, Ctrl+C stop |
| `e.lse` / `lse` | lse.sh | Linux Smart Enumeration in Go, sections `usr sud fst sys sec ret net srv sof ctn pro cve` |
| `e.gofuzzy` / `gofuzzy` | gofuzzy | `FUZZ` anywhere, `-request <file>` raw HTTP, `-ac` |
| `e.wget` / `wget` | wget | `-O -P -i -c -q -U -T -t --spider -r -l` |
| `e.ford` / `eford` | chisel/socat | TCP/UDP forward, SOCKS5 `-D` |

Shells from `e.cat` become `sh1, sh2, ...`:

```text
e.bat$ > catch 4444
e.bat$ > sh            # list
e.bat$ > sh1           # attach
e.bat$ > send sh1 id
e.bat$ > push sh1 file
e.bat$ > kill sh1
```

---

## Sessions

```text
e.bat$ > session new s1
e.bat[s1]$ > set target 10.10.10.5
e.bat[s1]$ > use gobuster
e.bat[s1](gobuster)$ > run
```

Each session is a separate workspace with its own history, variables, module and background jobs.

---

## Web UI

```bash
./e.bat --web --web-port 8080
```

Rectangular, high-contrast Everforest theme. Tabs: **Console, Modules, Sessions, Jobs, Vars, Files, Docs, RevShell**.

---

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/ex6p/e.bat/main/install.sh | sh
```

Detects OS/arch and package manager, creates `~/.e.bat/`, installs optional tools, falls back to source build. Options: `--no-deps`, `--build`, `--dest <dir>`, `--uninstall`.

## Build

```bash
go build -o e.bat .
```

Requires Go 1.21+ and Linux for PTY features.

---

<div align="center">

**`e.bat` — stay in the shell.**

[MIT](LICENSE) · [ex6p/e.bat](https://github.com/ex6p/e.bat)

</div>