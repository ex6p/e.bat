# e.bat

An interactive CTF / Red-Team framework shell written in Go using only the standard library. It combines a fast REPL, isolated workspace sessions, PTY-backed background jobs, Metasploit-style modules, CTF utilities, reconnaissance, a findings database and a web UI — all in a single static binary.

![e.bat](logo.png)

## Why e.bat
- **Single binary, zero dependencies** — no Python, no runtime packages.
- **Stay in the shell** — run interactive `nc`/`ssh` in the background and detach without losing them.
- **Isolated context** — every session keeps its own variables, module and working directory.
- **Metasploit-like flow** — `search` → `use` → `set` → `run` → `back`.
- **Web UI** — a strict, keyboard-friendly dashboard for the same engine.

## Build
```bash
go build -o e.bat .
```
Requires Go (tested with go1.27). PTY features require Linux (`/dev/ptmx`).

## Installation

### Quick install (binary from GitHub Releases)
```bash
curl -fsSL https://raw.githubusercontent.com/ex6p/e.bat/main/install.sh | sh
# or with wget:
wget -qO- https://raw.githubusercontent.com/ex6p/e.bat/main/install.sh | sh
```
The installer:
- detects OS/arch and downloads the matching release asset;
- creates every directory it needs (`~/.local/bin`, `~/.e.bat/{config,sessions,data,logs,recon,reports,decomp,tmp}`);
- installs the tools e.bat uses (nmap, gobuster, ffuf, nikto, sqlmap, wpscan, hydra, john, hashcat, binwalk, exiftool, nuclei) via the detected package manager (pacman/apt/dnf/yum/pkg/apk/zypper/xbps), and Ghidra via an AUR helper when available — every failure is a warning, never fatal;
- falls back to building from source (`go build`) if no release asset exists;
- installs to `/usr/local/bin` (root) or `~/.local/bin`, with a fallback if the target isn't writable.

Options: `--no-deps` (skip tools), `--build` (force source build), `--dest <dir>`, `--uninstall`.
```bash
# skip dependency installation:
curl -fsSL https://raw.githubusercontent.com/ex6p/e.bat/main/install.sh | sh -s -- --no-deps
# uninstall:
curl -fsSL https://raw.githubusercontent.com/ex6p/e.bat/main/install.sh | sh -s -- --uninstall
```

### From source
```bash
git clone <repo-url> e.bat
cd e.bat
go build -o e.bat .
sudo install -m 0755 e.bat /usr/local/bin/e.bat
# or without sudo:
install -m 0755 e.bat ~/.local/bin/e.bat
```

### Update
```bash
git pull
go build -o e.bat .
sudo install -m 0755 e.bat /usr/local/bin/e.bat
```

### Verify
```bash
e.bat --version
e.bat --tools
```

> Note: the `install` builtin inside e.bat installs **pentest tools** (nmap, sqlmap, ...), not e.bat itself.

## Run
```bash
./e.bat                 # interactive shell
./e.bat --version       # print version
./e.bat --tools         # list known tools
./e.bat --web --web-port 8080   # web UI on http://127.0.0.1:8080
```

## Quick start
```
e.bat$ > help
e.bat$ > tools
e.bat$ > session new s1
e.bat[s1]$ > target=10.10.10.5
e.bat[s1]$ > use scanner/portscan/nmap
e.bat[s1](nmap)$ > set rhosts 10.10.10.5
e.bat[s1](nmap)$ > run
```

## Command reference

### Navigation
| Command | Description |
|---|---|
| `help` | Show help |
| `tools` | List tool categories |
| `search <q>` | Search tools and modules |
| `use <tool>` / `use <category>/<tool>` | Load a tool/module |
| `use <category>` | List a category |
| `options` / `show` | Show current options/variables |
| `set k v` / `k=v` | Set a variable |
| `show payloads` / `show targets` | Module payloads/targets |
| `run` / `exploit` | Execute the module |
| `back` | Unload the module |
| `info` | Module details |
| `!cmd` | Force a system command |

### Sessions
| Command | Description |
|---|---|
| `sessions` | List sessions |
| `session <name>` | Switch to session |
| `session new <name>` | Create + switch |
| `session kill <name>` | Delete session |
| `s1..s9` | Quick switch |
| `save` / `load <name>` | Persist/switch |

### Logs & reports
| Command | Description |
|---|---|
| `log on [name]` / `log off` | Start/stop logging |
| `logs` | List logs |
| `report [name]` | Markdown report from log |

### Background jobs (PTY)
| Command | Description |
|---|---|
| `<cmd> &` | Run in background |
| `bg <cmd...>` / `bg run` | Background command/module |
| `jobs` | List jobs |
| `out [id]` | Show job output |
| `fg [id]` | Attach (input forwarded); detach `Ctrl+G` |
| `kill <id>` | Kill job |

### CTF utilities
`b64`, `hex`, `rot13`, `xor`, `urlenc`, `urldec`, `md5`, `sha1`, `sha256`, `entropy`, `findflag`.

### Offensive helpers
`revshell`, `listen`, `recon <target>`, `msfvenom`, `jwt`, `proxychains on|off`, `scope`, `crack`, `decomp <bin> [-o out.c]`, `bash`/`sh`/`shell`.

### Productivity
`alias`, `history`/`!!`/`!N`, `calc`, `base`, `check`, `man`, `serve`, `update`, `install`.

## Modules (Metasploit-style)
```
search eternalblue
use exploit/windows/smb/ms17_010_eternalblue
show options
set rhosts 10.10.10.5
run
back
```
- Types: `exploit`, `auxiliary`, `scanner`, `post`.
- Ranks: `manual`, `low`, `average`, `good`, `excellent`.
- Scanners: `scanner/portscan/nmap`, `scanner/http/gobuster`, `scanner/http/nikto`, `scanner/ssh/brute`, `scanner/smb/enum`, `scanner/web/log4shell`, `scanner/web/shellshock`.
- Exploits (via `msfconsole -x`): `exploit/unix/ftp/vsftpd_234_backdoor`, `exploit/windows/smb/ms17_010_eternalblue`, `exploit/multi/http/struts`, `exploit/linux/local/baron_samedit`, `exploit/multi/handler`.
- Prompt shows the short module name: `e.bat[s1](ms17_010_eternalblue)$ >`.

## Background & interactive shells
```
bg nc -lvnp 4444
fg 0                 # interactive; detach with Ctrl+G
out 0                # buffered output
kill 0
```
Detach key `Ctrl+G` (0x07) is intercepted and never forwarded, so `nc`/`ssh` are not closed. Finished jobs stay listed as `done` and a completion note prints at the next prompt.

System shell:
```
bash                 # or sh / shell; detach Ctrl+G / Ctrl+K / Ctrl+]
```

## crack
```
crack -w /path/rockyou.txt 5f4dcc3b5aa765d61d8327deb882cf99
crack --show -w /path/list.txt <hash>
```
Auto-detects hash type (hex length, `$2*$/$5$/$6$/$1$`), uses john then hashcat, decompresses `.gz`, and uses a one-shot pot so the password is always printed.

## Recon, DB & reports
```
recon 10.10.10.5
db add ... / db query / db export / db clear
scope add 10.10.10.0/24
report ctf1
```

## Web interface
```
./e.bat --web --web-port 8080
```
Sidebar: Console, Modules (with filter), Sessions, Jobs (live), Vars, Docs. Stats panel shows tools ready / sessions / running jobs / variables. Strict square design, no neon.

## Variables
- Set: `target=10.10.10.5`, `set target 10.10.10.5`, `set target=10.10.10.5`.
- Read: `$target`, `${target}`.
- Remove: `unset target`. List: `show`.
- `$wordlist` is auto-detected at startup.

## REPL keys
- `Tab` completion, `↑`/`↓` history, `Ctrl+A/E/U/K`, `!!`/`!N`.
- `Ctrl+C` cancels the line (does not exit); `Ctrl+D` on empty exits.

## Config & data
- `~/.config/e.bat/` — sessions, aliases, history, scope.
- `~/.local/share/e.bat/` — `db.json`, logs.

## Tool categories
Information Gathering, Web, Cracking, Forensics, Steganography, Reversing, Network, Active Directory, Wireless, Cloud, Tunneling, OSINT, Mobile.

## Example workflow
```
e.bat$ > log on ctf1
e.bat$ > session new s1
e.bat[s1]$ > scope add 10.10.10.0/24
e.bat[s1]$ > target=10.10.10.5
e.bat[s1]$ > use scanner/portscan/nmap
e.bat[s1](nmap)$ > set rhosts 10.10.10.5
e.bat[s1](nmap)$ > bg run
e.bat[s1]$ > s2
e.bat[s2]$ > out 0
e.bat[s1]$ > report ctf1
```

## Limitations
- PTY / `/dev/ptmx` — Linux only.
- `recon` / `install` need root and/or network.
- Interactive `fg` requires a real tty.

## License
MIT.