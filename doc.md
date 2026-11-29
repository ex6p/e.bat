# e.bat — documentation

## Overview
An interactive CTF/Red-Team framework shell written in Go (stdlib only). REPL + web UI, isolated sessions, PTY background jobs, Metasploit-style modules, CTF utilities, tool installation, recon and reporting.

## Build & run
```bash
go build -o e.bat .
./e.bat
./e.bat --version
./e.bat --tools
./e.bat --web --web-port 8080
```

## Installation
```bash
git clone <repo-url> e.bat
cd e.bat
go build -o e.bat .
sudo install -m 0755 e.bat /usr/local/bin/e.bat   # or ~/.local/bin
```
Update: `git pull && go build -o e.bat . && sudo install -m 0755 e.bat /usr/local/bin/e.bat`.
The `install` builtin installs pentest tools, not e.bat itself.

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

## Variables
- `name=value` (short); `set k v`; `set k=v`.
- Read `$name`/`${name}`; `unset name`; `show` lists all.
- Auto variable `$wordlist` (rockyou/seclists if present).

## Sessions (isolated workspaces)
- `sessions`, `session <name>`, `session new <name>`, `session kill <name>`, `s1..s9`, `save`, `load`.
- Each session holds vars + module + cwd; state in `~/.config/e.bat/sessions/<name>/`.

## Modules (Metasploit-style)
- `search <q>`, `use exploit/...`, `use scanner/...`, `use <category>` (list), `info`, `show options|payloads|targets`, `set`, `run`/`exploit`, `back`.
- Types: `exploit`, `auxiliary`, `scanner`, `post`. Rank: manual/low/average/good/excellent.
- Scanners: nmap, gobuster, nikto, hydra, enum4linux, nuclei (log4shell/shellshock).
- Exploits via `msfconsole -x`: vsftpd 2.3.4, EternalBlue MS17-010, Struts2 OGNL, Baron Samedit, handler.
- Prompt: `e.bat[s1](ms17_010_eternalblue)$ >`.

## Background jobs (PTY)
- `<cmd> &`, `bg <cmd...>`, `bg run`.
- `jobs`, `out [id]`, `fg [id]` (forwards input + streams), detach `Ctrl+G` (0x07, not forwarded — nc/ssh stay alive), `kill <id>`.
- Finished jobs remain in `jobs` (`done`); a completion note prints at the next prompt.

## crack
```
crack -w <wordlist> <hash>
crack --show -w <wl> <hash>
```
- Auto-detects type (hex length, `$2*$/$5$/$6$/$1$`), john→hashcat, `.gz` decompression, one-shot pot (always cracks and prints the password).

## Recon & reports
- `recon <target>` — nmap+gobuster+nikto into `./recon/<target>`.
- `db add/query/export/clear`, `scope add|del|clear`.
- `report [name]` — markdown from the log.
- `revshell`, `listen`, `msfvenom`, `jwt`, `proxychains on|off`.

## CTF utilities
`b64`, `hex`, `rot13`, `xor`, `urlenc`, `urldec`, `md5`, `sha1`, `sha256`, `entropy`, `findflag`.

## System shell
- `bash` / `sh` / `shell` — system shell on a PTY; detach `Ctrl+G` / `Ctrl+K` / `Ctrl+]`.
- `!cmd` — force a system command, bypassing builtins.

## Web interface
- `./e.bat --web --web-port 8080` → `http://127.0.0.1:8080`.
- Sidebar: Console, Modules (filter), Sessions, Jobs (live), Vars, Docs; stats panel; strict design without rounded corners or neon.

## Tools
- `tools`, `search <q>`, `use <tool>`, `options`, `set`, `run`, `back`, `info`.
- Categories: Information Gathering, Web, Cracking, Forensics, Steganography, Reversing, Network, Active Directory, Wireless, Cloud, Tunneling, OSINT, Mobile.
- Install: `install`, `install <tool...>` (package manager → AUR without sudo → GitHub).

## REPL keys
- Tab — completion; ↑/↓ — history; Ctrl+A/E/U/K; `!!`/`!N`; Ctrl+C — cancel line (not exit); Ctrl+D on empty — exit.

## Paths
- Config: `~/.config/e.bat/` (sessions, aliases, history, scope).
- Data: `~/.local/share/e.bat/` (db.json, logs).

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
- PTY/`/dev/ptmx` — Linux only.
- `recon`/`install` need root/network.
- Interactive `fg` requires a real tty.