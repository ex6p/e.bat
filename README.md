# e.bat

An interactive CTF / Red-Team framework shell written in Go using only the standard library. One static binary with a REPL, isolated sessions, PTY background jobs, Metasploit-style modules, recon, a findings database, a web UI, and native `e.*` tools (netcat/nmap/ping/ffuf/gofuzzy replacements).

![e.bat](logo.png)

## Why e.bat
- **Single binary, zero dependencies** — no Python, no runtime packages.
- **Native tools** — `e.cat`, `e.map`, `e.ping`, `e.ffuf`, `e.gofuzzy` (stdlib only).
- **Stay in the shell** — interactive `nc`/`ssh` in the background, detach without losing them.
- **Isolated context** — every session keeps its own variables, module and working directory.
- **Web UI** — keyboard-friendly dashboard for the same engine.

## Build
```bash
go build -o e.bat .
```
Requires Go (tested with go1.27). PTY features require Linux (`/dev/ptmx`).

## Install
```bash
curl -fsSL https://raw.githubusercontent.com/ex6p/e.bat/main/install.sh | sh
```
The installer detects OS/arch and the package manager, creates every required directory, installs the tools e.bat uses (nikto, sqlmap, wpscan, hydra, john, hashcat, binwalk, exiftool, nuclei, Ghidra via AUR when available), and falls back to building from source if no release asset exists. Failures are warnings, never fatal.

Options: `--no-deps`, `--build`, `--dest <dir>`, `--uninstall`.

## Native tools
| Command | Replaces | Notes |
|---|---|---|
| `e.cat` / `catch` | nc / ncat | TCP/UDP, `-lvnp`, `-z` scan, `-e/-c`, `-L`, `--broker`, `--tty`, `-i/-o`, unix sockets |
| `e.map` / `emap` | nmap | connect/UDP scan, `-sV`, CIDR/ranges, `--top-ports`, `-oN/-oX` |
| `e.ping` / `eping` | ping | raw ICMP, TCP fallback |
| `e.ffuf` / `effuf` | ffuf | multi-wordlist, clusterbomb/pitchfork, recursion, replay, `-ac`, JSON/CSV/MD |
| `e.gofuzzy` / `gofuzzy` | gofuzzy | `FUZZ` anywhere, `-request <file>` raw HTTP fuzzing |

Shells from `e.cat` are exposed as `sh1, sh2, ...`:
```
e.bat$ > catch 4444
e.bat$ > sh            # list
e.bat$ > sh1           # attach (Ctrl+C to socket, Ctrl+G detach)
e.bat$ > send sh1 id
e.bat$ > push sh1 file
```

## Sessions
Isolated workspaces `s1..s9`, each with its own vars, module and directory:
```
e.bat$ > session new s1
e.bat[s1]$ > set target 10.10.10.5
e.bat[s1]$ > use gobuster
e.bat[s1](gobuster)$ > run
```

## Web UI
```bash
./e.bat --web --web-port 8080
```
Tabs: Console, Modules, Sessions, Jobs, Vars, Files, Docs, RevShell.

## License
MIT — see `LICENSE`.