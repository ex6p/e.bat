<div align="center">

<img src="banner.svg" width="100%" alt="e.bat banner">

# e.bat

### One static Go binary. A complete CTF / red-team shell.

<p>
  <a href="https://go.dev"><img src="https://img.shields.io/badge/Go-1.21%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go"></a>
  <a href="https://www.kernel.org"><img src="https://img.shields.io/badge/Linux-PTY-2f9e44?style=for-the-badge&logo=linux&logoColor=white" alt="Linux"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/MIT-a7c080?style=for-the-badge" alt="MIT"></a>
  <a href="https://github.com/ex6p/e.bat"><img src="https://img.shields.io/badge/binary-1%20file-db7f3f?style=for-the-badge" alt="Binary"></a>
  <a href="https://ex6p.github.io/e.bat/"><img src="https://img.shields.io/badge/docs-GitHub%20Pages-a7c080?style=for-the-badge=github&logoColor=white" alt="Docs"></a>
</p>

<p>
  <a href="#quick-start"><img src="https://img.shields.io/badge/Quick%20start-Install-2f9e44?style=for-the-badge" alt="Quick start"></a>
  <a href="#features"><img src="https://img.shields.io/badge/Features-Overview-00ADD8?style=for-the-badge" alt="Features"></a>
  <a href="#screenshots"><img src="https://img.shields.io/badge/Screenshots-GIF-db7f3f?style=for-the-badge" alt="Screenshots"></a>
  <a href="https://ex6p.github.io/e.bat/"><img src="https://img.shields.io/badge/Full%20docs-Online-a7c080?style=for-the-badge" alt="Full docs"></a>
</p>

<br>

<img src="kruto.gif" width="100%" alt="e.bat demo">

<br>

**`e.cat` gives you a real TTY — not a pipe.**

`Ctrl+C` · `Ctrl+Z` · `fg` · `vi` · `top` · `su` · `sudo -i`

<img src="terminal.svg" width="100%" alt="e.bat terminal demo">

</div>

---

## Quick start

```bash
curl -fsSL https://raw.githubusercontent.com/ex6p/e.bat/main/install.sh | sh
e.bat
```

```text
e.bat$ > catch 4444
e.bat$ > sh1
www-data@osboxes:/home/www-data$ id
uid=33(www-data) gid=33(www-data) groups=33(www-data)
```

---

## Features

| Feature | Description |
|---|---|
| **Single binary** | No Python, no runtime packages, one static file. |
| **Real PTY** | Background shells keep their TTY. Detach, reattach, keep `vi`, `top`, `su` alive. |
| **Isolated sessions** | `s1..s9` with separate vars, module, cwd, history and jobs. |
| **Metasploit-style modules** | `use`, `options`, `run`, `back`, `search`, `show payloads`. |
| **Native tools** | `e.cat`, `e.map`, `e.ping`, `e.pspy`, `e.lse`, `e.gofuzzy`, `e.wget`, `e.ford`. |
| **Web UI** | Same engine in the browser. Rectangular, colored, keyboard-friendly. |
| **Fish-style UX** | Autosuggestions, completion menu, paths, history, compact prompt. |

---

## Screenshots

### Port scan

<img src="screenshots/scan.png" width="100%" alt="e.map port scan">

### PTY shell

<img src="screenshots/shell.png" width="100%" alt="e.cat PTY shell">

### Fuzzing

<img src="screenshots/fuzz.png" width="100%" alt="e.gofuzzy output">

### Local enumeration

<img src="screenshots/lse.png" width="100%" alt="e.lse output">

---

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/ex6p/e.bat/main/install.sh | sh
```

Options:

```text
--no-deps     skip dependencies
--build       force source build
--dest <dir>  install destination
--uninstall   remove e.bat
--yes         no prompt
```

Build:

```bash
go build -o e.bat .
```

---

## Docs

Full documentation: https://ex6p.github.io/e.bat/

Per-tool pages: https://ex6p.github.io/e.bat/tools/

---

## License

MIT — see [LICENSE](LICENSE).