# e.bat — контекст проекта (для продолжения завтра)

## Что это
Интерактивный CTF/Red-Team фреймворк-шелл на Go (только stdlib, без внешних зависимостей).
На старте — строка приглашения, все команды вводятся в неё. Не просто обёртка: сессии-воркспейсы,
логи, CTF-утилиты, фоновые задачи, автодополнение и подсветка.

## Сборка / запуск
```
cd /home/b1tfilder/project
go build -o e.bat .
./e.bat
./e.bat --version   # e.bat 0.2.0
./e.bat --tools     # список инструментов
```
Требуется Go (проверено go1.27). `go vet ./...` — чисто.

## Структура файлов
- `main.go` — REPL (`readLine`), флаги, `promptString()` (промпт `e.bat[сессия](модуль)$ >`, `#` под root), SIGINT игнорируется (Ctrl+C не выход).
- `line.go` — raw-редактор: подсветка fish-style (первый токен зелёный/красный), Tab-автодополнение (builtins/alias/инструменты/файлы), история вверх/вниз, `!!`/`!N`, Ctrl+A/E/U/K; ghost-подсказка (fish-style, в т.ч. пути) с приёмом по `→`. Fallback на обычный ввод без tty.
- `registry.go` — реестр категорий/инструментов (`Tool{Name,Cmd,Pkg,Fixed,Desc,Params,Template}`, `Param{Name,Flag,Desc,Default,Required,Bool}`).
- `builtins.go` — диспетчер builtins + help.
- `vars.go` — переменные `$var`/`${var}`, `expandTemplate`, `findTool`, автопоиск wordlist.
- `exec.go` — `runLine` (sh -c, наследует stdio, tee в лог при логировании).
- `install.go` — установка: пакетный менеджер → AUR (без sudo) → GitHub source.
- `session.go` — пути, логирование (`logLine/startLog/stopLog/cmdLog/cmdLogs`), `sessionsDir/logsDir`.
- `workspace.go` — изолированные сессии-воркспейсы (vars+модуль+dir), `session`/`s1..s9`, авто-сохранение.
- `jobs.go` — фоновые задачи на PTY (`pty_linux.go`, openpty через `/dev/ptmx`): реальный stdin, вывод в буфер (`out`); `fg` присоединяется (проброс нажатий + стриминг), detach `Ctrl+G` (0x07, перехватывается и НЕ форвардится — nc/ssh не закрываются); `jobs/out/fg/kill/bg`. Завершённые задачи НЕ удаляются (доступны `out`/`fg`), о завершении печатается уведомление при следующем промпте (`notifyJob`/`drainJobNotes`). Fallback без PTY — буферизованный.
- `ctflib.go` — b64/hex/rot13/xor/urlenc/urldec/md5/sha1/sha256/entropy/findflag.
- `shell.go` — `revshell`, `listen`.
- `recon.go` — `recon <target>` (nmap+gobuster+nikto в ./recon/<target>), `report` (markdown из лога), scope-проверка, авто-запись хоста в db.
- `db.go` — находки (`db add/query/export/clear`, JSON) + `scope` (CIDR/домены).
- `env.go` — alias, proxychains, calc, base, check, man, serve, update, msfvenom, jwt, history.
- `crack.go` — `crack -w <wl> <hash>`: авто-детект типа (hex-длина / `$2*$`/`$5$`/`$6$`/`$1$`), john→hashcat, `.gz`-распаковка, `--show`; запуск через PTY-фон.
- `modules.go` — Metasploit-подобные модули (`Module{Path,Type,Rank,Desc,Options,Cmd,Check}`): `use exploit/...|scanner/...`, `search`, `info`, `show options/payloads`, `run`, `back`; сканеры (nmap/gobuster/nikto/hydra/enum4linux/nuclei) и эксплойты через `msfconsole -x`.
- `nmap.go` — обёртка `nmap <flags> <target> [--save[=file]]`: сырой вывод nmap, опциональное сохранение в `./recon/<target>/nmap.txt`.
- `decomp.go` — `decomp <bin> [-o out.c]`: Ghidra headless (Java-скрипт `DecompAll`) в фоне, вывод в C; `GHIDRA` или `~/ghidra/ghidra_*`.

## Команды (help внутри)
- Навигация: `help`, `tools`, `search <q>`, `use <tool>`, `options`, `set k v`, `show`, `run`/`exploit`, `back`, `info`, `!cmd` (системная в обход builtins).
- Установка: `install`, `install <tool...>`.
- Сессии: `sessions`, `session <name>`, `session new <name>`, `session kill <name>`, `s1..s9`, `save`, `load`.
- Логи: `log on|off`, `logs`, `report`.
- CTF: `b64/hex/rot13/xor/urlenc/urldec/md5/sha1/sha256/entropy/findflag`.
- Атака: `revshell`, `listen`, `recon`, `msfvenom`, `jwt`, `proxychains on|off`, `scope`, `decomp <bin> [-o out.c]`.
- Продуктивность: `alias`, `history`/`!!`/`!N`, `calc`, `base`, `check`, `man`, `serve`, `update`.
- Переменные: `name=value` (коротко), `set k v`, `set k=v`, `$name`/`${name}`; `crack -w <wl> <hash> --show`.
- Фон: `<cmd> &`, `bg <cmd|run>`, `jobs`, `out [id]`, `fg [id]`, `kill <id>`.

## Ключевые решения / поведение
- Ctrl+C = отмена строки (не выход); Ctrl+D на пустой = выход.
- При старте — 3-строчная подсказка (`printBanner`): help/tools/use/sessions, name=value, bg/fg (detach Ctrl+G), !cmd.
- Фоновые задачи: вывод в буфер (`out`), stdin через PTY — `fg` присоединяется и пробрасывает нажатия (интерактивные `nc`/`ssh -tt` в фоне без tmux); detach `Ctrl+G` не форвардится в удалённый шелл; сессии переключаются свободно.
- Сессии изолированы: vars + модуль + рабочая директория; состояние в `~/.config/e.bat/sessions/<name>/`.
- Промпт: `e.bat[s1]$ >`, с модулем `e.bat[s1](ffuf)$ >`, под root `#`.
- Данные: `~/.config/e.bat/` (sessions, aliases, history, scope), `~/.local/share/e.bat/` (db.json, logs).

## Пример рабочего цикла
```
e.bat$ > log on ctf1
e.bat$ > session new s1
e.bat[s1]$ > scope add 10.10.10.0/24
e.bat[s1]$ > set target 10.10.10.5
e.bat[s1]$ > use gobuster
e.bat[s1](gobuster)$ > set url http://10.10.10.5
e.bat[s1](gobuster)$ > bg run
started job [0]: gobuster ...
e.bat[s1](gobuster)$ > s2
e.bat[s2]$ > out 0
e.bat[s2]$ > session kill s2
e.bat[s1]$ > report ctf1
```

## Идеи на завтра (не реализовано)
- db: авто-запись портов/кредов из recon; `db query` в отчёт.
- `stego <file>`, `pwn <bin>` (checksec/ropper).
- `watch <n> <cmd>`, `queue`, `template` (пользовательские модули из файла).
- `report pdf`, `notify` по завершении фоновой задачи.
- Per-session фоновые задачи (сейчас jobs глобальные).
- Проверка: `go vet`, реальный запуск `recon`/`install` (нужны root/сеть) не тестировались.

## Окружение
- Arch (pacman, yay есть), Go 1.27, uid 1000 (не root).
- Установлено: nmap, sqlmap, msfconsole/msfvenom, hydra, john, hashcat, nikto, wpscan, ffuf, nuclei, rustscan, binwalk, exiftool, nc.