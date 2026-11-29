# e.bat — native tools plan

Все утилиты встроены в один бинарь `e.bat`, только stdlib, системные аналоги не трогаются.

## Уже реализовано
- `e.cat` (+ `catch`, `sh*`, `send`, `push`) — netcat/ncat.
- `e.map` (+ `emap`) — nmap-like scanner.
- `e.ping` (+ `eping`) — ICMP/TCP ping.
- `alias add|remove` — персистентные алиасы (авто-загрузка).

## Приоритет
1. `e.http` / `e.fetch` — HTTP-клиент + докачка.
2. `e.dns` — DNS-запрос + zone transfer.
3. `e.whois` — whois (TCP:43).
4. `e.netstat` — сокеты из `/proc/net`.
5. `e.trace` — traceroute.
6. `e.dirb` — брут директорий.
7. `e.ffuf` — fuzzer (см. ниже).

---

## План: e.ffuf (fuzzer)

### Файл
- `effuf.go` — реализация.
- Диспетчер в `builtins.go`: `case "e.ffuf", "effuf": cmdEFfuf(args)`.
- Tab-комплит в `line.go`: `e.ffuf`, `effuf`.
- Справка EN/RU.

### Флаги
- `-u <url>` (обязательно, содержит `FUZZ`).
- `-w <wordlist>` (обязательно).
- `-e <ext,...>` — расширения (перебирает `FUZZ<ext>`).
- `-t <threads>` (default 40).
- `-mc <codes>` — match status (200,204,301).
- `-ms <size>` — match size.
- `-mw <words>` — match word count.
- `-ml <lines>` — match line count.
- `-fr <regex>` — filter by regex (body).
- `-fs <size>` — filter size.
- `-fw <words>` — filter words.
- `-fl <lines>` — filter lines.
- `-X <method>` (default GET).
- `-d <data>` — body.
- `-H <header>` — repeat.
- `-p <sec>` — delay per request.
- `-x <proxy>` — HTTP proxy.
- `-o <file>` — JSON output.
- `-c` — color (default on).
- `-s` — silent (only results).
- `-v` — verbose (errors).

### Поведение
1. Парс флагов, проверка `-u`/`-w`.
2. Чтение wordlist (по строкам, пропуск пустых/комментов `#`).
3. Для каждого слова: подстановка в `FUZZ`, опц. расширения.
4. HTTP-запрос через `http.Client` (timeout 10s, опц. proxy), метод/тело/заголовки.
5. Параллелизм: семафор `t`, горутины.
6. Фильтры: если заданы `-mc/-ms/-mw/-ml` — только совпадения; `-fs/-fw/-fl/-fr` — исключения. Если ничего не задано — показывать всё, кроме 404? (по умолчанию: всё).
7. Вывод: `URL [status] [size] [words] [lines]`; цвет по статусу.
8. Прогресс в stderr (dim): `N/total`.
9. `-o` — JSON массив `{url,status,size,words,lines}`.
10. `-p` — задержка между запросами (глобально).

### Ограничения (осознанно)
- Один `FUZZ`, один словарь; без рекурсии, replay-proxy, clusterbomb, stdin, HTTP/2, TLS-опций, сложных матчеров, авто-калибровки.
- Только JSON-вывод.

### Тесты
- `go build`, `go vet`.
- Локальный `e.cat -lvnp 8080` + `e.ffuf -u http://127.0.0.1:8080/FUZZ -w <tmp>`.
- Проверка фильтров `-mc`, `-fs`, `-o`.