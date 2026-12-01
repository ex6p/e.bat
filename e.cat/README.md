# e.cat

Native netcat/ncat alternative written in Go (stdlib only). The listener keeps
the port open, accepts multiple clients and can expose a full PTY shell on
connect.

## Build

```sh
make
./e.cat --version
```

## Usage

```sh
e.cat <host> <port>                 # TCP client
e.cat -lvnp 4444                    # listener + default PTY (like ssh)
e.cat -lvnp 4444 --shell /bin/fish   # choose shell explicitly
e.cat -u -lvnp 5353                 # UDP listener
e.cat -U /tmp/sock -l               # unix socket listener
e.cat -z 10.0.0.1 1-1000            # zero-I/O port scan
e.cat -z 10.0.0.1 22,80,443 --json  # JSON scan output
e.cat -e /bin/sh -lvnp 4444         # exec on connect
e.cat -c 'id; uname -a' -lvnp 4444  # shell command on connect
e.cat -L 8080:127.0.0.1:80 -l -p 8080
e.cat --broker -lvnp 4444           # chat relay
e.cat --tty -lvnp 4444              # stabilize incoming shell
e.cat -lvnp 4444                    # PTY is default; --no-pty disables it
```

Short clusters work: `-lvnp4444`, `-zv host 80`.

## Improvements

- IPv4/IPv6 (`-4`, `-6`)
- timeouts (`-w`)
- rate limiting (`--min-rate`, `--max-rate`)
- JSON scan output (`--json`)
- open-only scan (`--open-only`)
- 32 KiB buffered copy
- proper exit codes
- `--pty` PTY bridge on the listener side
- `--help`, `--version`

## Install

```sh
sudo ./install.sh
```

## License

MIT