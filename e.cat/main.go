package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
)

const version = "0.1.0"

var exitCode int

func setExit(code int) {
	if code != 0 {
		exitCode = code
	}
}

func usage() {
	fmt.Println(`e.cat — native netcat/ncat alternative (stdlib only)

  e.cat <host> <port>              TCP client
  e.cat -l [-p <port>]             multi-accept listener (port stays open)
  e.cat -u ...                     UDP mode
  e.cat -U <socket> -l             unix-socket listener
  e.cat -z <host> <port|list|range>  zero-I/O port scan (1-1000, 80,443)
  e.cat -e <cmd> | -c <cmd>        bind/reverse exec on connect
  e.cat -L <host:port> -l -p <p>   TCP port forwarder
  e.cat --broker -l -p <p>         chat relay between clients
  e.cat --tty -l -p <p>            auto-stabilize incoming shell

flags:
  -l -p <port> -u -U -z -w <sec> -v -n -k -s <src>
  -4 -6 -N -q -i <file> -o <file> -e <cmd> -c <cmd> -L <host:port>
  --broker --chat --tty --pty --no-pty --shell PATH
  --json --open-only --min-rate N --max-rate N
  --help --version
clusters: -lvnp4444, -zv host 80 (flags before/after positionals)`)
}

func main() {
	args := extractRedirects(os.Args[1:])
	expanded := reorderArgs(expandShortFlags(args))

	fs := flag.NewFlagSet("e.cat", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	l := fs.Bool("l", false, "listen mode")
	p := fs.Int("p", 0, "local port")
	u := fs.Bool("u", false, "UDP")
	unix := fs.Bool("U", false, "unix socket")
	z := fs.Bool("z", false, "zero-I/O port scan")
	w := fs.Int("w", 0, "timeout in seconds")
	v := fs.Bool("v", false, "verbose")
	n := fs.Bool("n", false, "no DNS resolution")
	k := fs.Bool("k", false, "keep-open (default for listener)")
	eCmd := fs.String("e", "", "execute program on connect")
	cCmd := fs.String("c", "", "execute shell command on connect")
	iFile := fs.String("i", "", "read file into socket")
	oFile := fs.String("o", "", "write socket to file")
	fwd := fs.String("L", "", "forward to host:port")
	src := fs.String("s", "", "source address/interface")
	four := fs.Bool("4", false, "IPv4 only")
	six := fs.Bool("6", false, "IPv6 only")
	noshut := fs.Bool("N", false, "shutdown write after stdin EOF")
	quit := fs.Bool("q", false, "listener quits after first client")
	broker := fs.Bool("broker", false, "chat relay server")
	chat := fs.Bool("chat", false, "alias for --broker")
	tty := fs.Bool("tty", false, "stabilize incoming shell")
	ptyFlg := fs.Bool("pty", true, "allocate a PTY on the listener side (default)")
	noPty := fs.Bool("no-pty", false, "disable the default PTY")
	shellPath := fs.String("shell", "", "shell to spawn in the PTY (default: auto)")
	jsonOut := fs.Bool("json", false, "JSON output for -z")
	openOnly := fs.Bool("open-only", false, "only print open ports")
	minRate := fs.Int("min-rate", 0, "minimum scan rate (ports/sec)")
	maxRate := fs.Int("max-rate", 0, "maximum scan rate (ports/sec)")
	help := fs.Bool("help", false, "show help")
	showVer := fs.Bool("version", false, "show version")
	if err := fs.Parse(expanded); err != nil {
		setExit(2)
		return
	}
	if *help {
		usage()
		return
	}
	if *showVer {
		fmt.Printf("e.cat %s\n", version)
		return
	}
	_ = n
	_ = k
	_ = noshut
	brokerOn := *broker || *chat
	pos := fs.Args()

	timeout := duration(*w)
	network := "tcp"
	if *u {
		network = "udp"
	}
	if *unix {
		network = "unix"
	}
	if *four {
		network = "tcp4"
		if *u {
			network = "udp4"
		}
	}
	if *six {
		network = "tcp6"
		if *u {
			network = "udp6"
		}
	}

	port := *p
	host := ""
	if len(pos) > 0 {
		if *p == 0 && len(pos) >= 2 {
			host = pos[0]
			if pp, err := strconv.Atoi(pos[1]); err == nil {
				port = pp
			}
		} else if *p == 0 && len(pos) == 1 {
			if pp, err := strconv.Atoi(pos[0]); err == nil {
				port = pp
			} else {
				host = pos[0]
			}
		}
	}

	switch {
	case *z:
		scanPorts(pos, timeout, *v, *jsonOut, *openOnly, *minRate, *maxRate)
	case *fwd != "":
		startForward(port, *fwd, *v)
	case *l:
		ptyOn := *ptyFlg && !*noPty
		startListener(host, port, network, *v, *eCmd, *cCmd, *tty, ptyOn, *shellPath, brokerOn, *iFile, *oFile, *src, *quit)
	default:
		if host == "" || (port == 0 && network != "unix") {
			warn("usage: e.cat [-lvnpuzw] <host> <port> | e.cat -l [-p port> | e.cat --help")
			setExit(2)
			return
		}
		runClient(network, host, port, timeout, *v, *iFile, *oFile, *eCmd, *cCmd, *src)
	}
	os.Exit(exitCode)
}
