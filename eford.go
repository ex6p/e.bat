package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// e.ford — port forwarding (stdlib only).
//
//	e.ford -L [bind:]port:host:port   listen and forward to host:port
//	e.ford -L 8080:127.0.0.1:80       all interfaces:8080 -> localhost:80
//	e.ford -D [bind:]port             SOCKS5 proxy
//	e.ford -u ...                     UDP instead of TCP
//
// The command runs where e.bat runs: on a target it exposes an internal
// service on a reachable bind address.

func efordUsage() {
	fmt.Printf(`e.ford — port forwarding

  e.ford -L [bind:]<port>:<host>:<port>   TCP/UDP forward
  e.ford -L 8080:127.0.0.1:80             listen :8080 -> 127.0.0.1:80
  e.ford -D [bind:]<port>                 SOCKS5 proxy
  e.ford -u ...                           use UDP
  e.ford -v                               verbose

Examples:
  e.ford -L 0.0.0.0:8080:127.0.0.1:80
  e.ford -D 1080
`)
}

func cmdEFord(args []string) {
	var (
		lSpec, dSpec string
		udp, verbose bool
	)
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch a {
		case "-L", "--local":
			lSpec = next()
		case "-D", "--socks":
			dSpec = next()
		case "-u", "--udp":
			udp = true
		case "-v", "--verbose":
			verbose = true
		case "-h", "--help":
			efordUsage()
			return
		default:
			if lSpec == "" {
				lSpec = a
			}
		}
	}
	if lSpec == "" && dSpec == "" {
		efordUsage()
		return
	}
	if dSpec != "" {
		startSocks5(dSpec, verbose)
		return
	}
	startForwardSpec(lSpec, udp, verbose)
}

// splitHostPort splits "host:port" (host may be empty).
func splitHostPort(s string) (host string, port int, err error) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", 0, fmt.Errorf("missing port in %q", s)
	}
	host = s[:i]
	if host == ":" {
		host = ""
	}
	port, err = strconv.Atoi(s[i+1:])
	return
}

// parseForwardSpec parses [bind:]port:host:port (or port:host:port).
func parseForwardSpec(spec string) (bind string, lport int, host string, rport int, err error) {
	parts := strings.Split(spec, ":")
	switch len(parts) {
	case 3: // port:host:port
		lport, err = strconv.Atoi(parts[0])
		if err != nil {
			return
		}
		host = parts[1]
		rport, err = strconv.Atoi(parts[2])
	case 4: // bind:port:host:port
		bind = parts[0]
		lport, err = strconv.Atoi(parts[1])
		if err != nil {
			return
		}
		host = parts[2]
		rport, err = strconv.Atoi(parts[3])
	default:
		err = fmt.Errorf("bad spec %q (want [bind:]port:host:port)", spec)
	}
	return
}

func startForwardSpec(spec string, udp, verbose bool) {
	bind, lport, host, rport, err := parseForwardSpec(spec)
	if err != nil {
		errp("e.ford: %v", err)
		return
	}
	if lport == 0 || rport == 0 {
		errp("e.ford: ports must be non-zero")
		return
	}
	addr := fmt.Sprintf(":%d", lport)
	if bind != "" {
		addr = net.JoinHostPort(bind, strconv.Itoa(lport))
	}
	j := &job{id: jobSeq, line: fmt.Sprintf("e.ford -L %s -> %s:%d", addr, host, rport), session: curSession, buf: &lockedBuf{}, kind: "forward", done: make(chan struct{})}
	jobSeq++
	jobs = append(jobs, j)

	if udp {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			errp("e.ford: %v", err)
			removeJob(j)
			return
		}
		j.pc = pc
		info("e.ford: udp %s -> %s:%d (job [%d])", addr, host, rport, j.id)
		go udpForwardLoop(j, pc, host, rport, verbose)
		return
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		errp("e.ford: %v", err)
		removeJob(j)
		return
	}
	j.ln = ln
	info("e.ford: tcp %s -> %s:%d (job [%d])", addr, host, rport, j.id)
	go tcpForwardLoop(j, ln, host, rport, verbose)
}

func tcpForwardLoop(j *job, ln net.Listener, host string, rport int, verbose bool) {
	for {
		c, err := ln.Accept()
		if err != nil {
			close(j.done)
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(rport)), 10*time.Second)
			if err != nil {
				if verbose {
					errp("e.ford: dial %s:%d: %v", host, rport, err)
				}
				return
			}
			defer up.Close()
			done := make(chan struct{}, 2)
			go func() { io.Copy(up, c); done <- struct{}{} }()
			go func() { io.Copy(c, up); done <- struct{}{} }()
			<-done
		}(c)
	}
}

func udpForwardLoop(j *job, pc net.PacketConn, host string, rport int, verbose bool) {
	buf := make([]byte, 65535)
	for {
		n, raddr, err := pc.ReadFrom(buf)
		if err != nil {
			close(j.done)
			return
		}
		go func(data []byte, raddr net.Addr) {
			up, err := net.Dial("udp", net.JoinHostPort(host, strconv.Itoa(rport)))
			if err != nil {
				if verbose {
					errp("e.ford: udp dial: %v", err)
				}
				return
			}
			defer up.Close()
			up.Write(data)
			up.SetReadDeadline(time.Now().Add(5 * time.Second))
			resp := make([]byte, 65535)
			if rn, rerr := up.Read(resp); rerr == nil {
				pc.WriteTo(resp[:rn], raddr)
			}
		}(append([]byte(nil), buf[:n]...), raddr)
	}
}

// startSocks5 starts a minimal SOCKS5 CONNECT proxy.
func startSocks5(spec string, verbose bool) {
	bind, port, err := splitHostPort(spec)
	if err != nil {
		// bare port
		if p, e := strconv.Atoi(spec); e == nil {
			bind, port, err = "", p, nil
		}
	}
	if err != nil || port == 0 {
		errp("e.ford: bad -D spec %q (want [bind:]port)", spec)
		return
	}
	addr := fmt.Sprintf(":%d", port)
	if bind != "" {
		addr = net.JoinHostPort(bind, strconv.Itoa(port))
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		errp("e.ford: %v", err)
		return
	}
	j := &job{id: jobSeq, line: fmt.Sprintf("e.ford -D %s", addr), session: curSession, buf: &lockedBuf{}, kind: "forward", ln: ln, done: make(chan struct{})}
	jobSeq++
	jobs = append(jobs, j)
	info("e.ford: socks5 %s (job [%d])", addr, j.id)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				close(j.done)
				return
			}
			go handleSocks5(c, verbose)
		}
	}()
}

func handleSocks5(c net.Conn, verbose bool) {
	defer c.Close()
	// greeting
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	c.Write([]byte{5, 0}) // no auth
	// request
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 5 {
		return
	}
	host, err := readSocksAddr(c, req[3])
	if err != nil {
		return
	}
	portb := make([]byte, 2)
	if _, err := io.ReadFull(c, portb); err != nil {
		return
	}
	rport := int(binary.BigEndian.Uint16(portb))
	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(rport)), 10*time.Second)
	if err != nil {
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, c); done <- struct{}{} }()
	go func() { io.Copy(c, up); done <- struct{}{} }()
	<-done
}

func readSocksAddr(c net.Conn, atyp byte) (string, error) {
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return "", err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		return string(b), nil
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	}
	return "", fmt.Errorf("bad atyp %d", atyp)
}
