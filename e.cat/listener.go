package main

import (
	"fmt"
	"net"
	"strconv"
	"time"
)

func startListener(host string, port int, network string, verbose bool, eCmd, cCmd string, tty, ptyFlg bool, shellPath string, broker bool, iFile, oFile, src string, quit bool) {
	if network != "unix" && port == 0 {
		warn("e.cat: listen needs a port (-p <port> or positional)")
		setExit(2)
		return
	}
	addr := fmt.Sprintf(":%d", port)
	if network == "unix" {
		addr = host
	} else if src != "" {
		addr = net.JoinHostPort(src, strconv.Itoa(port))
	} else if network == "tcp6" || network == "udp6" {
		addr = fmt.Sprintf("[::]:%d", port)
	}

	if network == "udp" || network == "udp4" || network == "udp6" {
		pc, err := net.ListenPacket(network, addr)
		if err != nil {
			errp("e.cat: listen %s: %v", addr, err)
			return
		}
		if verbose {
			info("e.cat: listening UDP %s", addr)
		}
		udpAcceptLoop(pc, eCmd, cCmd, tty, ptyFlg, shellPath, iFile, oFile)
		return
	}

	ln, err := net.Listen(network, addr)
	if err != nil {
		errp("e.cat: listen %s: %v", addr, err)
		return
	}
	if verbose {
		info("e.cat: listening %s %s (multi-accept)", network, addr)
	}
	logLine("$ e.cat -l %d", port)
	tcpAcceptLoop(ln, eCmd, cCmd, tty, ptyFlg, shellPath, broker, iFile, oFile, quit)
}

func tcpAcceptLoop(ln net.Listener, eCmd, cCmd string, tty, ptyFlg bool, shellPath string, broker bool, iFile, oFile string, quit bool) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		execMode := eCmd != "" || cCmd != "" || ptyFlg
		addShell(conn, 1, execMode, tty, broker, iFile, oFile)
		if execMode {
			go runExec(conn, eCmd, cCmd, ptyFlg, shellPath)
		}
		if quit {
			conn.Close()
			return
		}
	}
}

func udpAcceptLoop(pc net.PacketConn, eCmd, cCmd string, tty, ptyFlg bool, shellPath string, iFile, oFile string) {
	buf := make([]byte, 32*1024)
	for {
		n, raddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		conn := &udpConn{PacketConn: pc, raddr: raddr}
		s := addShell(conn, 1, false, tty, false, iFile, oFile)
		s.buf.Write(buf[:n])
	}
}

type udpConn struct {
	net.PacketConn
	raddr net.Addr
}

func (c *udpConn) Read(b []byte) (int, error) {
	n, _, err := c.PacketConn.ReadFrom(b)
	return n, err
}
func (c *udpConn) Write(b []byte) (int, error) { return c.PacketConn.WriteTo(b, c.raddr) }
func (c *udpConn) Close() error                { return nil }
func (c *udpConn) LocalAddr() net.Addr         { return c.PacketConn.LocalAddr() }
func (c *udpConn) RemoteAddr() net.Addr        { return c.raddr }
func (c *udpConn) SetDeadline(t time.Time) error {
	return c.PacketConn.SetDeadline(t)
}
