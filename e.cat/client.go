package main

import (
	"io"
	"net"
	"os"
	"strconv"
	"time"
)

func runClient(network, host string, port int, timeout time.Duration, verbose bool, iFile, oFile, eCmd, cCmd, src string) {
	addr := host
	if network != "unix" {
		addr = net.JoinHostPort(host, strconv.Itoa(port))
	}
	d := timeout
	if d == 0 {
		d = 10 * time.Second
	}
	start := time.Now()
	dialer := net.Dialer{Timeout: d}
	if src != "" {
		if ta, err := net.ResolveTCPAddr("tcp", src+":0"); err == nil {
			dialer.LocalAddr = ta
		}
	}
	conn, err := dialer.Dial(network, addr)
	if err != nil {
		errp("e.cat: connect %s: %v", addr, err)
		return
	}
	if verbose {
		info("e.cat: connected to %s in %v", addr, time.Since(start).Round(time.Millisecond))
	}
	logLine("$ e.cat %s %d", host, port)

	if eCmd != "" || cCmd != "" {
		runExec(conn, eCmd, cCmd, false, "")
		return
	}
	if iFile != "" {
		f, ferr := os.Open(iFile)
		if ferr == nil {
			go func() {
				io.Copy(conn, f)
				f.Close()
				if tc, ok := conn.(*net.TCPConn); ok {
					tc.CloseWrite()
				}
			}()
		} else {
			errp("e.cat: -i: %v", ferr)
		}
	}
	var of *os.File
	if oFile != "" {
		f, ferr := os.Create(oFile)
		if ferr == nil {
			of = f
			defer f.Close()
		} else {
			errp("e.cat: -o: %v", ferr)
		}
	}
	attachConn(conn, 0, false, of)
}
