package main

import (
	"fmt"
	"io"
	"net"
	"sync"
)

func startForward(port int, target string, verbose bool) {
	if port == 0 || target == "" {
		warn("usage: e.cat -L <host:port> -l -p <port>")
		setExit(2)
		return
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		errp("e.cat: forward listen: %v", err)
		return
	}
	if verbose {
		info("e.cat: forwarding :%d -> %s", port, target)
	}
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			go func(in net.Conn) {
				out, err := net.Dial("tcp", target)
				if err != nil {
					in.Close()
					return
				}
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { io.Copy(out, in); wg.Done() }()
				go func() { io.Copy(in, out); wg.Done() }()
				wg.Wait()
				in.Close()
				out.Close()
			}(in)
		}
	}()
	select {}
}
