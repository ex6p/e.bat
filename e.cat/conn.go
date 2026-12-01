package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const detachKey = 0x07

type netShell struct {
	id       int
	conn     net.Conn
	remote   string
	created  time.Time
	buf      *lockedBuf
	alive    bool
	execMode bool
	listenID int
	done     chan struct{}
	mu       sync.Mutex
}

var (
	shells   []*netShell
	shSeq    int
	shellsMu sync.Mutex
)

func shellsList() []*netShell {
	shellsMu.Lock()
	defer shellsMu.Unlock()
	out := make([]*netShell, len(shells))
	copy(out, shells)
	return out
}

func findShell(id int) *netShell {
	shellsMu.Lock()
	defer shellsMu.Unlock()
	for _, s := range shells {
		if s.id == id {
			return s
		}
	}
	return nil
}

func removeShell(s *netShell) {
	shellsMu.Lock()
	defer shellsMu.Unlock()
	for i, x := range shells {
		if x == s {
			shells = append(shells[:i], shells[i+1:]...)
			return
		}
	}
}

func (s *netShell) running() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

func (s *netShell) close() {
	s.mu.Lock()
	if s.alive {
		s.alive = false
		s.conn.Close()
		close(s.done)
	}
	s.mu.Unlock()
}

func addShell(conn net.Conn, listenID int, execMode bool, tty, broker bool, iFile, oFile string) *netShell {
	shellsMu.Lock()
	shSeq++
	id := shSeq
	s := &netShell{
		id: id, conn: conn, remote: conn.RemoteAddr().String(),
		created: time.Now(), buf: &lockedBuf{}, alive: true,
		execMode: execMode, listenID: listenID, done: make(chan struct{}),
	}
	shells = append(shells, s)
	shellsMu.Unlock()

	info("shell sh%d from %s (detach: Ctrl+G)", id, s.remote)

	if tty {
		conn.Write([]byte(ttyBootstrap()))
	}
	if iFile != "" {
		if f, ferr := os.Open(iFile); ferr == nil {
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

	if !execMode {
		var of *os.File
		if oFile != "" {
			of, _ = os.Create(oFile)
		}
		go func() {
			tmp := make([]byte, 32*1024)
			for {
				n, rerr := conn.Read(tmp)
				if n > 0 {
					s.buf.Write(tmp[:n])
					if of != nil {
						of.Write(tmp[:n])
					}
					if logging && logFile != nil {
						logFile.Write(tmp[:n])
					}
					if broker {
						broadcastShell(listenID, s, tmp[:n])
					}
				}
				if rerr != nil {
					if of != nil {
						of.Close()
					}
					s.close()
					return
				}
			}
		}()
	}
	return s
}

func broadcastShell(listenID int, from *netShell, data []byte) {
	for _, o := range shellsList() {
		if o.listenID != listenID || o == from || !o.running() {
			continue
		}
		o.mu.Lock()
		if o.alive {
			o.conn.Write(data)
		}
		o.mu.Unlock()
	}
}

func cmdShells(args []string) {
	list := shellsList()
	if len(list) == 0 {
		fmt.Println(cDim + "(no shells)" + cReset)
		return
	}
	fmt.Printf("%sShells:%s\n", cBold, cReset)
	for _, s := range list {
		st := cGreen + "alive" + cReset
		if !s.running() {
			st = cDim + "closed" + cReset
		}
		kind := "tcp"
		if s.execMode {
			kind = "exec"
		}
		fmt.Printf("  sh%-3d %-5s %-22s %s\n", s.id, kind, s.remote, st)
	}
}

func cmdShellOut(args []string) {
	if len(args) < 1 {
		warn("usage: out shN")
		return
	}
	s := findShell(atoiSh(args[0]))
	if s == nil {
		warn("no such shell: %s", args[0])
		return
	}
	fmt.Print(s.buf.String())
}

func cmdShellKill(args []string) {
	if len(args) < 1 {
		warn("usage: kill shN")
		return
	}
	s := findShell(atoiSh(args[0]))
	if s == nil {
		warn("no such shell: %s", args[0])
		return
	}
	s.close()
	removeShell(s)
	info("shell sh%d closed.", s.id)
}

func cmdShellSend(args []string) {
	if len(args) < 2 {
		warn("usage: send shN <command>")
		return
	}
	s := findShell(atoiSh(args[0]))
	if s == nil {
		warn("no such shell: %s", args[0])
		return
	}
	s.mu.Lock()
	_, werr := s.conn.Write([]byte(join(args[1:], " ") + "\n"))
	s.mu.Unlock()
	if werr != nil {
		errp("send sh%d: %v", s.id, werr)
	}
}
