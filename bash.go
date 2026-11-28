package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// cmdBash opens the system shell (interactive, on a PTY). Press Ctrl+G to
// detach and return to e.bat; the shell is then closed.
func cmdBash(args []string) {
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/bash"
	}
	if len(args) > 0 && args[0] != "" {
		shell = args[0]
	}

	master, slave, err := openPty()
	if err != nil {
		runLine(shell)
		return
	}
	setWinsize(slave, 24, 80)
	cmd := exec.Command(shell)
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		master.Close()
		slave.Close()
		runLine(shell)
		return
	}
	slave.Close()

	restore, err := makeRaw()
	if err != nil {
		cmd.Process.Kill()
		master.Close()
		runLine(shell)
		return
	}
	defer restore()

	done := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := master.Read(buf)
			if n > 0 {
				os.Stdout.Write(buf[:n])
			}
			if rerr != nil {
				close(done)
				return
			}
		}
	}()

	fd := int(os.Stdin.Fd())
	syscall.SetNonblock(fd, true)
	defer syscall.SetNonblock(fd, false)

	fmt.Printf("%s(system shell: %s; detach: Ctrl+G / Ctrl+K / Ctrl+] )%s\r\n", cDim, shell, cReset)

	detached := false
	for {
		select {
		case <-done:
			restore()
			cmd.Wait()
			return
		default:
		}
		var b [64]byte
		if n, _ := syscall.Read(fd, b[:]); n > 0 {
			for i := 0; i < n; i++ {
				if b[i] == detachKey || b[i] == 0x0b || b[i] == 0x1d { // Ctrl+G / Ctrl+K / Ctrl+]
					detached = true
					continue
				}
				master.Write(b[i : i+1])
			}
		}
		if detached {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	restore()
	master.Close()
	cmd.Process.Kill()
	cmd.Wait()
	info("returned to e.bat")
}
