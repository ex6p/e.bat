package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// e.pspy — process snooping via /proc polling (pspy rewrite).

func pspyUsage() {
	fmt.Println(`e.pspy — monitor processes (pspy)

  e.pspy [-i ms] [-c count] [-d seconds]
  ./e.bat --pspy

  -i  poll interval in milliseconds (default 100)
  -c  stop after N new processes (0 = unlimited)
  -d  stop after duration (0 = unlimited)`)
}

func cmdPspy(args []string) {
	interval := 100 * time.Millisecond
	count := 0
	dur := 0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-i":
			if i+1 < len(args) {
				if n, err := strconv.Atoi(args[i+1]); err == nil && n > 0 {
					interval = time.Duration(n) * time.Millisecond
				}
				i++
			}
		case "-c":
			if i+1 < len(args) {
				count, _ = strconv.Atoi(args[i+1])
				i++
			}
		case "-d":
			if i+1 < len(args) {
				dur, _ = strconv.Atoi(args[i+1])
				i++
			}
		case "-h", "--help":
			pspyUsage()
			return
		}
	}

	done := make(chan struct{})
	var once sync.Once
	stopWatch := pspyWatch(&once, done)
	defer stopWatch()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
			once.Do(func() { close(done) })
		case <-done:
		}
	}()

	seen := map[string]string{}
	first := true
	start := time.Now()
	found := 0
	fmt.Printf("%s=== e.pspy (interval %s) ===%s\n", cBold+cCyan, interval, cReset)
	for {
		entries, _ := os.ReadDir("/proc")
		for _, e := range entries {
			pid := e.Name()
			if _, err := strconv.Atoi(pid); err != nil {
				continue
			}
			st := pspyStart(pid)
			if st == "" {
				continue
			}
			if seen[pid] == st {
				continue
			}
			seen[pid] = st
			if first {
				continue
			}
			cmd := pspyCmd(pid)
			user := pspyUser(pid)
			fmt.Printf("%s[%s]%s %s %s %s\n", cDim, time.Now().Format("15:04:05.000"), cReset,
				fmt.Sprintf("%7s", pid), user, cmd)
			found++
			if count > 0 && found >= count {
				return
			}
		}
		first = false
		select {
		case <-done:
			return
		default:
		}
		if dur > 0 && time.Since(start) >= time.Duration(dur)*time.Second {
			return
		}
		time.Sleep(interval)
	}
}

func pspyStart(pid string) string {
	b, err := os.ReadFile(filepath.Join("/proc", pid, "stat"))
	if err != nil {
		return ""
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return ""
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return ""
	}
	return f[19]
}

func pspyCmd(pid string) string {
	b, err := os.ReadFile(filepath.Join("/proc", pid, "cmdline"))
	if err != nil || len(b) == 0 {
		return "?"
	}
	return strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
}

func pspyUser(pid string) string {
	b, err := os.ReadFile(filepath.Join("/proc", pid, "status"))
	if err != nil {
		return "?"
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "Uid:") {
			f := strings.Fields(l)
			if len(f) >= 2 {
				uid, _ := strconv.Atoi(f[1])
				if u, err := lookupUser(uid); err == nil {
					return u
				}
				return f[1]
			}
		}
	}
	return "?"
}

func lookupUser(uid int) (string, error) {
	b, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 3 {
			continue
		}
		if n, _ := strconv.Atoi(f[2]); n == uid {
			return f[0], nil
		}
	}
	return strconv.Itoa(uid), nil
}

func pspyWatch(once *sync.Once, done chan struct{}) func() {
	syscall.SetNonblock(0, true)
	go func() {
		buf := make([]byte, 1)
		for {
			n, err := syscall.Read(0, buf)
			if err == syscall.EAGAIN {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			if n == 1 && (buf[0] == 3 || buf[0] == 'q') {
				once.Do(func() { close(done) })
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return func() { syscall.SetNonblock(0, false) }
}
