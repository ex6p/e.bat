package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// lockedBuf is a concurrency-safe buffer for background output.
type lockedBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type job struct {
	id      int
	line    string
	session string // owning session (per-session jobs)
	cmd     *exec.Cmd
	buf     *lockedBuf
	master  *os.File // PTY master (nil in buffered fallback)
	usePty  bool
	kind    string // "", "listen", "forward"
	ln      net.Listener
	pc      net.PacketConn
	done    chan struct{}
	err     error
}

var (
	jobs   []*job
	jobSeq int

	jobNotesMu sync.Mutex
	jobNotes   []string
)

// notifyJob queues a completion note to be shown at the next prompt.
func notifyJob(s string) {
	jobNotesMu.Lock()
	jobNotes = append(jobNotes, s)
	jobNotesMu.Unlock()
	desktopNotify("e.bat — job done", s)
}

// drainJobNotes returns and clears pending completion notes.
func drainJobNotes() []string {
	jobNotesMu.Lock()
	defer jobNotesMu.Unlock()
	n := jobNotes
	jobNotes = nil
	return n
}

func (j *job) running() bool {
	select {
	case <-j.done:
		return false
	default:
		return true
	}
}

// detachKey is the byte that detaches an attached job without being forwarded
// to the remote (so nc/ssh never see it and do not close). Ctrl+G (BEL).
const detachKey byte = 0x07

func runBg(line string) *job {
	expanded := expand(line)

	// Preferred path: real PTY so the job is interactive (fg attaches).
	if master, slave, err := openPty(); err == nil {
		setWinsize(slave, 24, 80)
		cmd := exec.Command(mustExe(), "--run", expanded)
		cmd.Stdin = slave
		cmd.Stdout = slave
		cmd.Stderr = slave
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
		lb := &lockedBuf{}
		j := &job{id: jobSeq, line: line, session: curSession, buf: lb, master: master, usePty: true, done: make(chan struct{})}
		jobSeq++
		if err := cmd.Start(); err != nil {
			errp("bg: %v", err)
			master.Close()
			slave.Close()
			return nil
		}
		slave.Close() // parent keeps only the master
		j.cmd = cmd
		jobs = append(jobs, j)
		go func() {
			tmp := make([]byte, 4096)
			for {
				n, rerr := master.Read(tmp)
				if n > 0 {
					lb.Write(tmp[:n])
					if logging && logFile != nil {
						logFile.Write(tmp[:n])
					}
				}
				if rerr != nil {
					break
				}
			}
			j.err = cmd.Wait()
			master.Close()
			close(j.done)
			notifyJob(fmt.Sprintf("job [%d] finished: %s", j.id, j.line))
		}()
		logLine("$ (bg/pty) %s", line)
		info("started job [%d] (pty): %s (attach: fg %d | detach: Ctrl+G)", j.id, line, j.id)
		return j
	}

	// Fallback: buffered, no stdin (non-interactive).
	cmd := exec.Command(mustExe(), "--run", expanded)
	cmd.Stdin = nil
	lb := &lockedBuf{}
	j := &job{id: jobSeq, line: line, session: curSession, buf: lb, done: make(chan struct{})}
	jobSeq++
	if logging && logFile != nil {
		cmd.Stdout = io.MultiWriter(lb, logFile)
		cmd.Stderr = io.MultiWriter(lb, logFile)
	} else {
		cmd.Stdout = lb
		cmd.Stderr = lb
	}
	j.cmd = cmd
	if err := cmd.Start(); err != nil {
		errp("bg: %v", err)
		return nil
	}
	jobs = append(jobs, j)
	go func() {
		j.err = cmd.Wait()
		close(j.done)
		notifyJob(fmt.Sprintf("job [%d] finished: %s", j.id, j.line))
	}()
	logLine("$ (bg) %s", line)
	info("started job [%d]: %s (output: out %d)", j.id, line, j.id)
	return j
}

func findJob(id int) *job {
	for _, j := range jobs {
		if j.id == id {
			return j
		}
	}
	return nil
}

func removeJob(j *job) {
	for i, x := range jobs {
		if x == j {
			jobs = append(jobs[:i], jobs[i+1:]...)
			return
		}
	}
}

func lastJob() *job {
	for i := len(jobs) - 1; i >= 0; i-- {
		if jobs[i].session == curSession || jobs[i].session == "" {
			return jobs[i]
		}
	}
	return nil
}

// sessionJobs returns the jobs owned by the current session.
func sessionJobs() []*job {
	var out []*job
	for _, j := range jobs {
		if j.session == curSession || j.session == "" {
			out = append(out, j)
		}
	}
	return out
}

func cmdJobs(args []string) {
	all := false
	killDone := false
	for _, a := range args {
		switch a {
		case "all":
			all = true
		case "-k", "--kill-done":
			killDone = true
		}
	}
	if killDone {
		n := 0
		for _, j := range sessionJobs() {
			if !j.running() {
				if j.master != nil {
					j.master.Close()
				}
				removeJob(j)
				n++
			}
		}
		info("removed %d finished job(s) of session %s.", n, curSession)
		return
	}
	list := sessionJobs()
	if all {
		list = jobs
	}
	if len(list) == 0 {
		scope := "this session"
		if all {
			scope = "any session"
		}
		fmt.Printf("%s(no jobs in %s)%s\n", cDim, scope, cReset)
		return
	}
	title := curSession
	if all {
		title = "all sessions"
	}
	fmt.Printf("%sJobs (%s):%s\n", cBold, title, cReset)
	for _, j := range list {
		st := cGreen + "running" + cReset
		if !j.running() {
			st = cDim + "done" + cReset
		}
		kind := "buf"
		if j.usePty {
			kind = "pty"
		}
		if j.kind != "" {
			kind = j.kind
		}
		sess := j.session
		if sess == "" {
			sess = "-"
		}
		fmt.Printf("  [%d] %-8s %-4s %-8s %s\n", j.id, st, kind, sess, j.line)
	}
	fmt.Printf("%sOutput:%s out [id] | attach: fg [id] (detach Ctrl+G) | kill: kill <id>\n", cDim, cReset)
	fmt.Printf("%sFinished jobs are kept (out/fg still work) until killed. 'jobs all' shows every session; 'jobs -k' clears finished.%s\n", cDim, cReset)
}

func cmdBg(args []string) {
	if len(args) < 1 {
		warn("usage: bg <command...> | bg run")
		return
	}
	if args[0] == "run" {
		if current == nil {
			warn("no module loaded.")
			return
		}
		runBg(buildModuleCmd(*current))
		return
	}
	runBg(strings.Join(args, " "))
}

func cmdOut(args []string) {
	var j *job
	if len(args) >= 1 {
		if id, err := strconv.Atoi(args[0]); err == nil {
			j = findJob(id)
		}
	} else {
		j = lastJob()
	}
	if j == nil {
		warn("no such job.")
		return
	}
	fmt.Print(j.buf.String())
}

// cmdFg attaches to a job. For PTY jobs it forwards keystrokes to the master
// and streams output; detachKey (Ctrl+G) is swallowed so the remote never sees
// it and the job keeps running. For buffered jobs it just waits and dumps.
func cmdFg(args []string) {
	if len(jobs) == 0 {
		fmt.Println(cDim + "(no jobs)" + cReset)
		return
	}
	var j *job
	if len(args) >= 1 {
		if id, err := strconv.Atoi(args[0]); err == nil {
			j = findJob(id)
		}
	} else {
		for _, x := range jobs {
			if x.running() {
				j = x
			}
		}
	}
	if j == nil {
		warn("no such job.")
		return
	}
	if !j.running() {
		fmt.Print(j.buf.String())
		info("job [%d] already done (kept; out %d).", j.id, j.id)
		return
	}

	// Buffered job: no input, just wait then dump.
	if !j.usePty || j.master == nil {
		<-j.done
		fmt.Print(j.buf.String())
		info("job [%d] finished (kept; out %d).", j.id, j.id)
		return
	}

	restore, err := makeRaw()
	if err != nil {
		<-j.done
		fmt.Print(j.buf.String())
		info("job [%d] finished (kept; out %d).", j.id, j.id)
		return
	}
	fd := int(os.Stdin.Fd())
	syscall.SetNonblock(fd, true)
	defer syscall.SetNonblock(fd, false)

	shown := 0
	emit := func() {
		s := j.buf.String()
		if len(s) <= shown {
			return
		}
		chunk := s[shown:]
		chunk = strings.ReplaceAll(chunk, "\r\n", "\n")
		chunk = strings.ReplaceAll(chunk, "\n", "\r\n")
		fmt.Print(chunk)
		shown = len(s)
	}
	fmt.Printf("%s(attached to job [%d]; input forwarded; detach: Ctrl+G)%s\r\n", cDim, j.id, cReset)
	fmt.Printf("%s(dry shell with no TTY? run: upty %d)%s\r\n", cDim, j.id, cReset)
	emit()

	detached := false
	for {
		var b [64]byte
		if n, _ := syscall.Read(fd, b[:]); n > 0 {
			for i := 0; i < n; i++ {
				if b[i] == detachKey {
					detached = true
					continue
				}
				j.master.Write(b[i : i+1])
			}
		}
		emit()
		if !j.running() {
			emit()
			restore()
			info("job [%d] finished (kept; out %d).", j.id, j.id)
			return
		}
		if detached {
			restore()
			info("detached; job [%d] keeps running. reattach: fg %d | output: out %d", j.id, j.id, j.id)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func cmdKill(args []string) {
	if len(args) < 1 {
		warn("usage: kill <job_id>")
		return
	}
	id, err := strconv.Atoi(args[0])
	if err != nil {
		warn("usage: kill <job_id>")
		return
	}
	j := findJob(id)
	if j == nil {
		warn("no such job: %d", id)
		return
	}
	if j.master != nil {
		j.master.Close()
	}
	if j.ln != nil {
		j.ln.Close()
	}
	if j.pc != nil {
		j.pc.Close()
	}
	if j.running() && j.cmd != nil && j.cmd.Process != nil {
		j.cmd.Process.Kill()
	}
	info("killed job [%d].", id)
	removeJob(j)
}
