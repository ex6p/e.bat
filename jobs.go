package main

import (
	"bytes"
	"fmt"
	"io"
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
	id     int
	line   string
	cmd    *exec.Cmd
	buf    *lockedBuf
	master *os.File // PTY master (nil in buffered fallback)
	usePty bool
	done   chan struct{}
	err    error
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
		cmd := exec.Command("sh", "-c", expanded)
		cmd.Stdin = slave
		cmd.Stdout = slave
		cmd.Stderr = slave
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
		lb := &lockedBuf{}
		j := &job{id: jobSeq, line: line, buf: lb, master: master, usePty: true, done: make(chan struct{})}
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
	cmd := exec.Command("sh", "-c", expanded)
	cmd.Stdin = nil
	lb := &lockedBuf{}
	j := &job{id: jobSeq, line: line, buf: lb, done: make(chan struct{})}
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
	if len(jobs) == 0 {
		return nil
	}
	return jobs[len(jobs)-1]
}

func cmdJobs() {
	if len(jobs) == 0 {
		fmt.Println(cDim + "(no jobs)" + cReset)
		return
	}
	fmt.Printf("%sJobs:%s\n", cBold, cReset)
	for _, j := range jobs {
		st := cGreen + "running" + cReset
		if !j.running() {
			st = cDim + "done" + cReset
		}
		kind := "buf"
		if j.usePty {
			kind = "pty"
		}
		fmt.Printf("  [%d] %-8s %-4s %s\n", j.id, st, kind, j.line)
	}
	fmt.Printf("%sOutput:%s out [id] | attach: fg [id] (detach Ctrl+G) | kill: kill <id>\n", cDim, cReset)
	fmt.Printf("%sFinished jobs are kept (out/fg still work) until killed.%s\n", cDim, cReset)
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
	if j.running() && j.cmd != nil && j.cmd.Process != nil {
		j.cmd.Process.Kill()
	}
	info("killed job [%d].", id)
	removeJob(j)
}
