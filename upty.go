package main

import (
	"fmt"
	"strconv"
)

// uptyPayload tries every common way to spawn a real TTY shell on a dry
// (no-PTY) remote session. The first success wins; the rest are skipped.
const uptyPayload = "python3 -c 'import pty; pty.spawn(\"/bin/bash\")' 2>/dev/null || " +
	"python -c 'import pty; pty.spawn(\"/bin/bash\")' 2>/dev/null || " +
	"python2 -c 'import pty; pty.spawn(\"/bin/bash\")' 2>/dev/null || " +
	"script -qc /bin/bash /dev/null 2>/dev/null || " +
	"perl -e 'exec \"/bin/bash\"' 2>/dev/null || " +
	"exec bash 2>/dev/null || exec sh"

// cmdUpty upgrades a background job (default: the last one) from a dry shell
// to a full TTY by sending a chain of spawn methods to its PTY master.
func cmdUpty(args []string) {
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
		j = lastJob()
	}
	if j == nil {
		warn("no such job.")
		return
	}
	if j.master == nil {
		warn("job [%d] has no PTY (buffered fallback); cannot upgrade.", j.id)
		return
	}
	j.master.Write([]byte(uptyPayload + "\n"))
	info("sent TTY upgrade to job [%d] (python/script/perl/exec). attach: fg %d", j.id, j.id)
}