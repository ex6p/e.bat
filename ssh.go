package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// extractShell pulls --shell out of argv before the global flag parser sees
// ssh flags such as -p, -i or -L.
func extractShell(args []string) (target string, rest []string, ok bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--shell" {
			if i+1 >= len(args) {
				return "", nil, true
			}
			return args[i+1], args[i+2:], true
		}
		if strings.HasPrefix(a, "--shell=") {
			return strings.TrimPrefix(a, "--shell="), args[i+1:], true
		}
	}
	return "", nil, false
}

// cmdSSH is the in-shell form: e.shell user@host [ssh flags] [command].
func cmdSSH(args []string) {
	if len(args) == 0 {
		warn("usage: e.shell <user@host> [ssh flags] [command]")
		return
	}
	runSSH(args[0], args[1:])
}

// runSSH replaces the current process with ssh so the TTY, signals and exit
// codes stay fully compatible. All arguments after the target are passed
// through unchanged.
func runSSH(target string, rest []string) {
	if target == "" {
		warn("usage: e.bat --shell <user@host> [ssh flags] [command]")
		return
	}
	path, err := exec.LookPath("ssh")
	if err != nil {
		errp("ssh not found: %v", err)
		return
	}
	argv := append([]string{target}, rest...)
	info("ssh %s", joinArgs(argv))
	if err := syscall.Exec(path, append([]string{"ssh"}, argv...), os.Environ()); err != nil {
		// Fallback for environments where Exec is unavailable.
		cmd := exec.Command(path, argv...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			errp("%v", err)
		}
	}
}

func joinArgs(a []string) string {
	out := ""
	for i, s := range a {
		if i > 0 {
			out += " "
		}
		out += s
	}
	return out
}
