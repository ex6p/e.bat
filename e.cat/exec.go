package main

import (
	"net"
	"os"
	"os/exec"
)

var shellNames = []string{
	"sh", "bash", "dash", "zsh", "fish", "ksh", "mksh", "pdksh", "csh", "tcsh",
}

var interpNames = []string{
	"python3", "python", "ruby", "perl", "expect", "node", "nodejs", "deno", "bun",
	"php", "lua", "luajit", "tcl", "wish", "Rscript", "R", "julia", "octave",
	"elixir", "escript", "erl", "groovy", "jruby", "jython", "nashorn", "graaljs",
	"bean-shell", "beanshell", "rexx", "regina", "squirrel", "pike", "seed7",
	"icon", "snobol", "dylan", "janet", "hy", "coconut", "starlark", "jsonnet",
	"dhall", "cue", "yq", "jq", "xsltproc", "m4", "bc", "dc", "clojure", "clj",
	"racket", "rkt", "guile", "gambit", "gsc", "chicken", "csi", "s7", "scheme",
}

func look(name string) string {
	p, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return p
}

func shellCandidates(explicit string) []string {
	if explicit != "" {
		return []string{explicit}
	}
	var out []string
	if s := os.Getenv("SHELL"); s != "" {
		out = append(out, s)
	}
	for _, s := range shellNames {
		out = append(out, "/bin/"+s, "/usr/bin/"+s)
	}
	return out
}

func firstShell(explicit string) string {
	for _, s := range shellCandidates(explicit) {
		if look(s) != "" {
			return s
		}
	}
	return "/bin/sh"
}

func ptyCmd(shell string) *exec.Cmd {
	if p := look("script"); p != "" {
		return exec.Command(p, "-qc", shell, "/dev/null")
	}
	if p := look("python3"); p != "" {
		return exec.Command(p, "-c", "import pty,sys; pty.spawn(sys.argv[1])", shell)
	}
	if p := look("python"); p != "" {
		return exec.Command(p, "-c", "import pty,sys; pty.spawn(sys.argv[1])", shell)
	}
	if p := look("ruby"); p != "" {
		return exec.Command(p, "-e", "require 'pty'; PTY.spawn(ARGV[0]) { |r,w,pid| STDOUT.write(r.read) }", shell)
	}
	if p := look("perl"); p != "" {
		return exec.Command(p, "-e", "use IO::Pty; my $p=IO::Pty->new; my $pid=fork; if($pid==0){$p->login_tty; exec @ARGV;} $p->read(1);", shell)
	}
	if p := look("expect"); p != "" {
		return exec.Command(p, "-c", "spawn "+shell+"; interact")
	}
	return exec.Command(shell)
}

func runExec(conn net.Conn, eCmd, cCmd string, ptyFlg bool, shellPath string) {
	var cmd *exec.Cmd
	if ptyFlg {
		shell := firstShell(shellPath)
		if cCmd != "" {
			shell = "/bin/sh -c " + cCmd
		} else if eCmd != "" {
			shell = eCmd
		}
		cmd = ptyCmd(shell)
	} else if cCmd != "" {
		cmd = exec.Command("/bin/sh", "-c", cCmd)
	} else {
		parts := parseCmd(eCmd)
		if len(parts) == 0 {
			return
		}
		cmd = exec.Command(parts[0], parts[1:]...)
	}
	cmd.Stdin = conn
	cmd.Stdout = conn
	cmd.Stderr = conn
	if err := cmd.Run(); err != nil {
		conn.Close()
	}
}

func ttyBootstrap() string {
	return "export TERM=xterm; stty rows 24 cols 80 2>/dev/null; " +
		"python3 -c 'import pty;pty.spawn(\"/bin/bash\")' 2>/dev/null || " +
		"python -c 'import pty;pty.spawn(\"/bin/bash\")' 2>/dev/null || " +
		"ruby -e \"require 'pty'; PTY.spawn('/bin/bash') { |r,w,pid| STDOUT.write(r.read) }\" 2>/dev/null || " +
		"perl -e 'use IO::Pty; my $p=IO::Pty->new; my $pid=fork; if($pid==0){$p->login_tty; exec @ARGV;} $p->read(1);' /bin/bash 2>/dev/null || " +
		"script -qc /bin/bash /dev/null 2>/dev/null || /bin/bash\n"
}
