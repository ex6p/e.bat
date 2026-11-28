package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ANSI colors.
const (
	cReset   = "\033[0m"
	cBold    = "\033[1m"
	cDim     = "\033[2m"
	cRed     = "\033[31m"
	cGreen   = "\033[32m"
	cYellow  = "\033[33m"
	cBlue    = "\033[34m"
	cMagenta = "\033[35m"
	cCyan    = "\033[36m"
)

var stdin = bufio.NewReader(os.Stdin)

func info(format string, a ...any) { fmt.Printf(cCyan+format+cReset+"\n", a...) }
func warn(format string, a ...any) { fmt.Fprintf(os.Stderr, cYellow+format+cReset+"\n", a...) }
func errp(format string, a ...any) { fmt.Fprintf(os.Stderr, cRed+format+cReset+"\n", a...) }

// installed reports whether a command is available in PATH.
func installed(cmd string) bool {
	_, err := exec.LookPath(cmd)
	return err == nil
}

// clearScreen erases the terminal.
func clearScreen() { fmt.Print("\033[H\033[2J") }

// fields splits a line into fields, honoring simple single/double quotes.
func fields(line string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	for _, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
		case r == ' ' || r == '\t':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
