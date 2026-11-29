package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// ANSI colors (defaults; may be cleared when color=off in the config).
const (
	cReset0   = "\033[0m"
	cBold0    = "\033[1m"
	cDim0     = "\033[2m"
	cRed0     = "\033[31m"
	cGreen0   = "\033[32m"
	cYellow0  = "\033[33m"
	cBlue0    = "\033[34m"
	cMagenta0 = "\033[35m"
	cCyan0    = "\033[36m"
)

// Active color variables (swap to "" when colors are disabled).
var (
	cReset   = cReset0
	cBold    = cBold0
	cDim     = cDim0
	cRed     = cRed0
	cGreen   = cGreen0
	cYellow  = cYellow0
	cBlue    = cBlue0
	cMagenta = cMagenta0
	cCyan    = cCyan0
)

// applyColor enables or disables all ANSI colors based on cfg.Color.
func applyColor() {
	if cfg.Color {
		cReset, cBold, cDim = cReset0, cBold0, cDim0
		cRed, cGreen, cYellow = cRed0, cGreen0, cYellow0
		cBlue, cMagenta, cCyan = cBlue0, cMagenta0, cCyan0
	} else {
		cReset, cBold, cDim = "", "", ""
		cRed, cGreen, cYellow = "", "", ""
		cBlue, cMagenta, cCyan = "", "", ""
	}
}

var stdin = bufio.NewReader(os.Stdin)

func info(format string, a ...any) { fmt.Printf(cCyan+format+cReset+"\n", a...) }
func warn(format string, a ...any) { fmt.Fprintf(os.Stderr, cYellow+format+cReset+"\n", a...) }
func errp(format string, a ...any) { fmt.Fprintf(os.Stderr, cRed+format+cReset+"\n", a...) }

// installed reports whether a command is available in PATH.
func installed(cmd string) bool {
	_, err := exec.LookPath(cmd)
	return err == nil
}

// toolInstalled reports whether a tool is available, honoring aliases and
// special cases (e.g. Ghidra, which has no binary in PATH).
func toolInstalled(t Tool) bool {
	if t.Name == "ghidra" && findGhidra() != "" {
		return true
	}
	if installed(t.Cmd) {
		return true
	}
	for _, a := range t.Aliases {
		if installed(a) {
			return true
		}
	}
	return false
}

// cmdWhich prints the resolved path of a command (or its aliases).
func cmdWhich(args []string) {
	if len(args) < 1 {
		warn("usage: which <tool>")
		return
	}
	name := args[0]
	if name == "ghidra" {
		if g := findGhidra(); g != "" {
			fmt.Println(filepath.Join(g, "support", "analyzeHeadless"))
			return
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		fmt.Println(p)
		return
	}
	// try tool aliases
	for _, c := range Registry {
		for _, t := range c.Tools {
			if t.Name == name || t.Cmd == name {
				for _, a := range t.Aliases {
					if p, err := exec.LookPath(a); err == nil {
						fmt.Println(p)
						return
					}
				}
			}
		}
	}
	warn("not found: %s", name)
}

// clearScreen erases the terminal.
func clearScreen() { fmt.Print("\033[H\033[2J") }

// termWidth returns the terminal width (columns), falling back to 80.
func termWidth() int {
	type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }
	ws := &winsize{}
	const tiocgwinsz = 0x5413
	r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, os.Stdout.Fd(), uintptr(tiocgwinsz), uintptr(unsafe.Pointer(ws)))
	if int(r) != -1 && ws.Col > 0 {
		return int(ws.Col)
	}
	return 80
}

// printGrid prints cells in as many columns as fit the given width, wrapping
// to a new line when there is not enough space.
func printGrid(cells []string, width int) {
	if len(cells) == 0 {
		return
	}
	max := 0
	for _, c := range cells {
		if n := visibleLen(c); n > max {
			max = n
		}
	}
	const gap = 2
	colw := max + gap
	cols := width / colw
	if cols < 1 {
		cols = 1
	}
	for i := 0; i < len(cells); i += cols {
		end := i + cols
		if end > len(cells) {
			end = len(cells)
		}
		for j := i; j < end; j++ {
			pad := colw - visibleLen(cells[j])
			if pad < 0 {
				pad = 0
			}
			fmt.Print(cells[j] + strings.Repeat(" ", pad))
		}
		fmt.Println()
	}
}

// toolCells builds "✓ name" cells (colored) for a tool slice.
func toolCells(tools []Tool) []string {
	cells := make([]string, 0, len(tools))
	for _, t := range tools {
		st := cGreen + "✓" + cReset
		if !toolInstalled(t) {
			st = cDim + "✗" + cReset
		}
		cells = append(cells, fmt.Sprintf("%s %s%s", st, t.Name, cReset))
	}
	return cells
}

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
