package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
)

// runLine expands variables and executes an arbitrary command line via the shell,
// inheriting stdio and the current working directory. When logging is on, output
// is teed to the log file. Returns the exit error.
func runLine(line string) error {
	expanded := expand(line)
	cmd := exec.Command("sh", "-c", expanded)
	cmd.Stdin = os.Stdin
	if logging && logFile != nil {
		cmd.Stdout = io.MultiWriter(os.Stdout, logFile)
		cmd.Stderr = io.MultiWriter(os.Stderr, logFile)
	} else {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}
	return cmd.Run()
}

// runKnownTool is a thin wrapper kept for clarity; execution is identical to runLine.
func runKnownTool(line string) error { return runLine(line) }

func formatErr(err error) string {
	if err == nil {
		return ""
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return fmt.Sprintf("exit status %d", ee.ExitCode())
	}
	return err.Error()
}
