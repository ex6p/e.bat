//go:build !linux

package main

import (
	"errors"
	"os"
)

// openPty is unsupported on non-Linux platforms; callers fall back to the
// buffered job implementation.
func openPty() (master, slave *os.File, err error) {
	return nil, nil, errors.New("pty not supported on this platform")
}

func setWinsize(f *os.File, rows, cols uint16) {}