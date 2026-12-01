package main

import (
	"fmt"
	"os"
	"sync"
)

const (
	cReset = "\033[0m"
	cBold  = "\033[1m"
	cDim   = "\033[2m"
	cRed   = "\033[31m"
	cGreen = "\033[32m"
	cYel   = "\033[33m"
	cCyan  = "\033[36m"
)

var (
	logging bool
	logFile *os.File
	logMu   sync.Mutex
)

func info(format string, a ...any) {
	fmt.Printf(cCyan+format+cReset+"\n", a...)
}

func warn(format string, a ...any) {
	fmt.Fprintf(os.Stderr, cYel+format+cReset+"\n", a...)
}

func errp(format string, a ...any) {
	fmt.Fprintf(os.Stderr, cRed+format+cReset+"\n", a...)
	setExit(1)
}

func logLine(format string, a ...any) {
	if !logging || logFile == nil {
		return
	}
	logMu.Lock()
	defer logMu.Unlock()
	fmt.Fprintf(logFile, format+"\n", a...)
}

type lockedBuf struct {
	mu sync.Mutex
	b  []byte
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b = append(l.b, p...)
	return len(p), nil
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.b)
}
