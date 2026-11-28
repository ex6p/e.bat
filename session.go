package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ---- paths ----

func eBatConfig() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = "."
	}
	return filepath.Join(d, "e.bat")
}

func eBatData() string {
	h, err := os.UserHomeDir()
	if err != nil {
		h = "."
	}
	return filepath.Join(h, ".local", "share", "e.bat")
}

func sessionsDir() string { return filepath.Join(eBatConfig(), "sessions") }
func logsDir() string     { return filepath.Join(eBatData(), "logs") }

// ---- logging ----

var (
	logging bool
	logFile *os.File
	logPath string
)

func logLine(format string, a ...any) {
	if !logging || logFile == nil {
		return
	}
	fmt.Fprintf(logFile, "[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
}

func startLog(session string) {
	if logging {
		return
	}
	os.MkdirAll(logsDir(), 0o755)
	name := session
	if name == "" {
		name = "session"
	}
	logPath = filepath.Join(logsDir(), name+"-"+time.Now().Format("20060102-150405")+".log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		errp("log: %v", err)
		return
	}
	logFile = f
	logging = true
	info("logging to %s", logPath)
}

func stopLog() {
	if !logging {
		return
	}
	logging = false
	if logFile != nil {
		logFile.Close()
		logFile = nil
	}
	info("logging stopped.")
}

func cmdLog(args []string) {
	if len(args) < 1 {
		if logging {
			info("logging ON -> %s", logPath)
		} else {
			info("logging OFF")
		}
		return
	}
	switch strings.ToLower(args[0]) {
	case "on", "start":
		name := ""
		if len(args) >= 2 {
			name = args[1]
		}
		startLog(name)
	case "off", "stop":
		stopLog()
	default:
		warn("usage: log on [name] | log off")
	}
}

func cmdLogs() {
	entries, err := os.ReadDir(logsDir())
	if err != nil || len(entries) == 0 {
		fmt.Println(cDim + "(no logs)" + cReset)
		return
	}
	fmt.Printf("%sLogs:%s\n", cBold, cReset)
	for _, e := range entries {
		fmt.Printf("  %s\n", e.Name())
	}
}
