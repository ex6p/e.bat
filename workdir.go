package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// workDir is the single hidden directory in the user's home where e.bat keeps
// everything: config, data, logs, recon output, reports, decompiled code, tmp.
func workDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		h = "."
	}
	return filepath.Join(h, ".e.bat")
}

func workSub(name string) string { return filepath.Join(workDir(), name) }

func workConfig() string { return workSub("config") }
func workData() string   { return workSub("data") }
func workLogs() string   { return workSub("logs") }
func workRecon() string  { return workSub("recon") }
func workReports() string { return workSub("reports") }
func workDecomp() string { return workSub("decomp") }
func workTmp() string    { return workSub("tmp") }

// ensureWorkDirs creates the whole ~/.e.bat tree (idempotent).
func ensureWorkDirs() {
	for _, d := range []string{workDir(), workConfig(), workData(), workLogs(), workRecon(), workReports(), workDecomp(), workTmp()} {
		os.MkdirAll(d, 0o755)
	}
}

func cmdWorkdir(args []string) {
	ensureWorkDirs()
	if len(args) >= 1 && (args[0] == "open" || args[0] == "cd") {
		if err := os.Chdir(workDir()); err != nil {
			errp("workdir: %v", err)
			return
		}
		if st, ok := sessions[curSession]; ok {
			st.Dir = mustGetwd()
		}
	}
	fmt.Println(workDir())
}