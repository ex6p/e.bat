package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func cmdRecon(args []string) {
	if len(args) < 1 {
		warn("usage: recon <target>")
		return
	}
	target := args[0]
	if !inScope(target) {
		warn("target %q is OUT OF SCOPE. Add it: scope add %s", target, target)
		pauseHint()
	}
	dir := filepath.Join(workRecon(), sanitize(target))
	os.MkdirAll(dir, 0o755)
	info("recon workspace: %s", dir)

	// record the host in the findings DB
	if db := loadDB(); !containsFinding(db, "host", target) {
		db.Items = append(db.Items, finding{"host", target})
		saveDB(db)
	}

	steps := []string{
		fmt.Sprintf("nmap -sV -sC -oA %s/nmap %s", filepath.Join(dir, "nmap"), target),
	}
	if wl, ok := vars["wordlist"]; ok && wl != "" {
		steps = append(steps, fmt.Sprintf("gobuster dir -u http://%s -w %s -o %s/gobuster.txt", target, wl, dir))
	}
	steps = append(steps, fmt.Sprintf("nikto -h %s -o %s/nikto.txt", target, dir))

	for _, s := range steps {
		fmt.Printf("\n%s[ recon ]%s %s\n", cBold+cGreen, cReset, cDim+s+cReset)
		logLine("$ %s", s)
		if err := runLine(s); err != nil {
			errp("step failed: %s", formatErr(err))
		}
	}
	info("recon done. Files in %s", dir)
	desktopNotify("e.bat — recon done", target+" → "+dir)
}

func sanitize(s string) string {
	r := strings.NewReplacer("/", "_", " ", "_", ":", "_")
	return r.Replace(s)
}

func containsFinding(db findingsDB, typ, val string) bool {
	for _, it := range db.Items {
		if it.Type == typ && it.Value == val {
			return true
		}
	}
	return false
}

func cmdReport(args []string) {
	name := "report"
	if len(args) >= 1 {
		name = args[0]
	}
	// Prefer the active log; otherwise the newest log file.
	src := logPath
	if src == "" || !fileExists2(src) {
		entries, _ := os.ReadDir(logsDir())
		var newest string
		var newestT time.Time
		for _, e := range entries {
			p := filepath.Join(logsDir(), e.Name())
			if st, err := os.Stat(p); err == nil && st.ModTime().After(newestT) {
				newest, newestT = p, st.ModTime()
			}
		}
		src = newest
	}
	if src == "" || !fileExists2(src) {
		warn("no logs to report. Start with: log on")
		return
	}
	data, err := os.ReadFile(src)
	if err != nil {
		errp("report: %v", err)
		return
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# CTF Report — %s\n\n", name)
	fmt.Fprintf(&b, "_generated: %s_\n\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "_source log: %s_\n\n", filepath.Base(src))
	b.WriteString("## Commands & output\n\n```\n")
	b.Write(data)
	b.WriteString("\n```\n")

	os.MkdirAll(workReports(), 0o755)
	out := filepath.Join(workReports(), name+".md")
	if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil {
		errp("report: %v", err)
		return
	}
	info("report written to %s", out)
}

func fileExists2(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
