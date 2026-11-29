package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// cmdNmap is a wrapper around nmap: pass any nmap flags and a target.
// --save saves the raw output to ./recon/<target>/nmap.txt; --save=FILE uses FILE.
func cmdNmap(args []string) {
	var rest []string
	saveSet := false
	savePath := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "--save=") {
			saveSet = true
			savePath = strings.TrimPrefix(a, "--save=")
			continue
		}
		if a == "--save" {
			saveSet = true
			continue
		}
		rest = append(rest, a)
	}

	target := vars["target"]
	hasTarget := false
	for _, a := range rest {
		if !strings.HasPrefix(a, "-") {
			target = a
			hasTarget = true
		}
	}
	if target == "" {
		warn("usage: nmap <nmap-flags> <target>   (or set target=...)")
		return
	}
	if !hasTarget {
		rest = append(rest, target)
	}

	fmt.Printf("%s[*] nmap %s%s\n", cDim, strings.Join(rest, " "), cReset)
	out, _ := exec.Command("nmap", rest...).CombinedOutput()
	fmt.Print(string(out))

	if saveSet {
		path := savePath
		if path == "" {
			path = filepath.Join(workRecon(), strings.ReplaceAll(target, "/", "_"), "nmap.txt")
		}
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, out, 0o644)
		fmt.Printf("%s\n  saved: %s%s\n", cDim, path, cReset)
	}
}
