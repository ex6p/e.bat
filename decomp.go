package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const decompScript = `import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import java.io.PrintWriter;
import java.io.FileWriter;

public class DecompAll extends GhidraScript {
    public void run() throws Exception {
        String out = getScriptArgs()[0];
        DecompInterface dec = new DecompInterface();
        dec.openProgram(currentProgram);
        PrintWriter pw = new PrintWriter(new FileWriter(out));
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            DecompileResults res = dec.decompileFunction(f, 60, monitor);
            if (res != null && res.decompileCompleted()) {
                pw.println(res.getDecompiledFunction().getC());
                pw.println();
            }
        }
        pw.close();
        println("wrote " + out);
    }
}
`

func findGhidra() string {
	// 1) explicit env var
	if g := os.Getenv("GHIDRA"); g != "" {
		if fileExists2(filepath.Join(g, "support", "analyzeHeadless")) {
			return g
		}
		// GHIDRA may point directly at the support dir or the binary
		if fileExists2(filepath.Join(g, "analyzeHeadless")) {
			return filepath.Dir(g)
		}
	}
	// 2) analyzeHeadless on PATH
	if p, err := exec.LookPath("analyzeHeadless"); err == nil {
		if fileExists2(p) {
			return filepath.Dir(filepath.Dir(p)) // .../support/analyzeHeadless
		}
	}
	var cands []string
	if home, err := os.UserHomeDir(); err == nil {
		// ~/ghidra/ghidra_* and any subdir of ~/ghidra
		cands = append(cands, globDirs(filepath.Join(home, "ghidra", "ghidra_*"))...)
		cands = append(cands, globDirs(filepath.Join(home, "ghidra", "*"))...)
		// common install roots
		cands = append(cands, filepath.Join(home, "ghidra"))
	}
	// 3) system locations
	cands = append(cands, globDirs("/opt/ghidra*")...)
	cands = append(cands, "/opt/ghidra", "/usr/share/ghidra", "/usr/local/ghidra")
	for _, c := range cands {
		if fileExists2(filepath.Join(c, "support", "analyzeHeadless")) {
			return c
		}
	}
	return ""
}

// globDirs returns only the directories matching a glob pattern.
func globDirs(pattern string) []string {
	m, _ := filepath.Glob(pattern)
	var out []string
	for _, p := range m {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			out = append(out, p)
		}
	}
	return out
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func cmdDecomp(args []string) {
	bin := ""
	out := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-o" && i+1 < len(args) {
			out = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "-o=") {
			out = strings.TrimPrefix(a, "-o=")
			continue
		}
		if bin == "" {
			bin = a
		}
	}
	if bin == "" {
		warn("usage: decomp <binary> [-o out.c]")
		return
	}
	if !fileExists2(bin) {
		warn("decomp: no such file: %s", bin)
		return
	}
	g := findGhidra()
	if g == "" {
		warn("decomp: Ghidra not found (set GHIDRA=/path/to/ghidra)")
		return
	}
	if out == "" {
		base := filepath.Base(bin)
		out = filepath.Join(workDecomp(), strings.TrimSuffix(base, filepath.Ext(base))+".c")
	}
	if !filepath.IsAbs(out) {
		if wd, err := os.Getwd(); err == nil {
			out = filepath.Join(wd, out)
		}
	}
	os.MkdirAll(filepath.Dir(out), 0o755)
	proj, err := os.MkdirTemp("", "ebt-ghidra-proj-")
	if err != nil {
		warn("decomp: %v", err)
		return
	}
	sdir, err := os.MkdirTemp("", "ebt-ghidra-script-")
	if err != nil {
		os.RemoveAll(proj)
		warn("decomp: %v", err)
		return
	}
	if err := os.WriteFile(filepath.Join(sdir, "DecompAll.java"), []byte(decompScript), 0o644); err != nil {
		os.RemoveAll(proj)
		os.RemoveAll(sdir)
		warn("decomp: %v", err)
		return
	}
	head := filepath.Join(g, "support", "analyzeHeadless")
	cmdline := shQuote(head) + " " + shQuote(proj) + " p -import " + shQuote(bin) +
		" -scriptPath " + shQuote(sdir) + " -postScript DecompAll.java " + shQuote(out) + " -deleteProject"
	j := runBg(cmdline)
	if j == nil {
		os.RemoveAll(proj)
		os.RemoveAll(sdir)
		return
	}
	info("started job [%d]: decomp %s -> %s", j.id, filepath.Base(bin), out)
	go func() {
		<-j.done
		os.RemoveAll(proj)
		os.RemoveAll(sdir)
	}()
}
