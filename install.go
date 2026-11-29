package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// pkgManager describes a system package manager invocation.
type pkgManager struct {
	bin  string
	args []string
}

// managers are tried in order; the first one found is used.
var managers = []pkgManager{
	{"apt-get", []string{"install", "-y"}},
	{"dnf", []string{"install", "-y"}},
	{"yum", []string{"install", "-y"}},
	{"pacman", []string{"-S", "--noconfirm"}},
	{"zypper", []string{"-n", "install"}},
	{"apk", []string{"add"}},
}

// aurHelpers are AUR package managers tried as a fallback on Arch (run WITHOUT sudo).
var aurHelpers = []string{"yay", "paru", "pikaur", "trizen"}

// pkgAliases maps a package name per manager bin (distro-specific names).
var pkgAliases = map[string]map[string]string{
	"pacman":  {"dig": "bind-tools"},
	"apt-get": {"dig": "dnsutils"},
	"dnf":     {"dig": "bind-utils"},
	"yum":     {"dig": "bind-utils"},
}

// gitRepos maps a tool name to its source repository (used as a last resort).
var gitRepos = map[string]string{
	"gobuster":     "https://github.com/OJ/gobuster",
	"ffuf":         "https://github.com/ffuf/ffuf",
	"nuclei":       "https://github.com/projectdiscovery/nuclei",
	"rustscan":     "https://github.com/RustScan/RustScan",
	"sqlmap":       "https://github.com/sqlmapproject/sqlmap",
	"nikto":        "https://github.com/sullo/nikto",
	"wpscan":       "https://github.com/wpscanteam/wpscan",
	"masscan":      "https://github.com/robertdavidgraham/masscan",
	"theharvester": "https://github.com/laramies/theHarvester",
	"sublist3r":    "https://github.com/aboul3la/Sublist3r",
	"amass":        "https://github.com/owasp-amass/amass",
	"dnsrecon":     "https://github.com/darkoperator/dnsrecon",
	"hashcat":      "https://github.com/hashcat/hashcat",
	"hydra":        "https://github.com/vanhauser-thc/thc-hydra",
	"binwalk":      "https://github.com/ReFirmLabs/binwalk",
	"exiftool":     "https://github.com/exiftool/exiftool",
	"zsteg":        "https://github.com/zed-0xff/zsteg",
	"stegcracker":  "https://github.com/Paradoxis/StegCracker",
	"radare2":      "https://github.com/radareorg/radare2",
	"responder":    "https://github.com/lgandx/Responder",
	"bettercap":    "https://github.com/bettercap/bettercap",
	"wfuzz":        "https://github.com/xmendez/wfuzz",
}

func detectManager() (pkgManager, bool) {
	for _, m := range managers {
		if installed(m.bin) {
			return m, true
		}
	}
	if installed("brew") {
		return pkgManager{"brew", []string{"install"}}, true
	}
	return pkgManager{}, false
}

func detectAUR() (string, bool) {
	for _, h := range aurHelpers {
		if installed(h) {
			return h, true
		}
	}
	return "", false
}

func pkgName(t Tool) string {
	if t.Pkg != "" {
		return t.Pkg
	}
	return t.Cmd
}

func resolvePkg(arg string) string {
	if t, ok := findTool(arg); ok {
		return pkgName(t)
	}
	return arg
}

func aliasPkg(mgrBin, pkg string) string {
	if m, ok := pkgAliases[mgrBin]; ok {
		if a, ok := m[pkg]; ok {
			return a
		}
	}
	return pkg
}

func runCmd(parts []string) error {
	cmd := exec.Command(parts[0], parts[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func fileExists(dir, name string) bool {
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

// installFromGitHub clones (or updates) a repo and builds/installs it.
func installFromGitHub(name, repo string) bool {
	if !installed("git") {
		errp("git not found; cannot install %q from GitHub.", name)
		return false
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		cache = os.TempDir()
	}
	dir := filepath.Join(cache, "e.bat", "src", name)

	if fileExists(dir, ".git") {
		fmt.Printf("%s[ git pull ]%s %s\n\n", cBold+cCyan, cReset, cDim+dir+cReset)
		runCmd([]string{"git", "-C", dir, "pull", "--ff-only"})
	} else {
		fmt.Printf("%s[ git clone ]%s %s -> %s\n\n", cBold+cCyan, cReset, cDim+repo, dir+cReset)
		os.MkdirAll(filepath.Dir(dir), 0o755)
		if err := runCmd([]string{"git", "clone", "--depth", "1", repo, dir}); err != nil {
			return false
		}
	}

	// Build / install based on project type.
	switch {
	case fileExists(dir, "Makefile"):
		runCmd([]string{"make", "-C", dir})
		if !sudoRun([]string{"make", "-C", dir, "install"}) {
			return false
		}
	case fileExists(dir, "go.mod"):
		cmd := exec.Command("go", "install", "./...")
		cmd.Dir = dir
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return false
		}
	case fileExists(dir, "pyproject.toml"), fileExists(dir, "setup.py"):
		if !sudoRun([]string{"python3", "-m", "pip", "install", "."}) {
			// try user install as fallback
			cmd := exec.Command("python3", "-m", "pip", "install", "--user", ".")
			cmd.Dir = dir
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				return false
			}
		}
	default:
		errp("don't know how to build %q (no Makefile/go.mod/pyproject).", name)
		return false
	}

	return installed(name)
}

// sudoRun runs a command with sudo when not root. Returns success.
func sudoRun(parts []string) bool {
	if os.Geteuid() != 0 && installed("sudo") {
		parts = append([]string{"sudo"}, parts...)
	}
	return runCmd(parts) == nil
}

func cmdInstall(args []string) {
	if len(args) < 1 {
		fmt.Printf("%sInstallable tools:%s\n", cBold, cReset)
		for _, c := range Registry {
			for _, t := range c.Tools {
				st := cGreen + "✓" + cReset
				if !toolInstalled(t) {
					st = cDim + "✗" + cReset
				}
				fmt.Printf("  %s %-14s %s(pkg: %s)%s\n", st, t.Name, cDim, pkgName(t), cReset)
			}
		}
		fmt.Printf("\n%sUsage:%s install <tool|package> [more...]\n", cDim, cReset)
		return
	}

	mgr, ok := detectManager()
	if !ok {
		errp("no supported package manager found (apt/dnf/yum/pacman/zypper/apk/brew).")
		pauseHint()
		return
	}

	root := os.Geteuid() == 0
	sudo := ""
	if !root && installed("sudo") {
		sudo = "sudo"
	} else if !root {
		warn("not root and sudo not found; install may fail.")
	}
	withSudo := func(p []string) []string {
		if sudo != "" {
			return append([]string{sudo}, p...)
		}
		return p
	}

	for _, a := range args {
		t, isTool := findTool(a)
		pkg := aliasPkg(mgr.bin, resolvePkg(a))
		repo := ""
		if isTool {
			repo = gitRepos[t.Name]
		}

		base := append([]string{mgr.bin}, mgr.args...)
		base = append(base, pkg)
		fmt.Printf("%s[ install ]%s %s\n\n", cBold+cGreen, cReset, cDim+strings.Join(withSudo(base), " ")+cReset)
		err := runCmd(withSudo(base))

		// Arch: official repo miss -> AUR helper (no sudo; yay calls sudo itself).
		if err != nil && mgr.bin == "pacman" {
			if h, ok := detectAUR(); ok {
				aur := []string{h, "-S", "--noconfirm", pkg}
				fmt.Printf("%s[ aur ]%s %s\n\n", cBold+cYellow, cReset, cDim+strings.Join(aur, " ")+cReset)
				if runCmd(aur) == nil {
					info("%q installed via AUR.", pkg)
					fmt.Println()
					continue
				}
			}
		}

		// Last resort: build from GitHub source.
		if err != nil && repo != "" {
			fmt.Printf("%s[ github ]%s %s\n\n", cBold+cMagenta, cReset, cDim+repo+cReset)
			if installFromGitHub(t.Name, repo) {
				info("%q installed from GitHub.", t.Name)
				fmt.Println()
				continue
			}
		}

		if err != nil {
			if mgr.bin == "pacman" && repo == "" {
				errp("install %q failed. Not in repos and no known source.", pkg)
				fmt.Printf("%sHint:%s install an AUR helper (yay/paru) or add BlackArch repo.\n", cYellow, cReset)
			} else {
				errp("install %q failed: %s", pkg, formatErr(err))
			}
		}
		fmt.Println()
	}
	pauseHint()
}
