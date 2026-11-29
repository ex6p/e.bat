package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type setupItem struct {
	Name string
	Desc string
	Pkg  string // package name; "" = special handling
}

var setupItems = []setupItem{
	{"nmap", "Network scanner — ports/services", "nmap"},
	{"gobuster", "Directory/file brute force", "gobuster"},
	{"ffuf", "Web fuzzer", "ffuf"},
	{"nikto", "Web server scanner", "nikto"},
	{"sqlmap", "SQL injection tool", "sqlmap"},
	{"wpscan", "WordPress scanner", "wpscan"},
	{"hydra", "Online password brute force", "hydra"},
	{"john", "Offline password cracker", "john"},
	{"hashcat", "GPU password cracker", "hashcat"},
	{"binwalk", "Firmware/file carving", "binwalk"},
	{"exiftool", "Metadata viewer", "exiftool"},
	{"nuclei", "Vulnerability scanner", "nuclei"},
	{"ghidra", "Reverse engineering (headless, for decomp)", ""},
}

// cmdSetup interactively installs tools one by one (y/N) with descriptions.
// With "all"/"-y"/"--yes" it installs every missing tool without prompting.
func cmdSetup(args []string) {
	all := false
	for _, a := range args {
		if a == "all" || a == "-y" || a == "--yes" || a == "--all" {
			all = true
		}
	}
	if all {
		fmt.Printf("%sInstalling all required tools (no prompts).%s\n", cBold, cReset)
	} else {
		fmt.Printf("%sInteractive setup — install tools one by one (y/N).%s\n", cBold, cReset)
	}
	rd := bufio.NewReader(os.Stdin)
	for _, it := range setupItems {
		if toolInstalled(Tool{Name: it.Name, Cmd: it.Name}) {
			fmt.Printf("%s[ok]%s %-10s %s\n", cGreen, cReset, it.Name, it.Desc)
			continue
		}
		fmt.Printf("%s[ ]%s %-10s %s\n", cYellow, cReset, it.Name, it.Desc)
		if !all {
			fmt.Printf("  install? (y/N): ")
			line, _ := rd.ReadString('\n')
			ans := strings.ToLower(strings.TrimSpace(line))
			if ans != "y" && ans != "yes" {
				continue
			}
		}
		if it.Name == "ghidra" {
			installGhidra()
			continue
		}
		fmt.Printf("  running: install %s ...\n", it.Pkg)
		out := captureOutput(func() { cmdInstall([]string{it.Pkg}) })
		fmt.Print(out)
	}
	fmt.Printf("%sSetup done.%s\n", cGreen, cReset)
}

// installGhidra tries several methods so it keeps working after Ghidra updates
// or repository changes: AUR helper, then the latest GitHub release.
func installGhidra() {
	if findGhidra() != "" {
		info("ghidra already present: %s", findGhidra())
		return
	}
	// 1) AUR helpers (no sudo).
	for _, h := range []string{"yay", "paru"} {
		if !installed(h) {
			continue
		}
		info("trying AUR helper %s ...", h)
		_ = captureOutput(func() { runLine(h + " -S --noconfirm ghidra") })
		if findGhidra() != "" {
			info("ghidra installed via %s.", h)
			return
		}
	}
	// 2) Latest GitHub release (no sudo).
	info("downloading latest Ghidra release from GitHub ...")
	if err := downloadGhidra(); err != nil {
		warn("ghidra auto-install failed: %v", err)
		warn("install manually: https://github.com/NationalSecurityAgency/ghidra/releases")
		warn("then set GHIDRA=/path/to/ghidra or place it in ~/ghidra/")
		return
	}
	if findGhidra() != "" {
		info("ghidra installed to %s", findGhidra())
	} else {
		warn("ghidra extracted but not detected; set GHIDRA=/path/to/ghidra")
	}
}

// downloadGhidra fetches the latest public release tarball and extracts it into
// ~/ghidra/.
func downloadGhidra() error {
	const api = "https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest"
	body, err := httpGet(api)
	if err != nil {
		return fmt.Errorf("api: %w", err)
	}
	var rel struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	url := ""
	for _, a := range rel.Assets {
		if strings.Contains(a.Name, "PUBLIC") && strings.HasSuffix(a.Name, ".tar.gz") {
			url = a.URL
			break
		}
	}
	if url == "" {
		return fmt.Errorf("no release asset found (tag %s)", rel.TagName)
	}
	info("downloading %s ...", filepath.Base(url))
	data, err := httpGet(url)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	tmp, err := os.CreateTemp("", "ghidra-*.tar.gz")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()

	home, _ := os.UserHomeDir()
	dst := filepath.Join(home, "ghidra")
	os.MkdirAll(dst, 0o755)
	cmd := exec.Command("tar", "-xzf", tmp.Name(), "-C", dst)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("extract: %w", err)
	}
	return nil
}

func httpGet(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}