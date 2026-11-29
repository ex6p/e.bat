package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// e.linpeas — fast local privilege-escalation audit (stdlib only).
// SUID/SGID + GTFOBins, sensitive file permissions, listening ports,
// environment secrets and secret-bearing files.

var gtfoBins = map[string]bool{
	"busybox": true, "cat": true, "cc": true, "chroot": true, "cp": true,
	"cpio": true, "curl": true, "dash": true, "dd": true, "dmesg": true,
	"docker": true, "dpkg": true, "env": true, "expect": true, "find": true,
	"flock": true, "ftp": true, "gcc": true, "gem": true, "gdb": true,
	"gunzip": true, "gzip": true, "head": true, "hexdump": true, "ionice": true,
	"ip": true, "journalctl": true, "ld": true, "less": true, "lua": true,
	"make": true, "mawk": true, "more": true, "mount": true, "mv": true,
	"nano": true, "nc": true, "ncat": true, "nice": true, "nl": true,
	"node": true, "nohup": true, "npm": true, "nsenter": true, "od": true,
	"openssl": true, "perl": true, "php": true, "pickle": true, "pip": true,
	"pip3": true, "podman": true, "pkexec": true, "python": true, "python3": true,
	"readelf": true, "restic": true, "rpm": true, "rsync": true, "ruby": true,
	"runuser": true, "scp": true, "sed": true, "sh": true, "ssh": true,
	"stdbuf": true, "strace": true, "su": true, "sudo": true, "tar": true,
	"taskset": true, "tclsh": true, "tee": true, "telnet": true, "timeout": true,
	"tmux": true, "unshare": true, "unzip": true, "vi": true, "vim": true,
	"wget": true, "wish": true, "xxd": true, "zip": true,
}

type linpeasFinding struct {
	critical bool
	text     string
}

func linpeasUsage() {
	fmt.Println(`e.linpeas — fast local privesc audit

  e.linpeas [path ...]     audit (default: /usr /bin /sbin /opt /home /var/www /srv /etc)
  ./e.bat --linpeas        run at startup and exit`)
}

func cmdLinpeas(args []string) {
	var out []linpeasFinding
	add := func(critical bool, format string, a ...any) {
		out = append(out, linpeasFinding{critical, fmt.Sprintf(format, a...)})
	}

	roots := args
	if len(roots) == 0 {
		roots = []string{"/usr", "/bin", "/sbin", "/lib", "/opt", "/snap", "/home", "/root", "/var/www", "/srv", "/etc"}
	}

	// SUID/SGID
	suid, sgid := findSuidSgid(roots)
	for _, p := range suid {
		base := filepath.Base(p)
		if gtfoBins[base] {
			add(true, "SUID GTFOBins: %s (%s)", p, base)
		} else {
			add(false, "SUID: %s", p)
		}
	}
	for _, p := range sgid {
		add(false, "SGID: %s", p)
	}

	// sensitive files
	for _, f := range []string{"/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/gshadow", "/root/.ssh/id_rsa"} {
		if st, err := os.Stat(f); err == nil {
			r := readable(f)
			w := writable(f)
			if r || w {
				add(r || w, "%s readable=%v writable=%v mode=%v", f, r, w, st.Mode().Perm())
			}
		}
	}

	// listening ports
	for _, l := range listenPorts() {
		add(false, "LISTEN %s", l)
	}

	// environment
	for _, e := range os.Environ() {
		k := e
		if i := strings.IndexByte(e, '='); i >= 0 {
			k = e[:i]
		}
		up := strings.ToUpper(k)
		if strings.Contains(up, "TOKEN") || strings.Contains(up, "SECRET") ||
			strings.Contains(up, "PASS") || strings.Contains(up, "APIKEY") {
			add(true, "ENV %s", e)
		}
	}

	// secret files
	for _, f := range findSecretFiles(roots) {
		add(true, "SECRET FILE: %s", f)
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].critical && !out[j].critical })
	fmt.Printf("%s=== e.linpeas ===%s\n", cBold+cGreen, cReset)

	section := func(name string) {
		fmt.Printf("\n%s--- %s ---%s\n", cBold, name, cReset)
	}
	section("system")
	fmt.Printf("kernel: %s\n", readFirstLine("/proc/version"))
	fmt.Printf("hostname: %s\n", hostname())
	fmt.Printf("uid: %d\n", os.Geteuid())

	section("users")
	for _, u := range passwdUsers() {
		fmt.Printf("%s\n", u)
	}

	section("sudo")
	for _, f := range sudoersFiles() {
		add(true, "SUDOERS readable: %s", f)
	}

	section("cron")
	for _, f := range cronFiles() {
		add(false, "CRON: %s", f)
	}

	section("mounts")
	for _, m := range mountOpts() {
		fmt.Printf("%s\n", m)
	}

	section("docker")
	if _, err := os.Stat("/var/run/docker.sock"); err == nil {
		add(true, "docker.sock present: /var/run/docker.sock")
	}

	section("path-writable")
	for _, d := range pathWritable() {
		add(true, "PATH writable dir: %s", d)
	}

	section("processes")
	for _, p := range topProcesses() {
		fmt.Printf("%s\n", p)
	}

	section("findings")
	for _, f := range out {
		if f.critical {
			fmt.Printf("%s[!] %s%s\n", cRed, f.text, cReset)
		} else {
			fmt.Printf("    %s\n", f.text)
		}
	}
	fmt.Printf("%s%d finding(s), %d critical%s\n", cDim, len(out), countCritical(out), cReset)
}

func readFirstLine(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return "?"
	}
	if i := strings.IndexByte(string(b), '\n'); i >= 0 {
		return string(b[:i])
	}
	return strings.TrimSpace(string(b))
}

func hostname() string {
	b, err := os.ReadFile("/proc/sys/kernel/hostname")
	if err != nil {
		return "?"
	}
	return strings.TrimSpace(string(b))
}

func passwdUsers() []string {
	b, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(f[2])
		if uid == 0 || f[6] == "/bin/bash" || f[6] == "/bin/sh" || f[6] == "/bin/zsh" {
			out = append(out, fmt.Sprintf("%s uid=%d shell=%s home=%s", f[0], uid, f[6], f[5]))
		}
	}
	return out
}

func sudoersFiles() []string {
	var out []string
	for _, p := range []string{"/etc/sudoers", "/etc/sudoers.d", "/etc/pam.d/su"} {
		if readable(p) {
			out = append(out, p)
		}
	}
	return out
}

func cronFiles() []string {
	var out []string
	for _, d := range []string{"/etc/cron", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/var/spool/cron"} {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			out = append(out, filepath.Join(d, e.Name()))
		}
	}
	return out
}

func mountOpts() []string {
	b, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 4 && (strings.Contains(f[3], "noexec") || strings.Contains(f[3], "nosuid")) {
			out = append(out, fmt.Sprintf("%s on %s (%s)", f[0], f[1], f[3]))
		}
	}
	return out
}

func pathWritable() []string {
	var out []string
	for _, d := range strings.Split(os.Getenv("PATH"), ":") {
		if d != "" && writable(d) {
			out = append(out, d)
		}
	}
	return out
}

func topProcesses() []string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		pid := e.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		cmd, _ := os.ReadFile(filepath.Join("/proc", pid, "cmdline"))
		if len(cmd) == 0 {
			continue
		}
		line := strings.ReplaceAll(string(cmd), "\x00", " ")
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, fmt.Sprintf("%s %s", pid, line))
		}
		if len(out) >= 20 {
			break
		}
	}
	return out
}

func countCritical(f []linpeasFinding) int {
	n := 0
	for _, x := range f {
		if x.critical {
			n++
		}
	}
	return n
}

func readable(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func writable(p string) bool {
	return syscall.Access(p, 2) == nil
}

func findSuidSgid(roots []string) (suid, sgid []string) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	for _, root := range roots {
		if _, err := os.Stat(root); err != nil {
			continue
		}
		wg.Add(1)
		go func(root string) {
			defer wg.Done()
			filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.IsDir() {
					sem <- struct{}{}
					walkSuidDir(path, &mu, &suid, &sgid)
					<-sem
					return fs.SkipDir
				}
				return nil
			})
		}(root)
	}
	wg.Wait()
	return
}

func walkSuidDir(dir string, mu *sync.Mutex, suid, sgid *[]string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if e.IsDir() {
			continue
		}
		st, err := os.Lstat(p)
		if err != nil {
			continue
		}
		m := st.Mode()
		mu.Lock()
		if m&os.ModeSetuid != 0 {
			*suid = append(*suid, p)
		}
		if m&os.ModeSetgid != 0 {
			*sgid = append(*sgid, p)
		}
		mu.Unlock()
	}
}

func listenPorts() []string {
	var out []string
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		lines := strings.Split(string(b), "\n")
		for _, l := range lines[1:] {
			fs := strings.Fields(l)
			if len(fs) < 4 || fs[3] != "0A" {
				continue
			}
			addr := fs[1]
			i := strings.LastIndexByte(addr, ':')
			if i < 0 {
				continue
			}
			port, err := strconv.ParseInt(addr[i+1:], 16, 32)
			if err != nil {
				continue
			}
			out = append(out, fmt.Sprintf("%s:%d", addr[:i], port))
		}
	}
	return out
}

var secretNames = map[string]bool{
	".env": true, "id_rsa": true, "id_ed25519": true, ".bash_history": true,
	".zsh_history": true, ".netrc": true, ".git-credentials": true,
	".npmrc": true, ".pypirc": true, ".dockercfg": true, "config.json": true,
	"wp-config.php": true, "config.php": true, "settings.py": true,
}

func findSecretFiles(roots []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, root := range roots {
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			name := d.Name()
			if secretNames[name] || strings.HasSuffix(name, "_rsa") {
				if !seen[path] {
					seen[path] = true
					out = append(out, path)
				}
			}
			return nil
		})
	}
	return out
}
