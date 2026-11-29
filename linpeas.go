package main

import (
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// e.linpeas — full local privilege-escalation audit (stdlib only).
// SUID/SGID + GTFOBins, capabilities, writable/critical files, cron,
// systemd, services, network, containers, software, secrets, CVE hints.

var lpGtfo = map[string]bool{
	"awk": true, "gawk": true, "mawk": true, "base64": true, "bash": true,
	"busybox": true, "cat": true, "cc": true, "chroot": true, "cp": true,
	"cpio": true, "curl": true, "dash": true, "dd": true, "dmesg": true,
	"docker": true, "dpkg": true, "env": true, "expect": true, "find": true,
	"flock": true, "ftp": true, "gcc": true, "gem": true, "gdb": true,
	"gunzip": true, "gzip": true, "head": true, "hexdump": true, "ionice": true,
	"ip": true, "journalctl": true, "ld": true, "less": true, "lua": true,
	"make": true, "more": true, "mount": true, "mv": true, "nano": true,
	"nc": true, "ncat": true, "nice": true, "nl": true, "node": true,
	"nohup": true, "npm": true, "nsenter": true, "od": true, "openssl": true,
	"perl": true, "php": true, "pip": true, "pip3": true, "podman": true,
	"pkexec": true, "python": true, "python3": true, "readelf": true,
	"restic": true, "rpm": true, "rsync": true, "ruby": true, "runuser": true,
	"scp": true, "sed": true, "sh": true, "ssh": true, "stdbuf": true,
	"strace": true, "su": true, "sudo": true, "tar": true, "taskset": true,
	"tclsh": true, "tee": true, "telnet": true, "timeout": true, "tmux": true,
	"unshare": true, "unzip": true, "vi": true, "vim": true, "wget": true,
	"wish": true, "xxd": true, "zip": true,
}

type lpFinding struct {
	critical bool
	text     string
}

type lpCtx struct {
	mu    sync.Mutex
	out   []lpFinding
	home  string
	uid   int
	user  string
	level int
}

func (c *lpCtx) add(critical bool, format string, a ...any) {
	c.mu.Lock()
	c.out = append(c.out, lpFinding{critical, fmt.Sprintf(format, a...)})
	c.mu.Unlock()
}

func linpeasUsage() {
	fmt.Println(`e.linpeas — full local privesc audit

  e.linpeas [path ...]     audit (default: /usr /bin /sbin /lib /opt /snap /home /root /var/www /srv /etc)
  ./e.bat --linpeas        run at startup and exit`)
}

func cmdLinpeas(args []string) {
	c := &lpCtx{home: mustHome(), uid: os.Geteuid(), user: userName()}
	roots := args
	if len(roots) == 0 {
		roots = []string{"/usr", "/bin", "/sbin", "/lib", "/opt", "/snap", "/home", "/root", "/var/www", "/srv", "/etc"}
	}

	sec := func(name string) { fmt.Printf("\n%s--- %s ---%s\n", cBold, name, cReset) }

	fmt.Printf("%s=== e.linpeas (full) ===%s\n", cBold+cGreen, cReset)
	fmt.Printf("%suser=%s uid=%d home=%s kernel=%s%s\n", cDim, c.user, c.uid, c.home, lpRead("/proc/sys/kernel/osrelease"), cReset)

	lpBasicInfo(c)

	lpSystemInfo(c)

	lpUserInfo(c)

	sec("sudo")
	if o := lpRun("sudo", "-nS", "-l"); o != "" {
		c.add(true, "SUDO NOPASSWD:\n%s", o)
	}

	sec("capabilities")
	for _, l := range lpCaps() {
		c.add(true, "CAP: %s", l)
	}

	sec("suid/sgid")
	suid, sgid := lpSuidSgid(roots)
	for _, p := range suid {
		base := filepath.Base(p)
		if lpGtfo[base] {
			c.add(true, "SUID GTFOBins: %s (%s)", p, base)
		} else {
			c.add(false, "SUID: %s", p)
		}
	}
	for _, p := range sgid {
		c.add(false, "SGID: %s", p)
	}

	sec("sensitive files")
	for _, f := range []string{"/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/gshadow", "/root/.ssh/id_rsa"} {
		if st, err := os.Stat(f); err == nil {
			r, w := lpReadable(f), lpWritable(f)
			if r || w {
				c.add(r || w, "%s readable=%v writable=%v mode=%v", f, r, w, st.Mode().Perm())
			}
		}
	}

	sec("critical writable")
	for _, f := range lpCriticalFiles() {
		if lpWritable(f) {
			c.add(true, "WRITABLE CRITICAL: %s", f)
		}
	}
	for _, d := range lpCriticalDirs() {
		if lpWritable(d) {
			c.add(true, "WRITABLE CRITICAL DIR: %s", d)
		}
	}

	sec("path")
	for _, d := range lpPathWritable() {
		c.add(true, "WRITABLE PATH DIR: %s", d)
	}

	sec("cron")
	for _, f := range lpCronFiles() {
		c.add(lpWritable(f), "CRON: %s", f)
	}

	sec("systemd")
	for _, f := range lpSystemdWritable() {
		c.add(true, "WRITABLE SYSTEMD: %s", f)
	}

	sec("services")
	for _, f := range lpServiceWritable() {
		c.add(true, "WRITABLE SERVICE: %s", f)
	}

	lpProcInfo(c)

	sec("network")
	for _, l := range lpListen() {
		c.add(false, "LISTEN %s", l)
	}
	if o := lpRun("ss", "-tunlp"); o != "" {
		fmt.Println(o)
	}

	lpContainerInfo(c)

	sec("mounts")
	for _, m := range lpMounts() {
		fmt.Println(m)
	}
	if o := lpRead("/etc/exports"); strings.Contains(o, "no_root_squash") {
		c.add(true, "NFS no_root_squash")
	}

	sec("environment")
	for _, e := range os.Environ() {
		up := strings.ToUpper(e)
		if strings.Contains(up, "TOKEN") || strings.Contains(up, "SECRET") ||
			strings.Contains(up, "PASS") || strings.Contains(up, "APIKEY") {
			c.add(true, "ENV %s", e)
		}
	}

	sec("secret files")
	for _, f := range lpSecretFiles(roots) {
		c.add(true, "SECRET FILE: %s", f)
	}

	sec("history")
	for _, l := range lpHistory() {
		c.add(true, "HISTORY: %s", l)
	}

	sec("backups")
	for _, f := range lpBackups(roots) {
		c.add(false, "BACKUP: %s", f)
	}

	sec("processes")
	for _, p := range lpProcs() {
		fmt.Println(p)
	}

	sec("hardening")
	for _, h := range lpHardening() {
		fmt.Println(h)
	}

	sec("kernel modules")
	for _, m := range lpKernelModules() {
		c.add(false, "MODULE: %s", m)
	}

	lpCloudInfo(c)

	lpProcInfo(c)

	lpNetworkInfo(c)

	lpInterestingFiles(c, roots)

	lpSoftwareInfo(c)

	sec("eBPF")
	for _, l := range lpEBPF() {
		fmt.Println(l)
	}

	sec("proxy")
	for _, e := range os.Environ() {
		if strings.Contains(strings.ToLower(e), "proxy") {
			fmt.Println(e)
		}
	}

	sec("kernel exploit registry")
	for _, l := range lpCVE() {
		c.add(true, "%s", l)
	}

	sec("findings")
	sort.SliceStable(c.out, func(i, j int) bool { return c.out[i].critical && !c.out[j].critical })
	for _, f := range c.out {
		if f.critical {
			fmt.Printf("%s[!] %s%s\n", cRed, f.text, cReset)
		} else {
			fmt.Printf("    %s\n", f.text)
		}
	}
	fmt.Printf("%s%d finding(s), %d critical%s\n", cDim, len(c.out), lpCount(c.out), cReset)
}

func lpCount(f []lpFinding) int {
	n := 0
	for _, x := range f {
		if x.critical {
			n++
		}
	}
	return n
}

func lpRead(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func lpReadable(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func lpWritable(p string) bool { return syscall.Access(p, 2) == nil }

func lpRun(name string, args ...string) string {
	b, _ := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(b))
}

func lpDistro() string {
	if b := lpRead("/etc/os-release"); b != "" {
		for _, l := range strings.Split(b, "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				return strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), `"`)
			}
		}
	}
	return lpRead("/etc/arch-release")
}

func lpUsers() []string {
	var out []string
	for _, l := range strings.Split(lpRead("/etc/passwd"), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(f[2])
		if uid == 0 || strings.Contains(f[6], "sh") {
			out = append(out, fmt.Sprintf("%s uid=%d shell=%s home=%s", f[0], uid, f[6], f[5]))
		}
	}
	return out
}

func lpCaps() []string {
	var out []string
	for _, l := range strings.Split(lpRun("getcap", "-r", "/"), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

func lpSuidSgid(roots []string) (suid, sgid []string) {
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
					walkLpSuid(path, &mu, &suid, &sgid)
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

func walkLpSuid(dir string, mu *sync.Mutex, suid, sgid *[]string) {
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

func lpCriticalFiles() []string {
	return []string{"/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/profile", "/etc/bash.bashrc",
		"/etc/environment", "/etc/hosts.allow", "/etc/hosts.deny", "/etc/sysctl.conf",
		"/root/.ssh/authorized_keys", "/etc/crontab", "/etc/fstab"}
}

func lpCriticalDirs() []string {
	return []string{"/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly",
		"/etc/profile.d", "/etc/sudoers.d", "/etc/pam.d", "/etc/logrotate.d",
		"/etc/modprobe.d", "/etc/sysctl.d", "/root"}
}

func lpPathWritable() []string {
	var out []string
	for _, d := range strings.Split(os.Getenv("PATH"), ":") {
		if d != "" && lpWritable(d) {
			out = append(out, d)
		}
	}
	return out
}

func lpCronFiles() []string {
	var out []string
	for _, d := range []string{"/etc/cron", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/var/spool/cron"} {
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

func lpSystemdWritable() []string {
	var out []string
	for _, d := range []string{"/etc/systemd", "/lib/systemd", "/usr/lib/systemd"} {
		lpWalk(d, func(p string, fi os.FileInfo) {
			if lpWritable(p) && (strings.HasSuffix(p, ".service") || strings.HasSuffix(p, ".timer")) {
				out = append(out, p)
			}
		})
	}
	return out
}

func lpServiceWritable() []string {
	var out []string
	for _, d := range []string{"/etc/init.d", "/etc/rc.d", "/etc/init", "/etc/xinetd.d"} {
		lpWalk(d, func(p string, fi os.FileInfo) {
			if lpWritable(p) {
				out = append(out, p)
			}
		})
	}
	return out
}

func lpListen() []string {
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

func lpMounts() []string {
	var out []string
	for _, l := range strings.Split(lpRead("/proc/mounts"), "\n") {
		f := strings.Fields(l)
		if len(f) >= 4 && (strings.Contains(f[3], "noexec") || strings.Contains(f[3], "nosuid")) {
			out = append(out, fmt.Sprintf("%s on %s (%s)", f[0], f[1], f[3]))
		}
	}
	return out
}

var lpSecretNames = map[string]bool{
	".env": true, "id_rsa": true, "id_ed25519": true, ".bash_history": true,
	".zsh_history": true, ".netrc": true, ".git-credentials": true,
	".npmrc": true, ".pypirc": true, ".dockercfg": true, "wp-config.php": true,
	"config.php": true, "settings.py": true,
}

func lpSecretFiles(roots []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, root := range roots {
		lpWalk(root, func(p string, fi os.FileInfo) {
			n := fi.Name()
			if (lpSecretNames[n] || strings.HasSuffix(n, "_rsa")) && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		})
	}
	return out
}

func lpHistory() []string {
	var out []string
	for _, h := range []string{".bash_history", ".zsh_history", ".history"} {
		b, err := os.ReadFile(filepath.Join(mustHome(), h))
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			ll := strings.ToLower(l)
			if strings.Contains(ll, "pass") || strings.Contains(ll, "token") || strings.Contains(ll, "secret") {
				out = append(out, l)
			}
		}
	}
	return out
}

func lpBackups(roots []string) []string {
	var out []string
	for _, root := range roots {
		lpWalk(root, func(p string, fi os.FileInfo) {
			n := strings.ToLower(fi.Name())
			if (strings.Contains(n, "backup") || strings.Contains(n, "dump") || strings.Contains(n, "bak")) &&
				(strings.HasSuffix(n, ".sql") || strings.HasSuffix(n, ".tar") || strings.HasSuffix(n, ".zip") || strings.HasSuffix(n, ".gz")) {
				out = append(out, p)
			}
		})
	}
	return out
}

func lpProcs() []string {
	var out []string
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid := e.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		cmd, _ := os.ReadFile(filepath.Join("/proc", pid, "cmdline"))
		if len(cmd) == 0 {
			continue
		}
		line := strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " "))
		if line != "" {
			out = append(out, fmt.Sprintf("%s %s", pid, line))
		}
		if len(out) >= 30 {
			break
		}
	}
	return out
}

func lpCVE() []string {
	rel := lpRead("/proc/sys/kernel/osrelease")
	var out []string
	add := func(lo, hi, name string) {
		if lpVerBetween(rel, lo, hi) {
			out = append(out, name+" (kernel "+rel+")")
		}
	}
	add("2.6.22", "3.9", "CVE-2016-5195 Dirty COW")
	add("5.8", "5.16", "CVE-2022-0847 Dirty Pipe")
	add("4.4", "5.22", "CVE-2021-4034 PwnKit (pkexec)")
	add("2.6.39", "3.4", "CVE-2012-0056 / overlayfs")
	add("4.19", "5.19", "CVE-2023-23111 nf_tables")
	add("5.10", "5.19", "CVE-2022-2588 / CVE-2023-3390")
	add("4.9", "5.15", "CVE-2022-1015 / CVE-2022-1016")
	add("5.15", "6.1", "CVE-2023-32233 nf_tables")
	add("6.1", "6.4", "CVE-2023-3269 StackRot")
	add("5.14", "6.5", "CVE-2023-4911 Looney Tunables (glibc)")
	add("6.0", "6.6", "CVE-2024-1086 nf_tables")
	add("6.1", "6.7", "CVE-2024-0646 / CVE-2024-0582")
	add("5.10", "6.6", "CVE-2024-26581 / CVE-2024-26582")
	add("4.0", "6.8", "CVE-2024-28085 / CVE-2024-31881")
	add("5.15", "6.8", "CVE-2024-36984 / CVE-2024-36972")
	add("6.0", "6.9", "CVE-2024-41009 / CVE-2024-42313")
	add("4.19", "6.10", "CVE-2024-53104 / CVE-2024-53141")
	add("5.9", "6.11", "CVE-2024-53203 / CVE-2024-53685")
	add("6.1", "6.12", "CVE-2025-21702 / CVE-2025-21782")
	add("6.0", "6.13", "CVE-2025-23395 / CVE-2025-23412")
	add("5.15", "6.13", "CVE-2025-32463 sudo chroot")
	add("6.0", "6.14", "CVE-2025-37756 / CVE-2025-38001")
	add("6.1", "6.15", "CVE-2025-46300 / CVE-2025-47157")
	add("6.1", "6.16", "CVE-2025-47933 / CVE-2025-48154")
	add("4.19", "6.16", "CVE-2026-23111 / CVE-2026-31431 Copy Fail")
	add("5.15", "6.16", "CVE-2026-43284 / CVE-2026-43500 Dirty Frag")
	return out
}

func lpVerBetween(rel, lo, hi string) bool {
	return lpVerCmp(rel, lo) >= 0 && lpVerCmp(rel, hi) <= 0
}

func lpVerCmp(a, b string) int {
	pa, pb := lpParts(a), lpParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func lpParts(v string) [3]int {
	var p [3]int
	fmt.Sscanf(v, "%d.%d.%d", &p[0], &p[1], &p[2])
	return p
}

func lpWalk(root string, fn func(string, os.FileInfo)) {
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi == nil {
			return nil
		}
		if fi.IsDir() {
			if p == "/proc" || p == "/sys" || p == "/dev" {
				return filepath.SkipDir
			}
			return nil
		}
		fn(p, fi)
		return nil
	})
}

func lpHardening() []string {
	var out []string
	check := func(name, path string) {
		if b := lpRead(path); b != "" {
			out = append(out, fmt.Sprintf("%s = %s", name, b))
		}
	}
	check("kptr_restrict", "/proc/sys/kernel/kptr_restrict")
	check("dmesg_restrict", "/proc/sys/kernel/dmesg_restrict")
	check("ptrace_scope", "/proc/sys/kernel/yama/ptrace_scope")
	check("unpriv_userns_clone", "/proc/sys/kernel/unprivileged_userns_clone")
	check("unpriv_bpf_disabled", "/proc/sys/kernel/unprivileged_bpf_disabled")
	check("protected_symlinks", "/proc/sys/fs/protected_symlinks")
	check("protected_hardlinks", "/proc/sys/fs/protected_hardlinks")
	check("mmap_min_addr", "/proc/sys/vm/mmap_min_addr")
	if _, err := os.Stat("/sys/kernel/security/apparmor"); err == nil {
		out = append(out, "AppArmor present")
	}
	if lpRead("/sys/fs/selinux/enforce") != "" {
		out = append(out, "SELinux mode: "+lpRead("/sys/fs/selinux/enforce"))
	}
	if o := lpRun("sysctl", "kernel.randomize_va_space"); o != "" {
		out = append(out, o)
	}
	return out
}

func lpKernelModules() []string {
	var out []string
	for _, l := range strings.Split(lpRead("/proc/modules"), "\n") {
		f := strings.Fields(l)
		if len(f) > 0 {
			out = append(out, f[0])
		}
		if len(out) >= 40 {
			break
		}
	}
	return out
}

func lpCloudInfo(c *lpCtx) {
	sec := func(n string) { fmt.Printf("\n%s--- %s ---%s\n", cBold, n, cReset) }
	sec("Cloud")
	env := os.Environ()
	joined := strings.Join(env, "\n")
	checks := []struct {
		name string
		yes  bool
	}{
		{"GCP Virtual Machine", strings.Contains(joined, "GCE_METADATA_HOST") || lpExists("/sys/class/dmi/id/product_name", "Google")},
		{"AWS EC2", strings.Contains(joined, "AWS_EXECUTION_ENV") || lpExists("/sys/hypervisor/uuid", "ec2")},
		{"AWS ECS", os.Getenv("ECS_CONTAINER_METADATA_URI") != ""},
		{"AWS Lambda", os.Getenv("AWS_LAMBDA_FUNCTION_NAME") != ""},
		{"Azure VM", os.Getenv("AZURE_INSTANCE_METADATA") != "" || lpExists("/var/lib/waagent", "")},
		{"DO Droplet", os.Getenv("DIGITALOCEAN") != "" || lpExists("/var/lib/cloud", "")},
		{"IBM VM", strings.Contains(joined, "IBM_")},
		{"Aliyun ECS", strings.Contains(joined, "ALIYUN_")},
		{"Tencent CVM", strings.Contains(joined, "TENCENT_")},
	}
	for _, ck := range checks {
		if ck.yes {
			fmt.Printf("%s[+] %s%s\n", cRed, ck.name, cReset)
			c.add(true, "CLOUD: "+ck.name)
		}
	}
	if lpExists("/sys/hypervisor/type", "") {
		fmt.Println("hypervisor:", lpRead("/sys/hypervisor/type"))
	}
	lpAWSMetadata()
}

func lpExists(p, contains string) bool {
	b, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	return contains == "" || strings.Contains(string(b), contains)
}

func lpAWSMetadata() {
	host := "169.254.169.254"
	client := &http.Client{Timeout: 2 * time.Second}
	req, _ := http.NewRequest("PUT", "http://"+host+"/latest/api/token", nil)
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "21600")
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	token := strings.TrimSpace(string(b))
	if token == "" {
		return
	}
	fmt.Println("AWS IMDSv2 reachable")
	for _, path := range []string{"/latest/meta-data/instance-id", "/latest/meta-data/instance-type", "/latest/meta-data/placement/region", "/latest/meta-data/iam/security-credentials/"} {
		r, _ := http.NewRequest("GET", "http://"+host+path, nil)
		r.Header.Set("X-aws-ec2-metadata-token", token)
		rr, err := client.Do(r)
		if err != nil {
			continue
		}
		bb, _ := io.ReadAll(io.LimitReader(rr.Body, 8192))
		rr.Body.Close()
		if s := strings.TrimSpace(string(bb)); s != "" {
			fmt.Printf("%s: %s\n", path, s)
		}
	}
}

func lpNetworkInfo(c *lpCtx) {
	sec := func(n string) { fmt.Printf("\n%s--- %s ---%s\n", cBold, n, cReset) }
	sec("Interfaces")
	fmt.Println(lpRun("ip", "a"))
	sec("Forwarding status")
	fmt.Println("ip_forward:", lpRead("/proc/sys/net/ipv4/ip_forward"))
	sec("Hostname, hosts and DNS")
	fmt.Println("hostname:", lpRead("/proc/sys/kernel/hostname"))
	fmt.Println("hosts:\n" + lpRead("/etc/hosts"))
	fmt.Println("resolv:\n" + lpRead("/etc/resolv.conf"))
	sec("Routing table")
	fmt.Println(lpRun("ip", "r"))
	sec("ARP table")
	fmt.Println(lpRun("ip", "n"))
	sec("Listening TCP/UDP")
	fmt.Println(lpRun("ss", "-tunlp"))
	sec("Firewall")
	if o := lpRun("iptables", "-L", "-n"); o != "" {
		fmt.Println("iptables:\n" + o)
	}
	if o := lpRun("nft", "list", "ruleset"); o != "" {
		fmt.Println("nft:\n" + o)
	}
	if o := lpRun("ufw", "status"); o != "" {
		fmt.Println("ufw:\n" + o)
	}
	sec("Proxy")
	for _, e := range os.Environ() {
		if strings.Contains(strings.ToLower(e), "proxy") {
			fmt.Println(e)
		}
	}
}

func lpPGP() []string {
	var out []string
	for _, h := range lpHomes() {
		lpWalk(filepath.Join(h, ".gnupg"), func(p string, fi os.FileInfo) {
			if strings.HasSuffix(p, ".key") || strings.Contains(fi.Name(), "private") {
				out = append(out, p)
			}
		})
	}
	return out
}

func lpSSHKeys() []string {
	var out []string
	for _, h := range lpHomes() {
		lpWalk(filepath.Join(h, ".ssh"), func(p string, fi os.FileInfo) {
			n := fi.Name()
			if strings.HasPrefix(n, "id_") && !strings.HasSuffix(n, ".pub") {
				out = append(out, p)
			}
		})
	}
	return out
}

func lpHomes() []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range strings.Split(lpRead("/etc/passwd"), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 6 || f[5] == "" || seen[f[5]] {
			continue
		}
		if strings.HasPrefix(f[5], "/home") || f[5] == "/root" {
			seen[f[5]] = true
			out = append(out, f[5])
		}
	}
	return out
}

func lpInteresting(roots []string) []string {
	var out []string
	for _, root := range roots {
		lpWalk(root, func(p string, fi os.FileInfo) {
			n := fi.Name()
			if n == ".git" || n == ".svn" || n == ".docker" || strings.HasSuffix(n, ".kdbx") {
				out = append(out, p)
			}
		})
	}
	return out
}

func lpWorldWritable(roots []string) []string {
	var out []string
	for _, root := range roots {
		lpWalk(root, func(p string, fi os.FileInfo) {
			if fi.Mode().Perm()&0002 != 0 {
				out = append(out, p)
			}
		})
	}
	return out
}

func lpSoftware() []string {
	var out []string
	for _, c := range [][]string{
		{"sudo", "-V"}, {"mysql", "--version"}, {"psql", "-V"}, {"apache2", "-v"},
		{"httpd", "-v"}, {"tmux", "-V"}, {"screen", "-v"}, {"docker", "--version"},
		{"openssl", "version"}, {"python3", "--version"}, {"gcc", "--version"},
	} {
		if o := lpRun(c[0], c[1:]...); o != "" {
			out = append(out, strings.Split(o, "\n")[0])
		}
	}
	return out
}

func lpContainerTools() []string {
	var out []string
	for _, b := range []string{"docker", "podman", "lxc", "crio", "runc", "crun", "nerdctl", "crictl", "ctr", "kubectl"} {
		if p, err := exec.LookPath(b); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func lpBasicInfo(c *lpCtx) {
	fmt.Printf("%s--- Basic information ---%s\n", cBold, cReset)
	fmt.Printf("%sOS:%s %s\n", cBlue, cReset, lpFirstLine(lpRead("/proc/version"), lpRun("uname", "-a")))
	fmt.Printf("%sUser & Groups:%s %s\n", cBlue, cReset, lpRun("id"))
	fmt.Printf("%sHostname:%s %s\n", cBlue, cReset, lpRead("/proc/sys/kernel/hostname"))

	fping, _ := exec.LookPath("fping")
	ping, _ := exec.LookPath("ping")
	if fping != "" {
		fmt.Printf("%s[+] %s is available for network discovery%s\n", cYellow, fping, cReset)
	} else if ping != "" {
		fmt.Printf("%s[+] %s is available for network discovery%s\n", cYellow, ping, cReset)
	} else {
		fmt.Printf("%s[-] No network discovery capabilities (fping or ping not found)%s\n", cRed, cReset)
	}

	bash := lpFindBash()
	nc := lpFindNC()
	if bash != "" {
		fmt.Printf("%s[+] %s is available for network discovery, port scanning and port forwarding%s\n", cYellow, bash, cReset)
	}
	if nc != "" {
		fmt.Printf("%s[+] %s is available for network discovery & port scanning%s\n", cYellow, nc, cReset)
	}
	if bash == "" && nc == "" {
		fmt.Printf("%s[-] No port scan capabilities (nc and bash not found)%s\n", cRed, cReset)
	}
	if nmap, _ := exec.LookPath("nmap"); nmap != "" {
		fmt.Printf("%s[+] nmap is available for network discovery & port scanning%s\n", cYellow, cReset)
	}

	home := c.home
	if home == "" {
		if fi, err := os.Stat("/Users/" + c.user); err == nil && fi.IsDir() {
			home = "/Users/" + c.user
		} else {
			home = "/home/" + c.user
		}
	}
	fmt.Printf("%sHOMESEARCH:%s %s\n", cBlue, cReset, lpHomeSearch(home))
}

func lpFirstLine(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func lpFindBash() string {
	if p, err := exec.LookPath("bash"); err == nil {
		if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink == 0 {
			return p
		}
	}
	if fi, err := os.Lstat("/bin/bash"); err == nil && fi.Mode()&os.ModeSymlink == 0 {
		return "/bin/bash"
	}
	return ""
}

func lpFindNC() string {
	for _, b := range []string{"nc", "netcat", "ncat", "nc.traditional", "nc.openbsd"} {
		if p, err := exec.LookPath(b); err == nil {
			return p
		}
	}
	return ""
}

func lpHomeSearch(home string) string {
	parts := []string{"/home/", "/Users/", "/root/", "/var/www"}
	for _, l := range strings.Split(lpRead("/etc/passwd"), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 6 || !strings.HasSuffix(f[6], "sh") {
			continue
		}
		h := f[5]
		if !strings.HasPrefix(h, "/root") && !strings.HasPrefix(h, "/home") &&
			!strings.HasPrefix(h, "/Users") && !strings.HasPrefix(h, "/var/www") {
			parts = append(parts, h)
		}
	}
	if home != "" && !strings.Contains(strings.Join(parts, " "), home) {
		parts = append([]string{home}, parts...)
	}
	return strings.Join(parts, " ")
}

func lpSystemInfo(c *lpCtx) {
	sec := func(n string) { fmt.Printf("\n%s--- %s ---%s\n", cBold, n, cReset) }

	sec("Operative system")
	fmt.Println(lpRead("/proc/version"))
	fmt.Println(lpRun("lsb_release", "-a"))

	sec("Sudo version")
	sv := lpRun("sudo", "-V")
	if sv != "" {
		fmt.Println(strings.Split(sv, "\n")[0])
		if lpVerBetween(lpSudoVer(sv), "1.8.8", "1.9.17") {
			c.add(true, "CVE-2025-32462 candidate (sudo host rule)")
		}
		if lpVerBetween(lpSudoVer(sv), "1.9.14", "1.9.17") {
			c.add(true, "CVE-2025-32463 candidate (sudo chroot)")
		}
	}

	sec("PATH")
	fmt.Println(os.Getenv("PATH"))

	sec("Date & uptime")
	fmt.Println(lpRun("date"))
	fmt.Println(lpRun("uptime"))

	sec("CPU info")
	fmt.Println(lpRun("lscpu"))

	sec("FUSE policy")
	if b := lpRead("/etc/fuse.conf"); strings.Contains(b, "user_allow_other") {
		c.add(true, "FUSE user_allow_other enabled")
	}

	sec("NFS exports")
	for _, f := range []string{"/etc/exports"} {
		if b := lpRead(f); b != "" {
			fmt.Println(f + ":\n" + b)
			if strings.Contains(b, "no_root_squash") {
				c.add(true, "NFS no_root_squash in "+f)
			}
		}
	}

	sec("Unmounted file-system?")
	fmt.Println(lpRead("/etc/fstab"))

	sec("Any sd*/disk* disk in /dev?")
	fmt.Println(lpRun("sh", "-c", "ls /dev | grep -Ei '^sd|^disk' | head -20"))

	sec("System stats")
	fmt.Println(lpRun("df", "-h"))
	fmt.Println(lpRun("free"))

	sec("Environment")
	for _, e := range os.Environ() {
		fmt.Println(e)
	}

	sec("dmesg signature")
	fmt.Println(lpRun("sh", "-c", "dmesg 2>/dev/null | grep signature"))

	sec("Protections")
	for _, p := range lpProtections() {
		fmt.Println(p)
	}

	sec("Kernel modules")
	fmt.Println(lpRun("lsmod"))
	for _, m := range lpWeakModules() {
		c.add(true, "WEAK MODULE PERM: %s", m)
	}
	if lpRead("/proc/sys/kernel/modules_disabled") == "0" {
		c.add(true, "kernel modules can be loaded")
	}
	if lpRead("/proc/sys/kernel/module_sig_enforce") != "1" {
		c.add(false, "module signature not enforced")
	}
}

func lpSudoVer(v string) string {
	for _, l := range strings.Split(v, "\n") {
		if strings.HasPrefix(l, "Sudo version") {
			f := strings.Fields(l)
			if len(f) >= 3 {
				return f[2]
			}
		}
	}
	return ""
}

func lpProtections() []string {
	var out []string
	out = append(out, "AppArmor: "+lpRun("sh", "-c", "aa-status 2>&1 || apparmor_status 2>&1 || ls -d /etc/apparmor* 2>/dev/null"))
	out = append(out, "AppArmor profile: "+lpRead("/proc/self/attr/current"))
	out = append(out, "SELinux: "+lpRun("sestatus"))
	if b := lpRead("/proc/self/status"); strings.Contains(b, "Seccomp:") {
		for _, l := range strings.Split(b, "\n") {
			if strings.HasPrefix(l, "Seccomp:") {
				out = append(out, l)
			}
			if strings.HasPrefix(l, "NoNewPrivs:") {
				out = append(out, l)
			}
		}
	}
	out = append(out, "User namespace: "+lpBool(lpRead("/proc/self/uid_map") != ""))
	out = append(out, "ASLR: "+lpRead("/proc/sys/kernel/randomize_va_space"))
	out = append(out, "lockdown: "+lpRead("/sys/kernel/security/lockdown"))
	out = append(out, "perf_event_paranoid: "+lpRead("/proc/sys/kernel/perf_event_paranoid"))
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		out = append(out, "Pending reboot: YES")
	}
	out = append(out, "Virtual machine: "+lpRun("systemd-detect-virt"))
	return out
}

func lpBool(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}

func lpWeakModules() []string {
	var out []string
	lpWalk("/lib/modules", func(p string, fi os.FileInfo) {
		if strings.HasSuffix(p, ".ko") {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
				out = append(out, p)
			}
		}
	})
	return out
}

func lpEBPF() []string {
	var out []string
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		return out
	}
	out = append(out, "bpffs pins:")
	entries, _ := os.ReadDir("/sys/fs/bpf")
	for i, e := range entries {
		if i >= 20 {
			break
		}
		out = append(out, "/sys/fs/bpf/"+e.Name())
	}
	if lpWritable("/sys/fs/bpf") && os.Geteuid() != 0 {
		out = append(out, "REVIEW: bpffs root writable by non-root user")
	}
	if o := lpRun("bpftool", "-n", "prog", "show"); o != "" {
		out = append(out, "programs:\n"+o)
	}
	return out
}

func lpContainerInfo(c *lpCtx) {
	sec := func(n string) { fmt.Printf("\n%s--- %s ---%s\n", cBold, n, cReset) }
	sec("Container related tools")
	for _, b := range []string{"docker", "lxc", "rkt", "podman", "runc", "ctr", "containerd", "crio", "nerdctl",
		"kubectl", "crictl", "docker-compose", "docker-machine", "minikube", "kind", "docker-proxy", "cni",
		"flanneld", "calicoctl", "apparmor_parser", "seccomp", "gvisor", "kata-runtime", "nsenter", "unshare",
		"chroot", "capsh", "setcap", "getcap"} {
		if p, err := exec.LookPath(b); err == nil {
			fmt.Println(p)
		}
	}

	sec("Mounted Kubernetes service-account credentials")
	for _, d := range []string{"/var/run/secrets/kubernetes.io/serviceaccount", "/run/secrets/kubernetes.io/serviceaccount", "/secrets/kubernetes.io/serviceaccount"} {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			fmt.Println("Directory:", d)
			if b := lpRead(d + "/namespace"); b != "" {
				fmt.Println("Namespace:", b)
			}
			if _, err := os.Stat(d + "/token"); err == nil {
				c.add(true, "K8S SA TOKEN: "+d+"/token")
			}
		}
	}

	sec("Container details")
	fmt.Println("Is this a container:", lpContainerType())
	for _, m := range []string{"/run/systemd/container", "/run/.containerenv", "/.dockerenv"} {
		if b := lpRead(m); b != "" {
			fmt.Println(m+":", b)
		}
	}
	if _, err := os.Stat("/proc/vz"); err == nil {
		fmt.Println("OpenVZ")
	}
	for _, rt := range [][]string{{"docker", "version"}, {"docker", "info"}, {"podman", "version"}, {"podman", "info"},
		{"lxc", "version"}, {"crio", "--version"}, {"runc", "--version"}, {"crun", "--version"},
		{"nerdctl", "version"}, {"crictl", "version"}, {"ctr", "version"}} {
		if o := lpRun(rt[0], rt[1:]...); o != "" {
			fmt.Println(rt[0]+":", strings.Split(o, "\n")[0])
		}
	}

	sec("Interesting runtime sockets")
	for _, p := range lpFind("", func(p string, fi os.FileInfo) bool {
		return strings.Contains(p, "docker.sock") || strings.Contains(p, "containerd.sock") || strings.Contains(p, "crio.sock")
	}) {
		fmt.Println(p)
		c.add(true, "RUNTIME SOCKET: "+p)
	}

	sec("Any running containers?")
	cont := 0
	for _, rt := range [][]string{{"docker", "ps", "--format", "{{.Names}}"}, {"podman", "ps", "--format", "{{.Names}}"},
		{"nerdctl", "ps", "--format", "{{.Names}}"}, {"crictl", "ps", "-q"}, {"ctr", "-n", "k8s.io", "containers", "list", "-q"}} {
		if o := lpRun(rt[0], rt[1:]...); o != "" {
			n := len(strings.Split(o, "\n"))
			cont += n
			fmt.Printf("%s: %d\\n", rt[0], n)
		}
	}
	if cont == 0 {
		fmt.Println("no")
	}
}

func lpContainerType() string {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker"
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return "podman"
	}
	if b := lpRead("/run/systemd/container"); b != "" {
		return b
	}
	if b, _ := os.ReadFile("/proc/1/environ"); strings.Contains(string(b), "container=lxc") {
		return "lxc"
	}
	return "unknown"
}

func lpFind(root string, pred func(string, os.FileInfo) bool) []string {
	var out []string
	lpWalk(root, func(p string, fi os.FileInfo) {
		if pred(p, fi) && !lpExcluded(p) {
			out = append(out, p)
		}
	})
	return out
}

func lpExcluded(p string) bool { return false }

func lpProcInfo(c *lpCtx) {
	sec := func(n string) { fmt.Printf("\n%s--- %s ---%s\n", cBold, n, cReset) }

	sec("Running processes (cleaned)")
	pslist := lpRun("ps", "-eo", "pid,user,args")
	fmt.Println(pslist)
	for _, l := range strings.Split(pslist, "\n") {
		f := strings.Fields(l)
		if len(f) > 2 && f[1] == "root" {
			c.add(false, "ROOT PROC: "+l)
		}
	}

	sec("Process environment diff")
	curEnv := lpRead("/proc/self/environ")
	curSet := map[string]bool{}
	for _, e := range strings.Split(curEnv, "\x00") {
		curSet[e] = true
	}
	entries, _ := os.ReadDir("/proc")
	count := 0
	for _, e := range entries {
		pid := e.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", pid, "environ"))
		if err != nil {
			continue
		}
		var extra []string
		for _, v := range strings.Split(string(b), "\x00") {
			if v != "" && !curSet[v] {
				extra = append(extra, v)
			}
		}
		if len(extra) > 0 {
			fmt.Printf("pid %s extra env: %s\n", pid, strings.Join(extra, ", "))
			count++
		}
		if count >= 20 {
			break
		}
	}

	sec("Process security contexts")
	for _, e := range entries {
		pid := e.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		if b := lpRead(filepath.Join("/proc", pid, "attr/current")); b != "" && b != "unconfined" {
			fmt.Printf("pid %s SELinux: %s\n", pid, b)
		}
		if b := lpRead(filepath.Join("/proc", pid, "attr/apparmor/current")); b != "" && b != "unconfined" {
			fmt.Printf("pid %s AppArmor: %s\n", pid, b)
		}
	}

	sec("Cron jobs")
	for _, f := range lpCronFiles() {
		if b, err := os.ReadFile(f); err == nil {
			fmt.Printf("%s:\n%s\n", f, b)
		}
	}
	fmt.Println(lpRun("crontab", "-l"))

	sec("Systemd timers")
	fmt.Println(lpRun("systemctl", "list-timers", "--all"))

	sec("Services")
	fmt.Println(lpRun("systemctl", "list-units", "--type=service", "--all"))

	sec("Sockets")
	for _, p := range lpFind("/run", func(p string, fi os.FileInfo) bool {
		return fi.Mode()&os.ModeSocket != 0
	}) {
		fmt.Println(p)
	}
	for _, p := range lpFind("/tmp", func(p string, fi os.FileInfo) bool {
		return fi.Mode()&os.ModeSocket != 0
	}) {
		fmt.Println(p)
	}
}

func lpUserInfo(c *lpCtx) {
	sec := func(n string) { fmt.Printf("\n%s--- %s ---%s\n", cBold, n, cReset) }
	sec("My user")
	fmt.Println(lpRun("id"))
	fmt.Println("groups:", lpRun("groups"))
	sec("Users")
	fmt.Println(lpRead("/etc/passwd"))
	sec("Groups")
	fmt.Println(lpRead("/etc/group"))
	sec("Mail")
	fmt.Println(lpRun("ls", "-l", "/var/mail"))
	sec("PGP keys")
	for _, k := range lpPGP() {
		fmt.Println(k)
	}
	sec("SSH keys")
	for _, k := range lpSSHKeys() {
		fmt.Println(k)
		c.add(true, "SSH PRIVATE KEY: "+k)
	}
	for _, h := range lpHomes() {
		for _, f := range []string{"authorized_keys", "known_hosts", "config"} {
			p := filepath.Join(h, ".ssh", f)
			if b := lpRead(p); b != "" {
				fmt.Printf("%s:\n%s\n", p, b)
			}
		}
	}
	sec("History")
	for _, l := range lpHistory() {
		fmt.Println(l)
	}
}

var lpInterestingNames = []string{
	".env", ".git-credentials", ".netrc", ".npmrc", ".pypirc", ".dockercfg",
	".htpasswd", "wp-config.php", "config.php", "configuration.php", "database.php",
	"db.php5", "settings.py", "settings.yaml", "secrets.yml", ".vault-token",
	"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "*.pem", "*.key", "*.crt",
	"*.pgp", "*.ppk", "*.kdbx", "*.sqlite", "*.tfstate", "*.tf", "docker-compose.yml",
	"my.cnf", "debian.cnf", "pgsql.conf", "httpd.conf", "nginx.conf", "grafana.db",
	"*.rdg", "RDCMan.settings", "filezilla.xml", "access_tokens.json", "msal_token_cache.json",
	".mozilla", ".password-store", ".kde", ".config", ".local/share",
}

func lpInterestingFiles(c *lpCtx, roots []string) {
	sec := func(n string) { fmt.Printf("\n%s--- %s ---%s\n", cBold, n, cReset) }
	sec("Interesting files")
	seen := map[string]bool{}
	for _, root := range roots {
		lpWalk(root, func(p string, fi os.FileInfo) {
			n := fi.Name()
			for _, pat := range lpInterestingNames {
				if strings.HasPrefix(pat, "*.") && strings.HasSuffix(n, pat[1:]) || n == pat {
					if !seen[p] {
						seen[p] = true
						fmt.Println(p)
						if lpSecretNames[n] || strings.HasSuffix(n, "_rsa") {
							c.add(true, "SECRET FILE: "+p)
						}
					}
					break
				}
			}
		})
	}
	sec("World-writable files")
	for _, f := range lpWorldWritable(roots) {
		c.add(true, "WORLD-WRITABLE: %s", f)
	}
}

func lpSoftwareInfo(c *lpCtx) {
	sec := func(n string) { fmt.Printf("\n%s--- %s ---%s\n", cBold, n, cReset) }
	sec("Software versions")
	for _, v := range lpSoftware() {
		fmt.Println(v)
	}
}
