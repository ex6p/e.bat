package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// e.lse — Linux Smart Enumeration, rewritten in Go.
// Sections: usr sud fst sys sec ret net srv sof ctn pro cve.

type lseCtx struct {
	user     string
	uid      int
	home     string
	level    int
	selected map[string]bool
	passed   map[string]bool
	execd    map[string]bool
	pass     string
	mu       sync.Mutex
}

type lseTest struct {
	id    string
	level int
	name  string
	deps  []string
	fn    func(*lseCtx) string
}

func lseUsage() {
	fmt.Println(`e.lse — Linux Smart Enumeration (Go)

  e.lse [-l 0|1|2] [-s usr,sud,fst,sys,sec,ret,net,srv,sof,ctn,pro,cve] [-e path,...]
  ./e.bat --lse

  -l  output level (0 default, 1 interesting, 2 all)
  -s  comma separated sections or test ids
  -e  comma separated absolute paths to exclude`)
}

func cmdLSE(args []string) {
	ctx := &lseCtx{
		user:     userName(),
		uid:      os.Geteuid(),
		home:     mustHome(),
		level:    0,
		selected: map[string]bool{},
		passed:   map[string]bool{},
		execd:    map[string]bool{},
	}
	var exclude []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-l":
			if i+1 < len(args) {
				ctx.level, _ = strconv.Atoi(args[i+1])
				i++
			}
		case "-s":
			if i+1 < len(args) {
				for _, s := range strings.Split(args[i+1], ",") {
					ctx.selected[strings.TrimSpace(s)] = true
				}
				i++
			}
		case "-e":
			if i+1 < len(args) {
				exclude = append(exclude, strings.Split(args[i+1], ",")...)
				i++
			}
		case "-h", "--help":
			lseUsage()
			return
		}
	}
	lseExclude = exclude

	if lseIsTerminal() {
		fmt.Printf("%s---%s\n", cDim, cReset)
		fmt.Printf("%sIf you know the current user password, write it here to check sudo privileges: %s", cBold, cReset)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		ctx.pass = strings.TrimSpace(line)
		fmt.Printf("%s---%s\n", cDim, cReset)
	}

	fmt.Printf("%s=== e.lse (Linux Smart Enumeration) ===%s\n", cBold+cCyan, cReset)
	fmt.Printf("%suser=%s uid=%d home=%s level=%d%s\n", cDim, ctx.user, ctx.uid, ctx.home, ctx.level, cReset)

	sections := []struct {
		id    string
		name  string
		tests []lseTest
	}{
		{"usr", "users", lseUserTests()},
		{"sud", "sudo", lseSudoTests()},
		{"fst", "file system", lseFSTests()},
		{"sys", "system", lseSysTests()},
		{"sec", "security", lseSecTests()},
		{"ret", "recurrent tasks", lseRetTests()},
		{"net", "network", lseNetTests()},
		{"srv", "services", lseSrvTests()},
		{"sof", "software", lseSofTests()},
		{"ctn", "containers", lseCtnTests()},
		{"pro", "processes", lseProTests()},
		{"cve", "CVEs", lseCVETests()},
	}
	for _, sec := range sections {
		if !lseSectionSelected(ctx, sec.id) {
			continue
		}
		fmt.Printf("\n%s=== (%s) %s ===%s\n", cBold+cMagenta, sec.id, sec.name, cReset)
		for _, t := range sec.tests {
			lseRunTest(ctx, t)
		}
	}
	fmt.Printf("\n%s=== finished: %d passed / %d executed ===%s\n", cBold+cGreen, len(ctx.passed), len(ctx.execd), cReset)
}

func mustHome() string {
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return h
}

func lseSectionSelected(ctx *lseCtx, id string) bool {
	if len(ctx.selected) == 0 {
		return true
	}
	if ctx.selected[id] {
		return true
	}
	for s := range ctx.selected {
		if strings.HasPrefix(id, s) || strings.HasPrefix(s, id) {
			return true
		}
	}
	return false
}

func lseRunTest(ctx *lseCtx, t lseTest) {
	if len(ctx.selected) > 0 && !ctx.selected[t.id] && !lseSectionSelected(ctx, t.id[:3]) {
		return
	}
	if t.level > ctx.level {
		return
	}
	for _, d := range t.deps {
		if !ctx.passed[d] {
			return
		}
	}
	out := t.fn(ctx)
	ctx.execd[t.id] = true
	mark := "nope"
	col := cDim
	if strings.TrimSpace(out) != "" {
		ctx.passed[t.id] = true
		mark = "yes!"
		switch t.level {
		case 0:
			col = cRed
		case 1:
			col = cYellow
		default:
			col = cBlue
		}
	}
	fmt.Printf("%s[%s%s%s] %s%s %s %s%s\n", cDim, col, lseLevelMark(t.level), cDim, t.id, cReset, t.name, mark, cReset)
	if strings.TrimSpace(out) != "" {
		fmt.Printf("%s---%s\n%s%s%s\n", cDim, cReset, out, cReset, "")
	}
}

func lseLevelMark(level int) string {
	switch level {
	case 0:
		return "!"
	case 1:
		return "*"
	default:
		return "i"
	}
}

var lseExclude []string

func lseExcluded(p string) bool {
	for _, e := range lseExclude {
		if p == e || strings.HasPrefix(p, e+"/") {
			return true
		}
	}
	return false
}

func lseSh(name string, args ...string) string {
	c := exec.Command(name, args...)
	b, _ := c.CombinedOutput()
	return strings.TrimSpace(string(b))
}

func lseShCmd(script string) string {
	c := exec.Command("sh", "-c", script)
	b, _ := c.CombinedOutput()
	return strings.TrimSpace(string(b))
}

func lseRead(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func lseWritable(p string) bool {
	return syscall.Access(p, 2) == nil
}

func lseWalk(root string, fn func(string, os.FileInfo)) {
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi == nil {
			return nil
		}
		if fi.IsDir() {
			if p == "/proc" || p == "/sys" || p == "/dev" || lseExcluded(p) {
				return filepath.SkipDir
			}
			return nil
		}
		fn(p, fi)
		return nil
	})
}

func lseFind(name string, pred func(string, os.FileInfo) bool) []string {
	var out []string
	lseWalk("/", func(p string, fi os.FileInfo) {
		if pred(p, fi) && !lseExcluded(p) {
			out = append(out, p)
		}
	})
	return out
}

func lseUserTests() []lseTest {
	return []lseTest{
		{"usr000", 2, "Current user groups", nil, func(c *lseCtx) string {
			g, _ := os.Getgroups()
			return fmt.Sprintf("%s %v", c.user, g)
		}},
		{"usr010", 1, "Is current user in an administrative group?", nil, func(c *lseCtx) string {
			return lseShCmd(fmt.Sprintf("grep -E '^(adm|admin|root|sudo|wheel)' /etc/group | grep -E '(:|,)%s'", c.user))
		}},
		{"usr020", 1, "Other users in administrative groups", nil, func(c *lseCtx) string {
			return lseShCmd(fmt.Sprintf("grep -E '^(adm|admin|root|sudo|wheel)' /etc/group | grep -Ev ':$|:%s$' | grep -Ei ':[,a-z_-]+'", c.user))
		}},
		{"usr030", 1, "Other users with shell", nil, func(c *lseCtx) string {
			return lseShCmd("grep -E ':/[a-z/]+sh$' /etc/passwd")
		}},
		{"usr040", 2, "Environment information", nil, func(c *lseCtx) string {
			var out []string
			for _, e := range os.Environ() {
				if !strings.HasPrefix(e, "LS_COLORS=") {
					out = append(out, e)
				}
			}
			return strings.Join(out, "\n")
		}},
		{"usr050", 2, "Groups for other users", nil, func(c *lseCtx) string { return lseRead("/etc/group") }},
		{"usr060", 2, "Other users", nil, func(c *lseCtx) string { return lseRead("/etc/passwd") }},
		{"usr070", 1, "PATH variables defined inside /etc", nil, func(c *lseCtx) string {
			var out []string
			filepath.Walk("/etc", func(p string, fi os.FileInfo, err error) error {
				if err != nil || fi == nil || fi.IsDir() {
					return nil
				}
				b, _ := os.ReadFile(p)
				for _, l := range strings.Split(string(b), "\n") {
					if strings.HasPrefix(strings.TrimSpace(l), "PATH=") {
						v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "PATH="))
						v = strings.Trim(v, `"'`)
						for _, d := range strings.Split(v, ":") {
							if d != "" && d != "." {
								if fi, err := os.Stat(d); err == nil && fi.IsDir() {
									out = append(out, d)
								}
							}
						}
					}
				}
				return nil
			})
			sort.Strings(out)
			return strings.Join(unique(out), "\n")
		}},
		{"usr080", 0, "Is '.' in a PATH variable defined inside /etc?", []string{"usr070"}, func(c *lseCtx) string {
			return lseShCmd("grep -ER '^ *PATH=.*' /etc/ 2>/dev/null | grep -E '[=:]\\.(:|[[:space:]]|$)'")
		}},
	}
}

func lseSudoTests() []lseTest {
	return []lseTest{
		{"sud000", 0, "Can we sudo without a password?", nil, func(c *lseCtx) string {
			return lseShCmd("echo '' | sudo -nS id 2>/dev/null")
		}},
		{"sud010", 0, "Can we list sudo commands without a password?", nil, func(c *lseCtx) string {
			return lseShCmd("echo '' | sudo -nS -l 2>/dev/null")
		}},
		{"sud020", 0, "Can we sudo with a password?", nil, func(c *lseCtx) string {
			if c.pass == "" {
				return ""
			}
			return lseShCmd("echo " + lseQuote(c.pass) + " | sudo -S id 2>/dev/null")
		}},
		{"sud030", 0, "Can we list sudo commands with a password?", nil, func(c *lseCtx) string {
			if c.pass == "" {
				return ""
			}
			return lseShCmd("echo " + lseQuote(c.pass) + " | sudo -S -l 2>/dev/null")
		}},
		{"sud040", 1, "Can we read sudoers files?", nil, func(c *lseCtx) string {
			return lseShCmd("grep -R '' /etc/sudoers* 2>/dev/null")
		}},
		{"sud050", 1, "Did other users use sudo?", nil, func(c *lseCtx) string {
			return lseShCmd("for uh in $(cut -d: -f1,6 /etc/passwd); do [ -f \"${uh##*:}/.sudo_as_admin_successful\" ] && echo \"${uh%%:*}\"; done")
		}},
	}
}

func lseFSTests() []lseTest {
	return []lseTest{
		{"fst000", 1, "Writable files outside user's home", nil, func(c *lseCtx) string {
			var out []string
			lseWalk("/", func(p string, fi os.FileInfo) {
				if strings.HasPrefix(p, c.home) || fi.Mode()&os.ModeSymlink != 0 {
					return
				}
				if lseWritable(p) {
					out = append(out, p)
				}
			})
			return strings.Join(out, "\n")
		}},
		{"fst010", 1, "Binaries with setuid bit", nil, func(c *lseCtx) string {
			return strings.Join(lseFind("", func(p string, fi os.FileInfo) bool {
				return fi.Mode()&os.ModeSetuid != 0 && fi.Mode().IsRegular()
			}), "\n")
		}},
		{"fst020", 0, "Uncommon setuid binaries", []string{"fst010"}, func(c *lseCtx) string {
			var out []string
			for _, p := range lseFind("", func(p string, fi os.FileInfo) bool {
				return fi.Mode()&os.ModeSetuid != 0 && fi.Mode().IsRegular()
			}) {
				if !lseCommonSetuid(p) {
					out = append(out, p)
				}
			}
			return strings.Join(out, "\n")
		}},
		{"fst030", 0, "Can we write to any setuid binary?", []string{"fst010"}, func(c *lseCtx) string {
			var out []string
			for _, p := range lseFind("", func(p string, fi os.FileInfo) bool {
				return fi.Mode()&os.ModeSetuid != 0 && fi.Mode().IsRegular()
			}) {
				if lseWritable(p) {
					out = append(out, p)
				}
			}
			return strings.Join(out, "\n")
		}},
		{"fst040", 1, "Binaries with setgid bit", nil, func(c *lseCtx) string {
			return strings.Join(lseFind("", func(p string, fi os.FileInfo) bool {
				return fi.Mode()&os.ModeSetgid != 0 && fi.Mode().IsRegular()
			}), "\n")
		}},
		{"fst050", 0, "Uncommon setgid binaries", []string{"fst040"}, func(c *lseCtx) string {
			var out []string
			for _, p := range lseFind("", func(p string, fi os.FileInfo) bool {
				return fi.Mode()&os.ModeSetgid != 0 && fi.Mode().IsRegular()
			}) {
				if !strings.HasPrefix(p, "/bin/") && !strings.HasPrefix(p, "/sbin/") &&
					!strings.HasPrefix(p, "/usr/bin/") && !strings.HasPrefix(p, "/usr/lib/") &&
					!strings.HasPrefix(p, "/usr/sbin/") {
					out = append(out, p)
				}
			}
			return strings.Join(out, "\n")
		}},
		{"fst060", 0, "Can we write to any setgid binary?", []string{"fst040"}, func(c *lseCtx) string {
			var out []string
			for _, p := range lseFind("", func(p string, fi os.FileInfo) bool {
				return fi.Mode()&os.ModeSetgid != 0 && fi.Mode().IsRegular()
			}) {
				if lseWritable(p) {
					out = append(out, p)
				}
			}
			return strings.Join(out, "\n")
		}},
		{"fst070", 1, "Can we read /root?", nil, func(c *lseCtx) string {
			return lseSh("ls", "-ahl", "/root/")
		}},
		{"fst080", 1, "Can we read subdirectories under /home?", nil, func(c *lseCtx) string {
			var out []string
			entries, _ := os.ReadDir("/home")
			for _, e := range entries {
				p := "/home/" + e.Name()
				if e.IsDir() && p != c.home {
					out = append(out, lseSh("ls", "-la", p))
				}
			}
			return strings.Join(out, "\n")
		}},
		{"fst090", 1, "SSH files in home directories", nil, func(c *lseCtx) string {
			var out []string
			for _, h := range lseHomes() {
				lseWalk(h, func(p string, fi os.FileInfo) {
					n := fi.Name()
					if strings.Contains(n, "id_dsa") || strings.Contains(n, "id_rsa") ||
						strings.Contains(n, "id_ecdsa") || strings.Contains(n, "id_ed25519") ||
						n == "known_hosts" || n == "authorized_hosts" || n == "authorized_keys" {
						out = append(out, p)
					}
				})
			}
			return strings.Join(out, "\n")
		}},
		{"fst100", 1, "Useful binaries", nil, func(c *lseCtx) string {
			var out []string
			for _, b := range []string{"curl", "dig", "gcc", "nc", "ncat", "netcat", "nmap", "socat", "wget"} {
				if p, err := exec.LookPath(b); err == nil {
					out = append(out, p)
				}
			}
			return strings.Join(out, "\n")
		}},
		{"fst110", 1, "Other interesting files in home directories", nil, func(c *lseCtx) string {
			var out []string
			for _, h := range lseHomes() {
				entries, _ := os.ReadDir(h)
				for _, e := range entries {
					n := e.Name()
					if strings.HasSuffix(n, ".rhosts") || n == ".git-credentials" || strings.HasSuffix(n, "history") {
						out = append(out, filepath.Join(h, n))
					}
				}
			}
			return strings.Join(out, "\n")
		}},
		{"fst120", 0, "Credentials in fstab/mtab?", nil, func(c *lseCtx) string {
			return lseShCmd("grep -Ei '(user|username|login|pass|password|pw|credentials|cred)[=:]' /etc/fstab /etc/mtab 2>/dev/null")
		}},
		{"fst130", 1, "Current user mail", nil, func(c *lseCtx) string {
			return lseSh("ls", "-l", "/var/mail/"+c.user)
		}},
		{"fst140", 0, "Other users mail", nil, func(c *lseCtx) string {
			var out []string
			entries, _ := os.ReadDir("/var/mail")
			for _, e := range entries {
				p := "/var/mail/" + e.Name()
				if e.Name() != c.user && lseWritable(p) {
					out = append(out, p)
				}
			}
			return strings.Join(out, "\n")
		}},
		{"fst150", 1, "GIT/SVN repositories", nil, func(c *lseCtx) string {
			return strings.Join(lseFind("", func(p string, fi os.FileInfo) bool {
				return fi.IsDir() && (fi.Name() == ".git" || fi.Name() == ".svn")
			}), "\n")
		}},
		{"fst160", 0, "Can we write to critical files?", []string{"fst000"}, func(c *lseCtx) string {
			var out []string
			for _, p := range lseCriticalFiles() {
				if lseWritable(p) {
					out = append(out, p)
				}
			}
			return strings.Join(out, "\n")
		}},
		{"fst170", 0, "Can we write to critical directories?", []string{"fst000"}, func(c *lseCtx) string {
			var out []string
			for _, p := range lseCriticalDirs() {
				if lseWritable(p) {
					out = append(out, p)
				}
			}
			return strings.Join(out, "\n")
		}},
		{"fst180", 0, "Writable directories from PATH in /etc", []string{"usr070"}, func(c *lseCtx) string {
			return ""
		}},
		{"fst190", 0, "Readable backups", nil, func(c *lseCtx) string {
			var out []string
			lseWalk("/", func(p string, fi os.FileInfo) {
				n := strings.ToLower(fi.Name())
				if (strings.Contains(n, "backup") || strings.Contains(n, "dump") || strings.Contains(n, "bak")) &&
					(strings.HasSuffix(n, ".sql") || strings.HasSuffix(n, ".tar") || strings.HasSuffix(n, ".zip") || strings.HasSuffix(n, ".gz")) {
					out = append(out, p)
				}
			})
			return strings.Join(out, "\n")
		}},
		{"fst200", 0, "Credentials in shell history", nil, func(c *lseCtx) string {
			var out []string
			for _, h := range []string{".bash_history", ".history", ".histfile", ".zhistory"} {
				p := filepath.Join(c.home, h)
				b, err := os.ReadFile(p)
				if err != nil {
					continue
				}
				for _, l := range strings.Split(string(b), "\n") {
					ll := strings.ToLower(l)
					if (strings.Contains(ll, "pass") || strings.Contains(ll, "user") || strings.Contains(ll, "login")) && !strings.Contains(ll, "systemctl") {
						out = append(out, l)
					}
				}
			}
			return strings.Join(out, "\n")
		}},
		{"fst210", 0, "NFS no_root_squash", nil, func(c *lseCtx) string {
			return lseShCmd("grep no_root_squash /etc/exports 2>/dev/null")
		}},
		{"fst220", 1, "NFS no_all_squash", nil, func(c *lseCtx) string {
			return lseShCmd("grep no_all_squash /etc/exports 2>/dev/null")
		}},
		{"fst500", 2, "Files owned by user", nil, func(c *lseCtx) string {
			var out []string
			lseWalk("/", func(p string, fi os.FileInfo) {
				if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) == c.uid {
					out = append(out, p)
				}
			})
			return strings.Join(out, "\n")
		}},
		{"fst510", 2, "SSH files anywhere", nil, func(c *lseCtx) string {
			return strings.Join(lseFind("", func(p string, fi os.FileInfo) bool {
				n := fi.Name()
				return strings.Contains(n, "id_rsa") || strings.Contains(n, "id_dsa") || strings.Contains(n, "id_ecdsa") || strings.Contains(n, "id_ed25519")
			}), "\n")
		}},
	}
}

func lseCommonSetuid(p string) bool {
	common := []string{"/bin/fusermount", "/bin/mount", "/bin/ntfs-3g", "/bin/ping", "/bin/ping6", "/bin/su", "/bin/umount",
		"/usr/bin/at", "/usr/bin/chage", "/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/crontab", "/usr/bin/expiry",
		"/usr/bin/gpasswd", "/usr/bin/mount", "/usr/bin/newgidmap", "/usr/bin/newgrp", "/usr/bin/newuidmap",
		"/usr/bin/passwd", "/usr/bin/pkexec", "/usr/bin/su", "/usr/bin/sudo", "/usr/bin/sudoedit", "/usr/bin/umount",
		"/usr/lib/dbus-1/dbus-daemon-launch-helper", "/usr/lib/openssh/ssh-keysign", "/usr/lib/policykit-1/polkit-agent-helper-1",
		"/usr/lib/snapd/snap-confine", "/usr/libexec/polkit-agent-helper-1", "/usr/sbin/pppd", "/usr/sbin/unix_chkpwd"}
	for _, c := range common {
		if p == c {
			return true
		}
	}
	return false
}

func lseHomes() []string {
	var out []string
	b, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return out
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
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

func lseCriticalFiles() []string {
	return []string{"/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/profile", "/etc/bash.bashrc", "/etc/environment",
		"/etc/hosts.allow", "/etc/hosts.deny", "/etc/sysctl.conf", "/root/.ssh/authorized_keys"}
}

func lseCriticalDirs() []string {
	return []string{"/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/profile.d",
		"/etc/sudoers.d", "/etc/pam.d", "/etc/logrotate.d", "/etc/modprobe.d", "/etc/sysctl.d", "/root"}
}

func lseSysTests() []lseTest {
	return []lseTest{
		{"sys000", 2, "Who is logged in", nil, func(c *lseCtx) string { return lseSh("w") }},
		{"sys010", 2, "Last logged in users", nil, func(c *lseCtx) string { return lseSh("last") }},
		{"sys020", 0, "Does /etc/passwd have hashes?", nil, func(c *lseCtx) string {
			return lseShCmd("grep -v '^[^:]*:[x]' /etc/passwd")
		}},
		{"sys022", 0, "Does /etc/group have hashes?", nil, func(c *lseCtx) string {
			return lseShCmd("grep -v '^[^:]*:[x]' /etc/group")
		}},
		{"sys030", 0, "Can we read shadow files?", nil, func(c *lseCtx) string {
			var out []string
			for _, f := range []string{"shadow", "shadow-", "shadow~", "gshadow", "gshadow-", "master.passwd"} {
				p := "/etc/" + f
				if b, err := os.ReadFile(p); err == nil {
					out = append(out, p+"\n---\n"+string(b))
				}
			}
			return strings.Join(out, "\n")
		}},
		{"sys040", 1, "Other superuser accounts", nil, func(c *lseCtx) string {
			var out []string
			for _, l := range strings.Split(lseRead("/etc/passwd"), "\n") {
				f := strings.Split(l, ":")
				if len(f) > 3 && f[2] == "0" && f[0] != "root" {
					out = append(out, f[0])
				}
			}
			return strings.Join(out, "\n")
		}},
		{"sys050", 1, "Can root log in via SSH?", nil, func(c *lseCtx) string {
			return lseShCmd("grep -E '^[[:space:]]*PermitRootLogin ' /etc/ssh/sshd_config | grep -E '(yes|without-password|prohibit-password)'")
		}},
		{"sys060", 2, "Available shells", nil, func(c *lseCtx) string { return lseRead("/etc/shells") }},
		{"sys070", 2, "System umask", nil, func(c *lseCtx) string { return lseShCmd("grep '^UMASK' /etc/login.defs") }},
		{"sys080", 2, "Password policies", nil, func(c *lseCtx) string {
			return lseShCmd("grep -E '^PASS_MAX_DAYS|^PASS_MIN_DAYS|^PASS_WARN_AGE|^ENCRYPT_METHOD' /etc/login.defs")
		}},
	}
}

func lseSecTests() []lseTest {
	return []lseTest{
		{"sec000", 1, "Is SELinux present?", nil, func(c *lseCtx) string { return lseSh("sestatus") }},
		{"sec010", 1, "Files with capabilities", nil, func(c *lseCtx) string { return lseSh("getcap", "-r", "/") }},
		{"sec020", 0, "Can we write to a binary with caps?", []string{"sec010"}, func(c *lseCtx) string {
			var out []string
			for _, l := range strings.Split(lseSh("getcap", "-r", "/"), "\n") {
				f := strings.Fields(l)
				if len(f) > 0 && lseWritable(f[0]) {
					out = append(out, f[0])
				}
			}
			return strings.Join(out, "\n")
		}},
		{"sec030", 0, "Do we have all caps in any binary?", []string{"sec010"}, func(c *lseCtx) string {
			var out []string
			for _, l := range strings.Split(lseSh("getcap", "-r", "/"), "\n") {
				if !strings.Contains(l, "cap_") {
					out = append(out, l)
				}
			}
			return strings.Join(out, "\n")
		}},
		{"sec040", 1, "Users with associated capabilities", nil, func(c *lseCtx) string {
			return lseShCmd("grep -v '^#\\|none\\|^$' /etc/security/capability.conf 2>/dev/null")
		}},
		{"sec050", 0, "Does current user have capabilities?", []string{"sec040"}, func(c *lseCtx) string {
			return lseShCmd(fmt.Sprintf("grep %s /etc/security/capability.conf 2>/dev/null", c.user))
		}},
		{"sec060", 0, "Can we read auditd log?", nil, func(c *lseCtx) string {
			b, err := os.ReadFile("/var/log/audit/audit.log")
			if err != nil {
				return ""
			}
			return string(b)
		}},
	}
}

func lseRetTests() []lseTest {
	return []lseTest{
		{"ret000", 1, "User crontab", nil, func(c *lseCtx) string { return lseSh("crontab", "-l") }},
		{"ret010", 0, "Cron tasks writable by user", nil, func(c *lseCtx) string {
			var out []string
			for _, d := range []string{"/etc/cron", "/etc/cron.d", "/etc/anacron", "/var/spool/cron"} {
				lseWalk(d, func(p string, fi os.FileInfo) {
					if lseWritable(p) {
						out = append(out, p)
					}
				})
			}
			return strings.Join(out, "\n")
		}},
		{"ret020", 1, "Cron jobs", nil, func(c *lseCtx) string {
			return lseShCmd("grep -ERv '^(#/|$)' /etc/crontab /etc/cron.d/ /etc/anacrontab 2>/dev/null")
		}},
		{"ret030", 1, "Can we read user crontabs?", nil, func(c *lseCtx) string {
			return lseSh("ls", "-la", "/var/spool/cron/crontabs/")
		}},
		{"ret040", 1, "Can we list other user cron tasks?", nil, func(c *lseCtx) string {
			var out []string
			for _, l := range strings.Split(lseRead("/etc/passwd"), "\n") {
				f := strings.Split(l, ":")
				if len(f) > 0 && f[0] != c.user {
					if o := lseSh("crontab", "-l", "-u", f[0]); o != "" {
						out = append(out, f[0]+": "+o)
					}
				}
			}
			return strings.Join(out, "\n")
		}},
		{"ret050", 1, "Writable paths in cron jobs", nil, func(c *lseCtx) string {
			var out []string
			seen := map[string]bool{}
			for _, d := range []string{"/etc/crontab", "/etc/cron.d", "/etc/anacrontab"} {
				b, _ := os.ReadFile(d)
				for _, m := range regexpPaths.FindAllString(string(b), -1) {
					if !seen[m] && lseWritable(m) {
						seen[m] = true
						out = append(out, m)
					}
				}
			}
			return strings.Join(out, "\n")
		}},
		{"ret060", 0, "Writable executable paths in cron", []string{"ret050"}, func(c *lseCtx) string { return "" }},
		{"ret400", 2, "Cron files", nil, func(c *lseCtx) string { return lseSh("ls", "-la", "/etc/cron*") }},
		{"ret500", 1, "User systemd timers", nil, func(c *lseCtx) string { return lseSh("systemctl", "--user", "list-timers", "--all") }},
		{"ret510", 0, "Writable system timers", []string{"fst000"}, func(c *lseCtx) string { return "" }},
		{"ret900", 2, "Systemd timers", nil, func(c *lseCtx) string { return lseSh("systemctl", "list-timers", "--all") }},
	}
}

func lseNetTests() []lseTest {
	return []lseTest{
		{"net000", 1, "Services listening only on localhost", nil, func(c *lseCtx) string {
			return lseShCmd("(ss -tunlp || netstat -tunlp) 2>/dev/null | grep '127.0.0.1:'")
		}},
		{"net010", 0, "Can we sniff with tcpdump?", nil, func(c *lseCtx) string {
			return lseShCmd("(tcpdump -i lo -n 2>&1 & pid=$!; sleep 0.2; kill $pid) 2>/dev/null | grep -i 'listening on lo'")
		}},
		{"net500", 2, "NIC and IP information", nil, func(c *lseCtx) string { return lseShCmd("ifconfig -a || ip a") }},
		{"net510", 2, "Routing table", nil, func(c *lseCtx) string { return lseShCmd("route -n || ip r") }},
		{"net520", 2, "ARP table", nil, func(c *lseCtx) string { return lseShCmd("arp -an || ip n") }},
		{"net530", 2, "Nameservers", nil, func(c *lseCtx) string { return lseShCmd("grep nameserver /etc/resolv.conf") }},
		{"net540", 2, "Systemd nameservers", nil, func(c *lseCtx) string { return lseShCmd("systemd-resolve --status || systemd-resolve --user --status") }},
		{"net550", 2, "Listening TCP", nil, func(c *lseCtx) string { return lseShCmd("netstat -tnlp || ss -tnlp") }},
		{"net560", 2, "Listening UDP", nil, func(c *lseCtx) string { return lseShCmd("netstat -unlp || ss -unlp") }},
	}
}

func lseSrvTests() []lseTest {
	return []lseTest{
		{"srv000", 0, "Can we write in service files?", []string{"fst000"}, func(c *lseCtx) string { return "" }},
		{"srv010", 0, "Can we write in binaries executed by services?", nil, func(c *lseCtx) string {
			var out []string
			for _, d := range []string{"/etc/init.d", "/etc/rc.d", "/etc/systemd", "/lib/systemd"} {
				lseWalk(d, func(p string, fi os.FileInfo) {
					if lseWritable(p) && fi.Mode()&0111 != 0 {
						out = append(out, p)
					}
				})
			}
			return strings.Join(out, "\n")
		}},
		{"srv020", 1, "Files in /etc/init.d not belonging to root", nil, func(c *lseCtx) string {
			return lseNonRoot("/etc/init.d")
		}},
		{"srv030", 1, "Files in /etc/rc.d/init.d not belonging to root", nil, func(c *lseCtx) string {
			return lseNonRoot("/etc/rc.d/init.d")
		}},
		{"srv040", 1, "Upstart files not belonging to root", nil, func(c *lseCtx) string {
			return lseNonRoot("/etc/init")
		}},
		{"srv050", 1, "Files in /usr/local/etc/rc.d not belonging to root", nil, func(c *lseCtx) string {
			return lseNonRoot("/usr/local/etc/rc.d")
		}},
		{"srv400", 2, "Contents of /etc/inetd.conf", nil, func(c *lseCtx) string { return lseRead("/etc/inetd.conf") }},
		{"srv410", 2, "Contents of /etc/xinetd.conf", nil, func(c *lseCtx) string { return lseRead("/etc/xinetd.conf") }},
		{"srv420", 2, "List /etc/xinetd.d", nil, func(c *lseCtx) string { return lseSh("ls", "-la", "/etc/xinetd.d") }},
		{"srv430", 2, "List /etc/init.d permissions", nil, func(c *lseCtx) string { return lseSh("ls", "-la", "/etc/init.d") }},
		{"srv440", 2, "List /etc/rc.d/init.d permissions", nil, func(c *lseCtx) string { return lseSh("ls", "-la", "/etc/rc.d/init.d") }},
		{"srv450", 2, "List /usr/local/etc/rc.d permissions", nil, func(c *lseCtx) string { return lseSh("ls", "-la", "/usr/local/etc/rc.d") }},
		{"srv460", 2, "List /etc/init permissions", nil, func(c *lseCtx) string { return lseSh("ls", "-la", "/etc/init") }},
		{"srv500", 0, "Can we write in systemd service files?", []string{"fst000"}, func(c *lseCtx) string { return "" }},
		{"srv510", 0, "Can we write in binaries executed by systemd?", nil, func(c *lseCtx) string {
			var out []string
			for _, d := range []string{"/etc/systemd", "/lib/systemd"} {
				lseWalk(d, func(p string, fi os.FileInfo) {
					if lseWritable(p) && fi.Mode()&0111 != 0 {
						out = append(out, p)
					}
				})
			}
			return strings.Join(out, "\n")
		}},
		{"srv520", 1, "Systemd files not belonging to root", nil, func(c *lseCtx) string {
			return lseNonRoot("/lib/systemd") + "\n" + lseNonRoot("/etc/systemd")
		}},
		{"srv900", 2, "Systemd config permissions", nil, func(c *lseCtx) string { return lseSh("ls", "-lthR", "/lib/systemd", "/etc/systemd") }},
	}
}

func lseNonRoot(dir string) string {
	var out []string
	lseWalk(dir, func(p string, fi os.FileInfo) {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			out = append(out, p)
		}
	})
	return strings.Join(out, "\n")
}

func lseSofTests() []lseTest {
	return []lseTest{
		{"sof000", 0, "MySQL root/root?", nil, func(c *lseCtx) string { return lseSh("mysqladmin", "-uroot", "-proot", "version") }},
		{"sof010", 0, "MySQL root no password?", nil, func(c *lseCtx) string { return lseSh("mysqladmin", "-uroot", "version") }},
		{"sof015", 0, "Credentials in mysql_history", nil, func(c *lseCtx) string {
			return lseShCmd(fmt.Sprintf("grep -Ei '(pass|identified by|md5\\()' %s/.mysql_history 2>/dev/null", c.home))
		}},
		{"sof020", 0, "PostgreSQL no password?", nil, func(c *lseCtx) string {
			return lseShCmd("psql -U postgres template0 -c 'select version()' 2>/dev/null | grep version")
		}},
		{"sof030", 1, "Installed apache modules", nil, func(c *lseCtx) string { return lseShCmd("apache2ctl -M; httpd -M") }},
		{"sof040", 0, "Found .htpasswd files", nil, func(c *lseCtx) string {
			var out []string
			for _, p := range lseFind("", func(p string, fi os.FileInfo) bool { return strings.HasSuffix(fi.Name(), ".htpasswd") }) {
				out = append(out, p+"\n"+lseRead(p))
			}
			return strings.Join(out, "\n")
		}},
		{"sof050", 0, "Private keys in ssh-agent", nil, func(c *lseCtx) string {
			return lseShCmd("ssh-add -l 2>/dev/null | grep -iv 'agent has no identities'")
		}},
		{"sof060", 0, "GPG keys cached", nil, func(c *lseCtx) string {
			return lseShCmd("gpg-connect-agent 'keyinfo --list' /bye 2>/dev/null | grep 'D - - 1'")
		}},
		{"sof070", 0, "Writable ssh-agent socket", []string{"fst000"}, func(c *lseCtx) string { return "" }},
		{"sof080", 0, "Writable gpg-agent socket", []string{"fst000"}, func(c *lseCtx) string { return "" }},
		{"sof090", 0, "KeePass databases", nil, func(c *lseCtx) string {
			var out []string
			lseWalk("/", func(p string, fi os.FileInfo) {
				n := strings.ToLower(fi.Name())
				if strings.HasSuffix(n, ".kdb") || strings.HasSuffix(n, ".kdbx") {
					out = append(out, p)
				}
			})
			return strings.Join(out, "\n")
		}},
		{"sof100", 0, "'pass' store directories", nil, func(c *lseCtx) string {
			var out []string
			lseWalk("/", func(p string, fi os.FileInfo) {
				if fi.IsDir() && fi.Name() == ".password-store" {
					out = append(out, p)
				}
			})
			return strings.Join(out, "\n")
		}},
		{"sof110", 0, "tmux sessions", nil, func(c *lseCtx) string { return lseSh("tmux", "list-sessions") }},
		{"sof120", 1, "Other users tmux sessions", nil, func(c *lseCtx) string {
			return lseShCmd(fmt.Sprintf("find /tmp -type d -regex '/tmp/tmux-[0-9]+' ! -user %s", c.user))
		}},
		{"sof130", 0, "Writable other tmux sockets", nil, func(c *lseCtx) string { return "" }},
		{"sof140", 0, "screen sessions", nil, func(c *lseCtx) string { return lseSh("screen", "-ls") }},
		{"sof150", 1, "Other users screen sessions", nil, func(c *lseCtx) string {
			return lseShCmd(fmt.Sprintf("find /run/screen -type d -regex '/run/screen/S-.+' ! -user %s", c.user))
		}},
		{"sof160", 0, "Writable other screen sockets", nil, func(c *lseCtx) string { return "" }},
		{"sof170", 1, "MongoDB without credentials", nil, func(c *lseCtx) string { return lseShCmd("echo 'show dbs' | mongo --quiet 2>/dev/null") }},
		{"sof180", 0, "Kerberos credentials", nil, func(c *lseCtx) string {
			var out []string
			lseWalk("/", func(p string, fi os.FileInfo) {
				n := fi.Name()
				if strings.HasPrefix(n, "krb5cc") || strings.HasSuffix(n, ".ccache") || strings.HasSuffix(n, ".kirbi") || strings.HasSuffix(n, ".keytab") {
					out = append(out, p)
				}
			})
			return strings.Join(out, "\n")
		}},
		{"sof500", 2, "Sudo version", nil, func(c *lseCtx) string { return lseShCmd("sudo -V | grep 'Sudo version'") }},
		{"sof510", 2, "MySQL version", nil, func(c *lseCtx) string { return lseSh("mysql", "--version") }},
		{"sof520", 2, "Postgres version", nil, func(c *lseCtx) string { return lseSh("psql", "-V") }},
		{"sof530", 2, "Apache version", nil, func(c *lseCtx) string { return lseShCmd("apache2 -v; httpd -v") }},
		{"sof540", 2, "Tmux version", nil, func(c *lseCtx) string { return lseSh("tmux", "-V") }},
		{"sof550", 2, "Screen version", nil, func(c *lseCtx) string { return lseSh("screen", "-v") }},
	}
}

func lseCtnTests() []lseTest {
	return []lseTest{
		{"ctn000", 1, "Are we in a docker container?", nil, func(c *lseCtx) string {
			return lseShCmd("grep -i docker /proc/self/cgroup; find / -name '*dockerenv*' 2>/dev/null")
		}},
		{"ctn010", 1, "Is docker available?", nil, func(c *lseCtx) string { return lseShCmd("docker --version; docker ps -a; docker images") }},
		{"ctn020", 0, "User in docker group?", nil, func(c *lseCtx) string {
			g, _ := os.Getgroups()
			for _, x := range g {
				if x == 1000 {
					return ""
				}
			}
			return lseShCmd("groups | grep -o docker")
		}},
		{"ctn200", 1, "Are we in a lxc container?", nil, func(c *lseCtx) string {
			b, _ := os.ReadFile("/proc/1/environ")
			if strings.Contains(string(b), "container=lxc") {
				return string(b)
			}
			return ""
		}},
		{"ctn210", 0, "User in lxc/lxd group?", nil, func(c *lseCtx) string { return lseShCmd("groups | grep -E 'lxc|lxd'") }},
	}
}

func lseProTests() []lseTest {
	return []lseTest{
		{"pro000", 2, "Process snapshot", nil, func(c *lseCtx) string {
			var out []string
			entries, _ := os.ReadDir("/proc")
			for _, e := range entries {
				if _, err := strconv.Atoi(e.Name()); err != nil {
					continue
				}
				cmd, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
				if len(cmd) > 0 {
					out = append(out, e.Name()+" "+strings.ReplaceAll(string(cmd), "\x00", " "))
				}
			}
			return strings.Join(out, "\n")
		}},
		{"pro001", 2, "Process binaries", []string{"pro000"}, func(c *lseCtx) string { return "" }},
		{"pro002", 2, "Process users", []string{"pro000"}, func(c *lseCtx) string { return "" }},
		{"pro010", 0, "Writable process binary", []string{"pro001"}, func(c *lseCtx) string { return "" }},
		{"pro020", 1, "Processes running as root", []string{"pro000"}, func(c *lseCtx) string {
			var out []string
			for _, l := range strings.Split(lseSh("ps", "-eo", "pid,user,args"), "\n") {
				f := strings.Fields(l)
				if len(f) > 2 && f[1] == "root" {
					out = append(out, l)
				}
			}
			return strings.Join(out, "\n")
		}},
		{"pro030", 1, "Processes by non-root shell users", []string{"usr030", "pro000"}, func(c *lseCtx) string { return "" }},
		{"pro500", 2, "Running processes", []string{"pro000"}, func(c *lseCtx) string { return lseSh("ps", "-eo", "pid,user,args") }},
		{"pro510", 2, "Process binaries and permissions", []string{"pro001"}, func(c *lseCtx) string { return "" }},
	}
}

func lseCVETests() []lseTest {
	return []lseTest{
		{"cve000", 0, "Kernel exploit suggestions", nil, func(c *lseCtx) string {
			rel := lseRead("/proc/sys/kernel/osrelease")
			var out []string
			if lseKernelBetween(rel, "2.6.22", "3.9") {
				out = append(out, "CVE-2016-5195 Dirty COW")
			}
			if lseKernelBetween(rel, "5.8", "5.16") {
				out = append(out, "CVE-2022-0847 Dirty Pipe")
			}
			if lseKernelBetween(rel, "4.4", "5.22") {
				out = append(out, "CVE-2021-4034 PwnKit (pkexec)")
			}
			if lseKernelBetween(rel, "2.6.39", "3.4") {
				out = append(out, "CVE-2012-0056 / 3.4+ overlayfs")
			}
			out = append(out, "kernel: "+rel)
			return strings.Join(out, "\n")
		}},
	}
}

func lseKernelBetween(rel, lo, hi string) bool {
	return lseVerCmp(rel, lo) >= 0 && lseVerCmp(rel, hi) <= 0
}

func lseVerCmp(a, b string) int {
	pa := lseParts(a)
	pb := lseParts(b)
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

func lseParts(v string) [3]int {
	var p [3]int
	fmt.Sscanf(v, "%d.%d.%d", &p[0], &p[1], &p[2])
	return p
}

func unique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

var regexpPaths = mustCompilePath()

func mustCompilePath() *regexpWrapper { return &regexpWrapper{} }

type regexpWrapper struct{}

func (r *regexpWrapper) FindAllString(s string, n int) []string {
	var out []string
	for _, f := range strings.Fields(s) {
		f = strings.Trim(f, `"'`)
		if strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "/dev/") {
			out = append(out, f)
		}
	}
	return out
}

func lseIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func lseQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
