package main

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// e.map — native nmap-like port scanner (stdlib only).
// TCP connect scan, UDP scan, service/version banner grab, CIDR + ranges,
// top-ports, -oN/-oX output. The system nmap binary is never touched.
// ---------------------------------------------------------------------------

const emapVersion = "0.2"

type emapOpts struct {
	ports       []int
	topPorts    int
	fast        bool
	udp         bool
	service     bool
	noPing      bool
	noDNS       bool
	ipv6        bool
	openOnly    bool
	verbose     bool
	quiet       bool
	reason      bool
	list        bool
	pingOnly    bool
	grepable    bool
	progress    bool
	timing      int
	minRate     int
	retries     int
	hostTimeout int
	inputFile   string
	exclude     []int
	excludeHost []string
	outNormal   string
	outXML      string
	outGrep     string
	outAll      bool
}

type portState struct {
	port    int
	proto   string
	state   string
	service string
	version string
}

var top100 = []int{
	7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
	119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
	515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
	1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049,
	2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060,
	5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070,
	8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152,
}

var serviceNames = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http",
	110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
	443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission", 993: "imaps",
	995: "pop3s", 1433: "ms-sql-s", 1521: "oracle", 2049: "nfs", 3306: "mysql",
	3389: "ms-wbt-server", 5432: "postgresql", 5900: "vnc", 6379: "redis",
	8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
}

func emapUsage() {
	fmt.Println(`e.map — native nmap-like scanner (stdlib only)

  e.map <target> [flags]
  targets: 10.10.10.5 | 10.10.10.0/24 | 10.10.10.1-20 | host.com

flags:
  -p <spec>        ports: 22,80,1-1000 | -p- (all) | U:53,T:80
  --top-ports <n>  scan n most common ports (default 100)
  -F               fast: top 100 ports
  -sT              TCP connect scan (default)
  -sU              UDP scan
  -sV              service/version detection (banner grab)
  -Pn              skip host discovery (treat all as up)
  -n               no DNS resolution
  -6               IPv6
  --open           show only open ports
  -v               verbose
  -T<n>            timing 0-5 (default 3)
  --min-rate <n>   min packets/sec
  --reason         show reason (open/closed)
  -iL <file>       targets from file
  --exclude-ports <spec>
  --exclude-hosts <spec>
  -sL              list targets only
  -sn              ping scan only (no ports)
  -q               quiet (no header/footer)
  -oG <file>       grepable output
  --max-retries <n> (default 1)
  --host-timeout <ms>
  -oN <file>       normal output to file
  -oX <file>       XML output to file
  -oA <prefix>     output <prefix>.txt + <prefix>.xml`)
}

func cmdEMap(args []string) {
	opts := emapOpts{timing: 3, topPorts: 100}
	var targets []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-p" || a == "-p-":
			if a == "-p-" {
				opts.ports = allPorts()
			} else if i+1 < len(args) {
				i++
				opts.ports = parseEMapPorts(args[i])
			}
		case strings.HasPrefix(a, "-p"):
			spec := strings.TrimPrefix(a, "-p")
			if spec == "-" {
				opts.ports = allPorts()
			} else {
				opts.ports = parseEMapPorts(spec)
			}
		case a == "--top-ports":
			if i+1 < len(args) {
				i++
				opts.topPorts, _ = strconv.Atoi(args[i])
			}
		case a == "-F":
			opts.fast = true
		case a == "-sT":
			// default
		case a == "-sU":
			opts.udp = true
		case a == "-sV":
			opts.service = true
		case a == "-sS":
			// SYN scan needs raw sockets/root; fall back to connect
		case a == "-Pn":
			opts.noPing = true
		case a == "-n":
			opts.noDNS = true
		case a == "-6":
			opts.ipv6 = true
		case a == "--open":
			opts.openOnly = true
		case a == "-q":
			opts.quiet = true
		case a == "-sL":
			opts.list = true
		case a == "-sn":
			opts.pingOnly = true
		case a == "-oG":
			if i+1 < len(args) {
				i++
				opts.outGrep = args[i]
				opts.grepable = true
			}
		case a == "--max-retries":
			if i+1 < len(args) {
				i++
				opts.retries, _ = strconv.Atoi(args[i])
			}
		case a == "--host-timeout":
			if i+1 < len(args) {
				i++
				opts.hostTimeout, _ = strconv.Atoi(args[i])
			}
		case a == "--exclude-hosts":
			if i+1 < len(args) {
				i++
				opts.excludeHost = append(opts.excludeHost, expandEMapTargets([]string{args[i]})...)
			}
		case a == "-v" || a == "-vv":
			opts.verbose = true
		case a == "-oN":
			if i+1 < len(args) {
				i++
				opts.outNormal = args[i]
			}
		case a == "-oX":
			if i+1 < len(args) {
				i++
				opts.outXML = args[i]
			}
		case a == "-oA":
			if i+1 < len(args) {
				i++
				opts.outNormal = args[i] + ".txt"
				opts.outXML = args[i] + ".xml"
				opts.outAll = true
			}
		case a == "--reason":
			opts.reason = true
		case a == "-iL":
			if i+1 < len(args) {
				i++
				opts.inputFile = args[i]
			}
		case a == "--exclude-ports":
			if i+1 < len(args) {
				i++
				opts.exclude = parseEMapPorts(args[i])
			}
		case a == "--min-rate":
			if i+1 < len(args) {
				i++
				opts.minRate, _ = strconv.Atoi(args[i])
			}
		case strings.HasPrefix(a, "-T"):
			if n, err := strconv.Atoi(strings.TrimPrefix(a, "-T")); err == nil {
				opts.timing = n
			}
		case strings.HasPrefix(a, "-"):
			// ignore unknown flags for compatibility
		default:
			targets = append(targets, a)
		}
	}

	if opts.inputFile != "" {
		if b, err := os.ReadFile(opts.inputFile); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
					targets = append(targets, l)
				}
			}
		} else {
			errp("e.map: %v", err)
			return
		}
	}
	if len(targets) == 0 {
		targets = []string{vars["target"]}
	}
	if len(targets) == 0 || targets[0] == "" {
		emapUsage()
		return
	}

	if len(opts.ports) == 0 {
		if opts.fast || opts.topPorts > 0 {
			opts.ports = topPorts(opts.topPorts)
		} else {
			opts.ports = topPorts(100)
		}
	}
	if len(opts.exclude) > 0 {
		skip := map[int]bool{}
		for _, p := range opts.exclude {
			skip[p] = true
		}
		var filtered []int
		for _, p := range opts.ports {
			if !skip[p] {
				filtered = append(filtered, p)
			}
		}
		opts.ports = filtered
	}

	hosts := expandEMapTargets(targets)
	if len(hosts) == 0 {
		errp("e.map: no valid targets")
		return
	}
	if len(opts.excludeHost) > 0 {
		skip := map[string]bool{}
		for _, h := range opts.excludeHost {
			skip[h] = true
		}
		var filtered []string
		for _, h := range hosts {
			if !skip[h] {
				filtered = append(filtered, h)
			}
		}
		hosts = filtered
	}
	if opts.list {
		for _, h := range hosts {
			fmt.Println(h)
		}
		return
	}
	if opts.pingOnly {
		up := 0
		for _, h := range hosts {
			if opts.noPing || hostUp(h, opts) {
				up++
				fmt.Printf("%s%s%s up\n", cGreen, h, cReset)
			} else if opts.verbose {
				fmt.Printf("%s%s%s down\n", cDim, h, cReset)
			}
		}
		fmt.Printf("%ssn: %d/%d hosts up%s\n", cDim, up, len(hosts), cReset)
		return
	}

	if !opts.quiet {
		fmt.Printf("%sStarting e.map %s ( https://e.bat )%s\n", cBold, emapVersion, cReset)
		fmt.Printf("%se.map scan report at %s%s\n", cDim, time.Now().Format("2006-01-02 15:04:05 MST"), cReset)
	}

	conc := 250
	switch opts.timing {
	case 0:
		conc = 100
	case 1:
		conc = 150
	case 2:
		conc = 250
	case 3:
		conc = 500
	case 4:
		conc = 1000
	case 5:
		conc = 2000
	}
	if opts.minRate > 0 {
		conc = opts.minRate
		if conc > 3000 {
			conc = 3000
		}
	}
	if conc < 10 {
		conc = 10
	}

	var report strings.Builder
	var xmlHosts, grepOut strings.Builder
	upCount := 0
	for _, h := range hosts {
		up := opts.noPing || hostUp(h, opts)
		if !up {
			if opts.verbose {
				fmt.Printf("%sNote: Host seems down.%s\n", cDim, cReset)
			}
			continue
		}
		upCount++
		display := h
		if !opts.noDNS {
			if names, err := net.LookupAddr(h); err == nil && len(names) > 0 {
				display = fmt.Sprintf("%s (%s)", strings.TrimSuffix(names[0], "."), h)
			}
		}
		if !opts.quiet {
			fmt.Printf("\n%sNmap scan report for %s%s\n", cBold, display, cReset)
			if opts.reason {
				fmt.Printf("%sreason: %s%s\n", cDim, "syn-ack", cReset)
			}
		}
		report.WriteString(fmt.Sprintf("Nmap scan report for %s\n", display))

		states := scanHost(h, opts, conc)
		sort.Slice(states, func(i, j int) bool { return states[i].port < states[j].port })
		openN := 0
		if !opts.quiet && !opts.grepable {
			fmt.Printf("%-9s %-4s %-9s %s\n", "PORT", "STATE", "SERVICE", "VERSION")
		}
		report.WriteString("PORT STATE SERVICE VERSION\n")
		var xmlPorts strings.Builder
		for _, st := range states {
			if opts.openOnly && st.state != "open" {
				continue
			}
			if st.state == "open" {
				openN++
			}
			line := fmt.Sprintf("%-9s %-4s %-9s %s", fmt.Sprintf("%d/%s", st.port, st.proto), st.state, st.service, st.version)
			if opts.grepable {
				fmt.Printf("%s:%d/%s/%s\n", h, st.port, st.proto, st.state)
				grepOut.WriteString(fmt.Sprintf("%s:%d/%s/%s\n", h, st.port, st.proto, st.state))
			} else if !opts.quiet {
				fmt.Println(line)
			}
			report.WriteString(line + "\n")
			xmlPorts.WriteString(fmt.Sprintf("<port protocol=\"%s\" portid=\"%d\"><state state=\"%s\"/>", st.proto, st.port, st.state))
			if st.service != "" || st.version != "" {
				xmlPorts.WriteString(fmt.Sprintf("<service name=\"%s\" product=\"%s\"/>", st.service, st.version))
			}
			xmlPorts.WriteString("</port>")
		}
		if !opts.quiet {
			fmt.Printf("%s%d/%d ports open%s\n", cDim, openN, len(opts.ports), cReset)
		}
		xmlHosts.WriteString(fmt.Sprintf("<host><address addr=\"%s\"/><ports>%s</ports></host>", h, xmlPorts.String()))
	}

	if !opts.quiet {
		fmt.Printf("\n%sscan done: %d host(s) up%s\n", cDim, upCount, cReset)
	}

	if opts.outNormal != "" {
		os.WriteFile(opts.outNormal, []byte(report.String()), 0o644)
		if !opts.quiet {
			fmt.Printf("%ssaved: %s%s\n", cDim, opts.outNormal, cReset)
		}
	}
	if opts.outGrep != "" {
		os.WriteFile(opts.outGrep, []byte(grepOut.String()), 0o644)
	}
	if opts.outXML != "" {
		var xml strings.Builder
		xml.WriteString("<?xml version=\"1.0\"?>\n<nmaprun>")
		xml.WriteString(xmlHosts.String())
		xml.WriteString(fmt.Sprintf("<runstats><hosts up=\"%d\" total=\"%d\"/></runstats>", upCount, len(hosts)))
		xml.WriteString("</nmaprun>")
		os.WriteFile(opts.outXML, []byte(xml.String()), 0o644)
		if !opts.quiet {
			fmt.Printf("%ssaved: %s%s\n", cDim, opts.outXML, cReset)
		}
	}
}

func allPorts() []int {
	p := make([]int, 65535)
	for i := range p {
		p[i] = i + 1
	}
	return p
}

func topPorts(n int) []int {
	if n <= 0 || n >= len(top100) {
		return append([]int(nil), top100...)
	}
	return append([]int(nil), top100[:n]...)
}

func parseEMapPorts(spec string) []int {
	var out []int
	proto := "tcp"
	s := spec
	if strings.HasPrefix(s, "U:") || strings.HasPrefix(s, "T:") {
		if s[0] == 'U' {
			proto = "udp"
		}
		s = s[2:]
	}
	_ = proto
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if part == "-" {
			return allPorts()
		}
		if strings.Contains(part, "-") {
			ab := strings.SplitN(part, "-", 2)
			lo, _ := strconv.Atoi(ab[0])
			hi, _ := strconv.Atoi(ab[1])
			for p := lo; p <= hi && p <= 65535; p++ {
				out = append(out, p)
			}
			continue
		}
		if p, err := strconv.Atoi(part); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func expandEMapTargets(specs []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range specs {
		if strings.Contains(s, "/") {
			ip, ipnet, err := net.ParseCIDR(s)
			if err != nil {
				add(s)
				continue
			}
			for cur := ip.Mask(ipnet.Mask); ipnet.Contains(cur); cur = nextIP(cur) {
				add(cur.String())
			}
			continue
		}
		if strings.Contains(s, "-") {
			parts := strings.SplitN(s, "-", 2)
			start := net.ParseIP(parts[0])
			if start != nil && start.To4() != nil {
				end := net.ParseIP(parts[1])
				if end != nil && end.To4() != nil {
					for cur := start; bytesCompare(cur, end) <= 0; cur = nextIP(cur) {
						add(cur.String())
					}
					continue
				}
				// short range: 10.10.10.1-20 (last octet)
				if hi, err := strconv.Atoi(parts[1]); err == nil && hi >= 0 && hi <= 255 {
					base := start.To4()
					for last := base[3]; last <= byte(hi); last++ {
						ip := net.IPv4(base[0], base[1], base[2], last)
						add(ip.String())
					}
					continue
				}
			}
		}
		add(s)
	}
	return out
}

func nextIP(ip net.IP) net.IP {
	n := make(net.IP, len(ip))
	copy(n, ip)
	for j := len(n) - 1; j >= 0; j-- {
		n[j]++
		if n[j] != 0 {
			break
		}
	}
	return n
}

func bytesCompare(a, b net.IP) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func hostUp(h string, opts emapOpts) bool {
	probe := []int{80, 443, 22, 3389, 445}
	for _, p := range probe {
		addr := net.JoinHostPort(h, strconv.Itoa(p))
		c, err := net.DialTimeout("tcp", addr, 800*time.Millisecond)
		if err == nil {
			c.Close()
			return true
		}
	}
	return false
}

func scanHost(h string, opts emapOpts, conc int) []portState {
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var states []portState
	for _, p := range opts.ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			st := portState{port: p, proto: "tcp", state: "closed"}
			if opts.udp {
				st.proto = "udp"
				st.state, st.service = udpProbe(h, p, opts)
			} else {
				st.state, st.service = tcpProbe(h, p, opts)
			}
			if opts.service && st.state == "open" {
				st.version = bannerGrab(h, p, st.service, opts)
			}
			mu.Lock()
			states = append(states, st)
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	return states
}

func tcpProbe(h string, p int, opts emapOpts) (state, service string) {
	addr := net.JoinHostPort(h, strconv.Itoa(p))
	timeout := 1500 * time.Millisecond
	if opts.hostTimeout > 0 {
		timeout = time.Duration(opts.hostTimeout) * time.Millisecond
	}
	attempts := opts.retries + 1
	if attempts < 1 {
		attempts = 1
	}
	for i := 0; i < attempts; i++ {
		c, err := net.DialTimeout("tcp", addr, timeout)
		if err == nil {
			c.Close()
			return "open", serviceNames[p]
		}
	}
	return "closed", ""
}

func udpProbe(h string, p int, opts emapOpts) (state, service string) {
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return "closed", ""
	}
	defer pc.Close()
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(h, strconv.Itoa(p)))
	if err != nil {
		return "closed", ""
	}
	pc.WriteTo([]byte{0}, addr)
	if p == 53 {
		pc.WriteTo([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, addr)
	}
	pc.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
	buf := make([]byte, 512)
	if n, _, err := pc.ReadFrom(buf); err == nil && n > 0 {
		return "open", serviceNames[p]
	}
	return "open|filtered", ""
}

func bannerGrab(h string, p int, service string, opts emapOpts) string {
	addr := net.JoinHostPort(h, strconv.Itoa(p))
	c, err := net.DialTimeout("tcp", addr, 1500*time.Millisecond)
	if err != nil {
		return ""
	}
	defer c.Close()
	if p == 80 || p == 8080 || p == 8000 || p == 8888 {
		fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: e.bat\r\n\r\n", h)
	}
	c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	buf := make([]byte, 512)
	n, _ := c.Read(buf)
	banner := strings.TrimSpace(string(buf[:n]))
	low := strings.ToLower(banner)
	switch {
	case strings.Contains(low, "ssh-"):
		return "SSH " + banner
	case strings.Contains(low, "http/"):
		if i := strings.Index(low, "server:"); i >= 0 {
			line := banner[i:]
			if j := strings.IndexByte(line, '\n'); j >= 0 {
				line = line[:j]
			}
			return "HTTP " + strings.TrimSpace(line)
		}
		return "HTTP"
	case strings.Contains(low, "mysql"):
		return "MySQL"
	case strings.Contains(low, "redis"):
		return "Redis"
	case strings.Contains(low, "smtp"):
		return "SMTP " + banner
	case strings.Contains(low, "ftp"):
		return "FTP " + banner
	case banner != "":
		return banner
	}
	return service
}
