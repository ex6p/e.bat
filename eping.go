package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// e.ping — native ICMP ping (stdlib only).
// Uses raw ICMP when privileged; otherwise falls back to TCP-connect ping and
// finally to the system ping binary. The system ping is never modified.
// ---------------------------------------------------------------------------

type ePingOpts struct {
	count    int
	interval time.Duration
	timeout  time.Duration
	size     int
	numeric  bool
	ipv6     bool
	flood    bool
	quiet    bool
	deadline time.Duration
}

func ePingUsage() {
	fmt.Println(`e.ping — native ping (stdlib only)

  e.ping <host> [flags]
flags:
  -c <n>       count (default 4)
  -i <sec>     interval seconds (default 1)
  -W <sec>     per-packet timeout (default 1)
  -w <sec>     total deadline
  -s <bytes>   payload size (default 56)
  -n           numeric (no DNS)
  -4 / -6      force IPv4 / IPv6
  -f           flood (interval 0)
  -q           quiet (summary only)`)
}

func cmdEPing(args []string) {
	opts := ePingOpts{count: 4, interval: time.Second, timeout: time.Second, size: 56}
	var host string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-c":
			if i+1 < len(args) {
				i++
				opts.count, _ = strconv.Atoi(args[i])
			}
		case a == "-i":
			if i+1 < len(args) {
				i++
				if f, err := strconv.ParseFloat(args[i], 64); err == nil {
					opts.interval = time.Duration(f * float64(time.Second))
				}
			}
		case a == "-W":
			if i+1 < len(args) {
				i++
				if f, err := strconv.ParseFloat(args[i], 64); err == nil {
					opts.timeout = time.Duration(f * float64(time.Second))
				}
			}
		case a == "-w":
			if i+1 < len(args) {
				i++
				if f, err := strconv.ParseFloat(args[i], 64); err == nil {
					opts.deadline = time.Duration(f * float64(time.Second))
				}
			}
		case a == "-s":
			if i+1 < len(args) {
				i++
				opts.size, _ = strconv.Atoi(args[i])
			}
		case a == "-n":
			opts.numeric = true
		case a == "-4":
			opts.ipv6 = false
		case a == "-6":
			opts.ipv6 = true
		case a == "-f":
			opts.flood = true
			opts.interval = 0
		case a == "-q":
			opts.quiet = true
		case strings.HasPrefix(a, "-"):
			// ignore unknown
		default:
			host = a
		}
	}

	if host == "" {
		host = vars["target"]
	}
	if host == "" {
		ePingUsage()
		return
	}
	if opts.count <= 0 {
		opts.count = 4
	}
	if opts.size < 0 {
		opts.size = 0
	}

	if runRawPing(host, opts) {
		return
	}
	if runTCPPing(host, opts) {
		return
	}
	runSystemPing(host, opts)
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func echoRequest(id, seq int, payload []byte, v6 bool) []byte {
	typ := byte(8)
	if v6 {
		typ = 128
	}
	b := make([]byte, 8+len(payload))
	b[0] = typ
	binary.BigEndian.PutUint16(b[4:], uint16(id))
	binary.BigEndian.PutUint16(b[6:], uint16(seq))
	copy(b[8:], payload)
	binary.BigEndian.PutUint16(b[2:], icmpChecksum(b))
	return b
}

func runRawPing(host string, opts ePingOpts) bool {
	network := "ip4:icmp"
	if opts.ipv6 {
		network = "ip6:ipv6-icmp"
	}
	pc, err := net.ListenPacket(network, "0.0.0.0")
	if err != nil {
		return false
	}
	defer pc.Close()

	dst, err := net.ResolveIPAddr(network, host)
	if err != nil || dst == nil {
		return false
	}
	if !opts.numeric {
		if names, lerr := net.LookupAddr(dst.String()); lerr == nil && len(names) > 0 {
			fmt.Printf("PING %s (%s) %d bytes of data.\n", strings.TrimSuffix(names[0], "."), dst.String(), opts.size)
		} else {
			fmt.Printf("PING %s (%s) %d bytes of data.\n", host, dst.String(), opts.size)
		}
	} else {
		fmt.Printf("PING %s (%s) %d bytes of data.\n", host, dst.String(), opts.size)
	}

	id := os.Getpid() & 0xffff
	payload := make([]byte, opts.size)
	for i := range payload {
		payload[i] = byte(i)
	}
	var sent, recv int
	var total, min, max time.Duration
	startAll := time.Now()

	for seq := 1; seq <= opts.count; seq++ {
		if opts.deadline > 0 && time.Since(startAll) > opts.deadline {
			break
		}
		req := echoRequest(id, seq, payload, opts.ipv6)
		t0 := time.Now()
		if _, err := pc.WriteTo(req, dst); err != nil {
			return false
		}
		sent++
		pc.SetReadDeadline(t0.Add(opts.timeout))
		buf := make([]byte, 1500)
		got := false
		for {
			n, _, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				break
			}
			if n < 8 {
				continue
			}
			var rtype byte
			if opts.ipv6 {
				rtype = buf[0]
			} else {
				rtype = buf[0]
			}
			want := byte(0)
			if opts.ipv6 {
				want = 129
			}
			if rtype != want {
				continue
			}
			rid := int(binary.BigEndian.Uint16(buf[4:6]))
			rseq := int(binary.BigEndian.Uint16(buf[6:8]))
			if rid != id || rseq != seq {
				continue
			}
			rtt := time.Since(t0)
			recv++
			total += rtt
			if min == 0 || rtt < min {
				min = rtt
			}
			if rtt > max {
				max = rtt
			}
			if !opts.quiet {
				fmt.Printf("%d bytes from %s: icmp_seq=%d ttl=64 time=%.3f ms\n", opts.size, dst.String(), seq, float64(rtt.Microseconds())/1000.0)
			}
			got = true
			break
		}
		if !got && !opts.quiet {
			fmt.Printf("Request timeout for icmp_seq %d\n", seq)
		}
		if seq < opts.count && opts.interval > 0 {
			time.Sleep(opts.interval)
		}
	}
	printPingStats(sent, recv, total, min, max, time.Since(startAll))
	return true
}

func runTCPPing(host string, opts ePingOpts) bool {
	ports := []int{80, 443, 22, 8080, 3389, 8443}
	var openPort int
	for _, p := range ports {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(p)), opts.timeout)
		if err == nil {
			c.Close()
			openPort = p
			break
		}
	}
	if openPort == 0 {
		return false
	}
	fmt.Printf("PING %s via TCP :%d (raw ICMP unavailable, using connect)\n", host, openPort)
	var sent, recv int
	var total, min, max time.Duration
	startAll := time.Now()
	for seq := 1; seq <= opts.count; seq++ {
		if opts.deadline > 0 && time.Since(startAll) > opts.deadline {
			break
		}
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(openPort)), opts.timeout)
		sent++
		if err == nil {
			c.Close()
			rtt := time.Since(t0)
			recv++
			total += rtt
			if min == 0 || rtt < min {
				min = rtt
			}
			if rtt > max {
				max = rtt
			}
			if !opts.quiet {
				fmt.Printf("tcp_seq=%d time=%.3f ms\n", seq, float64(rtt.Microseconds())/1000.0)
			}
		} else if !opts.quiet {
			fmt.Printf("no answer for tcp_seq %d\n", seq)
		}
		if seq < opts.count && opts.interval > 0 {
			time.Sleep(opts.interval)
		}
	}
	printPingStats(sent, recv, total, min, max, time.Since(startAll))
	return true
}

func runSystemPing(host string, opts ePingOpts) {
	args := []string{"-c", strconv.Itoa(opts.count), "-i", fmt.Sprintf("%.2f", opts.interval.Seconds()), "-W", strconv.Itoa(int(opts.timeout.Seconds()))}
	if opts.ipv6 {
		args = append(args, "-6")
	}
	if opts.numeric {
		args = append(args, "-n")
	}
	if opts.flood {
		args = append(args, "-f")
	}
	if opts.quiet {
		args = append(args, "-q")
	}
	args = append(args, host)
	cmd := exec.Command("ping", args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Run()
}

func printPingStats(sent, recv int, total, min, max, elapsed time.Duration) {
	loss := 0.0
	if sent > 0 {
		loss = float64(sent-recv) / float64(sent) * 100
	}
	fmt.Printf("\n--- %s ping statistics ---\n", "e.ping")
	fmt.Printf("%d packets transmitted, %d received, %.1f%% packet loss\n", sent, recv, loss)
	if recv > 0 {
		avg := total / time.Duration(recv)
		fmt.Printf("rtt min/avg/max = %.3f/%.3f/%.3f ms\n",
			float64(min.Microseconds())/1000.0,
			float64(avg.Microseconds())/1000.0,
			float64(max.Microseconds())/1000.0)
	}
	_ = elapsed
}
