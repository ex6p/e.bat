package main

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"
)

var commonPorts = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
	80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
	143: "imap", 443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission",
	993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle", 3306: "mysql",
	3389: "ms-wbt-server", 5432: "postgresql", 5900: "vnc", 6379: "redis",
	8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
}

type scanResult struct {
	Port    int    `json:"port"`
	State   string `json:"state"`
	Service string `json:"service,omitempty"`
}

func scanPorts(pos []string, timeout time.Duration, verbose, jsonOut, openOnly bool, minRate, maxRate int) {
	if len(pos) < 2 {
		warn("usage: e.cat -z <host> <port|range|list>")
		setExit(2)
		return
	}
	host := pos[0]
	ports := parsePortSpec(pos[1])
	if len(ports) == 0 {
		warn("e.cat: no ports parsed from %q", pos[1])
		setExit(2)
		return
	}
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	sem := make(chan struct{}, 500)
	var wg sync.WaitGroup
	var mu sync.Mutex
	results := []scanResult{}
	open := 0

	var limiter *time.Ticker
	if maxRate > 0 {
		limiter = time.NewTicker(time.Second / time.Duration(maxRate))
		defer limiter.Stop()
	}
	if minRate > 0 && minRate > maxRate {
		maxRate = minRate
		if limiter == nil {
			limiter = time.NewTicker(time.Second / time.Duration(maxRate))
			defer limiter.Stop()
		}
	}

	for _, p := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			if limiter != nil {
				<-limiter.C
			}
			addr := net.JoinHostPort(host, strconv.Itoa(p))
			c, err := net.DialTimeout("tcp", addr, timeout)
			if err == nil {
				c.Close()
				svc := commonPorts[p]
				mu.Lock()
				open++
				results = append(results, scanResult{Port: p, State: "open", Service: svc})
				mu.Unlock()
				if !jsonOut {
					if svc != "" {
						fmt.Printf("  %s/tcp open  %s\n", addr, svc)
					} else {
						fmt.Printf("  %s/tcp open\n", addr)
					}
				}
			} else if verbose && !jsonOut {
				fmt.Printf("  %s/tcp closed\n", addr)
			}
		}(p)
	}
	wg.Wait()

	if jsonOut {
		sort.Slice(results, func(i, j int) bool { return results[i].Port < results[j].Port })
		b, _ := json.MarshalIndent(results, "", "  ")
		fmt.Println(string(b))
	} else if !openOnly || open > 0 {
		info("e.cat: %d/%d ports open on %s", open, len(ports), host)
	}
	if open == 0 {
		setExit(1)
	}
}
