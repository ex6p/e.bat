package main

import (
	"encoding/json"
	"os"
	"strings"
)

// toolDocsURL returns the public documentation URL for a tool.
func toolDocsURL(name string) string {
	slug := strings.ToLower(strings.TrimSpace(name))
	slug = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return '-'
	}, slug)
	for strings.Contains(slug, "--") {
		slug = strings.ReplaceAll(slug, "--", "-")
	}
	slug = strings.Trim(slug, "-")
	return "https://ex6p.github.io/e.bat/#tool-" + slug
}

type docsParam struct {
	Name     string `json:"name"`
	Flag     string `json:"flag,omitempty"`
	Desc     string `json:"desc,omitempty"`
	Default  string `json:"default,omitempty"`
	Required bool   `json:"required,omitempty"`
}

type docsTool struct {
	Name   string      `json:"name"`
	Cmd    string      `json:"cmd"`
	Desc   string      `json:"desc,omitempty"`
	Params []docsParam `json:"params,omitempty"`
}

type docsCategory struct {
	Category string     `json:"category"`
	Tools    []docsTool `json:"tools"`
}

// generateDocs writes the tool documentation index consumed by the website.
func generateDocs(path string) error {
	out := []docsCategory{{
		Category: "Native tools (e.*)",
		Tools: []docsTool{
			{Name: "e.cat", Cmd: "e.cat", Desc: "netcat/ncat alternative with real PTY", Params: []docsParam{
				{Name: "host", Desc: "target host"}, {Name: "port", Desc: "target port"},
				{Name: "-l", Desc: "listen"}, {Name: "-p", Desc: "listen port"},
				{Name: "-u", Desc: "UDP"}, {Name: "-U", Desc: "unix socket"},
				{Name: "-z", Desc: "zero-I/O port scan"}, {Name: "-e", Desc: "exec command"},
				{Name: "-c", Desc: "shell command"}, {Name: "-L", Desc: "port forward"},
				{Name: "--broker", Desc: "chat relay"}, {Name: "--tty", Desc: "stabilize incoming shell"},
			}},
			{Name: "e.map", Cmd: "e.map", Desc: "nmap-like scanner", Params: []docsParam{
				{Name: "target", Desc: "IP/CIDR/range"}, {Name: "-sV", Desc: "service/version probes"},
				{Name: "-sL", Desc: "list targets"}, {Name: "-sn", Desc: "host discovery only"},
				{Name: "--top-ports", Desc: "top N ports"}, {Name: "-oA", Desc: "output all formats"},
				{Name: "-oX", Desc: "XML output"}, {Name: "-oG", Desc: "grepable output"},
				{Name: "-T0..5", Desc: "timing template"}, {Name: "-iL", Desc: "input list"},
				{Name: "--exclude-ports", Desc: "exclude ports"}, {Name: "--reason", Desc: "show reason"},
				{Name: "-q", Desc: "quiet"},
			}},
			{Name: "e.ping", Cmd: "e.ping", Desc: "raw ICMP ping with TCP fallback", Params: []docsParam{
				{Name: "host", Desc: "target"}, {Name: "-c", Desc: "count"},
				{Name: "-i", Desc: "interval"}, {Name: "-W", Desc: "timeout"},
				{Name: "-4", Desc: "IPv4"}, {Name: "-6", Desc: "IPv6"},
			}},
			{Name: "e.gofuzzy", Cmd: "e.gofuzzy", Desc: "fuzzer with FUZZ anywhere", Params: []docsParam{
				{Name: "-u", Desc: "target URL"}, {Name: "-w", Desc: "wordlist"},
				{Name: "FUZZ", Desc: "placeholder in URL"}, {Name: "-request", Desc: "raw HTTP request"},
				{Name: "-ac", Desc: "auto-calibrate"}, {Name: "-mc", Desc: "match codes"},
				{Name: "-fc", Desc: "filter codes"},
			}},
			{Name: "e.wget", Cmd: "e.wget", Desc: "wget-like downloader", Params: []docsParam{
				{Name: "url", Desc: "source"}, {Name: "-O", Desc: "output file"},
				{Name: "-P", Desc: "output dir"}, {Name: "-i", Desc: "input list"},
				{Name: "-c", Desc: "continue"}, {Name: "-q", Desc: "quiet"},
				{Name: "-U", Desc: "user agent"}, {Name: "-T", Desc: "timeout"},
				{Name: "-t", Desc: "retries"}, {Name: "--spider", Desc: "check only"},
				{Name: "-r", Desc: "recursive"}, {Name: "-l", Desc: "depth"},
			}},
			{Name: "e.ford", Cmd: "e.ford", Desc: "TCP/UDP forwarder and SOCKS5", Params: []docsParam{
				{Name: "-L", Desc: "TCP/UDP forward"}, {Name: "-D", Desc: "SOCKS5 proxy"},
			}},
			{Name: "e.lse", Cmd: "e.lse", Desc: "Linux Smart Enumeration", Params: []docsParam{
				{Name: "-l", Desc: "level 0|1|2"}, {Name: "-s", Desc: "sections"},
				{Name: "-e", Desc: "extra sections"}, {Name: "password", Desc: "sudo password prompt (TTY)"},
			}},
			{Name: "e.pspy", Cmd: "e.pspy", Desc: "live process snooper", Params: []docsParam{
				{Name: "-c", Desc: "count"}, {Name: "-i", Desc: "interval ms (default 1)"},
				{Name: "Ctrl+C", Desc: "stop"},
			}},
		},
	}}
	for _, c := range Registry {
		dc := docsCategory{Category: c.Name}
		for _, t := range c.Tools {
			dt := docsTool{Name: t.Name, Cmd: t.Cmd, Desc: t.Desc}
			for _, p := range t.Params {
				dt.Params = append(dt.Params, docsParam{
					Name: p.Name, Flag: p.Flag, Desc: p.Desc,
					Default: p.Default, Required: p.Required,
				})
			}
			dc.Tools = append(dc.Tools, dt)
		}
		out = append(out, dc)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
