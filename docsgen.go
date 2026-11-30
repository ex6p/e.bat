package main

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"strings"
)

// toolDocsURL returns the public documentation URL for a tool.
func toolDocsURL(name string) string {
	return "https://ex6p.github.io/e.bat/tools/" + toolSlug(name) + ".html"
}

type docsParam struct {
	Name     string `json:"name"`
	Flag     string `json:"flag,omitempty"`
	Desc     string `json:"desc,omitempty"`
	Default  string `json:"default,omitempty"`
	Required bool   `json:"required,omitempty"`
}

type docsTool struct {
	Name     string      `json:"name"`
	Cmd      string      `json:"cmd"`
	Desc     string      `json:"desc,omitempty"`
	Template string      `json:"template,omitempty"`
	Params   []docsParam `json:"params,omitempty"`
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
				{Name: "host", Desc: "target host", Required: true}, {Name: "port", Desc: "target port", Required: true},
				{Name: "-l", Desc: "listen"}, {Name: "-p", Desc: "listen port"},
				{Name: "-u", Desc: "UDP"}, {Name: "-U", Desc: "unix socket"},
				{Name: "-z", Desc: "zero-I/O port scan"}, {Name: "-e", Desc: "exec command"},
				{Name: "-c", Desc: "shell command"}, {Name: "-L", Desc: "port forward"},
				{Name: "--broker", Desc: "chat relay"}, {Name: "--tty", Desc: "stabilize incoming shell"},
			}},
			{Name: "e.map", Cmd: "e.map", Desc: "nmap-like scanner", Params: []docsParam{
				{Name: "target", Desc: "IP/CIDR/range", Required: true}, {Name: "-sV", Desc: "service/version probes"},
				{Name: "-sL", Desc: "list targets"}, {Name: "-sn", Desc: "host discovery only"},
				{Name: "--top-ports", Desc: "top N ports"}, {Name: "-oA", Desc: "output all formats"},
				{Name: "-oX", Desc: "XML output"}, {Name: "-oG", Desc: "grepable output"},
				{Name: "-T0..5", Desc: "timing template"}, {Name: "-iL", Desc: "input list"},
				{Name: "--exclude-ports", Desc: "exclude ports"}, {Name: "--reason", Desc: "show reason"},
				{Name: "-q", Desc: "quiet"},
			}},
			{Name: "e.ping", Cmd: "e.ping", Desc: "raw ICMP ping with TCP fallback", Params: []docsParam{
				{Name: "host", Desc: "target", Required: true}, {Name: "-c", Desc: "count"},
				{Name: "-i", Desc: "interval"}, {Name: "-W", Desc: "timeout"},
				{Name: "-4", Desc: "IPv4"}, {Name: "-6", Desc: "IPv6"},
			}},
			{Name: "e.gofuzzy", Cmd: "e.gofuzzy", Desc: "fuzzer with FUZZ anywhere", Params: []docsParam{
				{Name: "-u", Desc: "target URL", Required: true}, {Name: "-w", Desc: "wordlist", Required: true},
				{Name: "FUZZ", Desc: "placeholder in URL"}, {Name: "-request", Desc: "raw HTTP request"},
				{Name: "-ac", Desc: "auto-calibrate"}, {Name: "-mc", Desc: "match codes"},
				{Name: "-fc", Desc: "filter codes"},
			}},
			{Name: "e.wget", Cmd: "e.wget", Desc: "wget-like downloader", Params: []docsParam{
				{Name: "url", Desc: "source", Required: true}, {Name: "-O", Desc: "output file"},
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
			dt := docsTool{Name: t.Name, Cmd: t.Cmd, Desc: t.Desc, Template: t.Template}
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
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return err
	}
	if err := writeDocsFragment(out); err != nil {
		return err
	}
	return writeToolPages(out)
}

// writeDocsFragment renders a static tool list into docs/index.html so the
// documentation works without fetch() (and on file://).
func writeDocsFragment(cats []docsCategory) error {
	const startMark = "<!--TOOLS_LIST_START-->"
	const endMark = "<!--TOOLS_LIST_END-->"
	var b strings.Builder
	b.WriteString(`<div id="tool-docs-list" class="tool-grid">`)
	for _, c := range cats {
		b.WriteString("\n<h3 class=\"tool-cat\">" + html.EscapeString(c.Category) + "</h3>\n<div class=\"grid\">")
		for _, t := range c.Tools {
			slug := toolSlug(t.Name)
			b.WriteString("\n<article class=\"card tool-card\" id=\"tool-" + slug + "\">")
			b.WriteString("<h4>" + html.EscapeString(t.Name) + "</h4>")
			if t.Desc != "" {
				b.WriteString("<p class=\"dim\">" + html.EscapeString(t.Desc) + "</p>")
			}
			if t.Cmd != "" {
				b.WriteString("<div class=\"cmd\"><code>" + html.EscapeString(t.Cmd) + "</code></div>")
			}
			if len(t.Params) > 0 {
				b.WriteString("<ul class=\"params\">")
				for _, p := range t.Params {
					name := p.Name
					if p.Flag != "" {
						name = p.Flag + " " + p.Name
					}
					b.WriteString("<li><code>" + html.EscapeString(name) + "</code>")
					if p.Desc != "" {
						b.WriteString("<span class=\"dim\"> — " + html.EscapeString(p.Desc) + "</span>")
					}
					if p.Default != "" {
						b.WriteString("<span class=\"dim\"> (default " + html.EscapeString(p.Default) + ")</span>")
					}
					if p.Required {
						b.WriteString("<span class=\"req\"> required</span>")
					}
					b.WriteString("</li>")
				}
				b.WriteString("</ul>")
			}
			b.WriteString("<a class=\"btn ghost\" href=\"tools/" + slug + ".html\">Open docs</a>")
			b.WriteString("</article>")
		}
		b.WriteString("</div>")
	}
	b.WriteString("</div>")
	frag := startMark + "\n" + b.String() + "\n" + endMark

	path := "docs/index.html"
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	str := string(data)
	i := strings.Index(str, startMark)
	j := strings.Index(str, endMark)
	if i < 0 || j < 0 || j < i {
		return fmt.Errorf("docs/index.html missing TOOLS_LIST markers")
	}
	str = str[:i] + frag + str[j+len(endMark):]
	return os.WriteFile(path, []byte(str), 0o644)
}

func writeToolPages(cats []docsCategory) error {
	if err := os.MkdirAll("docs/tools", 0o755); err != nil {
		return err
	}
	for _, c := range cats {
		for _, t := range c.Tools {
			slug := toolSlug(t.Name)
			var b strings.Builder
			b.WriteString("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
			b.WriteString("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n")
			b.WriteString("<title>" + html.EscapeString(t.Name) + " — e.bat docs</title>\n")
			b.WriteString("<meta name=\"description\" content=\"" + html.EscapeString(t.Desc) + "\">\n")
			b.WriteString("<link rel=\"stylesheet\" href=\"../style.css\">\n</head>\n<body>\n")
			b.WriteString("<header class=\"top\"><div class=\"wrap\"><a class=\"brand\" href=\"../index.html\"><span class=\"mark\">e.bat</span><span class=\"brand-sub\">docs</span></a>")
			b.WriteString("<nav class=\"nav\"><a href=\"../index.html#tool-docs\">All tools</a><a href=\"../index.html#install\">Install</a><a href=\"https://github.com/ex6p/e.bat\" target=\"_blank\" rel=\"noopener\">GitHub</a></nav></div></header>\n")
			b.WriteString("<main class=\"wrap doc\">\n")
			b.WriteString("<p class=\"dim\"><a href=\"../index.html#tool-docs\">Tool docs</a> / " + html.EscapeString(c.Category) + "</p>\n")
			b.WriteString("<h1>" + html.EscapeString(t.Name) + "</h1>\n")
			if t.Desc != "" {
				b.WriteString("<p class=\"lead\">" + html.EscapeString(t.Desc) + "</p>\n")
			}
			b.WriteString("<h2>Overview</h2>\n<p>" + html.EscapeString(t.Desc) + ". This tool is part of the <b>" + html.EscapeString(c.Category) + "</b> category in e.bat. It can be launched as a module or typed directly as a command.</p>\n")
			b.WriteString("<h2>How to run in e.bat</h2>\n<ol><li><code>use " + html.EscapeString(t.Name) + "</code></li><li><code>options</code> to inspect required values</li><li><code>set &lt;option&gt; &lt;value&gt;</code> for each required option</li><li><code>run</code> to execute</li></ol>\n")
			b.WriteString("<h2>Command</h2>\n<div class=\"terminal\"><pre><span class=\"g\">e.bat$ </span>" + html.EscapeString(t.Cmd) + "</pre></div>\n")
			b.WriteString("<h2>Synopsis</h2>\n<pre>" + html.EscapeString(t.Cmd) + " [options]</pre>\n")
			b.WriteString("<h2>Options</h2>\n")
			if len(t.Params) == 0 {
				b.WriteString("<p class=\"dim\">This tool has no module options. Run it directly with its native flags.</p>\n")
			} else {
				b.WriteString("<div class=\"table-wrap\"><table><thead><tr><th>Option</th><th>Description</th><th>Default</th><th>Required</th></tr></thead><tbody>\n")
				for _, p := range t.Params {
					name := p.Name
					if p.Flag != "" {
						name = p.Flag + " " + p.Name
					}
					def := p.Default
					if def == "" {
						def = "—"
					}
					req := "no"
					if p.Required {
						req = "yes"
					}
					b.WriteString("<tr><td><code>" + html.EscapeString(name) + "</code></td><td>" + html.EscapeString(p.Desc) + "</td><td>" + html.EscapeString(def) + "</td><td>" + req + "</td></tr>\n")
				}
				b.WriteString("</tbody></table></div>\n")
			}
			b.WriteString("<h2>Example</h2>\n")
			example := t.Template
			if example == "" {
				example = t.Cmd
				for _, p := range t.Params {
					if p.Required {
						if p.Flag != "" {
							example += " " + p.Flag + " <" + p.Name + ">"
						} else {
							example += " <" + p.Name + ">"
						}
					}
				}
			}
			b.WriteString("<div class=\"terminal\"><pre><span class=\"g\">e.bat$ </span>" + html.EscapeString(example) + "</pre></div>\n")
			b.WriteString("<h2>Notes</h2>\n<p class=\"dim\">Run <code>use " + html.EscapeString(t.Name) + "</code> inside e.bat, set the required options, then <code>run</code>. The same command can be typed directly.</p>\n")
			b.WriteString("<h2>Tips</h2>\n<ul><li>Use <code>options</code> to see unset required values.</li><li>Values are per-session; <code>s1..s9</code> do not share them.</li><li>Prefer <code>!cmd</code> for a one-off system command.</li></ul>\n")
			b.WriteString("<h2>More</h2>\n<p><a class=\"btn ghost\" href=\"../index.html#tool-docs\">All tool documentation</a></p>\n")
			b.WriteString("</main>\n<footer class=\"foot\"><div class=\"wrap\"><p>e.bat docs · MIT</p></div></footer>\n</body>\n</html>\n")
			if err := os.WriteFile("docs/tools/"+slug+".html", []byte(b.String()), 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

func toolSlug(name string) string {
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
	return strings.Trim(slug, "-")
}
