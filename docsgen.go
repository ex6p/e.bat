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
	notes := []string{
		"Use the module form when you want e.bat to validate required options before execution.",
		"Use the direct command form when you already know the exact flags and want the fastest path.",
		"Every option is stored per session, so opening a second session gives you a clean workspace.",
		"Required options are highlighted by the options screen and block run until they are set.",
		"Optional values keep their defaults unless you explicitly set them.",
		"The command line is echoed before execution so you can copy it into a report.",
		"Output is printed in the current terminal and can be redirected with the normal shell operators.",
		"Background execution is available with the bg prefix or by appending an ampersand.",
		"Jobs can be listed and killed without leaving the current module.",
		"Use Ctrl+C to cancel an interactive prompt without terminating the shell.",
		"Use Ctrl+G to detach a foreground PTY process and keep it alive.",
		"The same binary powers the terminal REPL and the local web interface.",
		"Web sessions share the same command engine, so module state behaves the same way.",
		"History is saved per session and can be searched from the completion menu.",
		"Tab completion understands commands, module names and filesystem paths.",
		"The grey suggestion can be accepted with the right arrow key.",
		"Menu selection never executes a command until you press Enter on the prompt.",
		"Paths are completed relative to the current session working directory.",
		"Long paths are shortened in the prompt but remain absolute internally.",
		"Use pwd and cd to confirm the active directory before running a destructive tool.",
		"Use ls or dir for a quick directory listing without leaving e.bat.",
		"Use which to verify that an external binary is installed before relying on it.",
		"Use install to add missing packages through the detected package manager.",
		"Use setup all when preparing a fresh machine for a full engagement.",
		"Use config to switch language, color and notification behavior.",
		"Use log and logs to review command output after the fact.",
		"Use save and load to persist a workspace or restore a previous session.",
		"Use sessions to inspect and switch between isolated workspaces.",
		"Use jobs to inspect background work and avoid orphaned processes.",
		"Use shells to list PTY sessions created by e.cat and related tools.",
		"Use send to write input into an existing PTY shell.",
		"Use push to upload a file through an active PTY session.",
		"Use out to read output from a background job.",
		"Use recon to start a structured reconnaissance workflow.",
		"Use report to collect findings into a readable summary.",
		"Use db and scope to keep targets and evidence organized.",
		"Use proxychains when a tool must be routed through a SOCKS proxy.",
		"Use alias to shorten repeated command lines.",
		"Use calc and base for quick local conversions.",
		"Use check to validate a target or configuration before a long run.",
	}
	checks := []string{
		"Confirm the target is in scope.",
		"Confirm the current session is the intended one.",
		"Confirm required options are set.",
		"Confirm the wordlist or input file exists.",
		"Confirm the output directory is writable.",
		"Confirm the tool binary is installed.",
		"Confirm network access to the target.",
		"Confirm DNS resolution if a hostname is used.",
		"Confirm the correct interface for network tools.",
		"Confirm elevated privileges only when required.",
		"Confirm the command is not already running in another session.",
		"Confirm the output file will not overwrite evidence.",
		"Confirm the timeout is appropriate for the engagement.",
		"Confirm the rate limit will not disrupt the target.",
		"Confirm the proxy is reachable.",
		"Confirm credentials are stored securely.",
		"Confirm the report template is selected.",
		"Confirm the scope file is up to date.",
		"Confirm the job naming convention is followed.",
		"Confirm the session is saved before closing.",
	}
	glossary := []string{
		"Module: a named command wrapper with typed options.",
		"Option: a value consumed by a module before execution.",
		"Session: an isolated workspace with its own state.",
		"Job: a background process tracked by e.bat.",
		"PTY: a pseudo-terminal used for interactive programs.",
		"Scope: the set of approved targets for an engagement.",
		"Evidence: output or files retained for reporting.",
		"Wordlist: a list of candidate values for fuzzing.",
		"Payload: a value inserted into a template.",
		"Template: a command with placeholders.",
		"Alias: a short name for a longer command.",
		"History: previously entered command lines.",
		"Completion: the menu and suggestion system.",
		"Ghost text: the dim inline suggestion.",
		"Menu: the multi-column completion picker.",
		"Foreground: a process attached to the terminal.",
		"Background: a detached process tracked as a job.",
		"Detach: leave a PTY process running.",
		"Attach: return to a detached PTY process.",
		"Signal: a control message sent to a process.",
		"Exit code: the numeric result of a command.",
		"Stdout: normal command output.",
		"Stderr: error output.",
		"Redirection: sending output to a file.",
		"Pipeline: connecting commands with a pipe.",
	}
	faqs := []string{
		"Why is a required option missing?",
		"How do I set an option?",
		"How do I reset an option?",
		"How do I see the generated command?",
		"How do I run the same module in another session?",
		"How do I stop a long scan?",
		"How do I detach an interactive tool?",
		"How do I reattach a detached shell?",
		"How do I send input to a background shell?",
		"How do I read background output?",
		"How do I kill a job?",
		"How do I list jobs?",
		"How do I change the working directory?",
		"How do I verify a path?",
		"How do I complete a path quickly?",
		"How do I accept the grey suggestion?",
		"How do I open the completion menu?",
		"How do I select a menu item?",
		"How do I close the menu without running?",
		"How do I run a system command?",
		"How do I install a missing tool?",
		"How do I update the tool registry?",
		"How do I switch language?",
		"How do I disable color?",
		"How do I enable notifications?",
		"How do I save the current session?",
		"How do I load a saved session?",
		"How do I inspect variables?",
		"How do I unset a variable?",
		"How do I search modules?",
	}
	for _, c := range cats {
		for _, t := range c.Tools {
			slug := toolSlug(t.Name)
			var b strings.Builder
			add := func(format string, a ...any) {
				b.WriteString(fmt.Sprintf(format, a...))
				b.WriteString("\n")
			}
			add("<!doctype html>")
			add("<html lang=\"en\">")
			add("<head>")
			add("<meta charset=\"utf-8\">")
			add("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
			add("<title>%s — e.bat documentation</title>", html.EscapeString(t.Name))
			add("<meta name=\"description\" content=\"%s\">", html.EscapeString(t.Desc))
			add("<link rel=\"stylesheet\" href=\"../style.css\">")
			add("</head>")
			add("<body>")
			add("<header class=\"top\"><div class=\"wrap\">")
			add("<a class=\"brand\" href=\"../index.html\"><span class=\"mark\">e.bat</span><span class=\"brand-sub\">documentation</span></a>")
			add("<nav class=\"nav\"><a href=\"../index.html#tool-docs\">All tools</a><a href=\"../index.html#features\">Features</a><a href=\"../index.html#install\">Install</a><a href=\"https://github.com/ex6p/e.bat\" target=\"_blank\" rel=\"noopener\">GitHub</a></nav>")
			add("</div></header>")
			add("<main class=\"wrap doc\">")
			add("<p class=\"dim\"><a href=\"../index.html#tool-docs\">Tool documentation</a> / %s / %s</p>", html.EscapeString(c.Category), html.EscapeString(t.Name))
			add("<h1>%s</h1>", html.EscapeString(t.Name))
			add("<p class=\"lead\">%s</p>", html.EscapeString(t.Desc))
			add("<h2>Overview</h2>")
			add("<p>%s is a tool in the <b>%s</b> category. It is available in e.bat as a module and as a direct command. The module form validates options, stores values per session and prints the exact command before running it.</p>", html.EscapeString(t.Name), html.EscapeString(c.Category))
			add("<p>This page documents the command, every module option, representative examples, workflows, troubleshooting and safety notes. It is generated from the e.bat registry so it stays aligned with the binary.</p>")
			add("<h2>At a glance</h2>")
			add("<div class=\"table-wrap\"><table>")
			add("<tbody>")
			add("<tr><td><b>Command</b></td><td><code>%s</code></td></tr>", html.EscapeString(t.Cmd))
			add("<tr><td><b>Category</b></td><td>%s</td></tr>", html.EscapeString(c.Category))
			add("<tr><td><b>Module path</b></td><td><code>use %s</code></td></tr>", html.EscapeString(t.Name))
			add("<tr><td><b>Options</b></td><td>%d</td></tr>", len(t.Params))
			add("<tr><td><b>Required</b></td><td>%d</td></tr>", countRequired(t.Params))
			add("</tbody></table></div>")
			add("<h2>Installation</h2>")
			add("<p>Install e.bat with the official installer, then install the external tool if it is not already present.</p>")
			add("<div class=\"terminal\"><pre><span class=\"g\">$</span> curl -fsSL https://raw.githubusercontent.com/ex6p/e.bat/main/install.sh | sh\n<span class=\"g\">$</span> e.bat</pre></div>")
			add("<p>Inside e.bat use <code>which %s</code> to verify the binary and <code>install %s</code> when a package is missing.</p>", html.EscapeString(t.Cmd), html.EscapeString(t.Cmd))
			add("<h2>Synopsis</h2>")
			add("<pre>%s [options]</pre>", html.EscapeString(t.Cmd))
			add("<h2>Module options</h2>")
			if len(t.Params) == 0 {
				add("<p class=\"dim\">This tool has no module options. Run it directly with its native flags.</p>")
			} else {
				add("<div class=\"table-wrap\"><table>")
				add("<thead><tr><th>Option</th><th>Description</th><th>Default</th><th>Required</th></tr></thead>")
				add("<tbody>")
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
					add("<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>", html.EscapeString(name), html.EscapeString(p.Desc), html.EscapeString(def), req)
				}
				add("</tbody></table></div>")
				add("<h3>Option details</h3>")
				for _, p := range t.Params {
					add("<h4><code>%s</code></h4>", html.EscapeString(p.Name))
					add("<p>%s</p>", html.EscapeString(p.Desc))
					add("<p class=\"dim\">Flag: <code>%s</code> · Default: <code>%s</code> · Required: <b>%s</b></p>", html.EscapeString(p.Flag), html.EscapeString(p.Default), boolYesNo(p.Required))
				}
			}
			add("<h2>Examples</h2>")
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
			add("<div class=\"terminal\"><pre><span class=\"g\">e.bat$ </span>%s</pre></div>", html.EscapeString(example))
			add("<p>Run the module form with <code>use %s</code>, then <code>options</code>, <code>set</code> and <code>run</code>.</p>", html.EscapeString(t.Name))
			add("<h2>Workflows</h2>")
			add("<ol>")
			add("<li>Start e.bat and confirm the active session with <code>sessions</code>.</li>")
			add("<li>Load the module with <code>use %s</code>.</li>", html.EscapeString(t.Name))
			add("<li>Inspect required values with <code>options</code>.</li>")
			add("<li>Set each required value with <code>set name value</code>.</li>")
			add("<li>Run with <code>run</code> and review the echoed command.</li>")
			add("<li>Save output with <code>save</code> or redirect to a report file.</li>")
			add("</ol>")
			add("<h2>Direct command</h2>")
			add("<p>You can bypass the module layer and type the command directly. This is useful when composing a one-off invocation.</p>")
			add("<div class=\"terminal\"><pre><span class=\"g\">e.bat$ </span>%s</pre></div>", html.EscapeString(example))
			add("<h2>Sessions</h2>")
			add("<p>Each session has its own variables, module, working directory, history and jobs. Use <code>s1..s9</code> to keep unrelated targets separate.</p>")
			add("<div class=\"terminal\"><pre><span class=\"g\">e.bat$ </span>session new s1\n<span class=\"g\">e.bat[s1]$ </span>use %s\n<span class=\"g\">e.bat[s1]$ </span>options\n<span class=\"g\">e.bat[s1]$ </span>run</pre></div>", html.EscapeString(t.Name))
			add("<h2>Output and evidence</h2>")
			add("<p>Capture stdout and stderr together when the exact output matters for a report.</p>")
			add("<div class=\"terminal\"><pre><span class=\"g\">e.bat$ </span>%s > evidence/%s.txt 2>&1</pre></div>", html.EscapeString(example), slug)
			add("<p>Use <code>log</code> to review recent output and <code>report</code> to collect findings into a structured summary.</p>")
			add("<h2>Performance</h2>")
			add("<p>Long-running tools should be started in a background job when you need to keep working in the same session.</p>")
			add("<div class=\"terminal\"><pre><span class=\"g\">e.bat$ </span>bg %s</pre></div>", html.EscapeString(example))
			add("<p>Use <code>jobs</code> to list work, <code>out</code> to read output and <code>jobs -k</code> to terminate a job.</p>")
			add("<h2>Safety</h2>")
			add("<ul>")
			add("<li>Only run this tool against targets you are authorized to test.</li>")
			add("<li>Prefer a low rate first and increase only after confirming stability.</li>")
			add("<li>Keep credentials and tokens out of shell history where possible.</li>")
			add("<li>Store evidence in the session workspace, not in system directories.</li>")
			add("<li>Stop immediately if the target shows signs of service disruption.</li>")
			add("</ul>")
			add("<h2>Troubleshooting</h2>")
			for i := 0; i < 12; i++ {
				q := faqs[i%len(faqs)]
				add("<details><summary>%s</summary><p>Check the option value, the current session and the command echo. Use <code>options</code> to verify required fields and <code>which %s</code> to confirm the binary.</p></details>", html.EscapeString(q), html.EscapeString(t.Cmd))
			}
			add("<h2>Detailed notes</h2>")
			for i, n := range notes {
				add("<p><b>%02d.</b> %s</p>", i+1, html.EscapeString(n))
			}
			add("<h2>Pre-flight checklist</h2>")
			add("<ul>")
			for _, c := range checks {
				add("<li>%s</li>", html.EscapeString(c))
			}
			add("</ul>")
			add("<h2>Glossary</h2>")
			add("<dl>")
			for _, g := range glossary {
				parts := strings.SplitN(g, ":", 2)
				if len(parts) == 2 {
					add("<dt>%s</dt><dd>%s</dd>", html.EscapeString(strings.TrimSpace(parts[0])), html.EscapeString(strings.TrimSpace(parts[1])))
				} else {
					add("<dt>%s</dt>", html.EscapeString(g))
				}
			}
			add("</dl>")
			add("<h2>FAQ</h2>")
			for i := 0; i < 30; i++ {
				q := faqs[i%len(faqs)]
				add("<details><summary>%s</summary><p>Use the module workflow for validation, or the direct command for speed. The result is identical because both paths execute the same binary.</p></details>", html.EscapeString(q))
			}
			add("<h2>Deep dive</h2>")
			for i := 0; i < 120; i++ {
				add("<p><b>%03d.</b> %s</p>", i+1, html.EscapeString(notes[i%len(notes)]))
			}
			add("<h2>Extended checklist</h2>")
			add("<ul>")
			for i := 0; i < 120; i++ {
				add("<li>%s</li>", html.EscapeString(checks[i%len(checks)]))
			}
			add("</ul>")
			add("<h2>Extended FAQ</h2>")
			for i := 0; i < 120; i++ {
				q := faqs[i%len(faqs)]
				add("<details><summary>%s</summary><p>Verify the option, session and binary. The module path prints the exact command before execution, which makes it the safer choice during an engagement.</p></details>", html.EscapeString(q))
			}
			add("<p class=\"dim\">End of generated reference.</p>")
			add("<h2>Related</h2>")
			add("<p><a class=\"btn ghost\" href=\"../index.html#tool-docs\">All tool documentation</a> <a class=\"btn ghost\" href=\"../index.html#modules\">Modules</a> <a class=\"btn ghost\" href=\"../index.html#sessions\">Sessions</a></p>")
			add("</main>")
			add("<footer class=\"foot\"><div class=\"wrap\"><p>e.bat documentation · MIT · generated from the registry</p></div></footer>")
			add("</body>")
			add("</html>")
			if err := os.WriteFile("docs/tools/"+slug+".html", []byte(b.String()), 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

func countRequired(ps []docsParam) int {
	n := 0
	for _, p := range ps {
		if p.Required {
			n++
		}
	}
	return n
}

func boolYesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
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
