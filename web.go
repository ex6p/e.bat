package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
)

// webMode disables interactive-only behavior (e.g. pause prompts).
var webMode bool

var webMu sync.Mutex

// captureOutput runs fn while redirecting os.Stdout to a pipe, returning what was written.
func captureOutput(fn func()) string {
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		fn()
		return ""
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var b bytes.Buffer
		io.Copy(&b, r)
		done <- b.String()
	}()
	func() {
		defer func() {
			w.Close()
			os.Stdout = old
		}()
		fn()
	}()
	return <-done
}

func webExec(line string) string {
	webMu.Lock()
	defer webMu.Unlock()
	return captureOutput(func() { processLine(line) })
}

func webPrompt() string {
	sig := "$"
	if os.Geteuid() == 0 {
		sig = "#"
	}
	if currentModule != nil {
		return fmt.Sprintf("e.bat[%s](%s)%s >", curSession, moduleShortName(currentModule.Path), sig)
	}
	if current != nil {
		return fmt.Sprintf("e.bat[%s](%s)%s >", curSession, current.Name, sig)
	}
	return fmt.Sprintf("e.bat[%s]%s >", curSession, sig)
}

// ---- API data ----

type toolInfo struct {
	Name      string `json:"name"`
	Cmd       string `json:"cmd"`
	Desc      string `json:"desc"`
	Installed bool   `json:"installed"`
}
type catInfo struct {
	Name  string     `json:"name"`
	Tools []toolInfo `json:"tools"`
}

func apiModules() []catInfo {
	var out []catInfo
	for _, c := range Registry {
		ci := catInfo{Name: c.Name}
		for _, t := range c.Tools {
			ci.Tools = append(ci.Tools, toolInfo{t.Name, t.Cmd, t.Desc, installed(t.Cmd)})
		}
		out = append(out, ci)
	}
	return out
}

type sessInfo struct {
	Name    string `json:"name"`
	Module  string `json:"module"`
	Vars    int    `json:"vars"`
	Dir     string `json:"dir"`
	Current bool   `json:"current"`
}

func apiSessions() []sessInfo {
	var out []sessInfo
	for _, n := range sessionNames() {
		st, ok := sessions[n]
		if !ok {
			st = loadSessionDisk(n)
		}
		dir := st.Dir
		if n == curSession {
			dir = mustGetwd()
		}
		out = append(out, sessInfo{n, st.Module, len(st.Vars), dir, n == curSession})
	}
	return out
}

type jobInfo struct {
	ID      int    `json:"id"`
	Line    string `json:"line"`
	Running bool   `json:"running"`
}

func apiJobs() []jobInfo {
	var out []jobInfo
	for _, j := range jobs {
		out = append(out, jobInfo{j.id, j.line, j.running()})
	}
	return out
}

const webIndex = `<!doctype html>
<html><head><meta charset="utf-8"><title>e.bat</title>
<style>
:root{
  --bg:#0f0f10; --panel:#161618; --panel2:#1c1c1f; --line:#2a2a2e;
  --fg:#d7d7db; --dim:#8a8a93; --acc:#c8a06a; --ok:#6f8f6f; --err:#a05a5a; --blue:#6f86a0;
}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--fg);
  font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px;
  display:flex;flex-direction:column;overflow:hidden}
header{display:flex;align-items:center;gap:14px;padding:10px 16px;
  background:var(--panel);border-bottom:1px solid var(--line)}
header .logo{color:var(--acc);font-weight:bold;letter-spacing:2px;font-size:16px}
header .pr{color:var(--fg)}
header .sp{flex:1}
header .ver{color:var(--dim);font-size:12px}
header .dot{width:8px;height:8px;background:var(--ok);display:inline-block;margin-right:6px}
.wrap{display:flex;flex:1;min-height:0}
nav{width:190px;background:var(--panel);border-right:1px solid var(--line);
  display:flex;flex-direction:column;padding:8px 0;overflow:auto}
nav .item{padding:9px 16px;color:var(--dim);cursor:pointer;border-left:2px solid transparent;font-size:13px}
nav .item:hover{color:var(--fg);background:var(--panel2)}
nav .item.active{color:var(--fg);border-left-color:var(--acc);background:var(--panel2)}
nav .sect{padding:14px 16px 4px;color:var(--dim);font-size:11px;letter-spacing:1px}
main{flex:1;position:relative;min-width:0;display:flex;flex-direction:column}
.stats{display:flex;gap:10px;padding:10px 16px;border-bottom:1px solid var(--line);background:var(--panel)}
.stat{flex:1;background:var(--panel2);border:1px solid var(--line);padding:8px 10px}
.stat .n{font-size:18px;color:var(--acc)}
.stat .l{font-size:11px;color:var(--dim)}
.view{display:none;padding:16px;overflow:auto;flex:1}
.view.active{display:block}
#console{font-size:14px;line-height:1.55;white-space:pre-wrap;word-break:break-word}
.line{white-space:pre-wrap;word-break:break-word}
.line.cmd{color:var(--ok)}
.line.err{color:var(--err)}
.bar{display:flex;gap:8px;padding:10px 16px;background:var(--panel);border-top:1px solid var(--line)}
#inp{flex:1;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:0;padding:10px;font-size:14px;outline:none}
#inp:focus{border-color:var(--acc)}
button{background:#242427;color:#e0e0e0;border:1px solid var(--line);border-radius:0;padding:8px 12px;cursor:pointer;font-family:inherit;font-size:13px}
button:hover{background:#2e2e32;border-color:var(--acc)}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--fg)}
button.danger{background:transparent;border-color:var(--err);color:var(--err)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:0;padding:12px}
.card h3{margin:0 0 8px;font-size:14px;color:var(--acc);letter-spacing:1px}
.tool{display:flex;align-items:center;gap:8px;padding:6px 0;border-top:1px solid var(--line)}
.tool .nm{font-weight:bold}
.tool .d{color:var(--dim);font-size:12px;flex:1;min-height:0}
.badge{font-size:11px;padding:1px 6px;border:1px solid var(--line);border-radius:0}
.ok{color:var(--ok);border-color:var(--ok)}
.no{color:var(--err);border-color:var(--err)}
table{width:100%;border-collapse:collapse}
td,th{text-align:left;padding:8px;border-bottom:1px solid var(--line);font-size:13px}
th{color:var(--dim);font-weight:normal}
.mono{color:var(--blue)}
h2{color:var(--fg);font-size:15px;margin:0 0 12px;letter-spacing:1px}
.doc{white-space:pre-wrap;line-height:1.6;color:var(--fg)}
input.small{background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:0;padding:7px;outline:none;width:220px}
input.small:focus{border-color:var(--acc)}
.row{display:flex;gap:8px;align-items:center;margin-bottom:12px;flex-wrap:wrap}
.dim{color:var(--dim)}
</style></head>
<body>
<header>
  <span class="logo">e.bat</span>
  <span class="pr" id="pr">e.bat$ &gt;</span>
  <span class="sp"></span>
  <span class="ver"><span class="dot"></span>v0.2.0</span>
</header>
<div class="wrap">
  <nav>
    <div class="sect">WORKSPACE</div>
    <div class="item active" data-v="console">Console</div>
    <div class="item" data-v="modules">Modules</div>
    <div class="item" data-v="sessions">Sessions</div>
    <div class="item" data-v="jobs">Jobs</div>
    <div class="item" data-v="vars">Vars</div>
    <div class="sect">REFERENCE</div>
    <div class="item" data-v="docs">Docs</div>
  </nav>
  <main>
    <div class="stats">
      <div class="stat"><div class="n" id="st-tools">0</div><div class="l">tools ready</div></div>
      <div class="stat"><div class="n" id="st-sess">0</div><div class="l">sessions</div></div>
      <div class="stat"><div class="n" id="st-jobs">0</div><div class="l">jobs running</div></div>
      <div class="stat"><div class="n" id="st-vars">0</div><div class="l">variables</div></div>
    </div>
    <div class="view active" id="v-console"><div id="console"></div></div>
    <div class="view" id="v-modules">
      <div class="row"><input class="small" id="modfilter" placeholder="filter modules..."></div>
      <div class="grid" id="mods"></div>
    </div>
    <div class="view" id="v-sessions"><h2>Sessions</h2><div id="sess"></div></div>
    <div class="view" id="v-jobs"><h2>Background jobs</h2><div id="jobs"></div></div>
    <div class="view" id="v-vars"><h2>Variables</h2><div id="vars"></div></div>
    <div class="view" id="v-docs"><h2>Documentation</h2><div class="doc" id="docs"></div></div>
    <div class="bar"><input id="inp" autofocus placeholder="type a command..."><button id="go">Run</button></div>
  </main>
</div>
<script>
var $=function(s){return document.querySelector(s);};
var out=$('#console'), inp=$('#inp');
var hist=[]; var hi=0;
function append(t,cls){var d=document.createElement('div');d.className='line '+(cls||'');d.textContent=t;out.appendChild(d);out.scrollTop=out.scrollHeight;}
function api(path,opts){return fetch(path,opts).then(function(r){return r.json();});}
function refreshPrompt(){fetch('/api/prompt').then(function(r){return r.text();}).then(function(t){$('#pr').textContent=t;});}
function run(){var line=inp.value;if(!line.trim())return;append($('#pr').textContent+' '+line,'cmd');hist.push(line);hi=hist.length;inp.value='';
  api('/exec',{method:'POST',body:JSON.stringify({line:line})}).then(function(j){if(j.out)append(j.out.replace(/\n$/,''));}).catch(function(e){append('error: '+e,'err');}).then(refreshPrompt);}
$('#go').onclick=run;
inp.addEventListener('keydown',function(e){if(e.key==='Enter')run();else if(e.key==='ArrowUp'){if(hi>0){hi--;inp.value=hist[hi]||'';}}else if(e.key==='ArrowDown'){if(hi<hist.length){hi++;inp.value=hist[hi]||'';}}});
function show(v){document.querySelectorAll('nav .item').forEach(function(x){x.classList.remove('active');});document.querySelectorAll('.view').forEach(function(x){x.classList.remove('active');});var it=document.querySelector('nav .item[data-v="'+v+'"]');if(it)it.classList.add('active');$('#v-'+v).classList.add('active');if(v==='modules')loadMods();if(v==='sessions')loadSess();if(v==='vars')loadVars();if(v==='docs')loadDocs();if(v==='jobs')loadJobs();}
document.querySelectorAll('nav .item').forEach(function(t){t.onclick=function(){show(t.dataset.v);};});
function loadMods(){var f=($('#modfilter')&&$('#modfilter').value||'').toLowerCase();api('/api/modules').then(function(cats){var h='';cats.forEach(function(c){var tools=c.tools.filter(function(t){return !f||(c.name+' '+t.name+' '+t.desc).toLowerCase().indexOf(f)>=0;});if(!tools.length)return;h+='<div class="card"><h3>'+c.name+'</h3>';tools.forEach(function(t){h+='<div class="tool"><span class="badge '+(t.installed?'ok':'no')+'">'+(t.installed?'✓':'✗')+'</span><span class="nm">'+t.name+'</span><span class="d">'+t.desc+'</span><button class="ghost" data-cmd="use '+t.name+'">use</button></div>';});h+='</div>';});$('#mods').innerHTML=h||'<div class="dim">nothing found</div>';});}
function loadSess(){api('/api/sessions').then(function(s){var h='<table><tr><th></th><th>name</th><th>module</th><th>vars</th><th>dir</th><th></th></tr>';s.forEach(function(x){h+='<tr><td>'+(x.current?'*':'')+'</td><td class="mono">'+x.name+'</td><td>'+(x.module||'-')+'</td><td>'+x.vars+'</td><td>'+x.dir+'</td><td><button class="ghost" data-cmd="session '+x.name+'">switch</button></td></tr>';});h+='</table><p><input class="small" id="ns" placeholder="new session name"><button id="newbtn">new</button></p>';$('#sess').innerHTML=h;$('#newbtn').onclick=function(){runCmd('session new '+$('#ns').value);};});}
function loadJobs(){api('/api/jobs').then(function(j){var h='<table><tr><th>id</th><th>status</th><th>command</th><th></th><th></th></tr>';j.forEach(function(x){h+='<tr><td>'+x.id+'</td><td>'+(x.running?'<span class="badge ok">running</span>':'<span class="badge no">done</span>')+'</td><td class="mono">'+x.line+'</td><td><button class="ghost" data-out="'+x.id+'">out</button></td><td><button class="danger" data-cmd="kill '+x.id+'">kill</button></td></tr>';});h+='</table>';$('#jobs').innerHTML=j.length?h:'<div class="dim">no jobs</div>';});}
function showOut(id){api('/api/out?id='+id).then(function(j){show('console');append('--- out '+id+' ---','cmd');append(j.out||'(empty)');});}
function loadVars(){api('/api/vars').then(function(v){var k=Object.keys(v);var h='<table><tr><th>name</th><th>value</th><th></th></tr>';k.forEach(function(n){h+='<tr><td class="mono">'+n+'</td><td>'+v[n]+'</td><td><button class="ghost" data-cmd="unset '+n+'">x</button></td></tr>';});h+='</table>';$('#vars').innerHTML=k.length?h:'<div class="dim">no variables</div>';$('#st-vars').textContent=k.length;});}
function loadDocs(){api('/api/docs').then(function(d){$('#docs').textContent=d.help;});}
function runCmd(c){inp.value=c;run();}
document.addEventListener('click',function(e){var el=e.target.closest('[data-cmd],[data-out]');if(!el)return;if(el.dataset.cmd)runCmd(el.dataset.cmd);else if(el.dataset.out)showOut(el.dataset.out);});
function stats(){api('/api/modules').then(function(cats){var n=0;cats.forEach(function(c){c.tools.forEach(function(t){if(t.installed)n++;});});$('#st-tools').textContent=n;});api('/api/sessions').then(function(s){$('#st-sess').textContent=s.length;});api('/api/jobs').then(function(j){var r=0;j.forEach(function(x){if(x.running)r++;});$('#st-jobs').textContent=r;});}
$('#modfilter').addEventListener('keyup',loadMods);
setInterval(function(){if($('#v-jobs').classList.contains('active'))loadJobs();stats();},2000);
refreshPrompt();stats();
</script></body></html>`

func startWeb(port int) {
	initDefaults()
	loadAliases()
	loadHistory()
	initSession()

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, webIndex)
	})
	http.HandleFunc("/api/prompt", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, webPrompt()) })
	http.HandleFunc("/exec", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Line string `json:"line"`
		}
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &req)
		out := ""
		if line := strings.TrimSpace(req.Line); line != "" {
			out = webExec(line)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"out": out})
	})
	http.HandleFunc("/api/modules", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, apiModules()) })
	http.HandleFunc("/api/sessions", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, apiSessions()) })
	http.HandleFunc("/api/jobs", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, apiJobs()) })
	http.HandleFunc("/api/out", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.URL.Query().Get("id"))
		j := findJob(id)
		out := ""
		if j != nil {
			out = j.buf.String()
		}
		writeJSON(w, map[string]string{"out": out})
	})
	http.HandleFunc("/api/vars", func(w http.ResponseWriter, r *http.Request) {
		webMu.Lock()
		cp := map[string]string{}
		for k, v := range vars {
			cp[k] = v
		}
		webMu.Unlock()
		writeJSON(w, cp)
	})
	http.HandleFunc("/api/docs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"help": helpText})
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	fmt.Printf("e.bat web UI: http://%s  (Ctrl+C to stop)\n", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		errp("web: %v", err)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
