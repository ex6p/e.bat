package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

//go:embed web/js/data.js
var webAssets embed.FS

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
	loc := fmt.Sprintf("%s:%s", userName(), shortCwd())
	tag := ""
	if curSession != "default" {
		tag = "[" + curSession + "] "
	}
	if currentModule != nil {
		return fmt.Sprintf("%s%s(%s)%s >", tag, loc, moduleShortName(currentModule.Path), sig)
	}
	if current != nil {
		return fmt.Sprintf("%s%s(%s)%s >", tag, loc, current.Name, sig)
	}
	return fmt.Sprintf("%s%s%s >", tag, loc, sig)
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
			ci.Tools = append(ci.Tools, toolInfo{t.Name, t.Cmd, t.Desc, toolInstalled(t)})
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
	Session string `json:"session"`
}

func apiJobs() []jobInfo {
	var out []jobInfo
	for _, j := range jobs {
		out = append(out, jobInfo{j.id, j.line, j.running(), j.session})
	}
	return out
}

type fileInfo struct {
	Path string `json:"path"`
	Name string `json:"name"`
	Dir  bool   `json:"dir"`
	Size int64  `json:"size"`
}

func apiFiles() []fileInfo {
	root := workDir()
	var out []fileInfo
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if rel == "." {
			return nil
		}
		out = append(out, fileInfo{Path: rel, Name: info.Name(), Dir: info.IsDir(), Size: info.Size()})
		return nil
	})
	return out
}

const webIndex = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>e.bat</title>
<style>
:root{
  --bg:#272e33; --panel:#2b3339; --panel2:#323c41; --line:#3d484e;
  --fg:#d3c6aa; --dim:#859289; --acc:#a7c080; --acc2:#83c092;
  --ok:#a7c080; --err:#e67e80; --warn:#dbbc7f;
  --shadow:none; --r:0;
}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--fg);
  font-family:ui-monospace,"JetBrains Mono",Menlo,Consolas,monospace;font-size:13.5px;line-height:1.6;
  display:flex;flex-direction:column;overflow:hidden}
header{display:flex;align-items:center;gap:14px;padding:11px 18px;
  background:var(--panel);border-bottom:1px solid var(--line)}
header .logo{font-weight:800;letter-spacing:2px;font-size:16px;color:var(--acc)}
header .pr{color:var(--fg);font-size:13px}
header .sp{flex:1}
header .ver{color:var(--dim);font-size:12px;display:flex;align-items:center;gap:8px}
header .dot{width:8px;height:8px;background:var(--ok)}
header .tgl{background:transparent;border:1px solid var(--line);color:var(--dim);border-radius:var(--r);padding:5px 10px;cursor:pointer}
header .tgl:hover{color:var(--fg);border-color:var(--acc)}
.wrap{display:flex;flex:1;min-height:0}
nav{width:200px;background:var(--panel);border-right:1px solid var(--line);
  display:flex;flex-direction:column;padding:10px 0;overflow:auto}
nav .item{padding:10px 18px;color:var(--dim);cursor:pointer;border-left:3px solid transparent;font-size:13px;transition:.15s}
nav .item:hover{color:var(--fg);background:var(--panel2)}
nav .item.active{color:var(--fg);border-left-color:var(--acc);background:var(--panel2)}
nav .sect{padding:16px 18px 5px;color:var(--dim);font-size:11px;letter-spacing:1.2px;text-transform:uppercase}
main{flex:1;position:relative;min-width:0;display:flex;flex-direction:column}
.stats{display:flex;gap:10px;padding:12px 18px;border-bottom:1px solid var(--line);background:var(--panel)}
.stat{flex:1;background:var(--panel2);border:1px solid var(--line);border-radius:var(--r);padding:10px 12px;box-shadow:var(--shadow)}
.stat .n{font-size:20px;font-weight:700;color:var(--acc)}
.stat .l{font-size:11px;color:var(--dim)}
.view{display:none;padding:18px;overflow:auto;flex:1}
.view.active{display:block}
#console{white-space:pre-wrap;word-break:break-word;line-height:1.55}
.line{white-space:pre-wrap;word-break:break-word}
.line.cmd{color:var(--acc2)}
.line.err{color:var(--err)}
.line.ok{color:var(--ok)}
.bar{display:flex;gap:8px;padding:12px 18px;background:var(--panel);border-top:1px solid var(--line)}
#inp{flex:1;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:var(--r);padding:11px 13px;font-size:13.5px;outline:none;transition:.15s}
#inp:focus{border-color:var(--acc);box-shadow:none}
button{background:var(--acc);color:#272e33;border:1px solid var(--acc);border-radius:var(--r);padding:9px 14px;cursor:pointer;font-family:inherit;font-size:13px;font-weight:700;transition:.15s}
button:hover{filter:brightness(1.12);background:var(--acc2);border-color:var(--acc2)}
button.ghost{background:transparent;color:var(--fg);border-color:var(--line);font-weight:600}
button.ghost:hover{background:var(--panel2);color:var(--acc)}
button.danger{background:var(--err);border-color:var(--err);color:#272e33}
button.sm{padding:5px 9px;font-size:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:14px;box-shadow:var(--shadow)}
.card h3{margin:0 0 10px;font-size:13px;letter-spacing:1px;color:var(--acc2);text-transform:uppercase}
.tool{display:flex;align-items:center;gap:9px;padding:7px 0;border-top:1px solid var(--line)}
.tool .nm{font-weight:600}
.tool .d{color:var(--dim);font-size:12px;flex:1;min-width:0}
.badge{font-size:11px;padding:1px 7px;border:1px solid var(--line)}
.ok{color:var(--ok);border-color:var(--ok)}
.no{color:var(--err);border-color:var(--err)}
table{width:100%;border-collapse:collapse}
td,th{text-align:left;padding:9px 8px;border-bottom:1px solid var(--line);font-size:13px}
th{color:var(--dim);font-weight:normal}
tr:hover td{background:var(--panel2)}
.mono{color:var(--acc2)}
h2{color:var(--fg);font-size:15px;margin:0 0 14px;letter-spacing:1px;text-transform:uppercase}
.doc{white-space:pre-wrap;line-height:1.65;color:var(--fg)}
input.small{background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:var(--r);padding:8px;outline:none;width:240px}
input.small:focus{border-color:var(--acc)}
.row{display:flex;gap:8px;align-items:center;margin-bottom:14px;flex-wrap:wrap}
.dim{color:var(--dim)}
#tree{font-size:13px;white-space:pre;overflow:auto}
#tree .d{color:var(--acc2)}
#tree .f{color:var(--fg)}
#fileview{white-space:pre-wrap;word-break:break-word;background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:12px;margin-top:12px;max-height:46vh;overflow:auto}
.toast{position:fixed;right:18px;bottom:18px;background:var(--panel2);border:1px solid var(--line);border-left:3px solid var(--ok);border-radius:var(--r);padding:10px 14px;box-shadow:var(--shadow);font-size:12.5px;opacity:0;transform:translateY(8px);transition:.25s;pointer-events:none}
.toast.show{opacity:1;transform:none}
.pill{display:inline-flex;align-items:center;gap:6px;font-size:11.5px;color:var(--dim)}
.pill .dot{width:7px;height:7px}
.run{background:var(--ok)} .done{background:var(--dim)}
.rs-grid{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:12px}
.rs-field{display:flex;flex-direction:column;gap:5px;flex:1;min-width:160px}
.rs-field label{font-size:11px;color:var(--dim);letter-spacing:.5px;text-transform:uppercase}
.rs-label{font-size:11px;color:var(--dim);letter-spacing:.5px;text-transform:uppercase;margin:10px 0 6px}
.rs-seg,.rs-tabs{display:flex;border:1px solid var(--line);margin-bottom:4px}
.rs-seg button,.rs-tabs button{flex:1;border:none;border-right:1px solid var(--line);background:var(--panel2);color:var(--dim);padding:9px 6px;cursor:pointer;font-family:inherit;font-size:13px;transition:.12s}
.rs-seg button:last-child,.rs-tabs button:last-child{border-right:none}
.rs-seg button:hover,.rs-tabs button:hover{color:var(--fg);background:var(--panel)}
.rs-seg button.active,.rs-tabs button.active{background:var(--acc);color:#272e33;font-weight:700}
</style></head>
<body>
<header>
  <span class="logo">e.bat</span>
  <span class="pr" id="pr">e.bat$ &gt;</span>
  <span class="sp"></span>
  <span class="ver"><span class="dot"></span>v0.2.0</span>
  <button class="tgl" id="theme" title="theme">theme</button>
</header>
<div class="wrap">
  <nav>
    <div class="sect">Workspace</div>
    <div class="item active" data-v="console">Console</div>
    <div class="item" data-v="modules">Modules</div>
    <div class="item" data-v="sessions">Sessions</div>
    <div class="item" data-v="jobs">Jobs</div>
    <div class="item" data-v="files">Files</div>
    <div class="item" data-v="vars">Vars</div>
    <div class="item" data-v="revshell">RevShell</div>
    <div class="sect">Reference</div>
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
    <div class="view" id="v-files"><h2>Files <span class="dim" style="font-size:11px">~/.e.bat</span></h2>
      <div id="tree"></div><div id="fileview" style="display:none"></div></div>
    <div class="view" id="v-vars"><h2>Variables</h2><div id="vars"></div></div>
    <div class="view" id="v-revshell"><h2>Reverse Shell Generator</h2>
      <div class="rs-grid">
        <div class="rs-field"><label>IP / LHOST</label><input class="small" id="rs-ip" value="10.10.10.5"></div>
        <div class="rs-field"><label>Port</label><input class="small" id="rs-port" value="4444" style="width:120px"></div>
        <div class="rs-field"><label>Encoding</label>
          <select class="small" id="rs-enc"><option value="none">None</option><option value="url">URL Encode</option><option value="doubleurl">Double URL</option><option value="base64">Base64</option></select></div>
      </div>
      <div class="rs-label">OS</div>
      <div class="rs-seg" id="rs-os">
        <button data-os="linux" class="active">Linux</button>
        <button data-os="mac">Mac</button>
        <button data-os="windows">Windows</button>
        <button data-os="all">All</button>
      </div>
      <div class="rs-label">Type</div>
      <div class="rs-tabs" id="rs-type">
        <button data-type="ReverseShell" class="active">Reverse</button>
        <button data-type="BindShell">Bind</button>
        <button data-type="MSFVenom">MSFVenom</button>
        <button data-type="HoaxShell">HoaxShell</button>
        <button data-type="Assembled">Assembled</button>
      </div>
      <div class="rs-grid" style="margin-top:12px">
        <div class="rs-field"><label>Payload</label><select class="small" id="rs-name" style="width:100%"></select></div>
        <div class="rs-field" id="rs-shell-field" style="display:none"><label>Shell</label><select class="small" id="rs-shell-sel" style="width:100%"></select></div>
        <div class="rs-field"><label>Listener</label><select class="small" id="rs-listener-sel" style="width:100%"></select></div>
      </div>
      <div class="card" style="margin-top:12px;margin-bottom:12px"><h3>Shell</h3><div id="rs-shell" class="mono" style="white-space:pre-wrap;word-break:break-word"></div>
        <div class="row" style="margin-top:10px;margin-bottom:0"><button class="sm" id="rs-copy">copy shell</button><button class="ghost sm" id="rs-raw">raw</button></div></div>
      <div class="card"><h3>Listener</h3><div id="rs-listener" class="mono" style="white-space:pre-wrap;word-break:break-word"></div>
        <div class="row" style="margin-top:10px;margin-bottom:0"><button class="sm" id="rs-lcopy">copy listener</button></div></div>
    </div>
    <div class="view" id="v-docs"><h2>Documentation</h2><div class="doc" id="docs"></div></div>
    <div class="bar"><input id="inp" autofocus placeholder="type a command..."><button id="go">Run</button></div>
  </main>
</div>
<div class="toast" id="toast"></div>
<script src="/js/data.js"></script>
<script>
var $=function(s){return document.querySelector(s);};
var out=$('#console'), inp=$('#inp');
var hist=[]; var hi=0; var lastJobs={};
function append(t,cls){var d=document.createElement('div');d.className='line '+(cls||'');d.textContent=t;out.appendChild(d);out.scrollTop=out.scrollHeight;}
function api(path,opts){return fetch(path,opts).then(function(r){return r.json();});}
function toast(msg){var t=$('#toast');t.textContent=msg;t.classList.add('show');setTimeout(function(){t.classList.remove('show');},3200);}
function refreshPrompt(){fetch('/api/prompt').then(function(r){return r.text();}).then(function(t){$('#pr').textContent=t;});}
function run(){var line=inp.value;if(!line.trim())return;append($('#pr').textContent+' '+line,'cmd');hist.push(line);hi=hist.length;inp.value='';
  api('/exec',{method:'POST',body:JSON.stringify({line:line})}).then(function(j){if(j.out)append(j.out.replace(/\n$/,''));}).catch(function(e){append('error: '+e,'err');}).then(refreshPrompt);}
$('#go').onclick=run;
inp.addEventListener('keydown',function(e){if(e.key==='Enter')run();else if(e.key==='ArrowUp'){if(hi>0){hi--;inp.value=hist[hi]||'';}}else if(e.key==='ArrowDown'){if(hi<hist.length){hi++;inp.value=hist[hi]||'';}}});
function show(v){document.querySelectorAll('nav .item').forEach(function(x){x.classList.remove('active');});document.querySelectorAll('.view').forEach(function(x){x.classList.remove('active');});var it=document.querySelector('nav .item[data-v="'+v+'"]');if(it)it.classList.add('active');$('#v-'+v).classList.add('active');if(v==='modules')loadMods();if(v==='sessions')loadSess();if(v==='vars')loadVars();if(v==='docs')loadDocs();if(v==='jobs')loadJobs();if(v==='files')loadFiles();if(v==='revshell')loadRevShell();}
document.querySelectorAll('nav .item').forEach(function(t){t.onclick=function(){show(t.dataset.v);};});
function loadMods(){var f=($('#modfilter')&&$('#modfilter').value||'').toLowerCase();api('/api/modules').then(function(cats){var h='';cats.forEach(function(c){var tools=c.tools.filter(function(t){return !f||(c.name+' '+t.name+' '+t.desc).toLowerCase().indexOf(f)>=0;});if(!tools.length)return;h+='<div class="card"><h3>'+c.name+'</h3>';tools.forEach(function(t){h+='<div class="tool"><span class="badge '+(t.installed?'ok':'no')+'">'+(t.installed?'✓':'✗')+'</span><span class="nm">'+t.name+'</span><span class="d">'+t.desc+'</span><button class="ghost sm" data-cmd="use '+t.name+'">use</button></div>';});h+='</div>';});$('#mods').innerHTML=h||'<div class="dim">nothing found</div>';});}
function loadSess(){api('/api/sessions').then(function(s){var h='<table><tr><th></th><th>name</th><th>module</th><th>vars</th><th>dir</th><th></th></tr>';s.forEach(function(x){h+='<tr><td>'+(x.current?'*':'')+'</td><td class="mono">'+x.name+'</td><td>'+(x.module||'-')+'</td><td>'+x.vars+'</td><td class="dim">'+x.dir+'</td><td><button class="ghost sm" data-cmd="session '+x.name+'">switch</button></td></tr>';});h+='</table><p class="row"><input class="small" id="ns" placeholder="new session name"><button id="newbtn" class="sm">new</button></p>';$('#sess').innerHTML=h;$('#newbtn').onclick=function(){runCmd('session new '+$('#ns').value);};});}
function loadJobs(){api('/api/jobs').then(function(j){var h='<table><tr><th>id</th><th>status</th><th>session</th><th>command</th><th></th><th></th></tr>';j.forEach(function(x){h+='<tr><td>'+x.id+'</td><td><span class="pill"><span class="dot '+(x.running?'run':'done')+'"></span>'+(x.running?'running':'done')+'</span></td><td class="mono">'+x.session+'</td><td class="mono">'+x.line+'</td><td><button class="ghost sm" data-out="'+x.id+'">out</button></td><td><button class="danger sm" data-cmd="kill '+x.id+'">kill</button></td></tr>';if(lastJobs[x.id]===false&&x.running){toast('job '+x.id+' finished');}lastJobs[x.id]=x.running;});h+='</table>';$('#jobs').innerHTML=j.length?h:'<div class="dim">no jobs</div>';});}
function showOut(id){api('/api/out?id='+id).then(function(j){show('console');append('--- out '+id+' ---','cmd');append(j.out||'(empty)');});}
function loadVars(){api('/api/vars').then(function(v){var k=Object.keys(v);var h='<table><tr><th>name</th><th>value</th><th></th></tr>';k.forEach(function(n){h+='<tr><td class="mono">'+n+'</td><td>'+v[n]+'</td><td><button class="ghost sm" data-cmd="unset '+n+'">x</button></td></tr>';});h+='</table>';$('#vars').innerHTML=k.length?h:'<div class="dim">no variables</div>';$('#st-vars').textContent=k.length;});}
function loadDocs(){api('/api/docs').then(function(d){$('#docs').textContent=d.help;});}
var rsOS='linux', rsType='ReverseShell', rsData=null;
function rsInit(){if(rsData)return;rsData=window.rsgData;if(!rsData){setTimeout(rsInit,50);return;}
  document.querySelectorAll('#rs-os button').forEach(function(b){b.onclick=function(){rsOS=b.dataset.os;document.querySelectorAll('#rs-os button').forEach(function(x){x.classList.remove('active');});b.classList.add('active');rsFill();};});
  document.querySelectorAll('#rs-type button').forEach(function(b){b.onclick=function(){rsType=b.dataset.type;document.querySelectorAll('#rs-type button').forEach(function(x){x.classList.remove('active');});b.classList.add('active');rsFill();};});
  var ss=$('#rs-shell-sel');ss.innerHTML=(rsData.shells||[]).map(function(s){return '<option>'+s+'</option>';}).join('');ss.value='bash';
  var ls=$('#rs-listener-sel');ls.innerHTML=(rsData.listenerCommands||[]).map(function(x){return '<option value="'+x[0]+'">'+x[0]+'</option>';}).join('');ls.value='nc';
  ['rs-ip','rs-port','rs-shell-sel','rs-listener-sel'].forEach(function(id){var e=$('#'+id);e.addEventListener('keyup',rsGen);e.addEventListener('change',rsGen);});
  $('#rs-enc').addEventListener('change',rsGen);$('#rs-name').addEventListener('change',rsGen);
  $('#rs-copy').onclick=function(){copyText($('#rs-shell').textContent);};$('#rs-lcopy').onclick=function(){copyText($('#rs-listener').textContent);};
  $('#rs-raw').onclick=function(){append($('#rs-shell').textContent);show('console');};
  rsFill();}
function rsFilter(){return rsData.reverseShellCommands.filter(function(p){return p.meta.indexOf(rsType)>=0&&(rsOS==='all'||p.meta.indexOf(rsOS)>=0);});}
function rsFill(){var list=rsFilter();var sel=$('#rs-name');var cur=sel.value;sel.innerHTML=list.map(function(p){return '<option value="'+p.name+'">'+p.name+'</option>';}).join('');if(cur&&list.some(function(p){return p.name===cur;}))sel.value=cur;rsGen();}
function rsGen(){var name=$('#rs-name').value;var p=rsData.reverseShellCommands.filter(function(x){return x.name===name&&x.meta.indexOf(rsType)>=0;})[0];if(!p){$('#rs-shell').textContent='';$('#rs-listener').textContent='';return;}
  var ip=$('#rs-ip').value,port=$('#rs-port').value,enc=$('#rs-enc').value;var shell=p.command;
  var hasShell=shell.indexOf('{shell}')>=0;$('#rs-shell-field').style.display=hasShell?'flex':'none';
  var sh=$('#rs-shell-sel').value||'bash';
  var cmd=shell.replace(/\{shell\}/g,sh).replace(/\{ip\}/g,ip).replace(/\{port\}/g,port);
  $('#rs-shell').textContent=rsEnc(cmd,enc);
  var lname=$('#rs-listener-sel').value;var lp=rsData.listenerCommands.filter(function(x){return x[0]===lname;})[0];
  var lis=lp?lp[1]:'nc -lvnp {port}';
  lis=lis.replace(/\{port\}/g,port).replace(/\{ip\}/g,ip).replace(/\{payload\}/g,name).replace(/\{type\}/g,rsType);
  $('#rs-listener').textContent=lis;}
function rsEnc(c,e){if(e==='url')return encodeURIComponent(c);if(e==='doubleurl')return encodeURIComponent(encodeURIComponent(c));if(e==='base64')return btoa(unescape(encodeURIComponent(c)));return c;}
function loadRevShell(){rsInit();}
function copyText(t){navigator.clipboard&&navigator.clipboard.writeText(t);toast('copied');}
function loadFiles(){api('/api/files').then(function(f){var h='';f.forEach(function(x){var n=x.dir?x.name+'/':x.name;var sz=x.dir?'':fmtSize(x.size);h+='<div class="'+(x.dir?'d':'f')+'" data-file="'+x.path+'" data-dir="'+x.dir+'" style="cursor:pointer;padding:1px 0">'+n+'  <span class="dim">'+sz+'</span></div>';});$('#tree').innerHTML=h||'<div class="dim">empty</div>';$('#fileview').style.display='none';});}
function fmtSize(n){if(n<1024)return n+'B';if(n<1048576)return (n/1024).toFixed(1)+'K';return (n/1048576).toFixed(1)+'M';}
function openFile(p){api('/api/file?path='+encodeURIComponent(p)).then(function(j){var v=$('#fileview');v.style.display='block';v.textContent=j.error?('error: '+j.error):(j.content||'(empty)');});}
function runCmd(c){inp.value=c;run();}
document.addEventListener('click',function(e){var el=e.target.closest('[data-cmd],[data-out],[data-file]');if(!el)return;if(el.dataset.cmd)runCmd(el.dataset.cmd);else if(el.dataset.out)showOut(el.dataset.out);else if(el.dataset.file&&el.dataset.dir==='false')openFile(el.dataset.file);});
function stats(){api('/api/modules').then(function(cats){var n=0;cats.forEach(function(c){c.tools.forEach(function(t){if(t.installed)n++;});});$('#st-tools').textContent=n;});api('/api/sessions').then(function(s){$('#st-sess').textContent=s.length;});api('/api/jobs').then(function(j){var r=0;j.forEach(function(x){if(x.running)r++;});$('#st-jobs').textContent=r;});}
$('#modfilter').addEventListener('keyup',loadMods);
function applyTheme(t){var L=t==='light';var m={'--bg':L?'#f3ead3':'#272e33','--panel':L?'#efebd4':'#2b3339','--panel2':L?'#e6e0c3':'#323c41','--fg':L?'#5c6a72':'#d3c6aa','--dim':L?'#939f91':'#859289','--line':L?'#d8d3ba':'#3d484e','--acc':L?'#8da101':'#a7c080','--acc2':L?'#4c7a6d':'#83c092'};for(var k in m)document.documentElement.style.setProperty(k,m[k]);localStorage.setItem('theme',t);}
$('#theme').onclick=function(){var cur=localStorage.getItem('theme')||'dark';applyTheme(cur==='dark'?'light':'dark');};
if(localStorage.getItem('theme'))applyTheme(localStorage.getItem('theme'));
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
	http.HandleFunc("/api/files", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, apiFiles()) })
	http.HandleFunc("/js/data.js", func(w http.ResponseWriter, r *http.Request) {
		data, _ := webAssets.ReadFile("web/js/data.js")
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Write(data)
	})
	http.HandleFunc("/api/file", func(w http.ResponseWriter, r *http.Request) {
		rel := r.URL.Query().Get("path")
		root := workDir()
		full := filepath.Join(root, rel)
		if !strings.HasPrefix(full, root) {
			writeJSON(w, map[string]string{"error": "path outside workdir"})
			return
		}
		data, err := os.ReadFile(full)
		if err != nil {
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, map[string]string{"content": string(data)})
	})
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
