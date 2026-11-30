(function(){
  var burger = document.getElementById('burger');
  var nav = document.getElementById('nav');
  if (burger && nav) {
    burger.addEventListener('click', function(){
      nav.classList.toggle('open');
    });
    nav.addEventListener('click', function(e){
      if (e.target.tagName === 'A') nav.classList.remove('open');
    });
  }

  var links = document.querySelectorAll('.nav a');
  var sections = [];
  links.forEach(function(a){
    var id = a.getAttribute('href');
    if (id && id.charAt(0) === '#') {
      var el = document.querySelector(id);
      if (el) sections.push({a:a, el:el});
    }
  });

  function onScroll(){
    var y = window.scrollY + 90;
    var current = null;
    sections.forEach(function(s){
      if (s.el.offsetTop <= y) current = s;
    });
    links.forEach(function(a){ a.style.color = ''; });
    if (current) current.a.style.color = 'var(--acc)';
  }
  window.addEventListener('scroll', onScroll, {passive:true});
  onScroll();
})();
(function(){
  var root = document.getElementById('tool-docs-list');
  if (!root) return;
  function slug(s){ return String(s).toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,''); }
  function el(tag, cls, text){ var n=document.createElement(tag); if(cls)n.className=cls; if(text!=null)n.textContent=text; return n; }
  fetch('tools.json').then(function(r){ return r.json(); }).then(function(data){
    data.forEach(function(cat){
      root.appendChild(el('h3','tool-cat',cat.category));
      var grid=el('div','grid');
      (cat.tools||[]).forEach(function(t){
        var a=el('article','card tool-card'); a.id='tool-'+slug(t.name);
        a.appendChild(el('h4','',t.name));
        if(t.desc) a.appendChild(el('p','dim',t.desc));
        if(t.cmd){ var c=el('div','cmd'); c.appendChild(el('code','',t.cmd)); a.appendChild(c); }
        if(t.params && t.params.length){
          var ul=el('ul','params');
          t.params.forEach(function(p){
            var li=el('li');
            li.appendChild(el('code','',p.flag ? p.flag+' '+p.name : p.name));
            if(p.desc) li.appendChild(el('span','dim',' — '+p.desc));
            if(p.default) li.appendChild(el('span','dim',' (default '+p.default+')'));
            if(p.required) li.appendChild(el('span','req',' required'));
            ul.appendChild(li);
          });
          a.appendChild(ul);
        }
        var link=el('a','btn ghost','Open docs'); link.href='#tool-'+slug(t.name); a.appendChild(link);
        grid.appendChild(a);
      });
      root.appendChild(grid);
    });
  }).catch(function(){ root.textContent='Could not load tools.json'; });
})();