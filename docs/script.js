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
