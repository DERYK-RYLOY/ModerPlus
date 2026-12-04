// ModerPlus showcase — tiny, no dependencies.
(function () {
  // scroll reveal
  var reveals = document.querySelectorAll('.reveal');
  if ('IntersectionObserver' in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) { if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); } });
    }, { threshold: 0.12 });
    reveals.forEach(function (el) { io.observe(el); });
  } else {
    reveals.forEach(function (el) { el.classList.add('in'); });
  }

  // safety net: reveal anything still hidden shortly after load
  window.addEventListener('load', function () {
    setTimeout(function () { reveals.forEach(function (el) { el.classList.add('in'); }); }, 1200);
  });
})();
