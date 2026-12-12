(function () {
  // Active-page highlighting (also lights up the group label's items).
  const path = location.pathname.split('/').pop() || 'index.html';
  document.querySelectorAll('nav a[data-page]').forEach(a => {
    if (a.getAttribute('data-page') === path) a.classList.add('active');
  });

  // Grouped nav dropdowns: hover opens on fine pointers, click/tap toggles
  // (native <details>), Escape or an outside click closes, and opening one
  // group closes the others.
  const groups = document.querySelectorAll('.nav-group details');
  const finePointer = window.matchMedia('(hover: hover)').matches;
  groups.forEach(group => {
    const li = group.closest('.nav-group');
    if (finePointer) {
      li.addEventListener('mouseenter', () => group.open = true);
      li.addEventListener('mouseleave', () => { group.open = false; });
    }
    group.addEventListener('toggle', () => {
      if (group.open) groups.forEach(other => { if (other !== group) other.open = false; });
    });
  });
  document.addEventListener('click', e => {
    if (!e.target.closest('.nav-group')) groups.forEach(g => { g.open = false; });
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') groups.forEach(g => { g.open = false; });
  });
})();
