(function () {
  // Active-page highlighting (also lights up the group label's items).
  const path = location.pathname.split('/').pop() || 'index.html';
  document.querySelectorAll('nav a[data-page]').forEach(a => {
    if (a.getAttribute('data-page') === path) a.classList.add('active');
  });

  // Grouped nav dropdowns. Two ways in, neither may fight the user:
  //  - fine pointers: hover opens, leaving schedules a delayed close
  //    (250ms grace for diagonal moves toward the panel; cancelled by
  //    re-entering, and skipped while focus is inside the menu).
  //  - click/touch/keyboard: native <details> toggle on the summary.
  // A click on a hover-opened summary must not toggle it shut — that was
  // "the menu vanishes before I can select anything" — so while hover
  // owns the menu, summary clicks are absorbed. Only one group stays open.
  const groups = document.querySelectorAll('.nav-group details');
  const finePointer = window.matchMedia('(hover: hover)').matches;
  groups.forEach(group => {
    const li = group.closest('.nav-group');
    let closeTimer = null;
    const cancelClose = () => { clearTimeout(closeTimer); closeTimer = null; };

    if (finePointer) {
      li.addEventListener('mouseenter', () => {
        cancelClose();
        li.dataset.hover = '1';
        group.open = true;
      });
      li.addEventListener('mouseleave', () => {
        li.dataset.hover = '';
        closeTimer = setTimeout(() => {
          // Focus on the summary itself (from the absorbed click above)
          // must not pin the menu open; only focus among the menu items
          // (keyboard navigation in progress) holds it.
          const menu = li.querySelector('.dropdown');
          if (!menu || !menu.contains(document.activeElement)) group.open = false;
        }, 250);
      });
      group.querySelector('summary').addEventListener('click', e => {
        if (li.dataset.hover) e.preventDefault();
      });
    }
    group.addEventListener('toggle', () => {
      if (group.open) {
        cancelClose();
        groups.forEach(other => { if (other !== group) other.open = false; });
      }
    });
  });
  document.addEventListener('click', e => {
    if (!e.target.closest('.nav-group')) groups.forEach(g => { g.open = false; });
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') groups.forEach(g => { g.open = false; });
  });
})();
