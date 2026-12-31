/* ALQANAS Theme Controller — Offline, zero-FOUC, localStorage-persisted */
(function () {
  var STORAGE_KEY = 'alqanas_theme';

  function getInitialTheme() {
    try {
      var saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === 'light' || saved === 'dark') return saved;
    } catch (e) {}
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
      return 'light';
    }
    return 'dark';
  }

  function syncBgNode(theme) {
    var bg = document.getElementById('alqanasBg');
    if (bg) {
      bg.className = theme === 'light' ? 'alqanas-bg-light' : 'alqanas-bg-dark';
    }
  }

  function syncButtons(theme) {
    var nextLabel = theme === 'light' ? 'التبديل إلى الوضع الليلي' : 'التبديل إلى الوضع النهاري';
    var btns = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].setAttribute('aria-pressed', theme === 'light' ? 'true' : 'false');
      btns[i].setAttribute('aria-label', nextLabel);
      btns[i].setAttribute('title', nextLabel);
    }
  }

  function applyTheme(theme, persist) {
    var t = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', t);
    document.documentElement.style.colorScheme = t;
    syncBgNode(t);
    syncButtons(t);
    if (persist) {
      try { window.localStorage.setItem(STORAGE_KEY, t); } catch (e) {}
    }
  }

  // Execute synchronously in <head> to prevent flash of wrong theme
  var initial = getInitialTheme();
  applyTheme(initial, false);

  window.alqanasTheme = {
    get: function () {
      return document.documentElement.getAttribute('data-theme') || 'dark';
    },
    set: function (theme) {
      applyTheme(theme, true);
    },
    toggle: function () {
      applyTheme(this.get() === 'light' ? 'dark' : 'light', true);
    }
  };

  function bindAll() {
    syncBgNode(window.alqanasTheme.get());
    syncButtons(window.alqanasTheme.get());
    var btns = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < btns.length; i++) {
      if (btns[i].dataset.aqThemeBound === '1') continue;
      btns[i].dataset.aqThemeBound = '1';
      btns[i].addEventListener('click', function () {
        window.alqanasTheme.toggle();
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bindAll);
  } else {
    bindAll();
  }

  // Sync across open tabs/windows
  window.addEventListener('storage', function (e) {
    if (e.key === STORAGE_KEY && (e.newValue === 'light' || e.newValue === 'dark')) {
      applyTheme(e.newValue, false);
    }
  });

  // Mobile Command Rail Drawer Controller
  window.alqanasCloseRail = function () {
    var r = document.getElementById('commandRail');
    var b = document.getElementById('railBackdrop');
    if (r) r.classList.remove('mobile-open');
    if (b) b.classList.remove('open');
  };

  window.alqanasToggleRail = function (force) {
    var r = document.getElementById('commandRail');
    var b = document.getElementById('railBackdrop');
    if (!r) return;
    var next = typeof force === 'boolean' ? force : !r.classList.contains('mobile-open');
    r.classList.toggle('mobile-open', next);
    if (b) b.classList.toggle('open', next);
  };

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
      window.alqanasCloseRail();
    }
  });
})();
