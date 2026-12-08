(() => {
  const storageKey = 'callhome-theme';
  const root = document.documentElement;
  const darkQuery = window.matchMedia?.('(prefers-color-scheme: dark)');

  function readStoredTheme() {
    try {
      const value = window.localStorage.getItem(storageKey);
      return value === 'dark' || value === 'light' ? value : null;
    } catch {
      return null;
    }
  }

  let manualTheme = readStoredTheme();

  function resolveEffectiveTheme() {
    if (manualTheme) {
      return manualTheme;
    }
    return darkQuery?.matches ? 'dark' : 'light';
  }

  function applyTheme(theme) {
    if (theme === 'dark' || theme === 'light') {
      root.dataset.theme = theme;
    } else {
      delete root.dataset.theme;
    }
  }

  if (manualTheme) {
    applyTheme(manualTheme);
  }

  const sunSvg =
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="square" aria-hidden="true"><circle cx="8" cy="8" r="3"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M12.6 3.4l-1.4 1.4M4.8 11.2l-1.4 1.4"/></svg>';
  const moonSvg =
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="square" aria-hidden="true"><path d="M13.2 10.4A5.5 5.5 0 0 1 5.6 2.8a5.5 5.5 0 1 0 7.6 7.6Z"/></svg>';

  function syncToggleButton() {
    const btn = document.getElementById('theme-toggle');
    if (!btn) {
      return;
    }
    const isDark = resolveEffectiveTheme() === 'dark';
    btn.setAttribute('aria-pressed', String(isDark));
    btn.setAttribute('aria-label', isDark ? 'Switch to light mode' : 'Switch to dark mode');
    btn.innerHTML = `${isDark ? sunSvg : moonSvg}<span>${isDark ? 'LIGHT' : 'DARK'}</span>`;
  }

  document.addEventListener('DOMContentLoaded', () => {
    syncToggleButton();
    const btn = document.getElementById('theme-toggle');
    btn?.addEventListener('click', () => {
      const next = resolveEffectiveTheme() === 'dark' ? 'light' : 'dark';
      manualTheme = next;
      try {
        window.localStorage.setItem(storageKey, next);
      } catch {
        // Storage disabled in private browsing; retain manualTheme in memory.
      }
      applyTheme(next);
      syncToggleButton();
    });
  });

  darkQuery?.addEventListener?.('change', () => {
    if (!manualTheme) {
      applyTheme(null);
      syncToggleButton();
    }
  });
})();
