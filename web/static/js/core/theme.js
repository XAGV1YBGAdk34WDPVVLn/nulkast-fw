const STORAGE_KEY = 'nulkast-theme';
const VALID_THEMES = ['dark', 'light', 'contrast'];

export function resolveInitialTheme() {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved && VALID_THEMES.includes(saved)) return saved;
  } catch (_) {}
  if (window.matchMedia && window.matchMedia('(prefers-contrast: more)').matches) {
    return 'contrast';
  }
  if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
    return 'light';
  }
  return 'dark';
}

export function applyTheme(theme) {
  const next = VALID_THEMES.includes(theme) ? theme : 'dark';
  document.documentElement.dataset.theme = next;
  try {
    localStorage.setItem(STORAGE_KEY, next);
  } catch (_) {}
  document.querySelectorAll('.theme-btn[data-theme-opt]').forEach((btn) => {
    btn.setAttribute('aria-pressed', String(btn.dataset.themeOpt === next));
  });
  window.dispatchEvent(new CustomEvent('nulkast:theme-change', { detail: { theme: next } }));
  return next;
}

export function initThemeSwitcher(container) {
  const current = document.documentElement.dataset.theme || resolveInitialTheme();
  if (!container) return;
  container.innerHTML = `
    <div class="theme-switcher" role="group" aria-label="Color theme">
      <button type="button" class="theme-btn" data-theme-opt="dark" aria-pressed="${current === 'dark'}">Dark</button>
      <button type="button" class="theme-btn" data-theme-opt="light" aria-pressed="${current === 'light'}">Light</button>
      <button type="button" class="theme-btn" data-theme-opt="contrast" aria-pressed="${current === 'contrast'}">Contrast</button>
    </div>`;
  container.addEventListener('click', (e) => {
    const btn = e.target.closest('.theme-btn[data-theme-opt]');
    if (!btn) return;
    applyTheme(btn.dataset.themeOpt);
  });
}
