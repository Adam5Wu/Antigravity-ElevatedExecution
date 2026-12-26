/* global getComputedStyle */
function parseColorRgb(raw) {
  const s = String(raw || '').trim();
  const hex = s.match(/^#([0-9a-f]{3}|[0-9a-f]{6})$/i);
  if (hex) {
    const d = hex[1].length === 3 ? hex[1].replace(/./g, (c) => c + c) : hex[1];
    return [parseInt(d.slice(0, 2), 16) / 255, parseInt(d.slice(2, 4), 16) / 255, parseInt(d.slice(4, 6), 16) / 255];
  }
  const nums = (s.match(/[\d.]+/g) || []).map(Number);
  if (nums.length < 3) return null;
  const scale = s.startsWith('color(') ? 1 : 255;
  return nums.slice(0, 3).map((v) => v / scale);
}

export function initThemeSync() {
  let themeProbe = null;
  function syncThemeScheme() {
    const rootStyle = getComputedStyle(document.documentElement);
    let rgb = parseColorRgb(rootStyle.getPropertyValue?.('--background'));
    if (!rgb) {
      if (!themeProbe) {
        themeProbe = document.createElement('span');
        themeProbe.style.cssText = 'position:absolute;visibility:hidden;pointer-events:none;color:var(--background, #f7f7f8)';
        document.documentElement.appendChild(themeProbe);
      }
      rgb = parseColorRgb(getComputedStyle(themeProbe).color);
    }
    if (!rgb) return;
    const [r, g, b] = rgb;
    const theme = 0.2126 * r + 0.7152 * g + 0.0722 * b < 0.5 ? 'dark' : 'light';
    if (document.documentElement.dataset.theme !== theme) {
      document.documentElement.dataset.theme = theme;
    }
  }

  syncThemeScheme();
  new MutationObserver(syncThemeScheme).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ['style'],
  });
}
