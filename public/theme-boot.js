(function () {
  function hexToRgb(hex) {
    var clean = hex.slice(1);
    return {
      r: parseInt(clean.slice(0, 2), 16),
      g: parseInt(clean.slice(2, 4), 16),
      b: parseInt(clean.slice(4, 6), 16),
    };
  }

  function rgbToHex(r, g, b) {
    function toH(v) {
      var c = Math.max(0, Math.min(255, Math.round(v)));
      var s = c.toString(16);
      return s.length < 2 ? '0' + s : s;
    }
    return ('#' + toH(r) + toH(g) + toH(b)).toUpperCase();
  }

  function relativeLuminance(rgb) {
    function toLin(c) {
      var s = c / 255;
      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    }
    return 0.2126 * toLin(rgb.r) + 0.7152 * toLin(rgb.g) + 0.0722 * toLin(rgb.b);
  }

  function contrastRatio(rgbA, rgbB) {
    var lumA = relativeLuminance(rgbA);
    var lumB = relativeLuminance(rgbB);
    var lighter = Math.max(lumA, lumB);
    var darker = Math.min(lumA, lumB);
    return (lighter + 0.05) / (darker + 0.05);
  }

  try {
    var raw = localStorage.getItem('sweeperwin_appearance');
    var ap = raw ? JSON.parse(raw) : {};
    var mode = ap.themeMode || 'dark';
    var eff = mode === 'system'
      ? (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
      : (mode === 'light' ? 'light' : (mode === 'amoled' ? 'amoled' : 'dark'));
    var h = document.documentElement;
    if (eff === 'light') h.classList.remove('dark');
    else h.classList.add('dark');
    h.setAttribute('data-theme-mode', eff);
    h.setAttribute('data-surface', ap.surfaceStyle === 'flat' ? 'flat' : 'translucent');
    h.setAttribute('data-density', ap.density === 'compact' ? 'compact' : 'comfortable');
    h.setAttribute('data-reduce-motion', ap.reduceMotion ? 'true' : 'false');

    var acc = typeof ap.accentColor === 'string' && /^#[0-9a-fA-F]{6}$/.test(ap.accentColor)
      ? ap.accentColor.toUpperCase()
      : '#38BDF8';
    var rgb = hexToRgb(acc);
    var lum = relativeLuminance(rgb);

    var whiteRgb = { r: 255, g: 255, b: 255 };
    var lightInkRgb = { r: 15, g: 23, b: 42 };
    var lr = rgb.r;
    var lg = rgb.g;
    var lb = rgb.b;
    var lightPrimary = acc;
    for (var i = 0; i < 64; i++) {
      if (contrastRatio(hexToRgb(lightPrimary), whiteRgb) >= 4.5) break;
      lr *= 0.92;
      lg *= 0.92;
      lb *= 0.92;
      var nextHex = rgbToHex(lr, lg, lb);
      if (nextHex === lightPrimary) {
        lr = Math.max(0, Math.floor(lr) - 1);
        lg = Math.max(0, Math.floor(lg) - 1);
        lb = Math.max(0, Math.floor(lb) - 1);
        nextHex = rgbToHex(lr, lg, lb);
      }
      lightPrimary = nextHex;
      if (lightPrimary === '#000000') break;
    }
    var lightRgb = hexToRgb(lightPrimary);
    var lightOnPrimary = contrastRatio(lightRgb, whiteRgb) >= contrastRatio(lightRgb, lightInkRgb)
      ? '#FFFFFF'
      : '#0F172A';

    var darkPrimary = lum < 0.16
      ? rgbToHex(
          rgb.r + (255 - rgb.r) * 0.35,
          rgb.g + (255 - rgb.g) * 0.35,
          rgb.b + (255 - rgb.b) * 0.35
        )
      : acc;
    var darkOnPrimary = relativeLuminance(hexToRgb(darkPrimary)) > 0.42 ? '#090A0D' : '#FFFFFF';
    var hover = rgbToHex(
      lum > 0.5 ? rgb.r * 0.88 : rgb.r + (255 - rgb.r) * 0.14,
      lum > 0.5 ? rgb.g * 0.88 : rgb.g + (255 - rgb.g) * 0.14,
      lum > 0.5 ? rgb.b * 0.88 : rgb.b + (255 - rgb.b) * 0.14
    );

    var s = h.style;
    s.setProperty('--sw-accent', eff === 'light' ? lightPrimary : darkPrimary);
    s.setProperty('--sw-accent-fg', eff === 'light' ? lightOnPrimary : darkOnPrimary);
    s.setProperty('--sw-accent-hover', hover);
    s.setProperty('--sw-accent-soft', 'rgba(' + rgb.r + ',' + rgb.g + ',' + rgb.b + ',0.14)');
    s.setProperty('--sw-accent-soft-strong', 'rgba(' + rgb.r + ',' + rgb.g + ',' + rgb.b + ',0.22)');
    s.setProperty('--sw-accent-border', 'rgba(' + rgb.r + ',' + rgb.g + ',' + rgb.b + ',0.34)');
    s.setProperty('--sw-accent-halo', 'rgba(' + rgb.r + ',' + rgb.g + ',' + rgb.b + ',0.18)');
    s.setProperty('--sw-accent-halo-fade', 'rgba(' + rgb.r + ',' + rgb.g + ',' + rgb.b + ',0.04)');

    s.setProperty('--color-dark-primary', darkPrimary);
    s.setProperty('--color-dark-on-primary', darkOnPrimary);
    s.setProperty('--color-dark-primary-container', darkPrimary);
    s.setProperty('--color-dark-on-primary-container', darkOnPrimary);
    s.setProperty('--color-light-primary', lightPrimary);
    s.setProperty('--color-light-on-primary', lightOnPrimary);
    s.setProperty('--color-light-primary-container', lightPrimary);
    s.setProperty('--color-light-on-primary-container', lightOnPrimary);
  } catch (_) {}
})();
