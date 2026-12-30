// Central CSS-variable theme & appearance engine for SweeperWin.
// Updates :root immediately with zero page reload and persists a small
// pre-paint cache in localStorage to eliminate startup theme flash.

export const ACCENT_PRESETS = [
  { id: 'blue', label: 'Mavi', hex: '#38BDF8' },
  { id: 'emerald', label: 'Zümrüt', hex: '#10B981' },
  { id: 'violet', label: 'Mor', hex: '#8B5CF6' },
  { id: 'amber', label: 'Amber', hex: '#F59E0B' },
  { id: 'red', label: 'Kırmızı', hex: '#EF4444' },
  { id: 'silver', label: 'Gümüş', hex: '#94A3B8' },
];

export const DEFAULT_APPEARANCE = {
  themeMode: 'dark', // dark | light | amoled | system
  accentColor: '#38BDF8',
  surfaceStyle: 'translucent', // flat | translucent
  density: 'comfortable', // comfortable | compact
  reduceMotion: false,
};

const STORAGE_KEY = 'sweeperwin_appearance';

export function parseStrictHex(raw) {
  const s = String(raw || '').trim();
  const body = s.startsWith('#') ? s.slice(1) : s;
  if (/^[0-9a-fA-F]{6}$/.test(body)) {
    return `#${body.toUpperCase()}`;
  }
  return null;
}

export function normalizeHex(raw) {
  return parseStrictHex(raw) ?? DEFAULT_APPEARANCE.accentColor;
}

function hexToRgb(hex) {
  const clean = normalizeHex(hex).slice(1);
  return {
    r: parseInt(clean.slice(0, 2), 16),
    g: parseInt(clean.slice(2, 4), 16),
    b: parseInt(clean.slice(4, 6), 16),
  };
}

function rgbToHex(r, g, b) {
  const clamp = (v) => Math.max(0, Math.min(255, Math.round(v)));
  const toH = (v) => clamp(v).toString(16).padStart(2, '0');
  return `#${toH(r)}${toH(g)}${toH(b)}`.toUpperCase();
}

function relativeLuminance({ r, g, b }) {
  const toLin = (c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * toLin(r) + 0.7152 * toLin(g) + 0.0722 * toLin(b);
}

function contrastRatio(rgbA, rgbB) {
  const lumA = relativeLuminance(rgbA);
  const lumB = relativeLuminance(rgbB);
  const lighter = Math.max(lumA, lumB);
  const darker = Math.min(lumA, lumB);
  return (lighter + 0.05) / (darker + 0.05);
}

const WHITE_RGB = { r: 255, g: 255, b: 255 };
const LIGHT_INK_RGB = { r: 15, g: 23, b: 42 };

export function computeAccentPalette(hex) {
  const norm = normalizeHex(hex);
  const rgb = hexToRgb(norm);
  const lum = relativeLuminance(rgb);

  // Foreground text placed directly on top of the accent color (buttons/switches)
  const onPrimary = lum > 0.42 ? '#090A0D' : '#FFFFFF';
  const hover = rgbToHex(
    ...(lum > 0.5
      ? [rgb.r * 0.88, rgb.g * 0.88, rgb.b * 0.88]
      : [rgb.r + (255 - rgb.r) * 0.14, rgb.g + (255 - rgb.g) * 0.14, rgb.b + (255 - rgb.b) * 0.14]),
  );

  // Loop/darken lightPrimary step-by-step until WCAG AA >= 4.5:1 against #FFFFFF
  let lr = rgb.r;
  let lg = rgb.g;
  let lb = rgb.b;
  let lightPrimary = norm;
  for (let i = 0; i < 64; i++) {
    const candidateRgb = hexToRgb(lightPrimary);
    if (contrastRatio(candidateRgb, WHITE_RGB) >= 4.5) break;
    lr *= 0.92;
    lg *= 0.92;
    lb *= 0.92;
    let nextHex = rgbToHex(lr, lg, lb);
    if (nextHex === lightPrimary) {
      lr = Math.max(0, Math.floor(lr) - 1);
      lg = Math.max(0, Math.floor(lg) - 1);
      lb = Math.max(0, Math.floor(lb) - 1);
      nextHex = rgbToHex(lr, lg, lb);
    }
    lightPrimary = nextHex;
    if (lightPrimary === '#000000') break;
  }
  const lightRgb = hexToRgb(lightPrimary);
  const lightOnPrimary = contrastRatio(lightRgb, WHITE_RGB) >= contrastRatio(lightRgb, LIGHT_INK_RGB)
    ? '#FFFFFF'
    : '#0F172A';

  // Ensure readable accent text/icon tone on dark/AMOLED backgrounds
  const darkPrimary = lum < 0.16
    ? rgbToHex(
        rgb.r + (255 - rgb.r) * 0.35,
        rgb.g + (255 - rgb.g) * 0.35,
        rgb.b + (255 - rgb.b) * 0.35,
      )
    : norm;

  return {
    base: norm,
    onPrimary,
    hover,
    soft: `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 0.14)`,
    softStrong: `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 0.22)`,
    border: `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 0.34)`,
    halo: `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 0.18)`,
    haloFade: `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 0.04)`,
    lightPrimary,
    lightOnPrimary,
    darkPrimary,
    darkOnPrimary: relativeLuminance(hexToRgb(darkPrimary)) > 0.42 ? '#090A0D' : '#FFFFFF',
  };
}

let mediaQuery = null;
let lastAppearance = { ...DEFAULT_APPEARANCE };

export function resolveEffectiveMode(mode) {
  if (mode === 'light') return 'light';
  if (mode === 'amoled') return 'amoled';
  if (mode === 'system') {
    const prefersDark = typeof window !== 'undefined'
      && window.matchMedia
      && window.matchMedia('(prefers-color-scheme: dark)').matches;
    return prefersDark ? 'dark' : 'light';
  }
  return 'dark';
}

export function applyAppearance(input = {}, persistLocal = true) {
  const next = {
    themeMode: ['dark', 'light', 'amoled', 'system'].includes(input.themeMode)
      ? input.themeMode
      : DEFAULT_APPEARANCE.themeMode,
    accentColor: normalizeHex(input.accentColor || DEFAULT_APPEARANCE.accentColor),
    surfaceStyle: input.surfaceStyle === 'flat' ? 'flat' : 'translucent',
    density: input.density === 'compact' ? 'compact' : 'comfortable',
    reduceMotion: Boolean(input.reduceMotion),
  };
  lastAppearance = next;

  const effective = resolveEffectiveMode(next.themeMode);
  const html = document.documentElement;
  if (effective === 'light') {
    html.classList.remove('dark');
  } else {
    html.classList.add('dark');
  }
  html.removeAttribute('data-theme');
  html.setAttribute('data-theme-mode', effective);
  html.setAttribute('data-surface', next.surfaceStyle);
  html.setAttribute('data-density', next.density);
  html.setAttribute('data-reduce-motion', next.reduceMotion ? 'true' : 'false');

  const pal = computeAccentPalette(next.accentColor);
  const style = html.style;
  style.setProperty('--sw-accent', effective === 'light' ? pal.lightPrimary : pal.darkPrimary);
  style.setProperty('--sw-accent-fg', effective === 'light' ? pal.lightOnPrimary : pal.darkOnPrimary);
  style.setProperty('--sw-accent-hover', pal.hover);
  style.setProperty('--sw-accent-soft', pal.soft);
  style.setProperty('--sw-accent-soft-strong', pal.softStrong);
  style.setProperty('--sw-accent-border', pal.border);
  style.setProperty('--sw-accent-halo', pal.halo);
  style.setProperty('--sw-accent-halo-fade', pal.haloFade);

  // Sync Tailwind v4 @theme tokens dynamically so every view & modal adapts instantaneously
  style.setProperty('--color-dark-primary', pal.darkPrimary);
  style.setProperty('--color-dark-on-primary', pal.darkOnPrimary);
  style.setProperty('--color-dark-primary-container', pal.darkPrimary);
  style.setProperty('--color-dark-on-primary-container', pal.darkOnPrimary);
  style.setProperty('--color-light-primary', pal.lightPrimary);
  style.setProperty('--color-light-on-primary', pal.lightOnPrimary);
  style.setProperty('--color-light-primary-container', pal.lightPrimary);
  style.setProperty('--color-light-on-primary-container', pal.lightOnPrimary);

  const logo = document.getElementById('brand-logo');
  if (logo) {
    logo.src = effective === 'light'
      ? '/assets/logos/logo-light.png'
      : '/assets/logos/logo-dark.png';
  }

  if (persistLocal) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
      localStorage.setItem('sweeperwin_theme', effective === 'light' ? 'beyaz' : 'siyah');
    } catch (_) {}
  }

  // Keep OS theme listener active when 'system' mode is selected
  if (typeof window !== 'undefined' && window.matchMedia && !mediaQuery) {
    mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = () => {
      if (lastAppearance.themeMode === 'system') {
        applyAppearance(lastAppearance, false);
      }
    };
    if (mediaQuery.addEventListener) mediaQuery.addEventListener('change', onChange);
    else if (mediaQuery.addListener) mediaQuery.addListener(onChange);
  }

  return effective;
}

export function loadCachedAppearance() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      return { ...DEFAULT_APPEARANCE, ...parsed };
    }
  } catch (_) {}
  return { ...DEFAULT_APPEARANCE };
}
