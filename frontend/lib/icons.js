import { html } from './html.js';

export const ICONS = {
  overview: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  live: 'M3 12h4l3-8 4 16 3-8h4',
  prealert: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z',
  discovery: 'M12 3a9 9 0 1 0 9 9M12 7a5 5 0 1 0 5 5M12 12l6-6',
  findings: 'M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01',
  investigation: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4',
  paths: 'M5 6a2 2 0 1 0 4 0 2 2 0 0 0-4 0zM15 12a2 2 0 1 0 4 0 2 2 0 0 0-4 0zM5 18a2 2 0 1 0 4 0 2 2 0 0 0-4 0zM9 7l6 4M9 17l6-4',
  network: 'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4',
  agents: 'M7 8h10v9H7zM12 4v4M4 12h3M17 12h3M10 12h.01M14 12h.01M9 20h6',
  approvals: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM8 12l3 3 5-6',
  baseline: 'M3 17l5-5 4 3 8-9M3 21h18',
  behaviour: 'M6 7a3 3 0 1 0 6 0 3 3 0 1 0-6 0M3 20a6 6 0 0 1 12 0M15 15l2.5-2.5 2 2L22 12',
  identitypaths: 'M4 6a2 2 0 1 0 4 0 2 2 0 1 0-4 0M2 13a4 4 0 0 1 8 0M10 6h5l3 3M18 9v6M14 19h4a2 2 0 0 0 2-2M12 15l2 4',
  intel: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
  kb: 'M5 4.5A1.5 1.5 0 0 1 6.5 3H19v14H6.5A1.5 1.5 0 0 0 5 18.5v-14zM5 18.5A1.5 1.5 0 0 0 6.5 20H19M9 7.5h6M9 11h4',
  decoy: 'M12 3a4 4 0 0 0-4 4v3H6v10h12V10h-2V7a4 4 0 0 0-4-4zM12 14v3',
  moving: 'M4 12a8 8 0 0 1 14-5l2-2v6h-6l2-2a5 5 0 0 0-9 3M20 12a8 8 0 0 1-14 5l-2 2v-6h6l-2 2a5 5 0 0 0 9-3',
  bound: 'M5 5h14v14H5zM9 12h6',
  patching: 'M14 5a4.5 4.5 0 0 0 5 6l-8 8a2.1 2.1 0 0 1-3-3l8-8a4.5 4.5 0 0 0-2-3z',
  logs: 'M6 3h9l4 4v14H6zM14 3v5h5M9 12h7M9 16h7',
  incidents: 'M12 3l9 16H3zM12 10v4M12 17h.01',
  onboarding: 'M7 18a4 4 0 0 1-.6-7.96A6 6 0 0 1 18 9.6a4.2 4.2 0 0 1-.6 8.4z',
  lock: 'M7 10V7a5 5 0 0 1 10 0v3M5 10h14v10H5z',
  sun: 'M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M5 19l1.5-1.5M17.5 6.5L19 5',
  moon: 'M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z',
  play: 'M7.5 4.5l13 7.5-13 7.5z',
  pause: 'M7 5h3.5v14H7zM13.5 5H17v14h-3.5z',
  refresh: 'M3 12a9 9 0 0 1 15-6.7L21 8M21 3v5h-5M21 12a9 9 0 0 1-15 6.7L3 16M3 21v-5h5',
  cloud: 'M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z',
  sparkles: 'M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z',
  terminal: 'M4 17l6-6-6-6M12 19h8',
  sideCollapse: 'M4 5h16v14H4zM9 5v14M16 9.5L13.5 12l2.5 2.5',
  sideExpand: 'M4 5h16v14H4zM9 5v14M13.5 9.5L16 12l-2.5 2.5',
  chevrons: 'M8 9.5l4-4 4 4M8 14.5l4 4 4-4',
  check: 'M5 12.5l4.5 4.5L19 7.5',
  plus: 'M12 5v14M5 12h14',
  layers: 'M12 4l8.5 4.5L12 13 3.5 8.5zM3.5 13L12 17.5 20.5 13',
  settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1.03 1.41 1.15H21a2 2 0 1 1 0 4h-.09c-.64.12-1.15.55-1.41 1.15z',
};

const FILLABLE_ICONS = new Set(['overview', 'prealert', 'onboarding', 'cloud', 'play', 'pause', 'moon', 'sparkles']);
const DIRECTIONAL_ICONS = new Set(['baseline', 'kb', 'logs', 'play']);

export function Icon({ name, className = '' }) {
  const d = ICONS[name] || ICONS.overview;
  const cls = [
    'ic',
    FILLABLE_ICONS.has(name) ? 'ic-fillable' : '',
    DIRECTIONAL_ICONS.has(name) ? 'ic-dir' : '',
    className,
  ]
    .filter(Boolean)
    .join(' ');
  return html`
    <svg className=${cls} viewBox="0 0 24 24" aria-hidden="true">
      ${name === 'sun' ? html`<circle cx="12" cy="12" r="4" />` : null}
      <path d=${d} />
    </svg>
  `;
}

export function BrandMark() {
  return html`
    <span className="brand-mark">
      <svg viewBox="0 0 24 24" aria-hidden="true">
        <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" />
        <path d="M9 12l2 2 4-4" />
      </svg>
    </span>
  `;
}
