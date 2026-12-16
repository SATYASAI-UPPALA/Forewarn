import { MON, STATES } from '../data/demoData.js';

export const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : '');
export const words = (s) => String(s || '').replace(/[_-]/g, ' ');
export const clip = (s, n = 150) => {
  const str = String(s || '');
  return str.length > n ? str.slice(0, n).replace(/\s+\S*$/, '') + '...' : str;
};

export function lt(ts) {
  if (!ts) return '';
  const d = new Date(ts * 1000);
  const p = (n) => String(n).padStart(2, '0');
  return `${p(d.getDate())} ${MON[d.getMonth()]} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function lents(e) {
  const entries = Object.entries(e || {});
  return entries.length ? entries.map(([k, v]) => `${k.split('_')[0]}: ${v}`).join(', ') : 'None recorded';
}

export function lverd(a) {
  if (!a || !a.verdict) return 'Not assessed';
  const c = a.confidence != null ? ` (${Number(a.confidence).toFixed(2)})` : '';
  return `${words(cap(a.verdict))}${c}`;
}

export function sevKey(s) {
  const k = String(s || 'low').toLowerCase();
  return ['critical', 'high', 'medium', 'low'].includes(k) ? cap(k) : 'Low';
}

export function stateLabel(state) {
  return (STATES[state] && STATES[state].label) || cap(words(state));
}

export function exportCsv(filename, headerRow, rows) {
  const esc = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""').replace(/^([=+\-@])/, "'$1") + '"';
  const csv = [headerRow.map(esc).join(',')].concat(rows.map((r) => r.map(esc).join(','))).join('\r\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}
