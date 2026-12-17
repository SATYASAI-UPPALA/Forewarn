import { html } from '../lib/html.js';
import { Icon } from '../lib/icons.js';
import { FN, STATES } from '../data/demoData.js';
import { sevKey } from '../lib/format.js';

export function PanelHead({ title, sub, end }) {
  return html`
    <div className="panel-head">
      <h2>${title}</h2>
      ${sub ? html`<span className="sub">${sub}</span>` : null}
      ${end ? html`<span className="end">${end}</span>` : null}
    </div>
  `;
}

export function Panel({ title, sub, end, className = '', children }) {
  return html`
    <div className=${`panel ${className}`.trim()}>
      ${title ? html`<${PanelHead} title=${title} sub=${sub} end=${end} />` : null}
      ${children}
    </div>
  `;
}

export function KpiCard({ label, value, unit, tone = '', foot, viz }) {
  return html`
    <div className="kpi">
      <span className="label">${label}</span>
      <div className="kpi-main">
        <span className=${`value num ${tone}`.trim()}>
          ${value}
          ${unit ? html`<small>${unit}</small>` : null}
        </span>
        ${viz || null}
      </div>
      ${foot ? html`<span className="foot">${foot}</span>` : null}
    </div>
  `;
}

export function EmptyState({ text }) {
  return html`<p className="empty">${text}</p>`;
}

export function StatePill({ state }) {
  const label = (STATES[state] && STATES[state].label) || state;
  return html`<span className=${`pill st-${state}`}>${label}</span>`;
}

export function SeverityPill({ severity }) {
  const k = sevKey(severity);
  return html`<span className=${`pill sev-${k}`}>${k}</span>`;
}

export function GaugeViz({ value }) {
  const tone = value >= 80 ? 'var(--s-resolved)' : value >= 60 ? 'var(--s-anomaly)' : 'var(--s-suspected)';
  return html`
    <svg className="viz" width="68" height="40" viewBox="0 0 100 56" aria-hidden="true">
      <path d="M10 50A40 40 0 0 1 90 50" fill="none" stroke="var(--panel-3)" strokeWidth="10" strokeLinecap="round" />
      <path
        d="M10 50A40 40 0 0 1 90 50"
        fill="none"
        stroke=${tone}
        strokeWidth="10"
        strokeLinecap="round"
        strokeDasharray=${`${(value / 100) * 125.7} 200`}
      />
    </svg>
  `;
}

export function SparklineViz({ values }) {
  if (!values || values.length < 2) return null;
  const max = Math.max(...values, 1);
  const pts = values.map((v, i) => `${((i / (values.length - 1)) * 88 + 1).toFixed(1)},${(30 - (v / max) * 26).toFixed(1)}`).join(' ');
  return html`
    <svg className="viz" width="90" height="34" viewBox="0 0 90 34" aria-hidden="true">
      <polyline points=${pts} fill="none" stroke="var(--blue)" strokeWidth="2.2" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  `;
}

export function DonutChart({ counts, total }) {
  const keys = ['suspected', 'anomaly', 'predictive', 'confirmed', 'resolved'];
  const C = 2 * Math.PI * 46;
  let off = 0;
  const segs = keys.map((k) => {
    const n = counts[k] || 0;
    const len = total ? (n / total) * C : 0;
    const el = n
      ? html`<circle
          key=${k}
          cx="60"
          cy="60"
          r="46"
          fill="none"
          stroke=${`var(--s-${k})`}
          strokeWidth="14"
          strokeDasharray=${`${len} ${C - len}`}
          strokeDashoffset=${-off}
          transform="rotate(-90 60 60)"
        />`
      : null;
    off += len;
    return el;
  });

  return html`
    <div className="donut">
      <svg width="114" height="114" viewBox="0 0 120 120" role="img" aria-label="Findings by state">
        <circle cx="60" cy="60" r="46" fill="none" stroke="var(--panel-3)" strokeWidth="14" />
        ${segs}
        <text x="60" y="58" textAnchor="middle" fontSize="24" fontWeight="600" fill="var(--text)">${total}</text>
        <text x="60" y="76" textAnchor="middle" fontSize="10" fill="var(--muted)">findings</text>
      </svg>
      <ul>
        ${keys.map(
          (k) => html`
            <li key=${k}>
              <span className=${`st-${k}`}>${STATES[k].label}</span>
              <b className="num">${counts[k] || 0}</b>
            </li>
          `
        )}
      </ul>
    </div>
  `;
}

export function LiveBars({ rows }) {
  const max = Math.max(1, ...rows.map((r) => r[1]));
  return html`
    <div className="bars wide">
      ${rows.map(
        ([label, val, color], idx) => html`
          <div className="bar" key=${idx}>
            <span>${label}</span>
            <span className="track">
              <i style=${{ color: color || 'var(--blue)', width: `${(val / max) * 100}%` }}></i>
            </span>
            <span className="num">${val}</span>
          </div>
        `
      )}
    </div>
  `;
}

export function FnKey() {
  return html`
    <div className="fnkey">
      <b>Colour key</b>
      ${Object.values(FN).map(
        ([name, color]) => html`
          <span key=${name} style=${{ '--c': color }}>${name}</span>
        `
      )}
    </div>
  `;
}

export function LiveBanner({ live, onSync, onOpenSettings, onOpenIngest }) {
  if (!live.ok && !live.err && !live.data) {
    return html`
      <div className="livebar">
        <div className="livebar-main">
          <b>Connecting to live backend</b>
          <span>Establishing SSE & telemetry link to <code>${live.url}</code>...</span>
        </div>
      </div>
    `;
  }
  if (!live.ok) {
    return html`
      <div className="livebar bad">
        <div>
          <b>Cannot reach backend at ${live.url}</b>
          <span> Start it with <code>python backend/run.py</code>. ${live.err ? `(${live.err})` : ''}</span>
        </div>
        <div className="livebar-acts">
          <button className="btn btn-ghost btn-sm" onClick=${onOpenSettings}>Connection settings</button>
        </div>
      </div>
    `;
  }
  const h = live.data && live.data.health;
  if (!h) return null;
  const streamBadge = live.streamStatus === 'streaming'
    ? html`<span className="sse-badge on"><i />SSE live stream</span>`
    : html`<span className="sse-badge"><i />Polling</span>`;
  return html`
    <div className="livebar">
      <div className="livebar-main">
        <b>Live backend</b>
        ${h.engine === 'langgraph' ? html`<span className="pill tone-violet">LangGraph + SqliteSaver</span>` : null}
        ${streamBadge}
        <span>${h.processed} items processed</span>
        <span>Reasoning: ${h.model && h.model.enabled ? h.model.name : 'fixed rules'}</span>
        <span>Actions: ${h.actions === 'live' ? 'live' : 'dry run'}</span>
        <span>Autonomy: ${h.autonomy ? 'on' : 'paused'}</span>
      </div>
      <div className="livebar-acts">
        <button className="btn btn-ghost btn-sm" onClick=${onSync} disabled=${live.syncing}>
          <${Icon} name="refresh" />
          ${live.syncing ? 'Syncing cloud...' : 'Sync cloud'}
        </button>
        <button className="btn btn-sm" onClick=${onOpenIngest}>
          <${Icon} name="terminal" />
          Ingest cloud logs
        </button>
      </div>
    </div>
  `;
}

export function Toast({ message }) {
  return html`
    <div className=${`toast ${message ? 'show' : ''}`} role="status" aria-live="polite">
      ${message}
    </div>
  `;
}
