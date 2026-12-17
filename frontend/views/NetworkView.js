import { html, React } from '../lib/html.js';
import { NET_PROTECTS, NET_ZONES, getNetworkData } from '../data/networkData.js';
import { lt } from '../lib/format.js';
import { Icon } from '../lib/icons.js';
import { EmptyState, KpiCard, Panel, SeverityPill } from '../components/Common.js';

const { useEffect, useMemo, useRef, useState } = React;

const BEAT_MS = 3600;

// Map geometry
const COL_W = 200;
const COL_GAP = 70;
const NODE_W = 168;
const NODE_H = 46;
const MAP_W = NET_ZONES.length * COL_W + (NET_ZONES.length - 1) * COL_GAP + 40;
const MAP_H = 372;
const ARROW = 8;
const colX = (zone) => 20 + NET_ZONES.findIndex((z) => z.id === zone) * (COL_W + COL_GAP);
const hhmm = (ts) => {
  const d = new Date(ts * 1000);
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
};

const STORY_LEGEND = [['normal', 'Within baseline'], ['hostile', 'Hostile'], ['anomaly', 'Anomalous'], ['predicted', 'Predicted, not yet happened'], ['cut', 'Cut by Forewarn']];
const LIVE_LEGEND = [['normal', 'Allowed'], ['anomaly', 'Partly denied'], ['hostile', 'Involves a flagged address'], ['cut', 'Denied by the network security group']];
const LIVE_BEAT = { id: 'live', title: 'live', nodes: {}, flows: {} };
const POLL_MS = 3000;

// Point at t on a cubic bezier given as [x0, y0, x1, y1, x2, y2, x3, y3]
const bez = (p, t) => {
  const u = 1 - t;
  const f = (a, b, c, d) => u * u * u * a + 3 * u * u * t * b + 3 * u * t * t * c + t * t * t * d;
  return [f(p[0], p[2], p[4], p[6]), f(p[1], p[3], p[5], p[7])];
};

function TrafficMap({ nodes, flows, beat, legend = STORY_LEGEND, compact = false }) {
  const pos = {};
  nodes.forEach((n) => {
    const x = colX(n.zone) + (COL_W - NODE_W) / 2;
    pos[n.id] = { x, cx: x + NODE_W / 2, y: n.y, left: x, right: x + NODE_W, bottom: n.y + NODE_H / 2 };
  });

  const shown = nodes.map((n) => ({ ...n, ...(beat.nodes[n.id] || {}) })).filter((n) => !n.hidden);
  const visible = new Set(shown.map((n) => n.id));

  const edges = flows
    .map((f) => ({ ...f, ...(beat.flows[f.id] || {}) }))
    .filter((f) => f.state && visible.has(f.src) && visible.has(f.dst))
    .map((f) => {
      const a = pos[f.src];
      const b = pos[f.dst];
      let p;
      if (f.route === 'under') {
        const dip = MAP_H - 26;
        p = [a.cx, a.bottom, a.cx, dip, b.cx, dip, b.cx, b.bottom + ARROW];
      } else if (a.x === b.x) {
        const out = a.right + 46;
        p = [a.right, a.y, out, a.y, out, b.y, b.right + ARROW, b.y];
      } else {
        const forward = a.x <= b.x;
        const x1 = forward ? a.right : a.left;
        const x2 = forward ? b.left - ARROW : b.right + ARROW;
        const mid = (x1 + x2) / 2;
        p = [x1, a.y, mid, a.y, mid, b.y, x2, b.y];
      }
      // Live maps have many flows meeting at one node: mark each near its own source and leave the ports to the tables.
      const [mx, my] = bez(p, compact ? 0.22 : 0.5);
      return { ...f, d: `M${p[0]} ${p[1]} C${p[2]} ${p[3]} ${p[4]} ${p[5]} ${p[6]} ${p[7]}`, mx, my, lw: f.label && !compact ? f.label.length * 6.5 + 16 : 0, label: compact ? '' : f.label };
    });

  return html`
    <div>
      <div className="nf-map-wrap">
        <svg className="nf-map" viewBox=${`0 0 ${MAP_W} ${MAP_H}`} role="img" aria-label=${`Traffic between network zones at the ${beat.title} stage`}>
          <defs>
            ${['normal', 'sweep', 'hostile', 'anomaly', 'predicted', 'cut'].map(
              (s) => html`
                <marker key=${s} id=${`nf-arrow-${s}`} viewBox="0 0 10 10" refX="2" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path className=${`nf-arrow nf-${s}`} d="M0 0L10 5L0 10z" />
                </marker>
              `
            )}
          </defs>

          ${NET_ZONES.map(
            (z) => html`
              <g key=${z.id}>
                <rect className=${`nf-zone ${z.id === 'critical' ? 'nf-zone-critical' : ''}`} x=${colX(z.id)} y="10" width=${COL_W} height=${MAP_H - 20} rx="14" />
                <text className="nf-zone-label" x=${colX(z.id) + COL_W / 2} y="38" textAnchor="middle">${z.label}</text>
              </g>
            `
          )}

          ${edges.map(
            (e) => html`
              <path key=${`${beat.id}-${e.id}`} className=${`nf-flow nf-${e.state}`} d=${e.d} markerEnd=${`url(#nf-arrow-${e.state})`} />
            `
          )}

          ${shown.map(
            (n) => html`
              <g key=${n.id} className=${`nf-node ${n.tone ? `nf-${n.tone}` : ''}`}>
                <rect x=${pos[n.id].x} y=${n.y - NODE_H / 2} width=${NODE_W} height=${NODE_H} rx="10" />
                <text className="nf-node-label" x=${pos[n.id].cx} y=${n.y - 3} textAnchor="middle">${n.label}</text>
                <text className="nf-node-sub" x=${pos[n.id].cx} y=${n.y + 13} textAnchor="middle">${n.sub}</text>
              </g>
            `
          )}

          ${edges.map((e) => {
            const cut = e.state === 'cut';
            const ly = cut ? e.my - 22 : e.my;
            return html`
              <g key=${`${beat.id}-${e.id}-l`} className=${`nf-tag nf-${e.state}`}>
                ${cut
                  ? html`
                      <circle cx=${e.mx} cy=${e.my} r="9" />
                      <path d=${`M${e.mx - 3.5} ${e.my - 3.5}l7 7M${e.mx + 3.5} ${e.my - 3.5}l-7 7`} />
                    `
                  : null}
                ${e.label
                  ? html`
                      <rect x=${e.mx - e.lw / 2} y=${ly - 9} width=${e.lw} height="18" rx="9" />
                      <text x=${e.mx} y=${ly + 3.5} textAnchor="middle">${e.label}</text>
                    `
                  : null}
              </g>
            `;
          })}
        </svg>
      </div>
      <div className="nf-legend">
        ${legend.map(([k, text]) => html`<span key=${k}><i className=${`nf-key nf-${k}`}></i>${text}</span>`)}
      </div>
    </div>
  `;
}

function ScenarioNetwork({ tenant, onToast, initialStep }) {
  const data = useMemo(() => getNetworkData(tenant), [tenant]);
  const last = data.beats.length - 1;
  const [step, setStep] = useState(initialStep == null ? last : initialStep);
  const [playing, setPlaying] = useState(false);
  const [rolledBack, setRolledBack] = useState({});
  const k = data.kpis;
  const beat = data.beats[step];

  useEffect(() => {
    if (!playing) return undefined;
    if (step >= last) {
      setPlaying(false);
      return undefined;
    }
    const t = setTimeout(() => setStep((s) => Math.min(s + 1, last)), BEAT_MS);
    return () => clearTimeout(t);
  }, [playing, step, last]);

  const togglePlay = () => {
    if (playing) {
      setPlaying(false);
      return;
    }
    if (step >= last) setStep(0);
    setPlaying(true);
  };

  const rollback = (row) => {
    setRolledBack((s) => ({ ...s, [row.id]: true }));
    if (onToast) onToast(`Rolled back: ${row.action.toLowerCase()} on ${row.target}`);
  };

  return html`
    <div>
      <div className="kpis">
        <${KpiCard} label="Flows analysed (24 h)" value=${k.flows} unit=${k.flowsUnit} foot=${`Across ${k.vnets} virtual networks`} />
        <${KpiCard} label="Network anomalies today" value=${k.anomalies} tone=${k.awaiting ? 'tone-orange' : ''} foot=${`${k.awaiting} waiting for approval`} />
        <${KpiCard} label="Ports open to the internet" value=${k.exposedPorts} tone="tone-amber" foot=${`${k.portsClosed} closed in the last hour`} />
        <${KpiCard} label="Addresses blocked" value=${k.blocked} foot="Each one a reversible deny rule" />
        <${KpiCard} label="Hosts isolated" value=${k.isolated} tone=${k.isolated ? 'tone-red' : ''} foot=${k.isolated ? `${k.isolatedHost} in quarantine` : 'None in quarantine'} />
      </div>

      <div className="g">
        <${Panel}
          className="c12"
          title="An attack stopped on the network"
          sub="Five stages, from an open port to proof that nothing left"
          end=${html`
            <button className="btn btn-sm" onClick=${togglePlay}>
              <${Icon} name=${playing ? 'pause' : 'play'} />
              ${playing ? 'Pause' : step >= last ? 'Replay the attack' : 'Play'}
            </button>
          `}
        >
          <div className="nf-outcome">
            ${data.outcome.map(
              (o) => html`
                <div key=${o.label}>
                  <b className="num">${o.value}</b>
                  <span>${o.label}</span>
                </div>
              `
            )}
          </div>

          <div className="nf-story" role="tablist" aria-label="Stages of the attack">
            ${data.beats.map(
              (b, i) => html`
                <button
                  key=${b.id}
                  role="tab"
                  aria-selected=${i === step}
                  className=${`nf-beat ${i === step ? 'now' : i < step ? 'done' : ''}`}
                  style=${{ '--fc': b.color }}
                  onClick=${() => { setPlaying(false); setStep(i); }}
                >
                  <span className="nf-beat-top">
                    <span className="nf-beat-num">0${i + 1}</span>
                    <span className="nf-beat-time num">${hhmm(b.ts)}</span>
                  </span>
                  <b>${b.title}</b>
                  <span className="nf-beat-tag">${b.tag}</span>
                  ${i === step && playing ? html`<i className="nf-beat-bar" style=${{ animationDuration: `${BEAT_MS}ms` }}></i>` : null}
                </button>
              `
            )}
          </div>

          <div className="nf-caption" style=${{ '--fc': beat.color }}>
            <div>
              <span className="nf-cap-label">What happened</span>
              <p>${beat.what}</p>
            </div>
            <div>
              <span className="nf-cap-label">What Forewarn did</span>
              <p>${beat.did}</p>
            </div>
            <div>
              <span className="nf-cap-label">Seen by</span>
              <p>${beat.agent}<small>${beat.source}</small></p>
            </div>
          </div>

          <${TrafficMap} nodes=${data.nodes} flows=${data.flows} beat=${beat} />
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c12" title="What this layer protects" sub="Four parts of the network, each with its own signal">
          <div className="nf-protects">
            ${data.protects.map(
              (p) => html`
                <div key=${p.id} className="nf-protect" style=${{ '--fc': p.color }}>
                  <span className="nf-protect-ic"><${Icon} name=${p.icon} /></span>
                  <b>${p.name}</b>
                  <span className="nf-protect-scope">${p.scope}</span>
                  <p>${p.against}</p>
                  <dl>
                    <dt>Signal</dt>
                    <dd>${p.signal}</dd>
                  </dl>
                  <span className="nf-protect-now">${p.now}</span>
                </div>
              `
            )}
          </div>
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c12" title="Anomalies" sub="Flows that depart from the 30-day baseline, newest first">
          <div className="logwrap">
            <table className="logs">
              <thead><tr><th>Seen</th><th>Severity</th><th>Type</th><th>Flow</th><th>Why it stands out</th><th>Status</th></tr></thead>
              <tbody>
                ${data.anomalies.map(
                  (a) => html`
                    <tr key=${a.id}>
                      <td className="num">${lt(a.ts)}<small>${a.id}</small></td>
                      <td><${SeverityPill} severity=${a.severity} /></td>
                      <td>${a.type}</td>
                      <td className="nf-mono">${a.src}<small>to ${a.dst}</small></td>
                      <td>${a.detail}</td>
                      <td><span className=${a.tone || 'nf-quiet'}>${a.status}</span></td>
                    </tr>
                  `
                )}
              </tbody>
            </table>
          </div>
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c12" title="Enforcement ledger" sub="Every network change the agents made, who allowed it, and how to undo it">
          <div className="logwrap">
            <table className="logs">
              <thead><tr><th>Time</th><th>Action</th><th>Target</th><th>Allowed by</th><th>Result</th><th></th></tr></thead>
              <tbody>
                ${data.enforcement.map((e) => {
                  const undone = rolledBack[e.id];
                  return html`
                    <tr key=${e.id}>
                      <td className="num">${lt(e.ts)}<small>${e.id}</small></td>
                      <td>${e.action}<small>${e.how}</small></td>
                      <td className="nf-mono">${e.target}</td>
                      <td><small>${e.by}</small></td>
                      <td>
                        ${undone
                          ? html`<span className="nf-quiet">Rolled back</span>`
                          : e.result === 'pending'
                            ? html`<span className="warn">Awaiting approval</span>`
                            : html`<span className="ok">Verified in flow logs</span>`}
                      </td>
                      <td className="nf-act">
                        ${e.result === 'verified' && !undone
                          ? html`<button className="btn btn-ghost btn-sm" onClick=${() => rollback(e)}>Roll back</button>`
                          : null}
                      </td>
                    </tr>
                  `;
                })}
              </tbody>
            </table>
          </div>
        </${Panel}>
      </div>
    </div>
  `;
}

// ------------------------------------------------------------------ live mode: real flows from the backend
const fmtBytes = (n) => {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`;
};
const fmtLag = (s) => (s == null ? 'no flows yet' : s < 90 ? `${s} s behind` : s < 5400 ? `${Math.round(s / 60)} min behind` : `${Math.round(s / 3600)} h behind`);
const ACTION_LABEL = { block_ip: 'Block address', isolate_host: 'Isolate host', close_port: 'Close port', apply_virtual_patch: 'Virtual patch' };

// Connections per minute, allowed stacked under denied. One axis, counts only.
function TrafficSeries({ series }) {
  const W = 720, H = 190, L = 36, R = 6, T = 10, B = 24;
  const peak = Math.max(1, ...series.map((p) => p.flows));
  const step = peak <= 10 ? 5 : peak <= 40 ? 10 : peak <= 100 ? 25 : peak <= 400 ? 100 : 250;
  const top = Math.ceil(peak / step) * step;
  const slot = (W - L - R) / series.length;
  const bw = Math.max(3, slot - 3);
  const y = (v) => T + (H - T - B) * (1 - v / top);
  const hh = (t) => {
    const d = new Date(t * 1000);
    return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  };
  const ticks = [0, top / 2, top];
  const labelAt = [0, Math.floor(series.length / 2), series.length - 1];
  return html`
    <div>
      <div className="nf-legend nf-legend-top">
        <span><i className="nf-swatch nf-allowed"></i>Allowed</span>
        <span><i className="nf-swatch nf-denied"></i>Denied by a network security group</span>
      </div>
      <svg className="nf-series" viewBox=${`0 0 ${W} ${H}`} role="img" aria-label="Connections per minute over the last 30 minutes, allowed and denied">
        ${ticks.map((v) => html`
          <g key=${v}>
            <line className="nf-grid" x1=${L} x2=${W - R} y1=${y(v)} y2=${y(v)} />
            <text className="nf-axis" x=${L - 6} y=${y(v) + 3.5} textAnchor="end">${v}</text>
          </g>
        `)}
        ${series.map((pt, i) => {
          const x = L + i * slot + (slot - bw) / 2;
          const allowed = Math.max(0, pt.flows - pt.denied);
          const ya = y(allowed);
          const yd = y(allowed + pt.denied);
          const gap = allowed && pt.denied ? 2 : 0;
          return html`
            <g key=${pt.t} className="nf-col">
              <title>${`${hh(pt.t)}  ${allowed} allowed, ${pt.denied} denied`}</title>
              <rect className="nf-hit" x=${L + i * slot} y=${T} width=${slot} height=${H - T - B} />
              ${allowed ? html`<rect className="nf-bar nf-allowed" x=${x} y=${ya} width=${bw} height=${y(0) - ya} rx="2" />` : null}
              ${pt.denied ? html`<rect className="nf-bar nf-denied" x=${x} y=${yd} width=${bw} height=${Math.max(1, ya - yd - gap)} rx="2" />` : null}
            </g>
          `;
        })}
        ${labelAt.map((i) => html`<text key=${i} className="nf-axis" x=${L + i * slot + slot / 2} y=${H - 7} textAnchor=${i === 0 ? 'start' : i === series.length - 1 ? 'end' : 'middle'}>${hh(series[i].t)}</text>`)}
      </svg>
    </div>
  `;
}

// Ranked list with a bar for magnitude: one colour, value printed in text ink.
function BarList({ rows, tone, empty }) {
  if (!rows.length) return html`<${EmptyState} text=${empty} />`;
  const peak = Math.max(1, ...rows.map((r) => r.value));
  return html`
    <div className="nf-bars">
      ${rows.map((r) => html`
        <div key=${r.key} className="nf-barrow" title=${r.title || ''}>
          <div className="nf-barhead">
            <span className="nf-mono">${r.label}${r.tag ? html`<em>${r.tag}</em>` : null}</span>
            <b className="num">${r.value}</b>
          </div>
          <div className="nf-track"><i className=${`nf-fill nf-${tone}`} style=${{ width: `${Math.max(3, (r.value / peak) * 100)}%` }}></i></div>
          ${r.sub ? html`<small>${r.sub}</small>` : null}
        </div>
      `)}
    </div>
  `;
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

function layoutNodes(nodes) {
  const seen = {};
  return nodes.map((n) => {
    const i = seen[n.zone] || 0;
    seen[n.zone] = i + 1;
    // Long resource names share a prefix: keep the end, which is the part that tells them apart.
    const label = n.title && n.title.length > 22 ? `…${n.title.slice(-20)}` : n.label;
    return { ...n, label, y: 96 + i * 56 };
  });
}

function LiveNetwork({ client }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    const load = async () => {
      try {
        const d = await client.get('/api/network');
        if (alive.current) { setData(d); setError(''); }
      } catch (e) {
        if (alive.current) setError(e.message || 'Request failed');
      }
    };
    load();
    const t = setInterval(load, POLL_MS);
    return () => { alive.current = false; clearInterval(t); };
  }, [client]);

  if (!data) {
    return html`<${Panel}><${EmptyState} text=${error
      ? `The backend did not answer /api/network (${error}). Restart the backend so it loads the network monitor.`
      : 'Waiting for the network monitor...'} /></${Panel}>`;
  }

  const k = data.kpis;
  const s = data.source;
  const nodes = layoutNodes(data.nodes);
  const admin = data.admin || { attempts: 0, denied: 0, sources: 0, allowed: 0, services: [] };
  const inb = data.inbound || { attempts: 0, denied: 0, sources: 0, ports: 0 };
  const portRows = (data.top_ports || []).map((p) => ({
    key: p.port, label: String(p.port), tag: p.service, value: p.attempts,
    sub: `${plural(p.sources, 'address')}${p.admin ? ' · admin service' : ''}`, title: `${p.attempts} denied attempts on port ${p.port}`,
  }));
  const srcRows = (data.top_sources || []).map((x) => ({
    key: x.ip, label: x.ip, tag: x.flagged ? 'flagged' : '', value: x.denied,
    sub: `${plural(x.ports, 'port')}${x.admin ? ` · ${plural(x.admin, 'admin-port attempt')}` : ''}`, title: `${x.denied} of ${x.attempts} attempts denied`,
  }));
  const outRows = (data.top_outbound || []).map((o) => ({
    key: `${o.dst}:${o.port}`, label: `${o.dst}:${o.port}`, tag: o.service, value: o.connections,
    sub: `${fmtBytes(o.bytes)} · from ${o.sources.join(', ')}`, title: `${o.connections} connections to ${o.dst}:${o.port}`,
  }));
  const count = (...types) => data.anomalies.filter((a) => types.includes(a.type)).length;
  const now = {
    perimeter: `${k.exposed_ports} open inbound rule${k.exposed_ports === 1 ? '' : 's'} found`,
    inside: `${count('New lateral path')} new path${count('New lateral path') === 1 ? '' : 's'} seen`,
    egress: `${count('Beaconing', 'Egress spike')} outbound anomal${count('Beaconing', 'Egress spike') === 1 ? 'y' : 'ies'}`,
    recon: `${count('Port sweep', 'Probe of admin service', 'Admin service reached from the internet', 'Persistent scanner', 'Admin ports under scan')} sweep or probe signals`,
  };

  return html`
    <div>
      <div className=${`nf-source ${s.connected ? 'on' : 'off'}`}>
        <span className="nf-dot"></span>
        <div>
          <b>${s.connected ? (s.mode === 'push' ? 'Receiving pushed flows' : 'Reading Azure VNet flow logs') : 'No flow source connected'}</b>
          <span>${s.detail}</span>
        </div>
        <span className="nf-lag num">${s.connected || s.last_flow_ts ? fmtLag(s.lag_seconds) : ''}</span>
      </div>

      <div className="kpis" style=${{ marginTop: '16px' }}>
        <${KpiCard} label="Connections per minute" value=${k.flows_per_min} foot=${`${k.flows_total.toLocaleString()} flows since start`} />
        <${KpiCard} label="Denied per minute" value=${k.denied_per_min} tone=${k.denied_per_min ? 'tone-orange' : ''} foot="Stopped by a network security group" />
        <${KpiCard} label="Traffic per minute" value=${fmtBytes(k.bytes_per_min)} foot="Average of the last 5 minutes" />
        <${KpiCard} label="Assets talking" value=${k.assets} foot=${`${k.outside_peers} outside addresses in 15 min`} />
        <${KpiCard} label="Anomalies (24 h)" value=${k.anomalies_today} tone=${k.anomalies_today ? 'tone-red' : ''} foot=${`${k.awaiting} action${k.awaiting === 1 ? '' : 's'} waiting for approval`} />
      </div>

      <div className="g">
        <${Panel} className="c8" title="Connections per minute" sub="Last 30 minutes">
          <${TrafficSeries} series=${data.series} />
        </${Panel}>
        <${Panel} className="c4" title="Internet pressure" sub="Last 15 minutes">
          <div className="nf-hero">
            <b className="num">${inb.sources}</b>
            <span>outside addresses tried to connect in</span>
          </div>
          <ul className="nf-facts">
            <li><b className="num">${inb.denied}</b> of ${inb.attempts} attempts denied, across ${plural(inb.ports, 'port')}</li>
            <li><b className="num">${admin.attempts}</b> aimed at admin services, from ${plural(admin.sources, 'address')}</li>
            <li className=${admin.allowed ? 'bad' : 'good'}>
              <b className="num">${admin.allowed}</b> admin connection${admin.allowed === 1 ? '' : 's'} got through
            </li>
          </ul>
          ${admin.services.length
            ? html`<div className="nf-chips">${admin.services.map((x) => html`<span key=${x.service}>${x.service}<b className="num">${x.attempts}</b></span>`)}</div>`
            : null}
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c4" title="Most targeted ports" sub="Denied inbound attempts, 15 min">
          <${BarList} rows=${portRows} tone="denied" empty="No denied inbound attempts." />
        </${Panel}>
        <${Panel} className="c4" title="Most persistent addresses" sub="Denied attempts per source, 15 min">
          <${BarList} rows=${srcRows} tone="denied" empty="No outside address has been denied." />
        </${Panel}>
        <${Panel} className="c4" title="Where your machines connect" sub="Outbound connections, 15 min">
          <${BarList} rows=${outRows} tone="allowed" empty="No outbound connections seen." />
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c12" title="Traffic map" sub="Connections seen in the last 15 minutes">
          ${nodes.length
            ? html`<${TrafficMap} nodes=${nodes} flows=${data.edges} beat=${LIVE_BEAT} legend=${LIVE_LEGEND} compact=${true} />`
            : html`<${EmptyState} text="No traffic in the last 15 minutes." />`}
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c12" title="Anomalies" sub="Raised by the Network Traffic Agent, newest first">
          ${data.anomalies.length
            ? html`
                <div className="logwrap">
                  <table className="logs">
                    <thead><tr><th>Seen</th><th>Severity</th><th>Type</th><th>Flow</th><th>Why it stands out</th></tr></thead>
                    <tbody>
                      ${data.anomalies.map(
                        (a) => html`
                          <tr key=${a.id}>
                            <td className="num">${lt(a.ts)}</td>
                            <td><${SeverityPill} severity=${a.severity} /></td>
                            <td>${a.type}</td>
                            <td className="nf-mono">${a.src}<small>to ${a.dst}</small></td>
                            <td>${a.detail}</td>
                          </tr>
                        `
                      )}
                    </tbody>
                  </table>
                </div>
              `
            : html`<${EmptyState} text="No anomalies raised. Sweeps, probes of admin ports, new lateral paths, beaconing and egress spikes appear here." />`}
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c12" title="Latest connections" sub="Newest first, straight from the flow records">
          ${data.recent.length
            ? html`
                <div className="logwrap" style=${{ maxHeight: '420px' }}>
                  <table className="logs">
                    <thead><tr><th>Time</th><th>Direction</th><th>Source</th><th>Destination</th><th>Port</th><th>Result</th></tr></thead>
                    <tbody>
                      ${data.recent.map(
                        (r, i) => html`
                          <tr key=${`${r.ts}-${r.src}-${r.dst}-${r.port}-${i}`}>
                            <td className="num">${lt(r.ts)}</td>
                            <td>${r.direction}</td>
                            <td className="nf-mono">${r.src}</td>
                            <td className="nf-mono">${r.dst}</td>
                            <td className="num">${r.port}<small>${r.proto}</small></td>
                            <td><span className=${r.denied ? 'warn' : 'ok'}>${r.denied ? 'Denied' : 'Allowed'}</span></td>
                          </tr>
                        `
                      )}
                    </tbody>
                  </table>
                </div>
              `
            : html`<${EmptyState} text="No connections received yet." />`}
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c12" title="Enforcement ledger" sub="Network actions the agents proposed or took">
          ${data.enforcement.length
            ? html`
                <div className="logwrap">
                  <table className="logs">
                    <thead><tr><th>Time</th><th>Action</th><th>Target</th><th>Allowed by</th><th>Result</th></tr></thead>
                    <tbody>
                      ${data.enforcement.map(
                        (e) => html`
                          <tr key=${e.id}>
                            <td className="num">${lt(e.ts)}</td>
                            <td>${ACTION_LABEL[e.action] || e.action}<small>${e.how}</small></td>
                            <td className="nf-mono">${e.target}</td>
                            <td><small>${e.by}</small></td>
                            <td>
                              ${e.result === 'pending'
                                ? html`<span className="warn">Awaiting approval</span>`
                                : e.mode === 'dry-run'
                                  ? html`<span className="nf-quiet">Dry run</span>`
                                  : html`<span className=${e.result === 'failed' ? 'warn' : 'ok'}>${e.result}</span>`}
                            </td>
                          </tr>
                        `
                      )}
                    </tbody>
                  </table>
                </div>
              `
            : html`<${EmptyState} text="No network action has been proposed yet." />`}
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c12" title="What this layer protects" sub="Four parts of the network, each with its own signal">
          <div className="nf-protects">
            ${NET_PROTECTS.map(
              (p) => html`
                <div key=${p.id} className="nf-protect" style=${{ '--fc': p.color }}>
                  <span className="nf-protect-ic"><${Icon} name=${p.icon} /></span>
                  <b>${p.name}</b>
                  <span className="nf-protect-scope">${p.scope}</span>
                  <p>${p.against}</p>
                  <dl><dt>Signal</dt><dd>${p.signal}</dd></dl>
                  <span className="nf-protect-now">${now[p.id]}</span>
                </div>
              `
            )}
          </div>
        </${Panel}>
      </div>
    </div>
  `;
}

export function NetworkView({ tenant, isLive, client, onToast, initialStep }) {
  // Real flows from the backend for every tenant. The scripted scenario is only a fallback for a build with no API client.
  return client
    ? html`<${LiveNetwork} client=${client} />`
    : html`<${ScenarioNetwork} tenant=${tenant} onToast=${onToast} initialStep=${initialStep} />`;
}
