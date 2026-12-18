import { html, React } from '../lib/html.js';
import { EmptyState, KpiCard, Panel, SeverityPill } from '../components/Common.js';

const { useEffect, useMemo, useRef, useState } = React;

const POLL_MS = 30000;
const SEV_ORDER = ['critical', 'high', 'medium', 'low'];
const SEV_VAR = { critical: 'var(--s-confirmed)', high: 'var(--s-suspected)', medium: 'var(--s-anomaly)', low: 'var(--blue)' };
const STEP_LABEL = { identity: 'Identity', access: 'Access', asset: 'Asset', weakness: 'Weakness', impact: 'Impact' };
const FLAG_TEXT = {
  dormant: 'Dormant', departures: 'Off pattern', person: 'Person', service: 'Service',
  public: 'Internet-facing', probed: 'Being probed', kev: 'Exploited in the wild',
};
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const short = (s, n = 28) => (String(s || '').length > n ? String(s).slice(0, n - 1) + '…' : String(s || ''));
const plural = (n, w, many) => `${n} ${n === 1 ? w : many || `${w}s`}`;

function idLabel(i) {
  if (!i) return '';
  if (i.label && !GUID.test(i.label)) return i.label;
  return GUID.test(i.id) ? `${i.principal_type || 'App'} ${i.id.slice(0, 8)}…` : i.id;
}

function Sources({ s }) {
  const rows = [
    ['behaviour', 'Behaviour patterns', 'What each identity normally does (Identity and Behaviour Agent)'],
    ['rbac', 'Azure roles', 'Who can act on which resource (role assignments)'],
    ['scanner', 'Vulnerabilities', 'Missing Windows fixes per machine (Vulnerability Scanner)'],
    ['exposure', 'Exposure', 'Defender, NSG and storage findings (Vulnerability and Exposure Agent)'],
  ];
  return html`
    <div className="ap-sources">
      ${rows.map(([k, name, what]) => html`
        <div key=${k} className=${`nf-source ${s && s[k] ? 'on' : 'off'}`}>
          <span className="nf-dot"></span>
          <div><b>${name}</b><span>${what}</span></div>
        </div>
      `)}
    </div>
  `;
}

// Identities down, assets across: the colour of a cell is the strongest path between them
function Matrix({ paths, idents, sel, onPick }) {
  const { rows, cols, cell } = useMemo(() => {
    const best = {};
    const byId = {};
    const byAsset = {};
    for (const p of paths) {
      const k = `${p.identity}|${p.asset}`;
      if (!best[k] || best[k].score < p.score) best[k] = p;
      byId[p.identity] = Math.max(byId[p.identity] || 0, p.score);
      byAsset[p.asset] = Math.max(byAsset[p.asset] || 0, p.score);
    }
    const rows = Object.keys(byId).sort((a, b) => byId[b] - byId[a]).slice(0, 14);
    const cols = Object.keys(byAsset).sort((a, b) => byAsset[b] - byAsset[a]).slice(0, 12);
    return { rows, cols, cell: best };
  }, [paths]);
  if (!rows.length) return null;
  const info = Object.fromEntries(idents.map((i) => [i.id, i]));
  return html`
    <div className="ap-matrix-wrap">
      <table className="ap-matrix">
        <thead>
          <tr>
            <th className="ap-corner"><span>Identity ↓ · Asset →</span></th>
            ${cols.map((c) => html`
              <th key=${c} className=${sel.asset === c ? 'on' : ''}>
                <button type="button" onClick=${() => onPick({ asset: sel.asset === c ? null : c, identity: null })} title=${`Show paths to ${c}`}>
                  <span>${c.length > 18 ? `${c.slice(0, 6)}…${c.slice(-10)}` : c}</span>
                </button>
              </th>
            `)}
          </tr>
        </thead>
        <tbody>
          ${rows.map((r) => {
            const i = info[r];
            return html`
              <tr key=${r}>
                <th className=${sel.identity === r ? 'on' : ''}>
                  <button type="button" onClick=${() => onPick({ identity: sel.identity === r ? null : r, asset: null })} title=${r}>
                    <b>${short(idLabel(i) || r, 34)}</b>
                    <small>${i ? (i.dormant ? 'no activity in 90 days' : `${i.records} records`) : ''}${i && i.roles && i.roles.length ? ` · ${i.roles[0].role}` : ''}</small>
                  </button>
                </th>
                ${cols.map((c) => {
                  const p = cell[`${r}|${c}`];
                  return html`
                    <td key=${c}>
                      ${p
                        ? html`<button type="button" className=${`ap-cell sev-${p.severity}`} style=${{ '--sev': SEV_VAR[p.severity] }}
                            onClick=${() => onPick({ identity: r, asset: c })} title=${`${idLabel(i) || r} → ${c}: score ${p.score} (${p.severity})`}>${p.score}</button>`
                        : html`<span className="ap-none"></span>`}
                    </td>
                  `;
                })}
              </tr>
            `;
          })}
        </tbody>
      </table>
      <p className="ap-legend">
        ${SEV_ORDER.map((s) => html`<span key=${s}><i style=${{ background: SEV_VAR[s] }}></i>${s}</span>`)}
        <span className="ap-legend-note">Number = path score (0–100). Click a name, an asset or a cell to filter the paths below.</span>
      </p>
    </div>
  `;
}

function Step({ s, last }) {
  return html`
    <div className=${`ap-step ap-${s.kind}`}>
      <span className="ap-step-k">${STEP_LABEL[s.kind] || s.kind}</span>
      <b title=${s.title}>${s.title}</b>
      ${s.sub ? html`<small>${s.sub}</small>` : null}
      ${(s.flags || []).length
        ? html`<span className="ap-flags">${s.flags.map((f) => html`<em key=${f} className=${`ap-flag f-${f}`}>${FLAG_TEXT[f] || f}</em>`)}</span>`
        : null}
    </div>
    ${last ? null : html`<i className="ap-arrow" aria-hidden="true"></i>`}
  `;
}

function PathCard({ p, open, onToggle }) {
  return html`
    <article className=${`ap-card sev-${p.severity}`} style=${{ '--sev': SEV_VAR[p.severity] }}>
      <header>
        <span className="ap-score num" title="Path score: identity risk × access × weakness × exposure">${p.score}</span>
        <${SeverityPill} severity=${p.severity} />
        <span className="ap-dir">${p.direction === 'outside-in' ? 'Outside-in: weak machine where this identity works' : 'Identity with power over a weak asset'}</span>
        <button type="button" className="ap-more" onClick=${onToggle} aria-expanded=${open}>${open ? 'Less' : 'Why and how to break it'}</button>
      </header>
      <div className="ap-chain" role="list" aria-label=${`Attack path from ${p.identity_label} to ${p.asset}`}>
        ${p.steps.map((s, i) => html`<${Step} key=${i} s=${s} last=${i === p.steps.length - 1} />`)}
      </div>
      ${open
        ? html`
            <div className="ap-detail">
              <div>
                <h4>Why this path is scored ${p.score}</h4>
                <ul>${(p.reasons.length ? p.reasons : ['Privileged access to an asset with an open weakness']).map((r, i) => html`<li key=${i}>${r}</li>`)}</ul>
              </div>
              <div>
                <h4>Break the path</h4>
                <ol>${p.cut.map((c, i) => html`<li key=${i} className=${i === 0 ? 'first' : ''}>${c}</li>`)}</ol>
              </div>
            </div>
          `
        : null}
    </article>
  `;
}

function LivePaths({ client }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [sev, setSev] = useState('high+');
  const [sel, setSel] = useState({ identity: null, asset: null });
  const [open, setOpen] = useState({});
  const [limit, setLimit] = useState(20);
  const [busy, setBusy] = useState(false);
  const alive = useRef(true);

  const load = async (refresh) => {
    try {
      if (refresh) setBusy(true);
      const d = await client.get(`/api/identity-paths${refresh ? '?refresh=1' : ''}`);
      if (alive.current) { setData(d); setError(''); }
    } catch (e) {
      if (alive.current) setError(e.message || 'Request failed');
    } finally {
      if (alive.current) setBusy(false);
    }
  };
  useEffect(() => {
    alive.current = true;
    load(false);
    const t = setInterval(() => load(false), POLL_MS);
    return () => { alive.current = false; clearInterval(t); };
  }, [client]);

  if (!data) {
    return html`<${Panel}><${EmptyState} text=${error
      ? `The backend did not answer /api/identity-paths (${error}). Restart the backend so it loads the new endpoint.`
      : 'Joining behaviour patterns, roles and vulnerabilities...'} /></${Panel}>`;
  }
  const c = data.counts || {};
  const all = data.paths || [];
  const shown = all.filter((p) => (sev === 'all' || (sev === 'high+' ? ['critical', 'high'].includes(p.severity) : p.severity === sev))
    && (!sel.identity || p.identity === sel.identity) && (!sel.asset || p.asset === sel.asset));
  const idents = data.identities || [];
  const selIdent = sel.identity && idents.find((i) => i.id === sel.identity);
  const noPattern = idents.filter((i) => i.dormant);

  return html`
    <div>
      <div className="kpis" style=${{ marginBottom: '16px' }}>
        <${KpiCard} label="Attack paths" value=${c.paths || 0} tone=${c.critical ? 'tone-red' : ''} foot=${`${c.critical || 0} critical, ${c.high || 0} high`} />
        <${KpiCard} label="Identities on a path" value=${c.identities || 0} foot=${`of ${idents.length} known (${plural(idents.length - noPattern.length, 'with a pattern', 'with a pattern')})`} />
        <${KpiCard} label="Weak assets on a path" value=${c.assets || 0} foot=${`${(data.assets || []).filter((a) => a.kev).length} with exploited CVEs`} />
        <${KpiCard} label="Dormant privileged" value=${c.dormant_privileged || 0} tone=${c.dormant_privileged ? 'tone-orange' : ''} foot="Owner, Contributor or access admin, unused for 90 days" />
      </div>

      ${data.stale ? html`<p className="ap-stale" role="status">${data.stale_reason || 'Showing the last good paths: a source could not be read on the last rebuild.'}</p>` : null}
      <${Panel} title="How a path is built" sub="Every path joins four live sources; a missing one means fewer paths, not wrong ones"
        end=${html`<button type="button" className="btn" disabled=${busy} onClick=${() => load(true)}>${busy ? 'Rebuilding…' : 'Rebuild now'}</button>`}>
        <${Sources} s=${data.sources} />
        <p className="ap-how">Identity <i>→</i> what it can do (role or real use) <i>→</i> asset <i>→</i> weakness on the asset <i>→</i> what an attacker gets.
          Score = identity risk (pattern, departures, dormant) × access strength × weakness (CVSS, exploited) × exposure (internet, probing, crown jewels nearby).
          Critical and high paths are also raised as findings by the Attack Path Agent.</p>
      </${Panel}>

      <${Panel} className="ap-gap" title="Identity × asset risk" sub=${`Strongest path for each pair · built ${new Date(data.generated * 1000).toLocaleTimeString()}`}>
        ${all.length
          ? html`<${Matrix} paths=${all} idents=${idents} sel=${sel} onPick=${(s) => { setSel(s); setLimit(20); }} />`
          : html`<${EmptyState} text="No path yet: no identity has access to an asset with an open weakness, or a source is still loading." />`}
      </${Panel}>

      <${Panel} className="ap-gap" title="Attack paths"
        sub=${`${shown.length} shown${sel.identity ? ` · identity ${idLabel(selIdent) || sel.identity}` : ''}${sel.asset ? ` · asset ${sel.asset}` : ''}`}
        end=${html`
          <span className="ap-filters">
            ${(sel.identity || sel.asset) ? html`<button type="button" className="ap-clear" onClick=${() => setSel({ identity: null, asset: null })}>Clear filter ×</button>` : null}
            <span className="bh-tabs" role="group" aria-label="Severity">
              ${[['high+', 'Critical + high'], ['critical', 'Critical'], ['medium', 'Medium'], ['all', 'All']].map(([k, l]) => html`
                <button key=${k} type="button" className=${sev === k ? 'on' : ''} aria-pressed=${sev === k} onClick=${() => { setSev(k); setLimit(20); }}>${l}</button>
              `)}
            </span>
          </span>
        `}>
        ${shown.length
          ? html`
              <div className="ap-list">
                ${shown.slice(0, limit).map((p) => html`
                  <${PathCard} key=${p.key} p=${p} open=${!!open[p.key]} onToggle=${() => setOpen({ ...open, [p.key]: !open[p.key] })} />
                `)}
              </div>
              ${shown.length > limit ? html`<button type="button" className="btn ap-showmore" onClick=${() => setLimit(limit + 20)}>Show ${Math.min(20, shown.length - limit)} more of ${shown.length - limit}</button>` : null}
            `
          : html`<${EmptyState} text="No path matches this filter." />`}
      </${Panel}>

      ${noPattern.length
        ? html`
            <${Panel} className="ap-gap" title="Identities with access but no behaviour pattern" sub="No recorded activity in 90 days: their paths are scored as dormant accounts">
              <div className="ap-dormant">
                ${noPattern.map((i) => html`
                  <div key=${i.id} className="ap-dorm">
                    <b>${idLabel(i)}</b>
                    <code>${i.id}</code>
                    <small>${(i.roles || []).map((r) => r.role).filter((v, k, a) => a.indexOf(v) === k).join(', ')}</small>
                  </div>
                `)}
              </div>
            </${Panel}>
          `
        : null}
    </div>
  `;
}

export function IdentityPathsView({ client }) {
  return client
    ? html`<${LivePaths} client=${client} />`
    : html`<${Panel}><${EmptyState} text="Identity attack paths need the live backend. Choose Live backend in the Tenant menu." /></${Panel}>`;
}
