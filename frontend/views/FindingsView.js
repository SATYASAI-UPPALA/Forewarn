import { html, useEffect, useRef, useState } from '../lib/html.js';
import { RANK } from '../data/demoData.js';
import { cap, lt, sevKey, words } from '../lib/format.js';
import { EmptyState, Panel, SeverityPill, StatePill } from '../components/Common.js';

function parseEntities(raw) {
  if (!raw) return {};
  if (typeof raw === 'object') return raw;
  try {
    const v = JSON.parse(raw);
    return v && typeof v === 'object' ? v : {};
  } catch (e) {
    return {};
  }
}

// Detail card for one live finding. Opened from a Knowledge Graph node or by choosing a row below.
function FindingCard({ finding, findingId, kg, onClose }) {
  const ref = useRef(null);
  useEffect(() => {
    if (ref.current) ref.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }, []);

  if (!finding) {
    return html`
      <div className="finding-card" ref=${ref}>
        <div className="finding-card-head">
          <span className="num">${findingId}</span>
          <button className="btn btn-ghost btn-sm" onClick=${onClose}>Close</button>
        </div>
        <p className="note">This finding is not in the current findings list. It may have been closed since the Knowledge Graph was last built. Rebuild the graph to refresh it.</p>
      </div>
    `;
  }

  const entities = Object.entries(parseEntities(finding.entities)).filter(([, v]) => v !== null && v !== '' && v !== undefined);
  // CVE ids mentioned anywhere in the finding -> public reference pages
  const cveText = `${finding.title || ''} ${finding.detail || ''} ${typeof finding.entities === 'string' ? finding.entities : JSON.stringify(finding.entities || {})}`;
  const cves = [...new Set((cveText.match(/CVE-\d{4}-\d{4,}/gi) || []).map((c) => c.toUpperCase()))];
  const nodeId = `fnd:${finding.id}`;
  const byId = new Map(((kg && kg.nodes) || []).map((n) => [n.id, n]));
  const linked = ((kg && kg.edges) || [])
    .filter((e) => e.from === nodeId || e.to === nodeId)
    .map((e) => ({ rel: e.rel, node: byId.get(e.from === nodeId ? e.to : e.from) }))
    .filter((x) => x.node);

  return html`
    <div className=${`finding-card sev-edge-${sevKey(finding.severity)}`} ref=${ref} role="region" aria-label=${`Finding ${finding.id} details`}>
      <div className="finding-card-head">
        <div>
          <span className="num">${finding.id}</span>
          <${SeverityPill} severity=${finding.severity} />
          ${finding.status ? html`<span className="pill">${words(cap(finding.status))}</span>` : null}
        </div>
        <button className="btn btn-ghost btn-sm" onClick=${onClose}>Close</button>
      </div>
      <h3>${finding.title}</h3>
      ${finding.detail ? html`<p className="finding-card-detail">${finding.detail}</p>` : null}
      <dl className="finding-card-grid">
        <div><dt>Kind</dt><dd>${words(cap(finding.kind || '—'))}</dd></div>
        <div><dt>Raised by</dt><dd>${finding.agent || '—'}</dd></div>
        <div><dt>Raised</dt><dd className="num">${finding.ts ? new Date(finding.ts * 1000).toLocaleString() : '—'}</dd></div>
        <div><dt>Status</dt><dd>${words(cap(finding.status || '—'))}</dd></div>
      </dl>
      ${cves.length
        ? html`
            <div className="finding-card-sec">
              <span className="finding-card-lbl">Public CVE documentation</span>
              <ul className="finding-card-cves">
                ${cves.map(
                  (c) => html`
                    <li key=${c}>
                      <b className="num">${c}</b>
                      <a href=${`https://nvd.nist.gov/vuln/detail/${c}`} target="_blank" rel="noopener noreferrer">NVD ↗</a>
                      <a href=${`https://www.cve.org/CVERecord?id=${c}`} target="_blank" rel="noopener noreferrer">CVE.org ↗</a>
                    </li>
                  `
                )}
              </ul>
            </div>
          `
        : null}
      ${entities.length
        ? html`
            <div className="finding-card-sec">
              <span className="finding-card-lbl">Entities</span>
              <div className="kg-rel-chips">
                ${entities.map(([k, v]) => html`<span key=${k} className="tag">${k}: ${Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v)}</span>`)}
              </div>
            </div>
          `
        : null}
      ${linked.length
        ? html`
            <div className="finding-card-sec">
              <span className="finding-card-lbl">Linked in the Knowledge Graph</span>
              <div className="kg-rel-chips">
                ${linked.map((x, i) => html`<span key=${i} className="tag">${x.rel} → ${x.node.label}${x.node.crown_jewel ? ' (crown jewel)' : ''}</span>`)}
              </div>
            </div>
          `
        : null}
    </div>
  `;
}

export function FindingsView({ isLive, liveData, demoState, onOpenFinding, focusId, onFocusFinding }) {
  const [filter, setFilter] = useState(isLive ? 'all' : 'open');
  const [query, setQuery] = useState('');

  if (isLive) {
    if (!liveData) return html`<${Panel}><${EmptyState} text="Waiting for backend telemetry..." /></${Panel}>`;
    const all = liveData.findings || [];
    const kinds = [...new Set(all.map((f) => f.kind))].sort();
    const cur = kinds.includes(filter) ? filter : 'all';
    const q = query.trim().toLowerCase();
    const list = all.filter(
      (f) =>
        (cur === 'all' || f.kind === cur) &&
        (!q || (f.id + ' ' + f.title + ' ' + f.detail + ' ' + f.agent).toLowerCase().includes(q))
    );

    const focused = focusId ? all.find((f) => f.id === focusId) : null;
    const select = (id) => onFocusFinding && onFocusFinding(id === focusId ? null : id);

    return html`
      <div>
      ${focusId
        ? html`<${FindingCard}
            key=${focusId}
            finding=${focused}
            findingId=${focusId}
            kg=${liveData.knowledgeGraph}
            onClose=${() => onFocusFinding && onFocusFinding(null)}
          />`
        : null}
      <${Panel}>
        <div className="filters" role="group" aria-label="Filter by kind">
          ${[['all', 'All']].concat(kinds.map((k) => [k, words(cap(k))])).map(
            ([k, lbl]) => html`
              <button key=${k} aria-pressed=${cur === k} onClick=${() => setFilter(k)}>
                ${lbl} <span className="num">${k === 'all' ? all.length : all.filter((x) => x.kind === k).length}</span>
              </button>
            `
          )}
          <input
            type="search"
            placeholder="Search proactive findings..."
            aria-label="Search findings"
            value=${query}
            onInput=${(e) => setQuery(e.target.value)}
          />
        </div>
        ${list.length
          ? html`
              <div className="logwrap">
                <table className="logs inc">
                  <thead><tr><th>ID</th><th>Raised</th><th>Severity</th><th>Finding</th><th>Kind</th><th>Raised by</th></tr></thead>
                  <tbody>
                    ${list.map(
                      (f) => html`
                        <tr
                          key=${f.id}
                          className=${`click ${f.id === focusId ? 'row-focus' : ''}`}
                          tabIndex="0"
                          aria-selected=${f.id === focusId}
                          onClick=${() => select(f.id)}
                          onKeyDown=${(e) => e.key === 'Enter' && select(f.id)}
                        >
                          <td className="num">${f.id}</td>
                          <td className="num">${lt(f.ts)}</td>
                          <td><${SeverityPill} severity=${f.severity} /></td>
                          <td>${f.title}<small>${f.detail}</small></td>
                          <td>${words(cap(f.kind))}</td>
                          <td><small>${f.agent}</small></td>
                        </tr>
                      `
                    )}
                  </tbody>
                </table>
              </div>
            `
          : html`<${EmptyState} text="No findings yet. The proactive agents raise them as they check intelligence, inventory, telemetry and hunts." />`}
      </${Panel}>
      </div>
    `;
  }

  // Demo mode
  const all = demoState.findings;
  const opts = [
    ['open', 'Open'],
    ['predictive', 'Predictive risk'],
    ['anomaly', 'Security anomaly'],
    ['suspected', 'Suspected compromise'],
    ['resolved', 'Resolved'],
    ['all', 'All'],
  ];
  const countFor = (k) => (k === 'all' ? all.length : k === 'open' ? all.filter((f) => f.state !== 'resolved').length : all.filter((f) => f.state === k).length);
  const cur = ['open', 'predictive', 'anomaly', 'suspected', 'resolved', 'all'].includes(filter) ? filter : 'open';
  const list = [...all]
    .filter((f) => (cur === 'all' ? true : cur === 'open' ? f.state !== 'resolved' : f.state === cur))
    .sort((a, b) => RANK[a.state] - RANK[b.state] || b.id.localeCompare(a.id));

  return html`
    <${Panel}>
      <div className="filters" role="group" aria-label="Filter by state">
        ${opts.map(
          ([k, lbl]) => html`
            <button key=${k} aria-pressed=${cur === k} onClick=${() => setFilter(k)}>
              ${lbl} <span className="num">${countFor(k)}</span>
            </button>
          `
        )}
      </div>
      ${list.length
        ? html`
            <table>
              <thead><tr><th>ID</th><th>Finding</th><th>State</th><th>Sources</th></tr></thead>
              <tbody>
                ${list.map(
                  (f) => html`
                    <tr
                      key=${f.id}
                      className="click"
                      tabIndex="0"
                      onClick=${() => onOpenFinding(f.id)}
                      onKeyDown=${(e) => e.key === 'Enter' && onOpenFinding(f.id)}
                    >
                      <td className="num">${f.id}</td>
                      <td>${f.title}<small>${f.asset}</small></td>
                      <td>
                        <${StatePill} state=${f.state} />
                        <small style=${{ marginTop: '5px' }}>${f.kind}</small>
                      </td>
                      <td><small>${f.sources}</small></td>
                    </tr>
                  `
                )}
              </tbody>
            </table>
          `
        : html`<${EmptyState} text="No findings in this state yet. Choose another filter or let the simulation run." />`}
    </${Panel}>
  `;
}
