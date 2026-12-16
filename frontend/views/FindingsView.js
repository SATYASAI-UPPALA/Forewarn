import { html, useState } from '../lib/html.js';
import { RANK } from '../data/demoData.js';
import { cap, lt, words } from '../lib/format.js';
import { EmptyState, Panel, SeverityPill, StatePill } from '../components/Common.js';

export function FindingsView({ isLive, liveData, demoState, onOpenFinding }) {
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

    return html`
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
                        <tr key=${f.id}>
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
