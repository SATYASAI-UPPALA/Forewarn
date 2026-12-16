import { html, useState, useEffect } from '../lib/html.js';
import { exportCsv, lt } from '../lib/format.js';
import { EmptyState, Panel } from '../components/Common.js';

export function LogsView({
  isLive,
  liveData,
  demoState,
  initialQuery = '',
  onClearInitialQuery,
  onOpenFinding,
  onOpenCase,
  onToast,
}) {
  const [level, setLevel] = useState('all');
  const [query, setQuery] = useState(initialQuery);

  useEffect(() => {
    if (initialQuery) {
      setQuery(initialQuery);
      onClearInitialQuery && onClearInitialQuery();
    }
  }, [initialQuery]);

  const levels = [
    ['all', 'All'],
    ['INFO', 'Info'],
    ['NOTICE', 'Notice'],
    ['WARN', 'Warning'],
    ['ALERT', 'Alert'],
  ];

  const all = isLive ? (liveData && liveData.events) || [] : demoState.logs || [];
  const q = query.trim().toLowerCase();

  const filtered = all.filter((l) => {
    if (level !== 'all' && l.level !== level) return false;
    if (!q) return true;
    const hay = isLive
      ? `${l.message} ${l.agent} ${l.event} ${l.case_id || ''}`
      : `${l.msg} ${l.comp} ${l.event} ${l.f} ${l.ts}`;
    return hay.toLowerCase().includes(q);
  });

  const doExport = () => {
    if (isLive) {
      exportCsv(
        'soc-backend-logs.csv',
        ['number', 'time', 'level', 'agent', 'event', 'message', 'case'],
        [...filtered].reverse().map((l) => [l.id, new Date(l.ts * 1000).toISOString(), l.level, l.agent, l.event, l.message, l.case_id])
      );
    } else {
      exportCsv(
        'forewarn-logs.csv',
        ['number', 'time', 'level', 'component', 'event', 'message', 'finding'],
        [...filtered].reverse().map((l) => [l.n, l.ts, l.level, l.comp, l.event, l.msg, l.f])
      );
    }
    onToast(`Exported ${filtered.length} log entries`);
  };

  return html`
    <${Panel}>
      <div className="filters" role="group" aria-label="Filter logs">
        ${levels.map(
          ([lv, lbl]) => html`
            <button key=${lv} aria-pressed=${level === lv} onClick=${() => setLevel(lv)}>
              ${lbl} <span className="num">${lv === 'all' ? all.length : all.filter((x) => x.level === lv).length}</span>
            </button>
          `
        )}
        <input
          type="search"
          placeholder=${isLive ? 'Search logs, e.g. CASE-00001 or approval' : 'Search logs, e.g. F-1042 or approval'}
          aria-label="Search logs"
          value=${query}
          onInput=${(e) => setQuery(e.target.value)}
        />
        <button className="btn btn-ghost btn-sm" onClick=${doExport} disabled=${!all.length}>Export CSV</button>
      </div>

      <div className="logwrap">
        <table className="logs">
          <thead>
            <tr>
              <th>#</th>
              <th>Time</th>
              <th>Level</th>
              <th>${isLive ? 'Agent' : 'Component'}</th>
              <th>Event</th>
              <th>Message</th>
              <th>${isLive ? 'Case' : 'Finding'}</th>
            </tr>
          </thead>
          <tbody>
            ${filtered.length
              ? filtered.map((l, idx) =>
                  isLive
                    ? html`
                        <tr key=${l.id}>
                          <td className="num">${l.id}</td>
                          <td className="num">${lt(l.ts)}</td>
                          <td><span className=${`lvl lvl-${l.level}`}>${l.level}</span></td>
                          <td>${l.agent}</td>
                          <td><span className="tag">${l.event}</span></td>
                          <td>${l.message}</td>
                          <td className="num">
                            ${l.case_id ? html`<a href="#console" onClick=${(e) => { e.preventDefault(); onOpenCase(l.case_id); }}>${l.case_id}</a>` : ''}
                          </td>
                        </tr>
                      `
                    : html`
                        <tr key=${idx}>
                          <td className="num">${l.n}</td>
                          <td className="num">${l.ts}</td>
                          <td><span className=${`lvl lvl-${l.level}`}>${l.level}</span></td>
                          <td>${l.comp}</td>
                          <td><span className="tag">${l.event}</span></td>
                          <td>${l.msg}</td>
                          <td className="num">
                            ${l.f ? html`<a href="#console" onClick=${(e) => { e.preventDefault(); onOpenFinding(l.f); }}>${l.f}</a>` : ''}
                          </td>
                        </tr>
                      `
                )
              : html`
                  <tr>
                    <td colSpan="7">
                      <${EmptyState}
                        text=${all.length
                          ? 'No log entries match. Clear the search or choose another level.'
                          : 'No log entries yet.'}
                      />
                    </td>
                  </tr>
                `}
          </tbody>
        </table>
      </div>
    </${Panel}>
  `;
}
