import { html, useState } from '../lib/html.js';
import { SCRIPT, TONE } from '../data/demoData.js';
import { lt } from '../lib/format.js';
import { EmptyState, Panel } from '../components/Common.js';

export function LiveOpsView({ isLive, liveData, demoState }) {
  const [level, setLevel] = useState('all');

  if (isLive) {
    if (!liveData) return html`<${Panel}><${EmptyState} text="Waiting for backend stream..." /></${Panel}>`;
    const LTONE = { INFO: 'blue', NOTICE: 'violet', WARN: 'amber', ALERT: 'orange' };
    const events = (liveData.events || []).filter((e) => level === 'all' || e.level === level);
    return html`
      <${Panel}
        title="Real-time event stream"
        sub=${`Latest ${events.length} entries from the backend audit log`}
        end=${html`
          <div className="filters" style=${{ marginBottom: 0 }}>
            ${['all', 'INFO', 'NOTICE', 'WARN', 'ALERT'].map(
              (lv) => html`
                <button key=${lv} aria-pressed=${level === lv} onClick=${() => setLevel(lv)}>
                  ${lv === 'all' ? 'All' : lv}
                </button>
              `
            )}
          </div>
        `}
      >
        ${events.length
          ? html`
              <ul className="feed">
                ${events.map(
                  (e) => html`
                    <li key=${e.id} className=${`tone-${LTONE[e.level] || 'blue'}`}>
                      <span className="dot"></span>
                      <div>
                        <b>${e.agent}</b> <span className="tag" style=${{ marginLeft: '6px' }}>${e.event}</span>
                        <p>${e.message}</p>
                      </div>
                      <time>${lt(e.ts)}</time>
                    </li>
                  `
                )}
              </ul>
            `
          : html`<${EmptyState} text="Nothing logged yet. Send or ingest cloud logs to watch the agents work." />`}
      </${Panel}>
    `;
  }

  return html`
    <${Panel} title="Event stream" sub=${`${demoState.feed.length} of ${SCRIPT.length} scripted events`}>
      ${demoState.feed.length
        ? html`
            <ul className="feed">
              ${demoState.feed.map(
                (e, idx) => html`
                  <li key=${idx} className=${`tone-${TONE[e.phase] || 'blue'}`}>
                    <span className="dot"></span>
                    <div><b>${e.who}</b><p>${e.text}</p></div>
                    <time>${e.t}</time>
                  </li>
                `
              )}
            </ul>
          `
        : html`<${EmptyState} text="No events yet. Start the simulation to watch three days of operations play out." />`}
    </${Panel}>
  `;
}
