import { html, React } from '../lib/html.js';
import { lt } from '../lib/format.js';
import { EmptyState, KpiCard, Panel } from '../components/Common.js';

const { useEffect, useMemo, useRef, useState } = React;

const POLL_MS = 10000;
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const plural = (n, w, many) => `${n} ${n === 1 ? w : many || `${w}s`}`;

function displayName(id) {
  return GUID.test(id) ? `App ${id.slice(0, 8)}…` : id;
}

function ago(ts) {
  if (!ts) return 'never';
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 90) return 'just now';
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

function shortOp(op) {
  return String(op || '').replace(/^microsoft\./, '');
}

// Long operation names wrap at their slashes instead of mid-word
function wrapOp(op) {
  return shortOp(op).replace(/\//g, '/\u200b');
}

function utcOffsetLabel() {
  const m = -new Date().getTimezoneOffset();
  if (!m) return 'your clock is UTC';
  const sign = m > 0 ? '+' : '-';
  const a = Math.abs(m);
  return `your time is UTC${sign}${Math.floor(a / 60)}${a % 60 ? ':' + String(a % 60).padStart(2, '0') : ''}`;
}

function SourceStrip({ sources, connected }) {
  const order = ['Azure Activity Log', 'Windows logons', 'Entra sign-ins'];
  const what = {
    'Azure Activity Log': 'Who changed what in the subscription, and from which address',
    'Windows logons': 'Sign-ins to virtual machines (Log Analytics, event 4624)',
    'Entra sign-ins': 'Every sign-in: country, device and application',
  };
  if (!connected) {
    return html`
      <div className="nf-source off">
        <span className="nf-dot"></span>
        <div>
          <b>No Azure account connected</b>
          <span>Baselines are built from alerts only. Connect Azure so the agent reads the activity records themselves.</span>
        </div>
      </div>
    `;
  }
  return html`
    <div className="bh-sources">
      ${order.map((name) => {
        const s = (sources || {})[name];
        const state = !s ? 'wait' : s.ok ? 'on' : 'off';
        const detail = !s
          ? 'Not read yet'
          : s.ok
            ? `${(s.records || 0).toLocaleString()} new record${s.records === 1 ? '' : 's'} on the last read${s.detail ? ` · ${s.detail}` : ''}`
            : s.detail;
        return html`
          <div key=${name} className=${`nf-source ${state}`}>
            <span className="nf-dot"></span>
            <div>
              <b>${name}</b>
              <span>${what[name]}</span>
              <span className=${state === 'off' ? 'bh-src-bad' : ''}>${detail}</span>
            </div>
          </div>
        `;
      })}
    </div>
  `;
}

function HourStrip({ hours }) {
  const max = Math.max(1, ...hours);
  return html`
    <div>
      <div className="bh-hours" role="img" aria-label=${`Activity by hour of day, UTC. Active in ${hours.filter(Boolean).length} of 24 hours.`}>
        ${hours.map(
          (c, h) => html`
            <div key=${h} className="bh-hour" title=${`${String(h).padStart(2, '0')}:00–${String(h).padStart(2, '0')}:59 UTC: ${plural(c, 'record')}`}>
              <span
                className=${c ? 'on' : ''}
                style=${c ? { background: `color-mix(in srgb, var(--blue) ${Math.round(25 + (c / max) * 75)}%, transparent)` } : null}
              ></span>
              <small>${h % 3 === 0 ? String(h).padStart(2, '0') : ''}</small>
            </div>
          `
        )}
      </div>
      <p className="bh-axis-note">Hour of day in UTC · ${utcOffsetLabel()}</p>
    </div>
  `;
}

function DayBars({ days }) {
  const max = Math.max(1, ...days);
  return html`
    <div className="bh-days">
      ${days.map(
        (c, i) => html`
          <div key=${i} className="bh-day" title=${`${DAYS[i]}: ${plural(c, 'record')}`}>
            <span className="bh-day-track"><i style=${{ height: `${(c / max) * 100}%` }} className=${c ? '' : 'zero'}></i></span>
            <small>${DAYS[i]}</small>
          </div>
        `
      )}
    </div>
  `;
}

function CountList({ rows, empty, mono = false, render }) {
  if (!rows || !rows.length) return html`<p className="bh-none">${empty}</p>`;
  const max = Math.max(1, ...rows.map((r) => r.count));
  return html`
    <div className="nf-bars">
      ${rows.map(
        (r) => html`
          <div key=${r.name || r.ip} className="nf-barrow">
            <div className="nf-barhead">
              <span className=${mono ? 'nf-mono' : ''} title=${r.name || r.ip}>${render ? render(r) : r.name}</span>
              <b className="num">${r.count}</b>
            </div>
            <div className="nf-track"><span className="nf-fill nf-allowed" style=${{ width: `${(r.count / max) * 100}%` }}></span></div>
          </div>
        `
      )}
    </div>
  `;
}

function Checks({ who, need }) {
  const nAddr = who.addresses.length;
  const rows = [
    {
      name: 'New country',
      on: who.ready && who.countries.length > 0,
      why: !who.ready
        ? `Learning: ${who.observations} of ${need} records`
        : who.countries.length
          ? `Usual: ${who.countries.map((c) => c.name).join(', ')}`
          : 'No country known yet: the records carry none. Entra sign-ins would add it.',
    },
    {
      name: 'New address',
      on: who.ready && nAddr >= 1 && nAddr <= 3,
      why: !who.ready
        ? `Learning: ${who.observations} of ${need} records`
        : nAddr === 0
          ? 'No address recorded for this identity'
          : nAddr > 3
            ? `Off: uses ${nAddr} addresses, too many to call one new`
            : `Knows ${plural(nAddr, 'address', 'addresses')}`,
    },
    {
      name: 'Unusual hour',
      on: who.hours_ready,
      why: who.hours_ready
        ? `Active in ${who.hours.filter(Boolean).length} of 24 hours`
        : `Learning: ${who.observations} of ${need * 2} records`,
    },
  ];
  return html`
    <ul className="bh-checks">
      ${rows.map(
        (r) => html`
          <li key=${r.name} className=${r.on ? 'on' : 'off'}>
            <b>${r.name}</b>
            <span className=${r.on ? 'ok' : 'nf-quiet'}>${r.on ? 'Watching' : 'Not yet'}</span>
            <small>${r.why}</small>
          </li>
        `
      )}
    </ul>
  `;
}

function Profile({ who, recent, need }) {
  const mine = recent.filter((r) => r.user === who.id).slice(0, 25);
  return html`
    <div>
      <div className="bh-head">
        <div>
          <h3 title=${who.id}>${displayName(who.id)}</h3>
          <span className="bh-sub">
            <span className=${`pill ${who.kind === 'person' ? 'tone-blue' : 'tone-muted'}`}>${who.kind === 'person' ? 'Person' : 'Service'}</span>
            ${plural(who.observations, 'record')} · first ${who.first ? lt(who.first) : '—'} · last ${ago(who.last)}
          </span>
        </div>
        <span className=${who.ready ? 'ok' : 'nf-quiet'}>${who.ready ? 'Baseline ready' : `Learning ${who.observations}/${need}`}</span>
      </div>

      <h4 className="bh-h4">When they are active</h4>
      <${HourStrip} hours=${who.hours} />

      <div className="bh-two">
        <div>
          <h4 className="bh-h4">Days of the week</h4>
          <${DayBars} days=${who.days} />
        </div>
        <div>
          <h4 className="bh-h4">What the agent checks for them</h4>
          <${Checks} who=${who} need=${need} />
        </div>
      </div>

      <div className="bh-three">
        <div>
          <h4 className="bh-h4">Addresses</h4>
          <${CountList}
            rows=${who.addresses}
            mono=${true}
            empty="None recorded"
            render=${(r) => html`${r.ip}<em>${r.country || 'country unknown'}</em>`}
          />
        </div>
        <div>
          <h4 className="bh-h4">Machines</h4>
          <${CountList} rows=${who.machines} mono=${true} empty="No machine activity recorded" />
        </div>
        <div>
          <h4 className="bh-h4">Most frequent operations</h4>
          <${CountList} rows=${who.operations.map((o) => ({ ...o, label: shortOp(o.name) }))} empty="None recorded" render=${(r) => r.label} />
        </div>
      </div>

      <h4 className="bh-h4">Latest records</h4>
      ${mine.length
        ? html`
            <div className="logwrap" style=${{ maxHeight: '300px' }}>
              <table className="logs">
                <thead><tr><th>Time</th><th>Source</th><th>Operation</th><th>Address</th><th>Result</th></tr></thead>
                <tbody>
                  ${mine.map(
                    (r) => html`
                      <tr key=${r.id}>
                        <td className="num">${lt(r.ts)}</td>
                        <td>${r.source}</td>
                        <td className="bh-op" title=${r.rule}>${wrapOp(r.rule)}${r.host ? html`<small>on ${r.host}</small>` : null}</td>
                        <td className="bh-ip">${r.ip || '—'}${r.country ? html`<small>${r.country}</small>` : null}</td>
                        <td>${r.flagged && r.flagged.length
                          ? html`<span className="warn" title=${r.flagged.join('\n')}>Outside baseline</span>`
                          : html`<span className="nf-quiet">Within baseline</span>`}</td>
                      </tr>
                    `
                  )}
                </tbody>
              </table>
            </div>
          `
        : html`<p className="bh-none">No records for this identity in the latest ${recent.length}.</p>`}
    </div>
  `;
}

function LiveBehaviour({ client }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [sel, setSel] = useState(null);
  const [filter, setFilter] = useState('person');
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    const load = async () => {
      try {
        const d = await client.get('/api/behaviour');
        if (alive.current) { setData(d); setError(''); }
      } catch (e) {
        if (alive.current) setError(e.message || 'Request failed');
      }
    };
    load();
    const t = setInterval(load, POLL_MS);
    return () => { alive.current = false; clearInterval(t); };
  }, [client]);

  const ids = (data && data.identities) || [];
  const people = ids.filter((i) => i.kind === 'person');
  const shown = useMemo(() => (filter === 'all' ? ids : ids.filter((i) => i.kind === filter)), [ids, filter]);
  const effectiveFilter = filter === 'person' && !people.length && ids.length ? 'all' : filter;
  const list = effectiveFilter === filter ? shown : ids;
  const who = ids.find((i) => i.id === sel) || list[0] || null;

  if (!data) {
    return html`<${Panel}><${EmptyState} text=${error
      ? `The backend did not answer /api/behaviour (${error}). Restart the backend so it loads the new endpoint.`
      : 'Loading behaviour baselines...'} /></${Panel}>`;
  }

  const need = data.min_observations;
  const learned = Object.values(data.records_learned || {}).reduce((a, b) => a + b, 0);
  const day = Date.now() / 1000 - 86400;
  const deps24 = data.departures.filter((d) => d.ts >= day).length;
  const ready = ids.filter((i) => i.ready).length;

  return html`
    <div>
      <${SourceStrip} sources=${data.sources} connected=${data.connected} />

      <div className="kpis" style=${{ marginTop: '16px' }}>
        <${KpiCard} label="People baselined" value=${people.length} foot=${`and ${plural(ids.length - people.length, 'service identity', 'service identities')}`} />
        <${KpiCard} label="Ready to judge" value=${ready} unit=${`/ ${ids.length}`} foot=${`Each needs ${need} records first`} />
        <${KpiCard} label="Records learned" value=${learned.toLocaleString()} foot=${`Last 90 days · read ${ago(data.last_tick)}`} />
        <${KpiCard} label="Machines baselined" value=${data.machines.length} foot=${data.machines.length ? `${data.machines.filter((m) => m.ready).length} ready` : 'No sign-ins to machines yet'} />
        <${KpiCard} label="Outside baseline (24 h)" value=${deps24} tone=${deps24 ? 'tone-orange' : ''} foot=${`${data.departures.length} kept in total`} />
      </div>

      <div className="g">
        <${Panel}
          className="c4"
          title="Identities"
          sub=${`${list.length} shown`}
          end=${html`
            <div className="bh-tabs" role="tablist">
              ${[['person', 'People'], ['service', 'Services'], ['all', 'All']].map(
                ([k, label]) => html`
                  <button key=${k} role="tab" aria-selected=${effectiveFilter === k} className=${effectiveFilter === k ? 'on' : ''} onClick=${() => setFilter(k)}>${label}</button>
                `
              )}
            </div>
          `}
        >
          ${list.length
            ? html`
                <div className="bh-list">
                  ${list.map(
                    (i) => html`
                      <button key=${i.id} className=${`bh-row ${who && who.id === i.id ? 'sel' : ''}`} onClick=${() => setSel(i.id)} title=${i.id}>
                        <span className="bh-row-name">${displayName(i.id)}</span>
                        <span className="bh-row-meta">
                          ${plural(i.observations, 'record')} · last ${ago(i.last)}
                          ${i.departures ? html` · <span className="warn">${plural(i.departures, 'departure')}</span>` : null}
                        </span>
                        <span className=${`bh-row-state ${i.ready ? 'ok' : 'nf-quiet'}`}>${i.ready ? 'Ready' : `${i.observations}/${need}`}</span>
                      </button>
                    `
                  )}
                </div>
              `
            : html`<${EmptyState} text=${effectiveFilter === 'person' ? 'No people seen yet.' : 'No identities seen yet.'} />`}
          ${effectiveFilter !== filter ? html`<p className="bh-none">No people in the records yet, so all identities are listed.</p>` : null}
        </${Panel}>

        <${Panel} className="c8" title="Behaviour profile" sub="Learned from the records, not from alerts">
          ${who ? html`<${Profile} who=${who} recent=${data.recent} need=${need} />` : html`<${EmptyState} text="Select an identity." />`}
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c12" title="Outside baseline" sub="Records that did not match the identity's pattern, newest first">
          ${data.departures.length
            ? html`
                <div className="logwrap" style=${{ maxHeight: '420px' }}>
                  <table className="logs">
                    <thead><tr><th>Time</th><th>Identity</th><th>Source</th><th>What was new</th><th>Alert</th></tr></thead>
                    <tbody>
                      ${data.departures.map(
                        (d, n) => html`
                          <tr key=${`${d.ts}-${n}`}>
                            <td className="num">${lt(d.ts)}</td>
                            <td className="nf-mono" title=${d.user}>${displayName(d.user || '')}</td>
                            <td>${d.source}<small className="bh-op">${wrapOp(d.rule)}</small></td>
                            <td><ul className="bh-items">${(d.items || []).map((t, k) => html`<li key=${k}>${t}</li>`)}</ul></td>
                            <td className="nf-mono">${d.alert || html`<span className="nf-quiet">Logged only</span>`}</td>
                          </tr>
                        `
                      )}
                    </tbody>
                  </table>
                </div>
              `
            : html`<${EmptyState} text="Nothing outside baseline yet. A new country, a new address, an hour never seen before or a first visit to a machine appears here." />`}
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c6" title="Machines" sub="Who signs in where">
          ${data.machines.length
            ? html`
                <table className="logs">
                  <thead><tr><th>Machine</th><th>Records</th><th>Users</th><th>Baseline</th></tr></thead>
                  <tbody>
                    ${data.machines.map(
                      (m) => html`
                        <tr key=${m.id}>
                          <td className="bh-ip">${m.id}</td>
                          <td className="num">${m.observations}</td>
                          <td className="bh-wrap">${m.users.map((u) => displayName(u.name)).join(', ') || '—'}</td>
                          <td><span className=${m.ready ? 'ok' : 'nf-quiet'}>${m.ready ? 'Ready' : `${m.observations}/${need}`}</span></td>
                        </tr>
                      `
                    )}
                  </tbody>
                </table>
              `
            : html`<${EmptyState} text="No sign-ins to machines recorded yet." />`}
        </${Panel}>
        <${Panel} className="c6" title="How a departure is decided" sub="Checked for every new record, before it is learned">
          <ul className="nf-facts">
            ${data.rules.map((r) => html`<li key=${r}>${r}</li>`)}
            <li>A new country, or two changes at once, raises an alert for triage; anything else is logged here only.</li>
          </ul>
          <p className="bh-axis-note" style=${{ marginTop: '14px' }}>${data.status || ''}</p>
        </${Panel}>
      </div>
    </div>
  `;
}

export function BehaviourView({ client }) {
  return client
    ? html`<${LiveBehaviour} client=${client} />`
    : html`<${Panel}><${EmptyState} text="Identity behaviour needs the live backend. Choose Live backend in the Tenant menu." /></${Panel}>`;
}
