import { html, useState, useMemo } from '../lib/html.js';
import { CAT_C, DAY_MS, INC, INC_CATS, INC_NOW, MIN_MS, fmtT } from '../data/demoData.js';
import { cap, clip, exportCsv, lt, lverd, words } from '../lib/format.js';
import { EmptyState, KpiCard, Panel, SeverityPill } from '../components/Common.js';

function IncidentsChart({ list }) {
  const days = useMemo(() => {
    const arr = Array.from({ length: 90 }, () => ({ Critical: 0, High: 0, Medium: 0, Low: 0, n: 0 }));
    const d0 = Math.floor((INC_NOW - 89 * DAY_MS) / DAY_MS) * DAY_MS;
    list.forEach((i) => {
      const idx = Math.floor((i.ts - d0) / DAY_MS);
      if (arr[idx]) {
        arr[idx][i.sev]++;
        arr[idx].n++;
      }
    });
    return { arr, d0 };
  }, [list]);

  const max = Math.max(4, Math.ceil(Math.max(...days.arr.map((d) => d.n)) / 4) * 4);
  const X = 34;
  const Wd = 860;
  const H = 130;
  const bw = Wd / 90;
  const y = (v) => 12 + H - (v / max) * H;

  return html`
    <div>
      <svg className="incchart" viewBox="0 0 900 168" role="img" aria-label="Incidents per day for the last 90 days, stacked by severity">
        ${[0, max / 2, max].map(
          (v) => html`
            <g key=${v}>
              <line x1=${X} x2=${X + Wd} y1=${y(v)} y2=${y(v)} />
              <text x=${X - 6} y=${y(v) + 4} textAnchor="end">${v}</text>
            </g>
          `
        )}
        ${days.arr.map((d, k) => {
          let acc = 0;
          const x = X + k * bw;
          return html`
            <g key=${k}>
              <title>${fmtT(days.d0 + k * DAY_MS, true)}: ${d.n} incidents (${d.Critical} critical, ${d.High} high, ${d.Medium} medium, ${d.Low} low)</title>
              <rect x=${x} y="12" width=${bw} height=${H} fill="transparent" />
              ${['Low', 'Medium', 'High', 'Critical'].map((s) => {
                const v = d[s];
                if (!v) return null;
                const r = html`<rect
                  key=${s}
                  className=${`b-${s}`}
                  x=${(x + 1).toFixed(1)}
                  y=${y(acc + v).toFixed(1)}
                  width=${(bw - 2).toFixed(1)}
                  height=${((v / max) * H).toFixed(1)}
                />`;
                acc += v;
                return r;
              })}
            </g>
          `;
        })}
        ${[0, 15, 30, 45, 60, 75, 89].map(
          (k) => html`
            <text key=${k} x=${X + k * bw + bw / 2} y=${H + 30} textAnchor="middle">
              ${fmtT(days.d0 + k * DAY_MS, true)}
            </text>
          `
        )}
      </svg>
      <div className="legend">
        ${['Critical', 'High', 'Medium', 'Low'].map((s) => html`<span key=${s} className=${`lg-${s}`}>${s}</span>`)}
      </div>
    </div>
  `;
}

export function IncidentsView({ isLive, liveData, tenant, onOpenCase, onOpenIncident, onToast }) {
  const [sev, setSev] = useState('all');
  const [status, setStatus] = useState('all');
  const [cat, setCat] = useState('all');
  const [disp, setDisp] = useState('all');
  const [q, setQ] = useState('');
  const [page, setPage] = useState(1);

  if (isLive) {
    if (!liveData) return html`<${Panel}><${EmptyState} text="Waiting for backend telemetry..." /></${Panel}>`;
    const d = liveData;
    const open = d.cases.filter((c) => c.status !== 'closed');
    const closed = d.cases.filter((c) => c.status === 'closed');
    const human = new Set(d.approvals.filter((a) => a.decided_by).map((a) => a.case_id));
    const auto = closed.filter((c) => !human.has(c.id)).length;
    const noCase = d.alerts.filter((a) => !a.case_id && (a.status === 'closed' || a.status === 'suppressed')).length;

    const query = q.trim().toLowerCase();
    const alerts = d.alerts.filter(
      (a) =>
        (sev === 'all' || a.severity === sev.toLowerCase()) &&
        (cat === 'all' || a.category === cat.toLowerCase()) &&
        (!query || (a.id + ' ' + a.title + ' ' + a.source + ' ' + (a.reason || '')).toLowerCase().includes(query))
    );

    return html`
      <div>
        <div className="kpis" style=${{ marginBottom: '16px' }}>
          <${KpiCard} label="Cases" value=${d.cases.length} foot=${`From ${d.alerts.length} alerts`} />
          <${KpiCard}
            label="Open now"
            value=${open.length}
            tone=${open.length ? 'tone-orange' : ''}
            foot=${`${open.filter((c) => c.status === 'waiting_approval').length} waiting for approval`}
          />
          <${KpiCard}
            label="Confirmed malicious"
            value=${d.cases.filter((c) => c.verdict === 'true_positive').length}
            foot=${`${d.cases.filter((c) => c.status === 'needs_review').length} need a person to review`}
          />
          <${KpiCard}
            label="Closed without a person"
            value=${closed.length ? Math.round((auto / closed.length) * 100) + '%' : 'None'}
            foot=${`${auto} of ${closed.length} closed cases`}
          />
          <${KpiCard}
            label="Alerts needing no case"
            value=${noCase}
            foot="Judged benign or a known false positive"
          />
        </div>

        <div className="g">
          <${Panel} className="c12" title="Cases" sub="Choose a case to open its investigation">
            ${d.cases.length
              ? html`
                  <div className="logwrap">
                    <table className="logs inc">
                      <thead><tr><th>Case</th><th>Opened</th><th>Severity</th><th>Title</th><th>Category</th><th>Status</th><th>Verdict</th></tr></thead>
                      <tbody>
                        ${d.cases.map(
                          (c) => html`
                            <tr key=${c.id} className="click" tabIndex="0" onClick=${() => onOpenCase(c.id)}>
                              <td className="num">${c.id}</td>
                              <td className="num">${lt(c.opened)}</td>
                              <td><${SeverityPill} severity=${c.severity} /></td>
                              <td>${c.title}<small>${clip(c.report || c.summary || '', 150)}</small></td>
                              <td>${words(cap(c.category))}</td>
                              <td><span className=${c.status === 'closed' ? 'ok' : 'warn'}>${words(cap(c.status))}</span></td>
                              <td><small>${c.verdict ? words(cap(c.verdict)) : 'Not decided'}</small></td>
                            </tr>
                          `
                        )}
                      </tbody>
                    </table>
                  </div>
                `
              : html`<${EmptyState} text="No cases yet. A case opens when an alert is judged suspicious." />`}
          </${Panel}>
        </div>

        <div className="g">
          <${Panel}
            className="c12"
            title="Alerts"
            sub=${alerts.length > 100 ? `Showing latest 100 of ${alerts.length}` : 'Everything received, with verdict and reason'}
          >
            <div className="filters" role="group" aria-label="Filter live alerts">
              ${['all', 'Critical', 'High', 'Medium', 'Low'].map(
                (s) => html`<button key=${s} aria-pressed=${sev === s} onClick=${() => setSev(s)}>${s === 'all' ? 'All severities' : s}</button>`
              )}
              <input
                type="search"
                placeholder="Search alerts by ID, title, source or reason"
                value=${q}
                onInput=${(e) => setQ(e.target.value)}
              />
            </div>
            ${alerts.length
              ? html`
                  <div className="logwrap">
                    <table className="logs inc">
                      <thead><tr><th>ID</th><th>Received</th><th>Severity</th><th>Alert</th><th>Category</th><th>Status</th><th>Verdict</th><th>Case</th></tr></thead>
                      <tbody>
                        ${alerts.slice(0, 100).map(
                          (a) => html`
                            <tr key=${a.id}>
                              <td className="num">${a.id}</td>
                              <td className="num">${lt(a.ts)}</td>
                              <td><${SeverityPill} severity=${a.severity} /></td>
                              <td>${a.title}<small>${a.source}${a.reason ? '. ' + a.reason : ''}</small></td>
                              <td>${words(cap(a.category))}</td>
                              <td><span className=${a.status === 'new' || a.status === 'needs_review' ? 'warn' : 'ok'}>${words(cap(a.status))}</span></td>
                              <td><small>${lverd(a)}</small></td>
                              <td className="num">
                                ${a.case_id ? html`<a href="#console" onClick=${(e) => { e.preventDefault(); onOpenCase(a.case_id); }}>${a.case_id}</a>` : ''}
                              </td>
                            </tr>
                          `
                        )}
                      </tbody>
                    </table>
                  </div>
                `
              : html`<${EmptyState} text="No alerts match the current filters." />`}
          </${Panel}>
        </div>
      </div>
    `;
  }

  // Demo mode: 90-day incident history
  const tenantAll = useMemo(() => INC.filter((i) => i.tn === tenant), [tenant]);
  const list = useMemo(() => {
    const query = q.trim().toLowerCase();
    return tenantAll.filter(
      (i) =>
        (sev === 'all' || i.sev === sev) &&
        (status === 'all' || (status === 'Open' ? i.status !== 'Closed' : i.status === status)) &&
        (cat === 'all' || i.cat === cat) &&
        (disp === 'all' || i.disp === disp) &&
        (!query || i.hay.includes(query))
    );
  }, [tenantAll, sev, status, cat, disp, q]);

  const n = list.length;
  const per = 25;
  const pages = Math.max(1, Math.ceil(n / per));
  const curPage = Math.max(1, Math.min(page, pages));
  const rows = list.slice((curPage - 1) * per, curPage * per);

  const openCount = list.filter((i) => i.status !== 'Closed').length;
  const tp = list.filter((i) => i.disp === 'True positive');
  const closed = list.filter((i) => i.status === 'Closed');
  const auto = closed.filter((i) => !i.analyst).length;
  const mt = tp
    .filter((i) => i.tContain && i.tContain <= INC_NOW && (i.sev === 'Critical' || i.sev === 'High'))
    .map((i) => (i.tContain - i.ts) / MIN_MS)
    .sort((a, b) => a - b);
  const pct = (a, b) => (b ? Math.round((a / b) * 100) + '%' : 'None');
  const cats = INC_CATS.map((c) => [c, list.filter((i) => i.cat === c).length]).sort((a, b) => b[1] - a[1]);
  const maxC = Math.max(1, ...cats.map((c) => c[1]));

  const doExport = () => {
    exportCsv(
      'forewarn-incidents.csv',
      ['id', 'detected_utc', 'severity', 'category', 'title', 'affected', 'source', 'technique', 'status', 'disposition', 'handled_by', 'analyst', 'minutes_to_contain'],
      list.map((i) => [
        i.id,
        new Date(i.ts).toISOString(),
        i.sev,
        i.cat,
        i.title,
        i.asset,
        i.src,
        i.tech[0],
        i.status,
        i.disp,
        i.handled,
        i.analyst,
        i.tContain && i.tContain <= INC_NOW ? Math.round((i.tContain - i.ts) / MIN_MS) : '',
      ])
    );
    onToast(`Exported ${list.length} incidents`);
  };

  return html`
    <div>
      <div className="kpis" style=${{ marginBottom: '16px' }}>
        <${KpiCard}
          label="Incidents"
          value=${n.toLocaleString('en')}
          foot=${n === tenantAll.length ? 'All incidents in the last 90 days' : 'Matching the current filters'}
        />
        <${KpiCard}
          label="Open now"
          value=${openCount}
          tone=${openCount ? 'tone-orange' : ''}
          foot=${`${list.filter((i) => i.status === 'Waiting for approval').length} waiting for approval`}
        />
        <${KpiCard}
          label="True positives"
          value=${tp.length}
          unit=${pct(tp.length, n)}
          foot="The rest were benign or false alarms"
        />
        <${KpiCard}
          label="Closed without a person"
          value=${pct(auto, closed.length)}
          foot=${`${auto.toLocaleString('en')} of ${closed.length.toLocaleString('en')} closed incidents`}
        />
        <${KpiCard}
          label="Median time to contain"
          value=${mt.length ? Math.round(mt[mt.length >> 1]) : 'None'}
          unit=${mt.length ? 'min' : ''}
          foot="Critical and high true positives"
        />
      </div>

      <div className="g">
        <${Panel} className="c8" title="Incidents per day" sub="Stacked by severity. Hover a day for its count.">
          <${IncidentsChart} list=${list} />
        </${Panel}>

        <${Panel} className="c4" title="By category">
          <div className="bars wide">
            ${cats.map(
              ([c, cnt]) => html`
                <div key=${c} className="bar">
                  <span>${c}</span>
                  <span className="track"><i style=${{ color: CAT_C[c], width: `${(cnt / maxC) * 100}%` }}></i></span>
                  <span className="num">${cnt}</span>
                </div>
              `
            )}
          </div>
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c12">
          <div className="filters" role="group" aria-label="Filter incidents">
            ${['all', 'Critical', 'High', 'Medium', 'Low'].map(
              (s) => html`<button key=${s} aria-pressed=${sev === s} onClick=${() => { setSev(s); setPage(1); }}>${s === 'all' ? 'All severities' : s}</button>`
            )}
            <select aria-label="Any status" value=${status} onChange=${(e) => { setStatus(e.target.value); setPage(1); }}>
              ${[['all', 'Any status'], ['Open', 'Open'], ['New', 'New'], ['Investigating', 'Investigating'], ['Waiting for approval', 'Waiting for approval'], ['Contained', 'Contained'], ['Closed', 'Closed']].map(
                ([v, l]) => html`<option key=${v} value=${v}>${l}</option>`
              )}
            </select>
            <select aria-label="Any category" value=${cat} onChange=${(e) => { setCat(e.target.value); setPage(1); }}>
              <option value="all">Any category</option>
              ${INC_CATS.map((c) => html`<option key=${c} value=${c}>${c}</option>`)}
            </select>
            <select aria-label="Any disposition" value=${disp} onChange=${(e) => { setDisp(e.target.value); setPage(1); }}>
              ${[['all', 'Any disposition'], ['True positive', 'True positive'], ['Benign, expected activity', 'Benign, expected activity'], ['False positive', 'False positive']].map(
                ([v, l]) => html`<option key=${v} value=${v}>${l}</option>`
              )}
            </select>
            <input
              type="search"
              placeholder="Search by ID, asset, user, technique or analyst"
              aria-label="Search incidents"
              value=${q}
              onInput=${(e) => { setQ(e.target.value); setPage(1); }}
            />
            <button className="btn btn-ghost btn-sm" onClick=${doExport} disabled=${!n}>Export CSV</button>
          </div>

          ${n
            ? html`
                <div>
                  <div className="logwrap">
                    <table className="logs inc">
                      <thead>
                        <tr><th>ID</th><th>Detected (UTC)</th><th>Severity</th><th>Incident</th><th>Category</th><th>Status</th><th>Disposition</th><th>Handled by</th></tr>
                      </thead>
                      <tbody>
                        ${rows.map(
                          (i) => html`
                            <tr
                              key=${i.id}
                              className="click"
                              tabIndex="0"
                              onClick=${() => onOpenIncident(i)}
                              onKeyDown=${(e) => e.key === 'Enter' && onOpenIncident(i)}
                            >
                              <td className="num">${i.id}</td>
                              <td className="num">${fmtT(i.ts)}</td>
                              <td><${SeverityPill} severity=${i.sev} /></td>
                              <td>${i.title}<small>${i.asset}, ${i.src}</small></td>
                              <td style=${{ whiteSpace: 'nowrap' }}><span className="catdot" style=${{ '--c': CAT_C[i.cat] }}></span>${i.cat}</td>
                              <td><span className=${i.status === 'Closed' ? 'ok' : 'warn'}>${i.status}</span></td>
                              <td><small>${i.disp}</small></td>
                              <td><small>${i.handled}${i.analyst ? html`<br />${i.analyst}` : null}</small></td>
                            </tr>
                          `
                        )}
                      </tbody>
                    </table>
                  </div>
                  <div className="pager">
                    <span>Showing ${((curPage - 1) * per + 1).toLocaleString('en')} to ${Math.min(n, curPage * per).toLocaleString('en')} of ${n.toLocaleString('en')}</span>
                    <button className="btn btn-ghost btn-sm" onClick=${() => setPage(curPage - 1)} disabled=${curPage === 1}>Previous</button>
                    <span className="num">Page ${curPage} of ${pages}</span>
                    <button className="btn btn-ghost btn-sm" onClick=${() => setPage(curPage + 1)} disabled=${curPage >= pages}>Next</button>
                  </div>
                </div>
              `
            : html`<${EmptyState} text="No incidents match. Clear the search or choose other filters." />`}
        </${Panel}>
      </div>
    </div>
  `;
}
