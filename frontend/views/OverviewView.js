import { html } from '../lib/html.js';
import { Icon } from '../lib/icons.js';
import { CAT_C, PHASES, RANK, TONE, TONE_VAR } from '../data/demoData.js';
import { cap, clip, lt, words } from '../lib/format.js';
import {
  DonutChart,
  EmptyState,
  FnKey,
  LiveBars,
  Panel,
  SeverityPill,
  StatePill,
} from '../components/Common.js';

function PostureReactor({ score, subtitle, badge, tone }) {
  const r = 68;
  const C = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(100, score));
  const arc = (pct / 100) * C;
  const ringColor = tone || (pct >= 80 ? 'var(--s-resolved)' : pct >= 60 ? 'var(--s-anomaly)' : 'var(--s-suspected)');

  return html`
    <div className="reactor-card">
      <div className="reactor-head">
        <span>Security Posture</span>
        <span className="pill" style=${{ color: ringColor }}>${badge}</span>
      </div>
      <div className="reactor-ring">
        <svg width="180" height="180" viewBox="0 0 180 180" role="img" aria-label=${`Security posture ${score} of 100`}>
          <defs>
            <linearGradient id="reactorGrad" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor=${ringColor} />
              <stop offset="100%" stopColor="var(--blue)" />
            </linearGradient>
          </defs>
          <circle className="reactor-spin" cx="90" cy="90" r="82" fill="none" stroke="var(--line-2)" strokeWidth="1" strokeDasharray="3 6" />
          <circle cx="90" cy="90" r=${r} fill="none" stroke="var(--panel-3)" strokeWidth="11" />
          <circle
            cx="90"
            cy="90"
            r=${r}
            fill="none"
            stroke="url(#reactorGrad)"
            strokeWidth="11"
            strokeLinecap="round"
            strokeDasharray=${`${arc} ${C}`}
            transform="rotate(-90 90 90)"
          />
          <text x="90" y="88" textAnchor="middle" fontSize="38" fontWeight="700" fill="var(--strong)" className="num">
            ${score}
          </text>
          <text x="90" y="108" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="var(--dim)">
            OF 100 SCORE
          </text>
        </svg>
      </div>
      <p className="reactor-foot">${subtitle}</p>
    </div>
  `;
}

function AreaSparkline({ values }) {
  const vals = values && values.length >= 2 ? values : [0, 0];
  const max = Math.max(...vals, 2);
  const w = 130;
  const h = 36;
  const pts = vals.map((v, i) => [((i / (vals.length - 1)) * w).toFixed(1), (h - 4 - (v / max) * (h - 8)).toFixed(1)]);
  const line = pts.map((p) => p.join(',')).join(' ');
  const area = `0,${h} ${line} ${w},${h}`;

  return html`
    <svg width=${w} height=${h} viewBox=${`0 0 ${w} ${h}`} aria-hidden="true">
      <defs>
        <linearGradient id="sparkArea" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="var(--blue)" stopOpacity="0.32" />
          <stop offset="100%" stopColor="var(--blue)" stopOpacity="0" />
        </linearGradient>
      </defs>
      <polygon points=${area} fill="url(#sparkArea)" />
      <polyline points=${line} fill="none" stroke="var(--blue)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  `;
}

function BentoTile({ iconName, tone = 'var(--blue)', label, value, unit, foot, viz }) {
  return html`
    <div className="bento-tile">
      <div className="bento-tile-top">
        <span className="label">${label}</span>
        <span className="bento-ic" style=${{ color: tone }}>
          <${Icon} name=${iconName} />
        </span>
      </div>
      <div className="kpi-main" style=${{ margin: '8px 0 4px' }}>
        <div className="value num" style=${{ margin: 0 }}>
          ${value}
          ${unit ? html`<small>${unit}</small>` : null}
        </div>
        ${viz || null}
      </div>
      <div className="foot">${foot}</div>
    </div>
  `;
}

export function OverviewView({ isLive, liveData, demoState, onGoView, onOpenFinding, onOpenCase }) {
  if (isLive) {
    if (!liveData) return html`<${Panel}><${EmptyState} text="Waiting for live backend telemetry..." /></${Panel}>`;
    const d = liveData;
    const openCases = d.cases.filter((c) => c.status !== 'closed');
    const pend = d.approvals.filter((a) => a.status === 'pending');
    const openFindings = d.findings.filter((f) => f.status === 'open');
    const conn = d.health.connectors.filter((c) => c.connected).length;
    const pushCount = (d.health.ingest_sources || []).length;
    const auto = d.alerts.filter((a) => !a.case_id && (a.status === 'closed' || a.status === 'suppressed')).length;

    const azScore = d.health && d.health.secure_score;
    const liveScore = azScore && azScore.pct != null
      ? azScore.pct
      : Math.max(12, Math.min(100, 100 - openCases.length * 14 - openFindings.length * 4 - pend.length * 5));

    const cats = [...new Set(d.alerts.map((a) => a.category))]
      .map((c) => [words(cap(c)), d.alerts.filter((a) => a.category === c).length, CAT_C[cap(c)] || 'var(--blue)'])
      .sort((a, b) => b[1] - a[1]);

    const VERD = [
      ['true_positive', 'True positive', 'var(--s-confirmed)'],
      ['needs_investigation', 'Needs investigation', 'var(--s-anomaly)'],
      ['benign', 'Benign', 'var(--s-resolved)'],
      ['false_positive', 'False positive', 'var(--muted)'],
    ];
    const LTONE = { INFO: 'blue', NOTICE: 'violet', WARN: 'amber', ALERT: 'orange' };

    return html`
      <div>
        <div className="bento-hero">
          <${PostureReactor}
            score=${liveScore}
            badge=${azScore ? `Secure Score ${azScore.current}/${azScore.max}` : openCases.length ? `${openCases.length} open case(s)` : 'Nominal'}
            subtitle=${`${d.alerts.length} alerts ingested · ${d.cases.length} total cases · ${openFindings.length} proactive findings`}
          />
          <div className="bento-tiles">
            <${BentoTile}
              iconName="incidents"
              tone="var(--s-suspected)"
              label="Open cases"
              value=${openCases.length}
              unit=${`of ${d.cases.length}`}
              foot=${`${d.cases.length - openCases.length} closed cases`}
            />
            <${BentoTile}
              iconName="findings"
              tone="var(--blue)"
              label="Alerts ingested"
              value=${d.alerts.length}
              foot=${`${auto} auto-resolved or suppressed`}
            />
            <${BentoTile}
              iconName="approvals"
              tone=${pend.length ? 'var(--s-anomaly)' : 'var(--s-resolved)'}
              label="Waiting for approval"
              value=${pend.length}
              foot=${pend.length
                ? html`<button className="btn btn-ghost btn-sm" onClick=${() => onGoView('approvals')}>Review queue</button>`
                : 'Nothing needs human approval'}
            />
            <${BentoTile}
              iconName="onboarding"
              tone="var(--teal)"
              label="Hybrid telemetry pipelines"
              value=${pushCount + conn}
              foot=${`${pushCount} push source(s) · ${conn}/${d.health.connectors.length} pull connectors`}
            />
          </div>
        </div>

        <div className="g">
          <${Panel}
            className="c8"
            title="Active & recent cases"
            sub="Click any case row to open LangGraph workflow choreography"
            end=${html`<button className="btn btn-ghost btn-sm" onClick=${() => onGoView('incidents')}>All cases & alerts</button>`}
          >
            ${d.cases.length
              ? html`
                  <div className="logwrap">
                    <table className="logs inc">
                      <thead>
                        <tr><th>Case</th><th>Opened</th><th>Severity</th><th>Title</th><th>Category</th><th>Status</th><th>Verdict</th></tr>
                      </thead>
                      <tbody>
                        ${d.cases.slice(0, 6).map(
                          (c) => html`
                            <tr key=${c.id} className="click" tabIndex="0" onClick=${() => onOpenCase(c.id)}>
                              <td className="num">${c.id}</td>
                              <td className="num">${lt(c.opened)}</td>
                              <td><${SeverityPill} severity=${c.severity} /></td>
                              <td>
                                ${c.title}
                                <small>${clip(c.report || c.summary || '', 130)}</small>
                              </td>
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
              : html`<${EmptyState} text="No cases yet. Click 'Ingest cloud logs' above to stream sample CloudTrail or GuardDuty logs." />`}
          </${Panel}>

          <${Panel} className="c4" title="Alerts by verdict">
            ${d.alerts.length
              ? html`<${LiveBars} rows=${VERD.map((v) => [v[1], d.alerts.filter((a) => a.verdict === v[0]).length, v[2]])} />`
              : html`<${EmptyState} text="No alerts received yet." />`}
            <${FnKey} />
          </${Panel}>
        </div>

        <div className="g">
          <${Panel}
            className="c5"
            title="Live event feed"
            sub="Real-time LangGraph audit stream"
            end=${html`<button className="btn btn-ghost btn-sm" onClick=${() => onGoView('live')}>View all</button>`}
          >
            ${d.events.length
              ? html`
                  <ul className="feed">
                    ${d.events.slice(0, 6).map(
                      (e) => html`
                        <li key=${e.id} className=${`tone-${LTONE[e.level] || 'blue'}`}>
                          <span className="dot"></span>
                          <div><b>${e.agent}</b><p>${e.message}</p></div>
                          <time>${lt(e.ts)}</time>
                        </li>
                      `
                    )}
                  </ul>
                `
              : html`<${EmptyState} text="Nothing logged yet." />`}
          </${Panel}>

          <${Panel} className="c3" title="Alerts by category">
            ${cats.length ? html`<${LiveBars} rows=${cats} />` : html`<${EmptyState} text="No alerts received yet." />`}
          </${Panel}>

          <${Panel}
            className="c4"
            title="Long-lived agents"
            end=${html`<button className="btn btn-ghost btn-sm" onClick=${() => onGoView('agents')}>Inspect mesh</button>`}
          >
            <ul className="rowlist">
              ${d.agents.long_lived.map(
                (a) => html`
                  <li key=${a.name}>
                    <span>${a.name}</span>
                    <span className=${a.error ? 'warn' : 'ok'}>${a.error ? 'Error' : cap(a.status)}</span>
                  </li>
                `
              )}
            </ul>
          </${Panel}>
        </div>
      </div>
    `;
  }

  // Demo mode
  const S = demoState;
  const count = (st) => S.findings.filter((f) => f.state === st).length;
  const open = S.findings.filter((f) => f.state !== 'resolved');
  const silent = S.telemetry.filter((t) => !t.ok).length;
  const score = Math.max(
    5,
    Math.min(100, 100 - count('predictive') * 4 - count('anomaly') * 6 - count('suspected') * 18 - count('confirmed') * 25 - silent * 5 - S.approvals.length * 2)
  );
  const reporting = S.telemetry.filter((t) => t.ok).length;
  const nowPhase = S.feed[0] && S.feed[0].phase;
  const seenPhases = new Set(S.feed.map((e) => e.phase));
  const hasCase = S.findings.some((f) => f.id === 'F-1042');
  const ttc = S.contained
    ? S.decided['A-5']
      ? ['Manual', 'Contained after your approval']
      : [html`4<small>min</small>`, 'Detected 10:14, contained 10:18']
    : hasCase
    ? ['Open', 'Containment not applied yet']
    : ['None', 'No incident so far'];

  const phaseCounts = PHASES.map((p) => [p[0], S.feed.filter((e) => e.phase === p[0]).length]);
  const maxP = Math.max(1, ...phaseCounts.map((p) => p[1]));
  const rankedOpen = [...open].sort((a, b) => RANK[a.state] - RANK[b.state] || b.id.localeCompare(a.id));
  const stateCounts = {
    suspected: count('suspected'),
    anomaly: count('anomaly'),
    predictive: count('predictive'),
    confirmed: count('confirmed'),
    resolved: count('resolved'),
  };

  return html`
    <div>
      <div className="bento-hero">
        <${PostureReactor}
          score=${score}
          badge=${score >= 80 ? 'Resilient' : score >= 60 ? 'Elevated' : 'At Risk'}
          subtitle="Drops with open weaknesses, silent telemetry sources, and pending human approvals"
        />

        <div className="bento-tiles">
          <${BentoTile}
            iconName="findings"
            tone="var(--blue)"
            label="Open findings"
            value=${open.length}
            viz=${html`<${AreaSparkline} values=${(S.hist || []).filter((v) => v != null)} />`}
            foot=${`${count('resolved')} resolved and verified`}
          />
          <${BentoTile}
            iconName="live"
            tone="var(--teal)"
            label="Time to contain"
            value=${ttc[0]}
            foot=${ttc[1]}
          />
          <${BentoTile}
            iconName="approvals"
            tone=${S.approvals.length ? 'var(--s-suspected)' : 'var(--s-resolved)'}
            label="Waiting for approval"
            value=${S.approvals.length}
            foot=${S.approvals.length
              ? html`<button className="btn btn-ghost btn-sm" onClick=${() => onGoView('approvals')}>Review queue</button>`
              : 'Production changes need a person'}
          />
          <${BentoTile}
            iconName="onboarding"
            tone=${reporting < S.telemetry.length ? 'var(--s-anomaly)' : 'var(--s-resolved)'}
            label="Telemetry coverage"
            value=${reporting}
            unit=${`of ${S.telemetry.length} sources`}
            foot=${reporting < S.telemetry.length ? 'Blind spot detected' : 'All cloud & runtime sources reporting'}
          />
        </div>
      </div>

      <div className="g">
        <${Panel} className="c12" title="Operating cycle" sub="7-stage continuous agent loop">
          <div className="pipeline-rail">
            ${PHASES.map(
              ([name, sub], idx) => html`
                <div
                  key=${name}
                  className=${`pipe-node ${name === nowPhase ? 'now' : seenPhases.has(name) ? 'done' : ''}`}
                  style=${{ '--fc': TONE_VAR[TONE[name]] }}
                >
                  <div className="pipe-step">
                    <span className="pipe-num">0${idx + 1}</span>
                    ${name === nowPhase ? html`<span className="pipe-live"></span>` : null}
                  </div>
                  <b>${name}</b>
                  <span>${sub}</span>
                </div>
              `
            )}
          </div>
          <${FnKey} />
        </${Panel}>
      </div>

      <div className="g">
        <${Panel}
          className="c8"
          title="Priority findings"
          sub="Ranked by state, exposure and asset criticality"
          end=${html`<button className="btn btn-ghost btn-sm" onClick=${() => onGoView('findings')}>All findings</button>`}
        >
          ${rankedOpen.length
            ? html`
                <table>
                  <thead><tr><th>ID</th><th>Finding</th><th>State</th><th>Sources</th></tr></thead>
                  <tbody>
                    ${rankedOpen.slice(0, 4).map(
                      (f) => html`
                        <tr key=${f.id} className="click" tabIndex="0" onClick=${() => onOpenFinding(f.id)}>
                          <td className="num">${f.id}</td>
                          <td>${f.title}<small>${f.asset}</small></td>
                          <td><${StatePill} state=${f.state} /><small style=${{ marginTop: '5px' }}>${f.kind}</small></td>
                          <td><small>${f.sources}</small></td>
                        </tr>
                      `
                    )}
                  </tbody>
                </table>
              `
            : html`<${EmptyState} text="Nothing is open. Findings appear here as the agents raise them." />`}
        </${Panel}>

        <${Panel} className="c4" title="Findings by state">
          <${DonutChart} counts=${stateCounts} total=${S.findings.length} />
        </${Panel}>
      </div>

      <div className="g">
        <${Panel}
          className="c5"
          title="Live activity"
          sub="Latest agent actions"
          end=${html`<button className="btn btn-ghost btn-sm" onClick=${() => onGoView('live')}>View all</button>`}
        >
          ${S.feed.length
            ? html`
                <ul className="feed">
                  ${S.feed.slice(0, 5).map(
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
            : html`<${EmptyState} text="No activity yet. Start the simulation to watch the agents work." />`}
        </${Panel}>

        <${Panel} className="c3" title="Activity by phase">
          <div className="bars">
            ${phaseCounts.map(
              ([name, n]) => html`
                <div key=${name} className=${`bar tone-${TONE[name]}`}>
                  <span>${name}</span>
                  <span className="track"><i style=${{ width: `${(n / maxP) * 100}%` }}></i></span>
                  <span className="num">${n}</span>
                </div>
              `
            )}
          </div>
        </${Panel}>

        <${Panel} className="c4" title="Telemetry health">
          <ul className="rowlist">
            ${S.telemetry.map(
              (t) => html`
                <li key=${t.name}>
                  <span>${t.name}</span>
                  <span className=${t.ok ? 'ok' : 'warn'}>${t.status}</span>
                </li>
              `
            )}
          </ul>
        </${Panel}>
      </div>
    </div>
  `;
}
