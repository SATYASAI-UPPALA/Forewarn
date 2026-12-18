import { html, useState } from '../lib/html.js';
import { ICONS } from '../lib/icons.js';
import { AGENTS, AG_META, PHASES, SCRIPT, SPECIALISTS, TONE, TONE_VAR } from '../data/demoData.js';
import { cap, lt, words } from '../lib/format.js';
import { EmptyState, KpiCard, Panel } from '../components/Common.js';
import { LangGraphWorkflowBoard } from '../components/LangGraphWorkflowBoard.js';

function LiveAgentMesh({ orchestrator, longLived, selected, onSelect }) {
  const cx = 290;
  const cy = 220;
  const R = 166;
  const count = longLived.length || 1;

  const toneFor = (a) => (a.mode === 'proactive' ? 'var(--s-predictive)' : 'var(--blue)');
  const shortName = (n) => n.replace(' Agent', '').replace(' and ', ' & ');

  const pts = longLived.map((a, i) => {
    const ang = (-90 + (i * 360) / count) * (Math.PI / 180);
    return { a, x: cx + R * Math.cos(ang), y: cy + R * Math.sin(ang) };
  });

  const activeSet = new Set(longLived.filter((a) => a.status === 'working').map((a) => a.name));

  return html`
    <svg className="mesh" viewBox="0 0 580 445" role="group" aria-label="Live Hub-and-Spoke Agent Mesh">
      <defs>
        <linearGradient id="radarGradLive" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="var(--blue)" stopOpacity="0.16" />
          <stop offset="100%" stopColor="var(--blue)" stopOpacity="0" />
        </linearGradient>
      </defs>
      <circle cx=${cx} cy=${cy} r="92" fill="none" stroke="var(--line)" strokeDasharray="3 5" />
      <circle cx=${cx} cy=${cy} r=${R} fill="none" stroke="var(--line)" strokeDasharray="3 5" />
      <path
        className="radar-sweep"
        style=${{ transformOrigin: `${cx}px ${cy}px` }}
        d=${`M${cx} ${cy} L${cx} ${cy - R} A${R} ${R} 0 0 1 ${cx + R * 0.866} ${cy - R * 0.5} Z`}
        fill="url(#radarGradLive)"
      />
      ${pts.map(({ a, x, y }) => {
        const isWorking = activeSet.has(a.name);
        const hasActed = !!a.last_ts;
        const c = toneFor(a);
        const pathD = `M${cx} ${cy} L${x.toFixed(1)} ${y.toFixed(1)}`;
        return html`
          <g key=${a.name}>
            <line
              className=${`lk ${isWorking ? 'on' : hasActed ? 'used' : ''}`}
              style=${{ '--c': c }}
              x1=${cx}
              y1=${cy}
              x2=${x.toFixed(1)}
              y2=${y.toFixed(1)}
            />
            ${isWorking || hasActed
              ? html`<circle r=${isWorking ? 3 : 2} fill=${c} opacity=${isWorking ? 0.95 : 0.45}>
                  <animateMotion dur=${isWorking ? '1.3s' : '3.2s'} repeatCount="indefinite" path=${pathD} />
                </circle>`
              : null}
          </g>
        `;
      })}

      ${pts.map(({ a, x, y }) => {
        const isWorking = activeSet.has(a.name);
        const hasActed = !!a.last_ts;
        const isSel = selected === a.name;
        const c = toneFor(a);
        return html`
          <g
            key=${a.name}
            className=${`nd ${isWorking ? 'on' : hasActed ? 'used' : ''} ${isSel ? 'sel' : ''}`}
            style=${{ '--c': c }}
            tabIndex="0"
            role="button"
            aria-label=${`${a.name}, ${a.status}`}
            onClick=${() => onSelect(a.name)}
            onKeyDown=${(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), onSelect(a.name))}
          >
            <circle className="ring" cx=${x} cy=${y} r="28" />
            <circle className="c" cx=${x} cy=${y} r="22" />
            <path className="mi" transform=${`translate(${x - 10} ${y - 10}) scale(.84)`} d=${a.mode === 'proactive' ? ICONS.intel : ICONS.agents} />
            <text x=${x} y=${y + 37}>${shortName(a.name)}</text>
          </g>
        `;
      })}

      <g
        className=${`nd ${orchestrator.status === 'working' ? 'on' : 'used'} ${selected === orchestrator.name ? 'sel' : ''}`}
        style=${{ '--c': 'var(--teal)' }}
        tabIndex="0"
        role="button"
        onClick=${() => onSelect(orchestrator.name)}
      >
        <circle className="ring" cx=${cx} cy=${cy} r="38" />
        <circle className="c" cx=${cx} cy=${cy} r="32" />
        <path className="mi" transform=${`translate(${cx - 11} ${cy - 11}) scale(.92)`} d=${ICONS.agents} />
        <text x=${cx} y=${cy + 48}>Orchestrator</text>
      </g>
    </svg>
  `;
}

// Short-lived agents finish in seconds, so between polls the honest "now" is usually 0: say what ran last instead.
function idleRunsFoot(sl) {
  const last = (sl.recent || [])[0];
  if (!last) return 'None has run yet';
  const s = Math.max(0, Date.now() / 1000 - (last.ts_end || last.ts_start));
  const ago = s < 60 ? `${Math.round(s)} s ago` : s < 3600 ? `${Math.round(s / 60)} min ago` : `${Math.round(s / 3600)} h ago`;
  const took = last.ts_end ? ` (took ${(last.ts_end - last.ts_start).toFixed(1)} s)` : '';
  const hour = typeof sl.last_hour === 'number' ? ` · ${sl.last_hour} in the last hour` : '';
  return `Last: ${last.agent}, ${ago}${took}${hour}`;
}

export function AgentsView({ isLive, liveData, demoState, onOpenCase, onRunScenario, onRunProactive }) {
  const [agentSel, setAgentSel] = useState(null);

  if (isLive) {
    if (!liveData) return html`<${Panel}><${EmptyState} text="Waiting for backend telemetry..." /></${Panel}>`;
    const o = liveData.agents.orchestrator;
    const sl = liveData.agents.short_lived;
    const ll = liveData.agents.long_lived;
    const prev = liveData.prevent;
    const sel = agentSel || o.name;
    const selObj = sel === o.name ? o : ll.find((x) => x.name === sel) || o;
    const selEvents = (liveData.events || []).filter((e) => e.agent === selObj.name).slice(0, 5);
    const prevScRunning = prev && prev.scenario && prev.scenario.running;
    const prevReady = prev && prev.ready && prev.ready.baseline && prev.scans > 0;
    const prevMotives = prev ? [
      ['AssetDiscoveryAgent', '30 s loop', 'Correlate multi-source cloud & host inventory (plus local host/ports) into Knowledge Graph', `${(prev.kpis || {}).assets || 0} assets · ${(prev.kpis || {}).graph_nodes || 0} KG nodes`],
      ['BehaviourPredictionAgent', '2 s loop', 'Predict attacker next MITRE step & sever attack path before crown jewel compromise', `${(prev.kpis || {}).predictions || 0} active predictions · ${(prev.kpis || {}).prevented || 0} prevented`],
      ['RuntimeGuardAgent', '400 ms loop', 'Monitor protected Payments API live; kill compromised process in ms & restore inside 15m SLA', `${(prev.app && prev.app.state ? prev.app.state : 'watching').toUpperCase()} · port ${(prev.app && prev.app.port) || 9101}`],
      ['VulnScannerAgent', `${prev.scan_interval || 20} s loop`, 'Rank open CVEs using CVSS × CISA KEV × FIRST EPSS × public reachability', `Scan #${prev.scans || 0} · ${(prev.kpis || {}).kev_open || 0}/${(prev.kpis || {}).open_vulns || 0} KEV/open`],
      ['NetworkTrafficAgent', '1 s loop', 'Detect port sweeps, new internal paths, C2 beaconing & egress anomalies vs 14d baseline', `${(prev.network && prev.network.flows) || 0} flows · ${((prev.network && prev.network.anomalies) || []).length} anomalies`],
      ['PreemptiveHuntAgent', 'Dynamic (depth <= 3)', 'Spawned by hub when prediction/compromise fires; hunt evidence & enforce bounded policy controls', `${(prev.kpis || {}).agents_spawned || 0} spawned · ${(prev.kpis || {}).live_actions || 0} live actions`],
    ] : [];

    return html`
      <div>
        <div className="kpis" style=${{ marginBottom: '16px' }}>
          <${KpiCard}
            label="Hub"
            value=${cap(o.status)}
            foot=${o.current ? `Working on ${o.current}` : `${o.queue} queued, ${o.processed} handled`}
          />
          <${KpiCard}
            label="Long-lived agents"
            value=${ll.length}
            foot=${`${ll.filter((a) => a.mode === 'proactive').length} proactive, ${ll.filter((a) => a.mode !== 'proactive').length} reactive`}
          />
          <${KpiCard} label="Short-lived types" value=${sl.types.length} foot="Created by the hub for one job" />
          <${KpiCard}
            label="Running now"
            value=${sl.active.length}
            tone=${sl.active.length ? 'tone-blue' : ''}
            foot=${sl.active.length ? sl.active.map((r) => r.agent).join(', ') : idleRunsFoot(sl)}
          />
        </div>

        <div className="g">
          <${Panel} className="c7" title="Hub-and-spoke agent mesh" sub="The orchestrator is at the centre; click any spoke to inspect">
            <${LiveAgentMesh} orchestrator=${o} longLived=${ll} selected=${sel} onSelect=${setAgentSel} />
            <div className="legend ag-legend">
              <span className="l-on">Working now</span>
              <span className="l-used">Has acted</span>
              <span className="l-idle">Idle</span>
              <span className="l-dot" style=${{ '--c': 'var(--s-predictive)' }}>Proactive</span>
              <span className="l-dot" style=${{ '--c': 'var(--blue)' }}>Reactive</span>
            </div>
          </${Panel}>

          <${Panel} className="c5 agd" title=${selObj.name}>
            <div className="badges">
              <span className=${`pill ${selObj.status === 'working' ? 'tone-blue' : 'tone-green'}`}>${cap(selObj.status)}</span>
              ${selObj.mode ? html`<span className=${`tag`}>${cap(selObj.mode)}</span>` : html`<span className="tag">Hub</span>`}
              <span className="tag">${selObj.lifetime ? cap(selObj.lifetime) : 'Long-lived'}</span>
            </div>
            <p className="ob-lead" style=${{ marginTop: '12px' }}>${selObj.role}</p>
            <dl className="agd-dl">
              <dt>Latest state</dt>
              <dd>${selObj.error || selObj.last_action || selObj.current || `${selObj.processed || 0} items processed`}</dd>
              ${selObj.ticks != null
                ? html`
                    <dt>Counters</dt>
                    <dd className="num">${selObj.ticks} scheduled runs · ${selObj.calls} times consulted</dd>
                  `
                : null}
            </dl>
            <h3 className="agd-h">Recent log activity</h3>
            ${selEvents.length
              ? html`
                  <ul className="feed">
                    ${selEvents.map(
                      (e) => html`
                        <li key=${e.id} className="tone-blue">
                          <span className="dot"></span>
                          <div><b>${e.event}</b><p>${e.message}</p></div>
                          <time>${lt(e.ts)}</time>
                        </li>
                      `
                    )}
                  </ul>
                `
              : html`<${EmptyState} text="No recent events from this agent." />`}
          </${Panel}>
        </div>

        ${prev
          ? html`
              <div className="g">
                <${Panel}
                  className="c12"
                  title="Autonomous Preventive Agents · Real-Time Motives & Live Scenarios"
                  sub=${`Phase: ${cap(prev.phase || 'watching')} · ${(prev.kpis || {}).assets || 0} estate assets · ${(prev.kpis || {}).baselines || 0} behaviour baselines · Protected app ${(prev.app && prev.app.state || 'healthy').toUpperCase()}`}
                  end=${html`
                    <div className="livebar-acts">
                      ${onRunProactive
                        ? html`<button className="btn btn-ghost btn-sm" onClick=${onRunProactive}>Run proactive wave</button>`
                        : null}
                      ${onRunScenario
                        ? html`
                            <button className="btn btn-sm" disabled=${!prevReady || prevScRunning} onClick=${() => onRunScenario('privileged')}>▶ Admin takeover</button>
                            <button className="btn btn-sm" disabled=${!prevReady || prevScRunning} onClick=${() => onRunScenario('external')}>▶ External CVE</button>
                            <button className="btn btn-sm" disabled=${!prevReady || prevScRunning} onClick=${() => onRunScenario('webshell')}>▶ Web-shell attack</button>
                          `
                        : null}
                    </div>
                  `}
                >
                  <div className="sc-grid" style=${{ marginBottom: '14px' }}>
                    ${prevMotives.map(
                      ([name, cadence, motive, stat]) => html`
                        <div key=${name} className="sc-card">
                          <div className="sc-top">
                            <span className="pill tone-violet">${cadence}</span>
                            <span className="num" style=${{ fontSize: '11.5px', color: 'var(--teal)' }}>${stat}</span>
                          </div>
                          <b>${name}</b>
                          <p>${motive}</p>
                        </div>
                      `
                    )}
                  </div>
                  ${(prev.tree || []).length
                    ? html`
                        <div className="logwrap">
                          <table className="logs">
                            <thead><tr><th>Agent Factory Tree (Live Spawn / Retire)</th><th>Depth</th><th>Status</th><th>Motive / Question</th></tr></thead>
                            <tbody>
                              ${[...prev.tree].slice(-8).reverse().map(
                                (r) => html`
                                  <tr key=${r.id}>
                                    <td><b>${r.agent}</b>${r.parent_id ? html`<small>Parent: ${r.parent_id}</small>` : ''}</td>
                                    <td className="num">d${r.depth || 1}</td>
                                    <td><span className=${r.status === 'running' ? 'pill tone-blue' : r.status === 'done' ? 'ok' : 'warn'}>${cap(r.status)}</span></td>
                                    <td><small>${r.question || r.summary || 'Autonomous preventive execution'}</small></td>
                                  </tr>
                                `
                              )}
                            </tbody>
                          </table>
                        </div>
                      `
                    : html`<${EmptyState} text="No Agent Factory spawns yet. Trigger one of the live attack buttons above to watch parent agents create and retire child specialists." />`}
                </${Panel}>
              </div>
            `
          : null}

        <div className="g">
          <${Panel} className="c12" title="All long-lived agents" sub="They keep memory between alerts and run on the hub's schedule">
            <div className="logwrap">
              <table className="logs inc">
                <thead><tr><th>Agent</th><th>Works</th><th>Status</th><th>Last action</th><th>Scheduled runs</th><th>Times consulted</th></tr></thead>
                <tbody>
                  ${ll.map(
                    (a) => html`
                      <tr key=${a.name} className="click" onClick=${() => setAgentSel(a.name)}>
                        <td>${a.name}<small>${a.role}</small></td>
                        <td><span className=${`pill tone-${a.mode === 'proactive' ? 'violet' : 'orange'}`}>${cap(a.mode)}</span></td>
                        <td><span className=${a.error ? 'warn' : 'ok'}>${a.error ? 'Error' : cap(a.status)}</span></td>
                        <td>${a.error || a.last_action}<small>${lt(a.last_ts)}</small></td>
                        <td className="num">${a.ticks}</td>
                        <td className="num">${a.calls}</td>
                      </tr>
                    `
                  )}
                </tbody>
              </table>
            </div>
          </${Panel}>
        </div>

        <div className="g">
          <${Panel} className="c5" title="Short-lived specialist types" sub=${`${sl.types.length} types`}>
            <ul className="rowlist">
              ${sl.types.map(
                (t) => html`
                  <li key=${t.name}>
                    <span>${t.name}<small>${t.role}</small></span>
                    <span className="num" style=${{ whiteSpace: 'nowrap' }}>${t.time_limit_seconds} s limit</span>
                  </li>
                `
              )}
            </ul>
          </${Panel}>

          <${Panel} className="c7" title="Recent specialist runs" sub=${`Latest ${sl.recent.length}`}>
            ${sl.recent.length
              ? html`
                  <div className="logwrap">
                    <table className="logs">
                      <thead><tr><th>Started</th><th>Agent</th><th>Result</th><th>Case</th></tr></thead>
                      <tbody>
                        ${sl.recent.map(
                          (r) => html`
                            <tr key=${r.id}>
                              <td className="num">${lt(r.ts_start)}</td>
                              <td>${r.agent}</td>
                              <td>
                                <span className=${r.status === 'done' ? 'ok' : 'warn'}>${words(cap(r.status))}</span>
                                <small>${r.summary}</small>
                              </td>
                              <td className="num">
                                ${r.case_id ? html`<a href="#console" onClick=${(e) => { e.preventDefault(); onOpenCase(r.case_id); }}>${r.case_id}</a>` : ''}
                              </td>
                            </tr>
                          `
                        )}
                      </tbody>
                    </table>
                  </div>
                `
              : html`<${EmptyState} text="No short-lived agent has run yet." />`}
          </${Panel}>
        </div>

        ${liveData.graph && liveData.graph.engine === 'langgraph'
          ? html`
              <div className="g">
                <${Panel}
                  className="c12"
                  title="LangGraph StateGraphs & Checkpointed Choreography"
                  sub=${`Checkpointer: ${liveData.graph.checkpointer} · 3 compiled StateGraphs · Click any node to trace decision flow`}
                >
                  <${LangGraphWorkflowBoard} isLive=${true} liveData=${liveData} onInspectAgent=${setAgentSel} />
                  ${(liveData.graph.recent_threads || []).length
                    ? html`
                        <div className="logwrap" style=${{ marginTop: '18px' }}>
                          <table className="logs">
                            <thead><tr><th>Thread ID</th><th>Graph</th><th>Status</th><th>Case</th><th>Node trace</th></tr></thead>
                            <tbody>
                              ${[...liveData.graph.recent_threads].reverse().map(
                                (tr) => html`
                                  <tr key=${tr.thread_id}>
                                    <td className="num">${tr.thread_id}</td>
                                    <td><span className="tag">${tr.graph}</span></td>
                                    <td><span className=${tr.status === 'interrupted' ? 'warn' : 'ok'}>${cap(tr.status)}</span></td>
                                    <td className="num">${tr.case_id || ''}</td>
                                    <td><small>${(tr.trace || []).map((t) => t.node).join(' → ')}</small></td>
                                  </tr>
                                `
                              )}
                            </tbody>
                          </table>
                        </div>
                      `
                    : html`<${EmptyState} text="No LangGraph threads executed yet. Ingest logs or run a proactive wave to see live checkpoint traces below." />`}
                </${Panel}>
              </div>
            `
          : null}
      </div>
    `;
  }

  // Demo mode
  const S = demoState;
  const last = S.feed[0] && S.feed[0].who;
  const latest = AG_META[last] ? last : null;
  const follow = !agentSel;
  const sel = agentSel || latest || 'SOC Orchestrator';
  const m = AG_META[sel];
  const a = AGENTS.find((x) => x[0] === sel);
  const ev = S.feed.filter((e) => e.who === sel);
  const st = S.agentStatus[sel];
  const worked = Object.keys(S.agentStatus).filter((k) => AG_META[k]).length;
  const spec = S.feed.some((e) => e.who === 'SOC Orchestrator');

  const cx = 280;
  const cy = 212;
  const R = 158;
  const ring = AGENTS.map((x) => x[0]).filter((n) => n !== 'SOC Orchestrator');
  const pts = ring.map((n, i) => {
    const ang = ((-90 + i * 36) * Math.PI) / 180;
    return [n, cx + R * Math.cos(ang), cy + R * Math.sin(ang)];
  });

  const renderNode = (name, x, y, r) => {
    const meta = AG_META[name];
    const on = latest === name;
    const used = !!S.agentStatus[name];
    return html`
      <g
        key=${name}
        className=${`nd${on ? ' on' : used ? ' used' : ''}${sel === name ? ' sel' : ''}`}
        style=${{ '--c': TONE_VAR[TONE[meta[0]]] }}
        tabIndex="0"
        role="button"
        aria-label=${`${name}, ${on ? 'working' : used ? 'standing by' : 'idle'}`}
        aria-pressed=${sel === name}
        onClick=${() => setAgentSel(name)}
        onKeyDown=${(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), setAgentSel(name))}
      >
        <circle className="ring" cx=${x} cy=${y} r=${r + 6} />
        <circle className="c" cx=${x} cy=${y} r=${r} />
        <path className="mi" transform=${`translate(${x - 11} ${y - 11}) scale(.92)`} d=${ICONS[meta[1]]} />
        ${name === 'Remediation Agent'
          ? html`<circle className="wr" cx=${x + r * 0.72} cy=${y - r * 0.72} r="5.5"><title>Has write access, scoped by policy</title></circle>`
          : null}
        <text x=${x} y=${y + r + 16}>${meta[2]}</text>
      </g>
    `;
  };

  // Swimlanes
  const rows = AGENTS.map((x) => x[0]).concat('Specialist agents', 'Sensors and policy');
  const L = 206;
  const W = 680;
  const T = 30;
  const RH = 24;
  const n = SCRIPT.length;
  const lx = (i) => L + 10 + (i * (W - 20)) / (n - 1);
  const rowOf = (who) => {
    const r = rows.indexOf(who);
    return r >= 0 ? r : SPECIALISTS.includes(who) ? rows.length - 2 : rows.length - 1;
  };
  const days = [0, SCRIPT.findIndex((k) => k.t.startsWith('Day 2')), SCRIPT.findIndex((k) => k.t.startsWith('Day 3'))];
  const H = T + rows.length * RH + 6;

  return html`
    <div>
      <div className="kpis" style=${{ marginBottom: '16px' }}>
        <${KpiCard} label="Standing agents" value=${AGENTS.length} foot=${`${worked} have acted in this run`} />
        <${KpiCard} label="Actions in this run" value=${S.feed.length} foot=${`${S.audit.length} changes made, each one logged`} />
        <${KpiCard} label="Agents with write access" value="1" foot="Remediation Agent, scoped by policy" />
        <${KpiCard}
          label="Specialists created"
          value=${spec ? 5 : 0}
          foot=${spec ? 'For case F-1042, removed when it closes' : 'Created only when a case needs them'}
        />
      </div>

      <div className="g">
        <${Panel} className="c7" title="Agent mesh" sub="The orchestrator assigns work; choose an agent to inspect it">
          <svg className="mesh" viewBox="0 0 560 430" role="group" aria-label="Agent mesh">
            <defs>
              <linearGradient id="radarGradDemo" x1="0" y1="0" x2="1" y2="1">
                <stop offset="0%" stopColor="var(--blue)" stopOpacity="0.16" />
                <stop offset="100%" stopColor="var(--blue)" stopOpacity="0" />
              </linearGradient>
            </defs>
            <circle cx=${cx} cy=${cy} r="88" fill="none" stroke="var(--line)" strokeDasharray="3 5" />
            <circle cx=${cx} cy=${cy} r=${R} fill="none" stroke="var(--line)" strokeDasharray="3 5" />
            <path
              className="radar-sweep"
              style=${{ transformOrigin: `${cx}px ${cy}px` }}
              d=${`M${cx} ${cy} L${cx} ${cy - R} A${R} ${R} 0 0 1 ${cx + R * 0.866} ${cy - R * 0.5} Z`}
              fill="url(#radarGradDemo)"
            />
            ${pts.map(
              (p) => {
                const isOn = latest === p[0];
                const isUsed = !!S.agentStatus[p[0]];
                const c = TONE_VAR[TONE[AG_META[p[0]][0]]];
                const pathD = `M${cx} ${cy} L${p[1].toFixed(1)} ${p[2].toFixed(1)}`;
                return html`
                  <g key=${p[0]}>
                    <line
                      className=${`lk${isOn ? ' on' : isUsed ? ' used' : ''}`}
                      style=${{ '--c': c }}
                      x1=${cx}
                      y1=${cy}
                      x2=${p[1].toFixed(1)}
                      y2=${p[2].toFixed(1)}
                    />
                    ${isOn || isUsed
                      ? html`<circle r=${isOn ? 3 : 2} fill=${c} opacity=${isOn ? 0.95 : 0.45}>
                          <animateMotion dur=${isOn ? '1.3s' : '3.4s'} repeatCount="indefinite" path=${pathD} />
                        </circle>`
                      : null}
                  </g>
                `;
              }
            )}
            ${pts.map((p) => renderNode(p[0], +p[1].toFixed(1), +p[2].toFixed(1), 24))}
            ${renderNode('SOC Orchestrator', cx, cy, 32)}
          </svg>
          <div className="legend ag-legend">
            <span className="l-on">Working now</span>
            <span className="l-used">Has acted</span>
            <span className="l-idle">Idle</span>
            <span className="l-wr">Write access</span>
            ${PHASES.map((p) => html`<span key=${p[0]} style=${{ '--c': TONE_VAR[TONE[p[0]]] }} className="l-dot">${p[0]}</span>`)}
          </div>
          ${spec
            ? html`
                <p className="spec">
                  <b>Specialists for F-1042</b>
                  ${SPECIALISTS.map((s) => html`<span key=${s} className=${`tag${last === s ? ' live' : ''}`}>${s}</span>`)}
                </p>
              `
            : null}
        </${Panel}>

        <${Panel}
          className="c5 agd"
          title=${sel}
          end=${follow
            ? html`<span className="tag">Following live</span>`
            : html`<button className="btn btn-ghost btn-sm" onClick=${() => setAgentSel(null)}>Follow live</button>`}
        >
          <div className="badges">
            <span className=${`pill ${latest === sel ? 'tone-blue' : st ? 'tone-green' : 'tone-muted'}`}>
              ${latest === sel ? 'Working' : st ? 'Standing by' : 'Idle'}
            </span>
            <span className="tag" style=${{ color: TONE_VAR[TONE[m[0]]], borderColor: TONE_VAR[TONE[m[0]]] }}>${m[0]}</span>
            <span className="tag">${a[2]}</span>
          </div>
          <p className="ob-lead" style=${{ marginTop: '12px' }}>${a[1]}</p>
          <dl className="agd-dl">
            <dt>Tools it can call</dt>
            <dd>${m[3].map((t) => html`<span key=${t} className="tag">${t}</span>`)}</dd>
            <dt>Guardrail</dt>
            <dd>${m[4]}</dd>
            <dt>Actions in this run</dt>
            <dd className="num">${ev.length}</dd>
          </dl>
          <h3 className="agd-h">Recent activity</h3>
          ${ev.length
            ? html`
                <ul className="feed">
                  ${ev.slice(0, 4).map(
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
            : html`<${EmptyState} text="Nothing yet in this run." />`}
        </${Panel}>
      </div>

      <div className="g">
        <${Panel}
          className="c12"
          title="Autonomous LangGraph Choreography"
          sub="Explore how the 23 agents anticipate exposure, spawn zero-day sub-agents, and verify policy before acting"
        >
          <${LangGraphWorkflowBoard} isLive=${false} liveData=${null} onInspectAgent=${(name) => AG_META[name] && setAgentSel(name)} />
        </${Panel}>
      </div>

      <div className="g">
        <${Panel} className="c12" title="Who acted when" sub="One dot per event, coloured by phase. Hover a dot to read it.">
          <div className="ag-wrap">
            <svg className="lanes" viewBox=${`0 0 900 ${H}`} role="img" aria-label="Agent timeline">
              ${days.map(
                (d, k) => html`
                  <g key=${k}>
                    <line className="day" x1=${lx(d) - 9} x2=${lx(d) - 9} y1=${T - 8} y2=${H} />
                    <text x=${lx(d) - 3} y="14">Day ${k + 1}</text>
                  </g>
                `
              )}
              ${rows.map(
                (r, i) => html`
                  <g key=${r}>
                    <line x1=${L} x2=${L + W} y1=${T + i * RH + RH / 2} y2=${T + i * RH + RH / 2} />
                    <text
                      className=${`${AG_META[r] ? 'rl' : ''}${sel === r ? ' sel' : ''}`}
                      x="0"
                      y=${T + i * RH + RH / 2 + 4}
                      onClick=${() => AG_META[r] && setAgentSel(r)}
                    >
                      ${r}
                    </text>
                  </g>
                `
              )}
              ${SCRIPT.slice(0, S.step).map((k, i) => {
                const txt = typeof k.text === 'function' ? k.text(false, S) : k.text;
                return html`
                  <circle
                    key=${i}
                    cx=${lx(i).toFixed(1)}
                    cy=${T + rowOf(k.who) * RH + RH / 2}
                    r=${i === S.step - 1 ? 6.5 : 5}
                    fill=${TONE_VAR[TONE[k.phase]] || TONE_VAR.blue}
                    className=${i === S.step - 1 ? 'last' : ''}
                  >
                    <title>${`${k.t}. ${k.who}: ${txt}`}</title>
                  </circle>
                `;
              })}
            </svg>
          </div>
          <div className="legend ag-legend">
            ${PHASES.map((p) => html`<span key=${p[0]} style=${{ '--c': TONE_VAR[TONE[p[0]]] }} className="l-dot">${p[0]}</span>`)}
          </div>
        </${Panel}>
      </div>
    </div>
  `;
}
