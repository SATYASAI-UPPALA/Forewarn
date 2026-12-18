import { html, useState, useEffect } from '../lib/html.js';
import { Icon } from '../lib/icons.js';
import {
  FIX,
  FLOW_INFO,
  FLOW_IO,
  FLOW_LANES,
  INC_NOW,
  LIVE_INFO,
  LIVE_NAME,
  MIN_MS,
  fmtDur,
  fmtT,
  CLOUD_LOG_PRESETS,
} from '../data/demoData.js';
import { lt } from '../lib/format.js';
import { SeverityPill, StatePill } from './Common.js';

export function stagesOf(finding, demoState) {
  let current = false;
  const fx = FIX[finding.id];
  if (!fx) return [];
  return fx.stages.map((s) => {
    if (finding.state === 'resolved' || s.done(demoState)) return { ...s, st: 'done', label: 'Done' };
    if ((s.ap || []).some((a) => demoState.decided[a] === 'declined')) {
      current = true;
      return { ...s, st: 'blocked', label: 'Declined' };
    }
    if (!current) {
      current = true;
      const waiting = (s.ap || []).some((a) => demoState.requested[a]);
      return { ...s, st: 'now', label: waiting ? 'Waiting for approval' : 'In progress' };
    }
    return { ...s, st: 'todo', label: 'Pending' };
  });
}

export function PipelineSteps({ finding, demoState, full = false }) {
  const fx = FIX[finding.id];
  if (!fx) return null;
  const st = stagesOf(finding, demoState);
  const steps = html`
    <ol className="steps">
      ${st.map(
        (s, idx) => html`
          <li key=${idx} className=${s.st}>
            <b>${s.name}</b>
            <span>${s.detail}</span>
            <em>${s.label}</em>
          </li>
        `
      )}
    </ol>
  `;
  if (!full) {
    return html`
      <div>
        <p className="dlog" style=${{ border: 0, padding: '0 0 4px' }}>
          <b style=${{ color: 'var(--text)' }}>${fx.type}</b> with ${fx.tool}
        </p>
        ${steps}
        <p className="dlog" style=${{ border: 0 }}>
          Rollback: ${fx.rollback}${fx.note ? ' ' + fx.note : ''}
        </p>
      </div>
    `;
  }
  return html`
    <div className="incident">
      <div className="incident-head">
        <span className="num" style=${{ color: 'var(--muted)', fontWeight: 600 }}>${finding.id}</span>
        <b>${finding.title}</b>
        <${StatePill} state=${finding.state} />
      </div>
      <div className="incident-meta">
        <span className="tag">${fx.type}</span>
        <span className="tag">${fx.tool}</span>
      </div>
      ${steps}
      <p className="incident-foot">Rollback: ${fx.rollback}${fx.note ? ' ' + fx.note : ''}</p>
    </div>
  `;
}

export function InspectorDrawer({
  drawer,
  onClose,
  isLive,
  liveData,
  demoState,
  flowModel,
  onGoView,
  onAgentLogs,
  onSaveConnection,
  connectionUrl,
  connectionToken,
  onIngestLogs,
}) {
  const [agentTab, setAgentTab] = useState('overview');
  const [urlInput, setUrlInput] = useState(connectionUrl);
  const [tokenInput, setTokenInput] = useState(connectionToken);
  const [rawJson, setRawJson] = useState(JSON.stringify(CLOUD_LOG_PRESETS[0].payload, null, 2));
  const [ingesting, setIngesting] = useState(false);

  useEffect(() => {
    setAgentTab('overview');
  }, [drawer && drawer.type, drawer && drawer.id]);

  useEffect(() => {
    setUrlInput(connectionUrl);
    setTokenInput(connectionToken);
  }, [connectionUrl, connectionToken]);

  const isOpen = !!drawer;

  const renderFinding = (id) => {
    const f = demoState.findings.find((x) => x.id === id);
    if (!f) return null;
    const logs = (demoState.logs || []).filter((l) => l.f === f.id).slice(0, 8);
    return html`
      <div>
        <button className="close" onClick=${onClose}>Close</button>
        <${StatePill} state=${f.state} />
        <h2>${f.title}</h2>
        <dl>
          <dt>Finding</dt>
          <dd className="num">${f.id}, ${f.kind.toLowerCase()}</dd>
          <dt>Affected</dt>
          <dd>${f.asset}</dd>
          <dt>Evidence</dt>
          <dd>${f.evidence}</dd>
          <dt>Sources</dt>
          <dd>${f.sources}</dd>
          <dt>Recommended action</dt>
          <dd>${f.action}</dd>
        </dl>
        <h3 className="dh">Patch pipeline</h3>
        <${PipelineSteps} finding=${f} demoState=${demoState} full=${false} />
        <h3 className="dh">Logs for this finding</h3>
        ${logs.length
          ? logs.map(
              (l, idx) => html`
                <p key=${idx} className="dlog">
                  <span className=${`lvl lvl-${l.level}`}>${l.level}</span> ${l.msg}
                  <small>${l.ts}, ${l.comp}</small>
                </p>
              `
            )
          : html`<p className="dlog">No log entries in this run.</p>`}
        ${f.view
          ? html`
              <button className="btn" style=${{ marginTop: '24px' }} onClick=${() => { onClose(); onGoView(f.view); }}>
                ${f.view === 'investigation' ? 'Open the investigation' : 'Open the attack path'}
              </button>
            `
          : null}
      </div>
    `;
  };

  const renderIncident = (inc) => {
    const tl = [
      [inc.ts, 'Detected', inc.src],
      [inc.tTriage, 'Triaged', 'SOC Orchestrator opened the case and assigned agents'],
      inc.tContain && [inc.tContain, 'Contained', inc.handled],
      [inc.tClose, 'Closed', inc.analyst ? 'Signed off by ' + inc.analyst : 'Verification Agent confirmed and closed'],
    ].filter((t) => t && t[0] <= INC_NOW);

    const agents = [
      'SOC Orchestrator',
      {
        Identity: 'Identity and Behaviour Agent',
        Email: 'Threat Intelligence Agent',
        Cloud: 'Vulnerability and Exposure Agent',
        Code: 'Vulnerability and Exposure Agent',
        Data: 'Identity and Behaviour Agent',
      }[inc.cat] || 'Investigation and Hunting Agent',
      'Risk and Correlation Agent',
    ].concat(inc.actions.length ? ['Remediation Agent', 'Verification Agent'] : []);

    return html`
      <div>
        <button className="close" onClick=${onClose}>Close</button>
        <${SeverityPill} severity=${inc.sev} /> <span className="tag">${inc.status}</span>
        <h2>${inc.title}</h2>
        <p className="note">${inc.summary}</p>
        <dl>
          <dt>Incident</dt>
          <dd className="num">${inc.id}, ${inc.cat.toLowerCase()}</dd>
          <dt>Detected</dt>
          <dd className="num">${fmtT(inc.ts)} UTC, by ${inc.src}</dd>
          <dt>Affected</dt>
          <dd>${inc.asset}</dd>
          <dt>Technique</dt>
          <dd><span className="num">${inc.tech[0]}</span> ${inc.tech[1]} (${inc.tech[2].toLowerCase()})</dd>
          <dt>Disposition</dt>
          <dd>${inc.disp}${inc.disp === 'Not yet assessed' ? '' : '. ' + inc.reason}</dd>
          <dt>Handled by</dt>
          <dd>${inc.handled}${inc.analyst ? ', ' + inc.analyst : ''}</dd>
          <dt>Time to contain</dt>
          <dd className="num">
            ${inc.tContain ? (inc.tContain <= INC_NOW ? fmtDur((inc.tContain - inc.ts) / MIN_MS) : 'Not contained yet') : 'No containment needed'}
          </dd>
          <dt>Time to close</dt>
          <dd className="num">
            ${inc.status === 'Closed' ? fmtDur((inc.tClose - inc.ts) / MIN_MS) : 'Open for ' + fmtDur((INC_NOW - inc.ts) / MIN_MS)}
          </dd>
        </dl>
        <h3 className="dh">Timeline</h3>
        ${tl.map(
          (t, idx) => html`
            <p key=${idx} className="dlog">
              <b>${t[1]}</b> <span className="num">${fmtT(t[0])}</span>
              <small>${t[2]}</small>
            </p>
          `
        )}
        <h3 className="dh">Response actions</h3>
        ${inc.actions.length
          ? inc.actions.map(
              (a, k) => html`
                <p key=${k} className="dlog">
                  ${a}
                  <small>
                    ${inc.status === 'Closed' || (k === 0 && inc.status !== 'Investigating')
                      ? 'Done and verified'
                      : inc.status === 'Waiting for approval'
                      ? 'Waiting for approval'
                      : 'In progress'}
                  </small>
                </p>
              `
            )
          : html`<p className="dlog">No action was needed.</p>`}
        <h3 className="dh">Agents on this incident</h3>
        <p className="dlog">${agents.join(', ')}</p>
      </div>
    `;
  };

  const renderAgent = (name) => {
    const laneObj = ((flowModel && flowModel.lanes) || []).find((l) => l.key === name);
    let a = FLOW_INFO[name];
    if (!a) {
      // A live lane with no scripted description: describe it from the backend
      if (!laneObj) return null;
      a = { tone: laneObj.tone, ic: laneObj.ic, lane: laneObj.cap, does: laneObj.does || '', can: laneObj.can || [], cannot: laneObj.cannot || '', access: laneObj.access || 'Read only', tools: [] };
    }
    const live = isLive && liveData;
    const disp = live ? (laneObj && laneObj.name) || LIVE_NAME[name] || name : name;
    const comp = live ? disp : a.logAs || name;
    const L = live ? LIVE_INFO[name] || a : a;
    const be = live ? (liveData.agents.long_lived || []).find((x) => x.name === disp) : null;
    const st = live ? null : demoState.agentStatus[comp];

    const logs = live
      ? (liveData.events || [])
          .filter((e) => e.agent === comp)
          .map((e) => ({ level: e.level, msg: e.message, ts: lt(e.ts), event: e.event, f: e.case_id || '' }))
      : (demoState.logs || []).filter((l) => l.comp === comp);

    const isKb = name === 'Knowledge Base Agent';
    const lessons = isKb ? flowModel.lessons : [];
    const active = name === 'Policy engine' ? flowModel.pol : isKb && !live ? lessons.length > 0 : live ? (laneObj ? laneObj.on : !!(be && be.last_ts)) : !!st;
    const last = live
      ? be && be.last_ts
        ? lt(be.last_ts)
        : logs[0]
        ? logs[0].ts
        : 'Not yet'
      : st
      ? st.t
      : logs[0]
      ? logs[0].ts
      : lessons.length
      ? 'After each outcome'
      : 'Not yet';

    const lane = FLOW_LANES.find((l) => l[5] === name);
    const io = laneObj
      ? [laneObj.src, laneObj.out, flowModel.fname('Risk and Correlation Agent')]
      : lane
        ? [lane[3], lane[7], flowModel.fname('Risk and Correlation Agent')]
        : FLOW_IO[name];

    const renderEv = (l, idx) => html`
      <li key=${idx}>
        <i className=${`ad-pt lvl-${l.level}`}></i>
        <p>${l.msg}</p>
        <small>
          <span className=${`lvl lvl-${l.level}`}>${l.level}</span>
          <code>${l.event}</code>
          <span>${l.ts}</span>
          ${l.f ? html`<span>${l.f}</span>` : null}
        </small>
      </li>
    `;

    const emptyLogs = html`
      <p className="ad-empty">
        No log entries from this agent ${live ? 'in the latest 500 backend entries' : 'in this run yet'}. They appear here as it acts.
      </p>
    `;

    return html`
      <div>
        <button className="close" onClick=${onClose}>Close</button>
        <div className=${`ad-hero tone-${a.tone}`}>
          <span className="ad-ic"><${Icon} name=${a.ic} /></span>
          <div>
            <h2>${disp}</h2>
            <p>
              <span className=${`pill tone-${a.tone}`}>${a.lane}</span>
              <span className=${`ad-state ${active ? 'on' : ''}`}>${active ? 'Active' : 'Standing by'}</span>
              ${live ? html`<span className="tag">Live backend</span>` : null}
            </p>
          </div>
          <p className="ad-does">${live ? (be ? be.role : L.does || a.does) : a.does}</p>
        </div>

        <div className="ad-stats">
          <div><strong className="num">${logs.length}</strong><small>Log entries</small></div>
          <div><strong className="num sm">${last}</strong><small>Last acted</small></div>
          <div>
            ${isKb
              ? html`<strong className="num">${lessons.length}</strong><small>Patterns learned</small>`
              : html`<strong className="num">${L.can.length}</strong><small>Abilities</small>`}
          </div>
        </div>

        <div className="ad-tabs" role="tablist">
          <button role="tab" aria-selected=${agentTab === 'overview'} onClick=${() => setAgentTab('overview')}>Overview</button>
          <button role="tab" aria-selected=${agentTab === 'logs'} onClick=${() => setAgentTab('logs')}>
            Logs <span className="num">${logs.length}</span>
          </button>
        </div>

        <div role="tabpanel">
          ${agentTab === 'logs'
            ? logs.length
              ? html`
                  <div>
                    <ol className="ad-tl">${logs.slice(0, 40).map(renderEv)}</ol>
                    <button className="btn btn-ghost" style=${{ marginTop: '18px' }} onClick=${() => { onClose(); onAgentLogs(comp); }}>
                      Open all ${logs.length} entries in Logs
                    </button>
                  </div>
                `
              : emptyLogs
            : html`
                <div>
                  <h3 className="ad-h">Where it sits in the flow</h3>
                  <div className=${`ad-io tone-${a.tone}`}>
                    <div><small>Receives</small><b>${io[0]}</b></div>
                    <i></i>
                    <div className="me"><small>This agent</small><b>${disp}</b></div>
                    <i></i>
                    <div><small>Produces</small><b>${io[1]}</b></div>
                  </div>
                  <p className="ad-next">Hands over to <b>${io[2]}</b></p>

                  <h3 className="ad-h">What it can do in this workflow</h3>
                  <ul className=${`ad-can tone-${a.tone}`}>
                    ${L.can.map((c, idx) => html`<li key=${idx}>${c}</li>`)}
                  </ul>

                  <h3 className="ad-h">What it cannot do</h3>
                  <p className="ad-not">${L.cannot}</p>

                  <dl className="ad-facts">
                    <dt>Access</dt>
                    <dd>${L.access}</dd>
                    ${live && be
                      ? html`
                          <dt>Latest action</dt>
                          <dd>${be.error || be.last_action}</dd>
                          <dt>Activity</dt>
                          <dd><span className="num">${be.ticks}</span> scheduled runs, <span className="num">${be.calls}</span> times consulted</dd>
                        `
                      : html`
                          <dt>Works with</dt>
                          <dd>${a.tools.join(', ')}</dd>
                        `}
                  </dl>

                  ${lessons.length
                    ? html`
                        <h3 className="ad-h">Patterns learned <span className="num">${lessons.length}</span></h3>
                        <ul className="ad-pats">
                          ${lessons.slice(0, 10).map(
                            (l, idx) => html`
                              <li key=${idx}>
                                <b>${l[0]}</b>
                                ${l[1][0].toUpperCase() + l[1].slice(1)}
                              </li>
                            `
                          )}
                        </ul>
                      `
                    : null}

                  <h3 className="ad-h">
                    Latest activity
                    ${logs.length > 3
                      ? html`<button className="ad-link" onClick=${() => setAgentTab('logs')}>See all ${logs.length}</button>`
                      : null}
                  </h3>
                  ${logs.length ? html`<ol className="ad-tl">${logs.slice(0, 3).map(renderEv)}</ol>` : emptyLogs}
                </div>
              `}
        </div>
      </div>
    `;
  };

  const renderSettings = () => html`
    <div>
      <button className="close" onClick=${onClose}>Close</button>
      <span className="pill tone-blue">Live backend</span>
      <h2>Backend connection</h2>
      <p className="note" style=${{ marginBottom: '16px' }}>
        Connect to your local or remote Forewarn backend. If <code>SOC_API_TOKEN</code> is configured on the server, paste your bearer token below.
      </p>
      <div className="flds" style=${{ gridTemplateColumns: '1fr' }}>
        <label className="fld">
          <span>Backend URL</span>
          <input value=${urlInput} onInput=${(e) => setUrlInput(e.target.value)} placeholder="http://127.0.0.1:8787" />
        </label>
        <label className="fld">
          <span>Bearer Token (optional)</span>
          <input type="password" value=${tokenInput} onInput=${(e) => setTokenInput(e.target.value)} placeholder="Leave empty if SOC_API_TOKEN is unset" />
        </label>
      </div>
      <div className="ob-foot">
        <button className="btn" onClick=${() => { onSaveConnection(urlInput, tokenInput); onClose(); }}>
          Save & reconnect
        </button>
      </div>
    </div>
  `;

  const renderIngest = () => {
    const send = async () => {
      setIngesting(true);
      try {
        await onIngestLogs(rawJson);
        onClose();
      } finally {
        setIngesting(false);
      }
    };
    return html`
      <div>
        <button className="close" onClick=${onClose}>Close</button>
        <span className="pill tone-violet">Log normalizer</span>
        <h2>Ingest raw cloud logs</h2>
        <p className="note" style=${{ marginBottom: '12px' }}>
          Paste AWS CloudTrail (<code>Records</code>), GuardDuty, Azure Defender/Entra, GCP Audit, GitHub Audit, Falco, or NDJSON events.
        </p>
        <div className="preset-chips">
          ${CLOUD_LOG_PRESETS.map(
            (p) => html`
              <button
                key=${p.id}
                className="btn btn-ghost btn-sm"
                onClick=${() => setRawJson(JSON.stringify(p.payload, null, 2))}
                title=${p.desc}
              >
                ${p.label}
              </button>
            `
          )}
        </div>
        <textarea
          className="code-input"
          rows="14"
          value=${rawJson}
          onInput=${(e) => setRawJson(e.target.value)}
          spellCheck="false"
        />
        <div className="ob-foot">
          <button className="btn btn-ghost" onClick=${onClose}>Cancel</button>
          <button className="btn" onClick=${send} disabled=${ingesting}>
            ${ingesting ? 'Normalizing & ingesting...' : 'Send to orchestrator'}
          </button>
        </div>
      </div>
    `;
  };

  let content = null;
  if (drawer) {
    if (drawer.type === 'finding') content = renderFinding(drawer.id);
    else if (drawer.type === 'incident') content = renderIncident(drawer.item);
    else if (drawer.type === 'agent') content = renderAgent(drawer.id);
    else if (drawer.type === 'settings') content = renderSettings();
    else if (drawer.type === 'ingest') content = renderIngest();
  }

  return html`
    <div>
      ${isOpen ? html`<div className="drawer-backdrop" onClick=${onClose}></div>` : null}
      <aside className=${`drawer ${isOpen ? 'open' : ''}`} aria-label="Inspector">
        ${content}
      </aside>
    </div>
  `;
}
