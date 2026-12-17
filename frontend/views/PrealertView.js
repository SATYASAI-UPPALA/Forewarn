import { html } from '../lib/html.js';
import { Icon } from '../lib/icons.js';
import { PREVENTION_SCENARIOS } from '../data/demoData.js';
import { cap, lt, words } from '../lib/format.js';
import { EmptyState, Panel, SeverityPill } from '../components/Common.js';
import { AgentFlowDiagram } from '../components/AgentFlowDiagram.js';

export function PrealertView({
  isLive,
  liveData,
  demoState,
  demoPaused,
  tenant = 't1',
  flowModel,
  selectedAgent,
  onSelectAgent,
  onToggleAutonomy,
  onRunProactive,
  onRunScenario,
  onGoView,
}) {
  if (isLive) {
    if (!liveData) return html`<${Panel}><${EmptyState} text="Waiting for backend telemetry..." /></${Panel}>`;
    const d = liveData;
    const pro = d.agents.long_lived.filter((a) => a.mode === 'proactive');
    const prev = d.prevent;
    const prevReady = prev && prev.ready && prev.ready.baseline && prev.scans > 0;
    const prevScRunning = prev && prev.scenario && prev.scenario.running;
    const prevPreds = (prev && prev.predictions) || [];
    const prevHandled = Object.fromEntries(((prev && prev.handled) || []).map((h) => [h.actor, h]));
    const prevApp = (prev && prev.app) || null;
    const on = !!(d.health && d.health.autonomy);
    const bounds = [
      ['Unknown actions are refused', 'An agent can only ask for an action the policy engine knows.'],
      ['Some actions always need a person', 'Password reset, disabling an account, rebuilding a host, applying a patch, removing a role, suppressing a rule.'],
      ['Critical assets always need a person', 'Named in the backend configuration.'],
      ['Low confidence is not acted on', 'Below the configured confidence, the action waits for approval.'],
      ['Hourly cap on automatic actions', 'Past the cap, every action waits for approval.'],
    ];

    return html`
      <div>
        <${Panel}
          title="Agent flow"
          sub="Fed live by the LangGraph hub. Click any agent or policy engine to inspect its logs and capabilities."
          end=${html`
            <div className="livebar-acts">
              ${onRunProactive ? html`<button className="btn btn-sm" onClick=${onRunProactive}>Run proactive LangGraph wave</button>` : null}
              ${prev && onRunScenario
                ? html`
                    <button className="btn btn-ghost btn-sm" disabled=${!prevReady || prevScRunning} onClick=${() => onRunScenario('privileged')}>▶ Admin takeover</button>
                    <button className="btn btn-ghost btn-sm" disabled=${!prevReady || prevScRunning} onClick=${() => onRunScenario('external')}>▶ External CVE</button>
                    <button className="btn btn-ghost btn-sm" disabled=${!prevReady || prevScRunning} onClick=${() => onRunScenario('webshell')}>▶ Web-shell attack</button>
                  `
                : null}
            </div>
          `}
        >
          <${AgentFlowDiagram} model=${flowModel} selectedAgent=${selectedAgent} onSelectAgent=${onSelectAgent} />
        </${Panel}>

        ${prev
          ? html`
              <div className="g">
                <${Panel}
                  className="c7"
                  title="Preemptive Behaviour Predictions & Path Cutting"
                  sub=${`BehaviourPredictionAgent (2s) · ${(prev.kpis || {}).baselines || 0} mature baselines · ${(prev.kpis || {}).prevented || 0} attacks prevented`}
                >
                  ${prevPreds.filter((p) => p.probability >= 0.3 || prevHandled[p.actor]).length
                    ? html`
                        <div className="sc-grid">
                          ${prevPreds
                            .filter((p) => p.probability >= 0.3 || prevHandled[p.actor])
                            .slice(0, 4)
                            .map((p) => {
                              const h = prevHandled[p.actor];
                              const isPrev = p.prevented || (h && h.status === 'prevented');
                              return html`
                                <div key=${p.actor} className="sc-card">
                                  <div className="sc-top">
                                    <span className=${`pill ${isPrev ? 'tone-green' : p.probability >= 0.6 ? 'tone-red' : 'tone-orange'}`}>
                                      ${isPrev ? 'PREVENTED' : p.probability >= 0.6 ? 'IMMINENT' : 'WATCHING'}
                                    </span>
                                    <span className="num" style=${{ fontSize: '12px' }}>${Math.round(p.probability * 100)}% prob</span>
                                  </div>
                                  <b>${p.actor} → ${p.target || (h && h.pred && h.pred.target) || 'Critical Asset'}</b>
                                  <p>Next: ${p.tactic} (${p.technique_id} ${p.technique})${isPrev ? ' · Path severed before execution' : ` · ETA ~${p.eta_minutes}m`}</p>
                                  ${(p.path || []).length
                                    ? html`<small className="num">${(p.path || []).join(' → ')}</small>`
                                    : null}
                                </div>
                              `;
                            })}
                        </div>
                      `
                    : html`<${EmptyState} text="Watching behaviour baselines. Trigger any scenario button above to watch live MITRE attack-path prediction and preemptive blocking." />`}
                </${Panel}>

                <${Panel}
                  className="c5"
                  title="Runtime Guard · Payments API"
                  sub=${`400 ms live process & request monitor · 15-min clean restore SLA`}
                  end=${prevApp ? html`<span className=${`pill ${prevApp.state === 'healthy' ? 'tone-green' : 'tone-orange'}`}>${cap(prevApp.state)}</span>` : null}
                >
                  ${prevApp
                    ? html`
                        <ul className="rowlist">
                          <li>
                            <span>Target endpoint<small>${prevApp.url} · pid ${prevApp.pid || '—'} · port ${prevApp.port}</small></span>
                            <span className="ok">${cap(prevApp.state)}</span>
                          </li>
                          ${prevApp.incident
                            ? html`
                                <li>
                                  <span>Latest containment<small>${prevApp.incident.restored ? `Clean image restored in ${Math.round(prevApp.incident.mttr)}s MTTR` : 'Compromise contained — restoring inside SLA'}</small></span>
                                  <span className="ok">${prevApp.incident.ok ? 'SLA met' : 'Active'}</span>
                                </li>
                              `
                            : html`
                                <li>
                                  <span>Autonomous kill & restore<small>Trigger ▶ Web-shell attack above to test millisecond stop + clean restore</small></span>
                                  <span className="ok">Armed</span>
                                </li>
                              `}
                        </ul>
                      `
                    : html`<${EmptyState} text="Runtime Guard initializing..." />`}
                </${Panel}>
              </div>
            `
          : null}

        <div className="g">
          <${Panel} className="c12" title="Proactive agents" sub=${`${pro.length} long-lived agents on the hub's schedule`}>
            <ul className="rowlist">
              ${pro.map(
                (a) => html`
                  <li key=${a.name}>
                    <span>
                      ${a.name}
                      <small>${a.error || a.last_action}${a.last_ts ? `, ${lt(a.last_ts)}` : ''}</small>
                    </span>
                    <span className=${a.error ? 'warn' : 'ok'}>${a.error ? 'Error' : cap(a.status)}</span>
                  </li>
                `
              )}
            </ul>
          </${Panel}>
        </div>

        <div className="g">
          <${Panel}
            className="c12"
            title="What they found"
            sub=${`${d.findings.length} proactive findings`}
            end=${html`<button className="btn btn-ghost btn-sm" onClick=${() => onGoView('findings')}>All findings</button>`}
          >
            ${d.findings.length
              ? html`
                  <div className="logwrap">
                    <table className="logs inc">
                      <thead><tr><th>ID</th><th>Raised</th><th>Severity</th><th>Finding</th><th>Kind</th><th>Raised by</th></tr></thead>
                      <tbody>
                        ${d.findings.slice(0, 8).map(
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
              : html`<${EmptyState} text="Nothing raised yet." />`}
          </${Panel}>
        </div>

        <div className="g">
          <${Panel}
            className="c12"
            title=${html`<span><span className="tone-blue" style=${{ display: 'inline-flex', verticalAlign: '-4px', marginRight: '8px' }}><${Icon} name="bound" /></span>Bounded autonomy · 3-Level Prevention Policy</span>`}
            sub="Deterministic code guardrails separating intelligence from execution"
          >
            ${((d.config && d.config.autonomy_tiers) || []).length
              ? html`
                  <div className="sc-grid" style=${{ marginBottom: '14px' }}>
                    ${d.config.autonomy_tiers.map(
                      (t) => html`
                        <div key=${t.tier} className="sc-card">
                          <div className="sc-top">
                            <span className=${`pill ${t.tier === 1 ? 'tone-green' : t.tier === 2 ? 'tone-blue' : 'tone-orange'}`}>Level ${t.tier}</span>
                            <span className="num" style=${{ fontSize: '11.5px', color: 'var(--dim)' }}>${t.actions.length} actions</span>
                          </div>
                          <b>${t.name}</b>
                          <p>${t.rule}</p>
                        </div>
                      `
                    )}
                  </div>
                `
              : null}
            <ul className="rowlist">
              ${bounds.map(
                ([title, desc]) => html`
                  <li key=${title}>
                    <span>${title}<small>${desc}</small></span>
                    <span className="ok">Enforced</span>
                  </li>
                `
              )}
            </ul>
            <div className="switch">
              <button
                role="switch"
                aria-checked=${on}
                aria-label="Autonomous actions"
                onClick=${onToggleAutonomy}
              ></button>
              <span>
                <b>Autonomous actions are ${on ? 'on' : 'paused'}</b>
                <small>
                  ${on
                    ? 'The policy engine may allow reversible actions without a person.'
                    : 'Every action waits for a person to approve it.'}
                </small>
              </span>
            </div>
          </${Panel}>
        </div>
      </div>
    `;
  }

  // Demo mode
  const S = demoState;
  const bounds = [
    ['Reversible actions only', 'An agent acts alone only when the action can be undone.'],
    ['Capped blast radius', 'One workload per case can be isolated without a person.'],
    ['Time box', 'An autonomous action is confirmed by a person or rolled back.'],
    ['Budget per created agent', 'Read-only, with a limit on time, tool calls and depth.'],
    ['No self-modification', 'Agents cannot change their permissions or the policy.'],
  ];

  const SignalCard = ({ ic, tone, title, sub, list, emptyMsg }) => {
    const bad = list.filter((r) => !r.ok).length;
    return html`
      <${Panel}
        className="c6"
        title=${html`<span><span className=${`tone-${tone}`} style=${{ display: 'inline-flex', verticalAlign: '-4px', marginRight: '8px' }}><${Icon} name=${ic} /></span>${title}</span>`}
        end=${bad
          ? html`<span className="pill tone-orange">${bad} need attention</span>`
          : html`<span className="pill tone-green">All clear</span>`}
      >
        <p style=${{ color: 'var(--muted)', fontSize: '13px', margin: '-6px 0 8px' }}>${sub}</p>
        ${list.length
          ? html`
              <ul className="rowlist">
                ${list.map(
                  (r) => html`
                    <li key=${r.name}>
                      <span>${r.name}<small>${r.text}</small></span>
                      <span className=${r.ok ? 'ok' : 'warn'}>${r.status}</span>
                    </li>
                  `
                )}
              </ul>
            `
          : html`<${EmptyState} text=${emptyMsg} />`}
      </${Panel}>
    `;
  };

  const tenantLabel = tenant === 't2' ? 'Asteria Retail' : 'Meridian Bank';
  const scRun = S.scenariosRun || {};

  return html`
    <div>
      ${onRunScenario
        ? html`
            <div className="g" style=${{ marginBottom: '16px' }}>
              <${Panel}
                className="c12"
                title=${`Autonomous Prevention Scenarios · ${tenantLabel}`}
                sub="Trigger multi-agent prevention across Attack Paths, Shadow AI, Zero-Day Virtual Patching, Deception & Supply Chain"
                end=${html`<button className="btn btn-sm" onClick=${() => onRunScenario('all')}>
                  <${Icon} name="sparkles" />
                  Prevent all 5 scenarios
                </button>`}
              >
                <div className="sc-grid">
                  ${PREVENTION_SCENARIOS.map(
                    (sc) => html`
                      <div key=${sc.id} className=${`sc-card tone-${sc.tone} ${scRun[sc.id] ? 'done' : ''}`}>
                        <div className="sc-top">
                          <span className=${`pill tone-${sc.tone}`}>${sc.badge}</span>
                          ${scRun[sc.id] ? html`<span className="ok">Prevented</span>` : html`<span className="note">Ready</span>`}
                        </div>
                        <b>${sc.label}</b>
                        <p>${sc.desc}</p>
                        <div className="sc-foot">
                          <small>${sc.agents.length} agents</small>
                          <button
                            className=${`btn btn-sm ${scRun[sc.id] ? 'btn-ghost' : ''}`}
                            onClick=${() => onRunScenario(sc.id)}
                          >
                            ${scRun[sc.id] ? 'Re-run' : 'Prevent with agents'}
                          </button>
                        </div>
                      </div>
                    `
                  )}
                </div>
              </${Panel}>
            </div>
          `
        : null}

      <${Panel}
        title="Agent flow before an alert"
        sub="How each capability turns raw signals into action. A lane lights up once its agent has acted."
      >
        <${AgentFlowDiagram} model=${flowModel} selectedAgent=${selectedAgent} onSelectAgent=${onSelectAgent} />
      </${Panel}>

      <div className="g">
        <${SignalCard}
          ic="baseline"
          tone="blue"
          title="Behavioural baselines"
          sub="What normal looks like for each identity and workload, and who is leaving it"
          list=${S.baselines}
        />
        <${SignalCard}
          ic="intel"
          tone="violet"
          title="Predictive threat intelligence"
          sub="Signs that someone is preparing, matched to what you run"
          list=${S.intel}
          emptyMsg="No signals yet. Matches appear here as feeds are checked."
        />
        <${SignalCard}
          ic="decoy"
          tone="amber"
          title="Deception"
          sub="No real user has a reason to touch a decoy. One touch opens a case."
          list=${S.decoys}
        />
        <${SignalCard}
          ic="moving"
          tone="orange"
          title="Moving target defence"
          sub="What an attacker learns goes stale before it can be used"
          list=${S.moving}
        />
      </div>

      <div className="g">
        <${Panel}
          className="c12"
          title=${html`<span><span className="tone-blue" style=${{ display: 'inline-flex', verticalAlign: '-4px', marginRight: '8px' }}><${Icon} name="bound" /></span>Bounded autonomy</span>`}
          sub="The limits every agent works inside"
        >
          <ul className="rowlist">
            ${bounds.map(
              ([title, desc]) => html`
                <li key=${title}>
                  <span>${title}<small>${desc}</small></span>
                  <span className="ok">Enforced</span>
                </li>
              `
            )}
          </ul>
          <div className="switch">
            <button
              role="switch"
              aria-checked=${!demoPaused}
              aria-label="Autonomous actions"
              onClick=${onToggleAutonomy}
            ></button>
            <span>
              <b>Autonomous actions are ${demoPaused ? 'paused' : 'on'}</b>
              <small>
                ${demoPaused
                  ? 'Containment will wait for a person to approve it.'
                  : 'Agents may apply reversible containment for a suspected compromise.'}
              </small>
            </span>
          </div>
        </${Panel}>
      </div>
    </div>
  `;
}
