import { html } from '../lib/html.js';
import { Icon } from '../lib/icons.js';
import { cap, lt, words } from '../lib/format.js';
import { EmptyState, Panel, SeverityPill } from '../components/Common.js';
import { AgentFlowDiagram } from '../components/AgentFlowDiagram.js';

export function PrealertView({
  isLive,
  liveData,
  demoState,
  demoPaused,
  flowModel,
  selectedAgent,
  onSelectAgent,
  onToggleAutonomy,
  onRunProactive,
  onGoView,
}) {
  if (isLive) {
    if (!liveData) return html`<${Panel}><${EmptyState} text="Waiting for backend telemetry..." /></${Panel}>`;
    const d = liveData;
    const pro = d.agents.long_lived.filter((a) => a.mode === 'proactive');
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
          end=${onRunProactive ? html`<button className="btn btn-sm" onClick=${onRunProactive}>Run proactive LangGraph wave</button>` : null}
        >
          <${AgentFlowDiagram} model=${flowModel} selectedAgent=${selectedAgent} onSelectAgent=${onSelectAgent} />
        </${Panel}>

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
            title=${html`<span><span className="tone-blue" style=${{ display: 'inline-flex', verticalAlign: '-4px', marginRight: '8px' }}><${Icon} name="bound" /></span>Bounded autonomy</span>`}
            sub="The limits the policy engine enforces"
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

  return html`
    <div>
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
