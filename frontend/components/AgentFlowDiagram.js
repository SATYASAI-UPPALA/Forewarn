import { html, useState } from '../lib/html.js';
import { Icon } from '../lib/icons.js';
import { FLOW_LANES, LIVE_NAME } from '../data/demoData.js';
import { lt } from '../lib/format.js';

export function buildFlowModel({ isLive, liveData, demoState, demoPaused }) {
  const fname = (n) => (isLive ? LIVE_NAME[n] || n : n);

  if (!isLive || !liveData) {
    const open = demoState.findings.filter((f) => f.state !== 'resolved');
    const resolved = demoState.findings.filter((f) => f.state === 'resolved').length;
    const predictive = demoState.findings.filter((f) => f.state === 'predictive').length;
    const touched = demoState.decoys.filter((d) => !d.ok).length;
    const cases = demoState.findings.some((f) => f.id === 'F-1042') ? 1 : 0;
    const lessons = (demoState.contained ? [['New attack pattern', 'the sequence in case F-1042, stored as a detection and a playbook']] : [])
      .concat(touched ? [['New attack pattern', 'how the decoy was found and used']] : [])
      .concat(demoState.intel.slice(0, 2).map((t) => ['New threat signal', t.name]))
      .concat(demoState.findings.filter((f) => f.state === 'resolved').map((f) => ['Fix that worked', f.title]));

    const logsFor = (n) => {
      const comp = n === 'Knowledge Base Agent' ? 'Knowledge and Learning Agent' : n;
      return (demoState.logs || []).filter((l) => l.comp === comp).length;
    };

    return {
      fname,
      st: (n) => (demoState.agentStatus[n] || {}).t || '',
      logsFor,
      corrN: open.length,
      corrLabel: 'open findings',
      polN: demoState.approvals.length,
      paused: demoPaused,
      pol:
        demoState.feed.some((e) => e.who === 'Policy engine') ||
        demoState.approvals.length > 0 ||
        Object.keys(demoState.decided).length > 0,
      outs: [resolved, predictive, cases],
      lessons,
      src: [
        [resolved, 'Verified fixes'],
        [cases, 'Cases'],
        [touched, 'Decoy touches'],
        [demoState.intel.length, 'Threat signals'],
      ],
    };
  }

  const d = liveData;
  const ag = (n) => (d.agents && d.agents.long_lived ? d.agents.long_lived.find((a) => a.name === fname(n)) : null);
  const pend = (d.approvals || []).filter((a) => a.status === 'pending').length;
  const weak = (d.findings || []).filter((f) => ['vulnerability', 'vulnerability-review', 'exposure'].includes(f.kind)).length;

  return {
    fname,
    st: (n) => {
      const a = ag(n);
      return a && a.last_ts ? lt(a.last_ts) : '';
    },
    logsFor: (n) => {
      const comp = fname(n);
      return (d.events || []).filter((e) => e.agent === comp).length;
    },
    corrN: (d.cases || []).filter((c) => c.status !== 'closed').length,
    corrLabel: 'open cases',
    polN: pend,
    paused: !(d.health && d.health.autonomy),
    pol: pend > 0 || (d.events || []).some((e) => e.agent === 'Policy engine'),
    outs: [weak, Math.max(0, (d.findings || []).length - weak), (d.cases || []).length],
    lessons: [...(d.kb || [])].reverse().map((p) => ['New attack pattern', `${p.summary} (${p.case})`]),
    src: [
      [(d.cases || []).filter((c) => c.status === 'closed' && c.verdict === 'true_positive').length, 'Confirmed cases'],
      [(d.alerts || []).filter((a) => /decoy/i.test(a.reason || '')).length, 'Decoy touches'],
      [(d.findings || []).length, 'Proactive findings'],
      [(d.findings || []).filter((f) => f.kind === 'tuning').length, 'Tuning proposals'],
    ],
  };
}

function FlowCurves({ ys, into, flags }) {
  return html`
    <svg className="af-join" viewBox="0 0 40 100" preserveAspectRatio="none" aria-hidden="true">
      ${ys.map((y, i) => {
        const d = into ? `M0 ${y}C22 ${y} 18 50 40 50` : `M0 50C22 50 18 ${y} 40 ${y}`;
        const cls = flags[i] ? `on tone-${flags[i]}` : '';
        return html`
          <g key=${i}>
            <path d=${d} className=${cls} vectorEffect="non-scaling-stroke" />
            ${flags[i]
              ? html`<circle r="2.6" fill="currentColor" className=${`tone-${flags[i]}`}>
                  <animateMotion dur="1.7s" repeatCount="indefinite" path=${d} begin=${`${i * 0.28}s`} />
                </circle>`
              : null}
          </g>
        `;
      })}
    </svg>
  `;
}

const FLOW_LENSES = [
  {
    id: 'all',
    label: 'All 5 Lanes',
    summary: 'Full continuous cycle: sensors & predictions feed Correlation Hub -> Policy Engine -> KB memory.',
    lanes: null,
  },
  {
    id: 'prevent',
    label: 'Preemptive Prevention',
    summary: 'Anticipates CISA KEV + open attack paths before an exploit exists and cuts choke points preemptively.',
    lanes: new Set(['Vulnerability and Exposure Agent', 'Threat Intelligence Agent']),
  },
  {
    id: 'detect',
    label: 'Deception & Drift',
    summary: 'Catches zero-day lateral movement via baseline anomalies and canary decoys with near-zero false positives.',
    lanes: new Set(['Identity and Behaviour Agent', 'Deception sensor']),
  },
  {
    id: 'mtd',
    label: 'Moving Target & Harden',
    summary: 'Rotates credentials, rebuilds ephemeral workloads, and enforces Knowledge Base lessons across all lanes.',
    lanes: new Set(['Remediation Agent']),
  },
];

export function AgentFlowDiagram({ model, selectedAgent, onSelectAgent }) {
  const [lensId, setLensId] = useState('all');
  const lens = FLOW_LENSES.find((x) => x.id === lensId) || FLOW_LENSES[0];
  const lanes = FLOW_LANES;
  const on = lanes.map((l) => model.st(l[5]));
  const focused = lanes.map((l) => !lens.lanes || lens.lanes.has(l[5]));
  const corr = model.st('Risk and Correlation Agent');
  const pol = model.pol;
  const [resolved, early, cases] = model.outs;
  const kb = model.lessons.length > 0;

  const handleKey = (name) => (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      onSelectAgent(name);
    }
  };

  const logBadge = (name) => {
    const n = model.logsFor(name);
    return html`<span className="af-more">Inspect · ${n} ${n === 1 ? 'log' : 'logs'}</span>`;
  };

  return html`
    <div className="flowwrap">
      <div className="af-lensbar">
        <div className="af-lenses" role="group" aria-label="Spotlight proactive workflow path">
          ${FLOW_LENSES.map(
            (l) => html`
              <button
                key=${l.id}
                className=${`af-lens-btn ${lens.id === l.id ? 'on' : ''}`}
                aria-pressed=${lens.id === l.id}
                onClick=${() => setLensId(l.id)}
              >
                ${l.label}
              </button>
            `
          )}
        </div>
        <span className="af-lens-note"><${Icon} name="sparkles" /> ${lens.summary}</span>
      </div>

      <div
        className="af"
        role="group"
        aria-label="Preemptive security flow diagram. Click any agent or policy engine to inspect its capabilities and logs."
      >
        <div className="af-head">
          <div className="af-headlanes">
            <span>Capability</span>
            <span>Signal source</span>
            <span></span>
            <span>Agent</span>
            <span></span>
            <span>Output</span>
          </div>
          <span></span>
          <span>Correlate</span>
          <span></span>
          <span>Decide</span>
          <span></span>
          <span>Outcome</span>
        </div>

        <div className="af-body">
          <div className="af-lanes">
            ${lanes.map((l, i) => {
              const st = on[i];
              const isFocus = focused[i];
              const agentName = l[5];
              const isSel = selectedAgent === agentName;
              const isVirtualOn = st || (lens.id !== 'all' && isFocus);
              return html`
                <div key=${agentName} className=${`af-lane tone-${l[1]} ${isVirtualOn ? 'on' : ''} ${!isFocus ? 'dim' : ''}`}>
                  <div className="af-cap">
                    <span className="af-badge"><${Icon} name=${l[2]} /></span>
                    <b>${l[0]}</b>
                  </div>
                  <div className="af-cell" title=${l[4]}>
                    <b>${l[3]}</b>
                    <small className="af-subsrc">${l[4]}</small>
                  </div>
                  <i className="af-arr"></i>
                  <div
                    className=${`af-cell af-agent ${isSel ? 'sel' : ''}`}
                    title=${l[6]}
                    tabIndex="0"
                    role="button"
                    aria-label=${`${agentName}: inspect logs and capabilities`}
                    onClick=${() => onSelectAgent(agentName)}
                    onKeyDown=${handleKey(agentName)}
                  >
                    <b><span className="af-dot"></span>${model.fname(agentName)}</b>
                    <small>${st ? `Last acted ${st}` : 'Standing by'}</small>
                    ${logBadge(agentName)}
                  </div>
                  <i className="af-arr"></i>
                  <div className="af-cell">
                    <b>${l[7]}</b>
                    <small>${l[8]}</small>
                  </div>
                </div>
              `;
            })}
          </div>

          <${FlowCurves} ys=${[10, 30, 50, 70, 90]} into=${true} flags=${lanes.map((l, i) => ((on[i] || (lens.id !== 'all' && focused[i])) && focused[i] ? l[1] : ''))} />

          <div
            className=${`af-hub ${corr ? 'on' : ''} ${selectedAgent === 'Risk and Correlation Agent' ? 'sel' : ''}`}
            style=${{ '--hc': 'var(--s-predictive)' }}
            tabIndex="0"
            role="button"
            onClick=${() => onSelectAgent('Risk and Correlation Agent')}
            onKeyDown=${handleKey('Risk and Correlation Agent')}
            title="Joins signals that touch the same identity, asset or attack path"
          >
            <span className="af-ic"><${Icon} name="paths" /></span>
            <b>${model.fname('Risk and Correlation Agent')}</b>
            <div className="af-stat">
              <strong className="num">${model.corrN}</strong>
              ${model.corrLabel}
            </div>
            ${logBadge('Risk and Correlation Agent')}
          </div>

          <i className=${`af-arr af-hubarr ${corr ? 'on' : ''}`}></i>

          <div
            className=${`af-hub ${pol ? 'on' : ''} ${selectedAgent === 'Policy engine' ? 'sel' : ''}`}
            style=${{ '--hc': 'var(--teal)' }}
            tabIndex="0"
            role="button"
            onClick=${() => onSelectAgent('Policy engine')}
            onKeyDown=${handleKey('Policy engine')}
            title="Bounded autonomy: acts alone only when the action is reversible"
          >
            <span className="af-ic"><${Icon} name="bound" /></span>
            <b>Policy engine</b>
            <div className="af-stat">
              <strong className="num">${model.polN}</strong>
              waiting for a person
            </div>
            <div className=${`af-auto ${model.paused ? 'off' : ''}`}>
              Autonomy ${model.paused ? 'paused' : 'on'}
            </div>
            ${logBadge('Policy engine')}
          </div>

          <${FlowCurves}
            ys=${[17, 50, 83]}
            into=${false}
            flags=${[resolved ? 'green' : '', early ? 'violet' : '', cases ? 'orange' : '']}
          />

          <div className="af-outs">
            <div className=${`af-outcome tone-green ${resolved ? 'on' : ''}`}>
              <b>Fix before the attack</b>
              <strong className="num">${resolved}</strong>
            </div>
            <div className=${`af-outcome tone-violet ${early ? 'on' : ''}`}>
              <b>Early warning</b>
              <strong className="num">${early}</strong>
            </div>
            <div className=${`af-outcome tone-orange ${cases ? 'on' : ''}`}>
              <b>Open a case</b>
              <strong className="num">${cases}</strong>
            </div>
          </div>
        </div>

        <div className="af-links">
          <i className=${`af-v up ${kb ? 'on' : ''}`}></i>
          <i className=${`af-v down ${kb ? 'on' : ''}`}></i>
        </div>

        <div className=${`af-loop tone-pink ${kb ? 'on' : ''}`}>
          <div
            className=${`af-kb ${selectedAgent === 'Knowledge Base Agent' ? 'sel' : ''}`}
            tabIndex="0"
            role="button"
            onClick=${() => onSelectAgent('Knowledge Base Agent')}
            onKeyDown=${handleKey('Knowledge Base Agent')}
          >
            <span className="af-badge"><${Icon} name="kb" /></span>
            <div>
              <b><span className="af-dot"></span>Knowledge Base Agent</b>
              <small>Learns every new attack and every fix that worked, then teaches the five lanes above.</small>
              ${logBadge('Knowledge Base Agent')}
            </div>
            <div className="af-kbn">
              <strong className="num">${model.lessons.length}</strong>
              patterns learned
            </div>
            <div className="af-last">
              ${kb
                ? html`<span>Latest: ${model.lessons[0][0].toLowerCase()},</span> ${model.lessons[0][1]}`
                : html`<span>Nothing learned yet. The first confirmed outcome becomes the first pattern.</span>`}
            </div>
            <div className="af-push">
              Updates
              ${lanes.map((l) => html`<i key=${l[9]} className=${`tone-${l[1]}`}>${l[9]}</i>`)}
            </div>
          </div>

          <div className="af-back">
            <span>New attack patterns and proven fixes flow back</span>
            <i className=${`af-arr ${kb ? 'on' : ''}`}></i>
          </div>

          <div className="af-src">
            <b>Learns from</b>
            ${model.src.map(
              ([cnt, lbl]) => html`
                <span key=${lbl} className=${cnt ? 'on' : ''}>
                  ${lbl}
                  <em className="num">${cnt}</em>
                </span>
              `
            )}
          </div>
        </div>

        <div className="af-legend">
          <span className="on">Active</span>
          <span>Not yet active</span>
          <span className="lp">Learning loop</span>
          <span className="af-note">Click any agent or policy engine to inspect its logs and guardrails.</span>
        </div>
      </div>
    </div>
  `;
}
