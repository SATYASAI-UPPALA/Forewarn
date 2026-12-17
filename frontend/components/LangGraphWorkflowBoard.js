import { html, useEffect, useState } from '../lib/html.js';
import { Icon } from '../lib/icons.js';
import { cap } from '../lib/format.js';

const WORKFLOW_TRACKS = [
  {
    id: 'proactive',
    badge: 'Before any alert',
    tone: 'violet',
    title: 'Proactive Defense Wave',
    graphName: 'proactive_graph',
    subtitle: 'Continuously hunts misconfigurations, CISA KEV matches & choke points before an attacker arrives.',
    nodes: [
      {
        id: 'schedule',
        title: 'Cloud & Posture Sweep',
        agent: 'Vulnerability and Exposure Agent',
        role: 'Trigger',
        ic: 'onboarding',
        tone: 'blue',
        input: 'AWS Config, Entra ID, Trivy, Container SBOMs',
        decision: 'Diff live cloud state against baseline and flag internet-reachable workloads or stale IAM trusts.',
        output: 'Exposure snapshot + reachability graph',
        guardrail: 'Read-only inventory; no mutations',
      },
      {
        id: 'intel',
        title: 'KEV & EPSS Match',
        agent: 'Threat Intelligence Agent',
        role: 'Predict',
        ic: 'intel',
        tone: 'violet',
        input: 'CISA KEV, EPSS >= 0.7, new typosquat domains',
        decision: 'Cross-match active exploit chatter directly against deployed packages and public endpoints.',
        output: 'Targeting signal + exploitability score',
        guardrail: 'Corroborates asset version before raising priority',
      },
      {
        id: 'paths',
        title: 'Attack Path Predictor',
        agent: 'Risk and Correlation Agent',
        role: 'Choke Point',
        ic: 'paths',
        tone: 'teal',
        input: 'Exposure snapshot + IAM trust edges + targeting signal',
        decision: 'Compute shortest graph paths from internet edge to crown-jewel data and find single choke-point cuts.',
        output: 'Ranked cut-plan eliminating 80%+ downstream risk',
        guardrail: 'Ranks reversible configuration cuts above destructive rebuilds',
      },
      {
        id: 'harden',
        title: 'Preemptive Hardening',
        agent: 'Remediation Agent',
        role: 'Harden / Rotate',
        ic: 'moving',
        tone: 'green',
        input: 'Approved cut-plan & credential rotation schedule',
        decision: 'Rotate aging keys, tighten egress SG rules, and stage patched base images cleanly.',
        output: 'Reduced attack surface prior to any alert',
        guardrail: 'Bounded autonomy: reversible hardening only; critical assets require approval',
      },
      {
        id: 'kb_pro',
        title: 'Knowledge Base Loop',
        agent: 'Knowledge Base Agent',
        role: 'Learn',
        ic: 'kb',
        tone: 'pink',
        input: 'Verified exposure fix & graph cut delta',
        decision: 'Store hardened baseline pattern and push updated checks back to all five proactive lanes.',
        output: 'Updated posture rules & baseline memory',
        guardrail: 'Writes versioned patterns; human review for policy edits',
      },
    ],
  },
  {
    id: 'zeroday',
    badge: 'Zero-day sub-agent',
    tone: 'orange',
    title: 'Reactive & Zero-Day Containment',
    graphName: 'reactive_graph',
    subtitle: 'Normalizes raw logs, fans out parallel specialists, and spawns a dedicated ZeroDayMitigationAgent when no CVE exists.',
    nodes: [
      {
        id: 'normalize',
        title: 'Normalizer & Triage',
        agent: 'SOC Orchestrator',
        role: 'Hub Entry',
        ic: 'logs',
        tone: 'blue',
        input: 'CloudTrail, GuardDuty, Azure Entra, Falco runtime telemetry',
        decision: 'Normalize raw vendor JSON into unified schema, deduplicate bursts, and open or enrich a case.',
        output: 'Structured incident state checkpointed to SQLite',
        guardrail: 'Deterministic schema validation; zero shell execution',
      },
      {
        id: 'fanout',
        title: 'Parallel Specialists (5x)',
        agent: 'Identity and Behaviour Agent',
        role: 'Fan-Out',
        ic: 'agents',
        tone: 'teal',
        input: 'Process tree, VPC Flow, IAM history, NVD/KEV lookup',
        decision: 'Dispatch runtime, network, identity, intel, and process-lineage agents simultaneously under strict timeouts.',
        output: '5 typed evidence briefs merged into Correlation Hub',
        guardrail: 'Strict per-agent time limit; isolated read-only context',
      },
      {
        id: 'zeroday_spawn',
        title: 'ZeroDayMitigation Sub-Agent',
        agent: 'Risk and Correlation Agent',
        role: 'Sub-Agent Spawn',
        ic: 'sparkles',
        tone: 'orange',
        branch: 'No CVE / Signature Match -> Spawned',
        input: 'Unmatched behavioral exploit trace (e.g. POST /export/render -> /bin/sh)',
        decision: 'Recognize zero-day behavior beyond signature feeds; dynamically spawn ZeroDayMitigationAgent.',
        output: 'Synthesized virtual patch spec + blast-radius isolation plan',
        guardrail: 'No unverified OS restarts; focuses on perimeter & behavioral containment',
      },
      {
        id: 'vpatch',
        title: 'Virtual Patch & Containment',
        agent: 'Remediation Agent',
        role: 'Enforce / HITL',
        ic: 'bound',
        tone: 'green',
        input: 'Virtual patch spec + confidence score vs Policy Engine',
        decision: 'Apply reversible WAF rule, egress block, and role session revoke immediately; queue host rebuild for approval.',
        output: 'Threat neutralized while host rebuild awaits sign-off',
        guardrail: 'Policy Engine enforces confidence floor, hourly cap & critical-asset gate',
      },
      {
        id: 'kb_react',
        title: 'Detection & Playbook Birth',
        agent: 'Knowledge Base Agent',
        role: 'Immunize',
        ic: 'kb',
        tone: 'pink',
        input: 'Contained zero-day sequence + verified remediation outcome',
        decision: 'Distill unknown exploit behavior into a permanent Sigma detection rule and reusable playbook.',
        output: 'Next occurrence caught at Step 1 automatically',
        guardrail: 'Draft rules validated against recent telemetry before activation',
      },
    ],
  },
  {
    id: 'finding',
    badge: 'Bounded autonomy',
    tone: 'green',
    title: 'Continuous Finding Mitigation',
    graphName: 'finding_graph',
    subtitle: 'Evaluates every exposure or drift finding against deterministic policy boundaries before touching production.',
    nodes: [
      {
        id: 'signal',
        title: 'Finding Raised',
        agent: 'Vulnerability and Exposure Agent',
        role: 'Input',
        ic: 'findings',
        tone: 'amber',
        input: 'Proactive scan, decoy canary touch, or config drift alert',
        decision: 'Attach asset criticality, network exposure, and affected identity context to the finding.',
        output: 'Normalized finding record',
        guardrail: 'Deduplicates repeated findings within 15m window',
      },
      {
        id: 'score',
        title: 'Risk & Blast Radius',
        agent: 'Risk and Correlation Agent',
        role: 'Rank',
        ic: 'prealert',
        tone: 'violet',
        input: 'Asset graph neighbors + KEV exploit probability',
        decision: 'Calculate composite risk and confidence to prevent false-positive disruption.',
        output: 'Action recommendation + confidence score',
        guardrail: 'Low-confidence items drop to advisory queue automatically',
      },
      {
        id: 'gate',
        title: 'Fixed-Rule Policy Gate',
        agent: 'Policy engine',
        role: 'Guardrail',
        ic: 'lock',
        tone: 'teal',
        input: 'Proposed action + target tier + hourly action counter',
        decision: 'Verify action allowlist, reversibility, confidence cap, and critical-asset rules in pure Python.',
        output: 'Permit auto-mitigate OR interrupt for human approval',
        guardrail: 'Deterministic code rules — never bypassable by an LLM prompt',
      },
      {
        id: 'audit',
        title: 'Mitigate & Checkpoint',
        agent: 'Remediation Agent',
        role: 'Execute / Wait',
        ic: 'approvals',
        tone: 'green',
        input: 'Policy decision + SqliteSaver thread state',
        decision: 'Execute dry-run or live mitigation cleanly, suspend thread if awaiting approval, and write audit log.',
        output: 'Verified state change + Knowledge Base update',
        guardrail: 'Full audit trail recorded per checkpointed thread',
      },
    ],
  },
];

export function LangGraphWorkflowBoard({ isLive, liveData, onInspectAgent }) {
  const [trackId, setTrackId] = useState('proactive');
  const [stepIdx, setStepIdx] = useState(0);
  const [playing, setPlaying] = useState(true);

  const track = WORKFLOW_TRACKS.find((t) => t.id === trackId) || WORKFLOW_TRACKS[0];
  const nodes = track.nodes;
  const activeNode = nodes[Math.min(stepIdx, nodes.length - 1)];

  useEffect(() => {
    setStepIdx(0);
  }, [trackId]);

  useEffect(() => {
    if (!playing) return;
    const t = setInterval(() => {
      setStepIdx((i) => (i + 1) % nodes.length);
    }, 2400);
    return () => clearInterval(t);
  }, [playing, nodes.length]);

  const liveThreads =
    isLive && liveData && liveData.graph && Array.isArray(liveData.graph.recent_threads)
      ? liveData.graph.recent_threads.filter((tr) => tr.graph === track.graphName)
      : [];
  const latestThread = liveThreads.length ? liveThreads[liveThreads.length - 1] : null;

  return html`
    <div className="wf-board">
      <div className="wf-board-top">
        <div className="wf-tabs" role="tablist" aria-label="Agent workflow scenarios">
          ${WORKFLOW_TRACKS.map(
            (tr) => html`
              <button
                key=${tr.id}
                role="tab"
                aria-selected=${tr.id === track.id}
                className=${`wf-tab tone-${tr.tone}`}
                onClick=${() => setTrackId(tr.id)}
              >
                <span className="wf-tab-dot"></span>
                <span>${tr.title}</span>
                <span className="tag">${tr.badge}</span>
              </button>
            `
          )}
        </div>

        <div className="wf-ctrls">
          <button className="btn btn-ghost btn-sm" onClick=${() => setPlaying((p) => !p)}>
            <${Icon} name=${playing ? 'pause' : 'play'} />
            ${playing ? 'Pause trace' : 'Play trace'}
          </button>
          <button
            className="btn btn-ghost btn-sm"
            onClick=${() => {
              setPlaying(false);
              setStepIdx((i) => (i + 1) % nodes.length);
            }}
          >
            Step next
          </button>
        </div>
      </div>

      <div className="wf-subline">
        <span>${track.subtitle}</span>
        ${latestThread
          ? html`<span className="pill tone-green">Live thread ${latestThread.thread_id} · ${cap(latestThread.status)}</span>`
          : html`<span className="tag num">${track.graphName} · Step ${stepIdx + 1}/${nodes.length}</span>`}
      </div>

      <div className="wf-rail" role="list">
        ${nodes.map((n, idx) => {
          const isNow = idx === stepIdx;
          const isDone = idx < stepIdx;
          const cls = ['wf-node', `tone-${n.tone}`, isNow ? 'now' : isDone ? 'done' : ''].filter(Boolean).join(' ');
          return html`
            <div key=${n.id} className="wf-step-wrap" role="listitem">
              ${idx > 0
                ? html`<div className=${`wf-edge ${isDone || isNow ? 'on' : ''}`} style=${{ '--ec': `var(--s-${n.tone === 'green' ? 'resolved' : n.tone === 'violet' ? 'predictive' : n.tone === 'orange' ? 'suspected' : 'anomaly'})` }}><i></i></div>`
                : null}
              <button
                className=${cls}
                aria-current=${isNow ? 'step' : undefined}
                onClick=${() => {
                  setPlaying(false);
                  setStepIdx(idx);
                }}
              >
                ${n.branch ? html`<span className="wf-branch">${n.branch}</span>` : null}
                <div className="wf-node-head">
                  <span className="wf-node-ic"><${Icon} name=${n.ic} /></span>
                  <span className="wf-node-role">${n.role}</span>
                  <span className="wf-node-step num">0${idx + 1}</span>
                </div>
                <b>${n.title}</b>
                <small>${n.agent}</small>
              </button>
            </div>
          `;
        })}
      </div>

      <div className=${`wf-detail tone-${activeNode.tone}`}>
        <div className="wf-detail-head">
          <span className="wf-detail-ic"><${Icon} name=${activeNode.ic} /></span>
          <div>
            <span className="wf-detail-kicker">Active step 0${stepIdx + 1} · ${activeNode.agent}</span>
            <h3>${activeNode.title}</h3>
          </div>
          ${onInspectAgent
            ? html`<button className="btn btn-ghost btn-sm" onClick=${() => onInspectAgent(activeNode.agent)}>Focus in mesh</button>`
            : null}
        </div>
        <div className="wf-detail-grid">
          <div>
            <span>Reads</span>
            <p>${activeNode.input}</p>
          </div>
          <div>
            <span>Autonomous reasoning</span>
            <p>${activeNode.decision}</p>
          </div>
          <div>
            <span>Emits</span>
            <p>${activeNode.output}</p>
          </div>
          <div>
            <span>Bounded guardrail</span>
            <p>${activeNode.guardrail}</p>
          </div>
        </div>
      </div>
    </div>
  `;
}
