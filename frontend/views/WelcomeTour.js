// Welcome tour: a short, scrolling onboarding page in four screen-sized sections:
// 1. the whole picture (asset discovery to a blocked attack), 2. how Forewarn works (static flowchart),
// 3. where our data comes from and the identity behaviours we pick up, 4. why Forewarn. Reached at index.html#welcome.
// Content mirrors the backend: normalizer.py, connectors.py, agents/longlived.py, policy.py.
import { html, useState, useEffect, useRef } from '../lib/html.js';
import { BrandMark, Icon, ICONS } from '../lib/icons.js';

/* ------------------------------------------------------------------ icons */

const T_ICONS = {
  shield: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM9 12l2 2 4-4',
  crown: 'M3 8l4.5 4L12 5l4.5 7L21 8l-2 11H5zM5 16h14',
  bell: 'M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9M10.3 21a1.94 1.94 0 0 0 3.4 0',
  clock: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 3',
  bug: 'M9 7h6a3 3 0 0 1 3 3v4a6 6 0 0 1-12 0v-4a3 3 0 0 1 3-3zM9 7V5a3 3 0 0 1 6 0v2M3 13h3M18 13h3M4 19l2.5-2M20 19l-2.5-2M4 7l2.5 2M20 7l-2.5 2',
  layers: 'M12 3l9 5-9 5-9-5zM3 12.5l9 5 9-5M3 16.5l9 5 9-5',
  users: 'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM2 21v-1a6 6 0 0 1 12 0v1M16 3.5a4 4 0 0 1 0 7.5M22 21v-1a6 6 0 0 0-4-5.6',
  bolt: 'M13 2L4 14h7l-1 8 9-12h-7z',
  eye: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  filter: 'M3 4h18l-7 8v6l-4 2v-8z',
  hub: 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 2v4M12 18v4M2 12h4M18 12h4M5 5l3 3M16 16l3 3M5 19l3-3M16 8l3-3',
  scale: 'M12 3v18M7 21h10M4 7h16M6 7l-3 7h6zM18 7l-3 7h6z',
  personCheck: 'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM2 21v-1a6 6 0 0 1 10.5-4M15 19l2 2 4-4',
  db: 'M12 3c4.4 0 8 1.3 8 3s-3.6 3-8 3-8-1.3-8-3 3.6-3 8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3',
  box: 'M12 2l9 5v10l-9 5-9-5V7zM12 12l9-5M12 12v10M12 12L3 7',
  code: 'M8 7l-5 5 5 5M16 7l5 5-5 5',
  arrow: 'M5 12h14M13 6l6 6-6 6',
  check: 'M5 12l5 5 9-10',
  x: 'M6 6l12 12M18 6L6 18',
  minus: 'M6 12h12',
  target: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10zM12 11a1 1 0 1 0 0 2 1 1 0 0 0 0-2z',
  flow: 'M4 4h6v6H4zM14 14h6v6h-6zM7 10v4a3 3 0 0 0 3 3h4',
  plane: 'M2 12h4l3-8 4 16 3-8h6',
  brain: 'M9 4a3 3 0 0 0-3 3 3 3 0 0 0-2 5 3 3 0 0 0 2 5 3 3 0 0 0 6 1V5a2 2 0 0 0-3-1zM15 4a3 3 0 0 1 3 3 3 3 0 0 1 2 5 3 3 0 0 1-2 5 3 3 0 0 1-6 1',
  book: ICONS.kb,
  rocket: 'M5 15c-1.5 1.5-2 5-2 5s3.5-.5 5-2M9 13l2 2M14.5 4.5C17 2 21 3 21 3s1 4-1.5 6.5L13 16l-5-5zM8 11H4l3-3h4M13 16v4l3-3v-4',
  map: 'M9 4L3 6v14l6-2 6 2 6-2V4l-6 2zM9 4v14M15 6v14',
  github: 'M9 19c-4 1.5-4-2-6-2.5M15 21v-3.5a3 3 0 0 0-.8-2.3c2.7-.3 5.6-1.3 5.6-6a4.7 4.7 0 0 0-1.3-3.2 4.3 4.3 0 0 0-.1-3.2s-1-.3-3.4 1.3a11.6 11.6 0 0 0-6 0C6.6 2.5 5.6 2.8 5.6 2.8a4.3 4.3 0 0 0-.1 3.2A4.7 4.7 0 0 0 4.2 9.2c0 4.6 2.8 5.6 5.5 6a3 3 0 0 0-.8 2.3V21',
  radar: 'M12 12l7-7M19.4 8A9 9 0 1 1 16 4.6M16.2 10a5 5 0 1 1-2.2-2.2',
  ...ICONS,
};

function TIcon({ name, className = '' }) {
  const d = T_ICONS[name] || T_ICONS.overview;
  return html`<svg className=${`ti ${className}`} viewBox="0 0 24 24" aria-hidden="true"><path d=${d} /></svg>`;
}

// Icon placed inside another <svg> (diagrams).
function SvgIcon({ name, x, y, size = 16 }) {
  return html`
    <svg x=${x} y=${y} width=${size} height=${size} viewBox="0 0 24 24" className="svg-ic" aria-hidden="true">
      <path d=${T_ICONS[name] || T_ICONS.overview} />
    </svg>
  `;
}

// Track OS reduced-motion preference so SVG <animateMotion> packets stop too.
function useReducedMotion() {
  const [reduced, setReduced] = useState(() =>
    typeof window !== 'undefined' && window.matchMedia
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false
  );
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = (e) => setReduced(e.matches);
    if (mq.addEventListener) mq.addEventListener('change', onChange);
    else if (mq.addListener) mq.addListener(onChange);
    return () => {
      if (mq.removeEventListener) mq.removeEventListener('change', onChange);
      else if (mq.removeListener) mq.removeListener(onChange);
    };
  }, []);
  return reduced;
}

// Duration (seconds) tuned per edge tone so every flow feels purposeful and alive.
const PACKET_DUR = {
  flow: 2.6,
  vuln: 2.8,
  ident: 3.0,
  path: 2.0,
  threat: 2.1,
  ok: 2.3,
  crit: 3.0,
  learn: 3.8,
};

// Glowing packet(s) riding smoothly along an SVG path from source to arrow tip.
function FlowPackets({ pathId, tone, count = 1, dur, delay = 0, reduced }) {
  if (reduced) return null;
  const seconds = dur || PACKET_DUR[tone] || 2.6;
  const items = [];
  for (let k = 0; k < count; k++) {
    const begin = -(delay + (k * seconds) / count);
    items.push(html`
      <g key=${k} className="f-packet">
        <circle className="f-packet-halo" r="6.5" />
        <circle className="f-packet-dot" r="3" />
        <animateMotion
          dur=${`${seconds.toFixed(2)}s`}
          begin=${`${begin.toFixed(2)}s`}
          repeatCount="indefinite"
          calcMode="linear"
        >
          <mpath href=${`#${pathId}`} />
        </animateMotion>
      </g>
    `);
  }
  return items;
}


const KILL_CHAIN = [
  ['map', 'Exposure builds', 'Misconfigurations, unpatched software, unused privileges'],
  ['radar', 'Reconnaissance', 'Attacker scans and finds the opening'],
  ['target', 'Initial access', 'Exploit, phish or stolen credential'],
  ['flow', 'Lateral movement', 'Privilege escalation, path to valuable data'],
  ['incidents', 'Impact', 'Data stolen, systems encrypted'],
];


/* ---------------------------------------------------------- 4. flowchart */

// Every step is an icon circle (radius R) with its title and subtitle underneath. Connectors are
// dashed lines coloured by what kind of path they are (see FLOW_TONES).
const R = 33;
const LABEL_H = 50; // circle edge to the bottom of the subtitle
const X = [90, 280, 470, 660, 850, 1030];
const Y1 = 92, Y2 = 304, Y3 = 516;

const FLOW_NODES = {
  n1: { x: 90, y: 80, icon: 'live', title: 'Signal arrives', sub: 'log · alert · finding', info: 'Anything can start a case: a forwarded cloud log, a GuardDuty or Defender finding, a network flow anomaly, a SIEM webhook, or a proactive scan.', ref: 'POST /api/logs/ingest · /api/alerts' },
  n2: { x: 280, y: 80, icon: 'filter', title: 'Normalize', sub: '7 formats → 1 schema', info: 'The normalizer recognises CloudTrail, GuardDuty, Azure, GCP Audit, GitHub Audit, Falco and native JSON, and maps each into one alert shape with entities (user, host, IP, resource).', ref: 'backend/soc/normalizer.py' },
  n3: { x: 470, y: 80, icon: 'hub', title: 'Orchestrator hub', sub: 'LangGraph routing', info: 'The hub is the only place work is routed. It opens or joins a case, queries the knowledge graph for context, and decides which agents run. Routing is deterministic code.', ref: 'backend/soc/agents/hub.py' },
  n4: { x: 660, y: 80, icon: 'investigation', title: 'Triage + FP check', sub: 'memory · baselines', info: 'The False Positive Agent scores the alert against history, Infra Alert Validation checks change windows, and the Triage Agent gives a verdict with a confidence.', ref: 'longlived.py · shortlived.py' },
  n5: { x: 850, y: 80, kind: 'decision', icon: 'scale', title: 'Real threat?', sub: 'triage verdict', info: 'If the evidence says benign (planned change, known noise), the case is suppressed with a reason. Critical alerts are never auto-suppressed.' },
  n6: { x: 1030, y: 80, icon: 'check', title: 'Suppress', sub: 'reason recorded', info: 'Suppressed alerts keep their reason in the audit log, and the False Positive Agent learns the pattern so the same noise never reaches a person again.', ref: 'FalsePositiveAgent' },
  n7: { x: 850, y: 270, icon: 'agents', title: 'Spawn specialists', sub: 'parallel · time-boxed', info: 'Short-lived investigators (identity, cloud, runtime, network, endpoint, email) plus hunts and exposure checks are created for this case only, run in parallel under timeouts, then end.', ref: 'backend/soc/agents/shortlived.py' },
  n8: { x: 660, y: 270, icon: 'paths', title: 'Correlate + score', sub: 'graph · contextual risk', info: 'Evidence is joined through shared entities in the knowledge graph. The Attack Path Agent checks for routes to crown jewels, and contextual risk sets priority.', ref: 'backend/soc/knowledge_graph.py' },
  n9: { x: 470, y: 270, kind: 'decision', icon: 'flow', title: 'Policy tier?', sub: 'fixed-rule engine', info: 'The fixed-rule policy engine looks up the proposed action’s tier, the target’s criticality, the confidence and the hourly cap. Unknown actions are denied.' },
  n10: { x: 280, y: 270, icon: 'bolt', title: 'Auto-contain', sub: 'L1 / L2 within limits', info: 'Level 1 (virtual patch, close port, restore bucket policy) runs when autonomy is on. Level 2 (block IP, revoke sessions, isolate host…) runs only above the confidence threshold, on non-critical targets, under the hourly cap.', ref: 'backend/soc/policy.py' },
  n11: { x: 470, y: 440, icon: 'personCheck', title: 'Human approval', sub: 'L3 or crown jewel', info: 'High-impact actions (reset password, disable account, rebuild host, apply patch, remove role) wait in the approvals queue with the evidence attached.', ref: 'Approvals view · POST /api/approvals/{id}' },
  n12: { x: 280, y: 440, icon: 'lock', title: 'Tool gateway', sub: 'dry-run by default', info: 'The gateway is the only code path that may change a real system. It runs in dry-run until a scoped handler is registered and execute is set to true.', ref: 'Gateway in backend/soc/policy.py' },
  n13: { x: 90, y: 440, icon: 'approvals', title: 'Verify', sub: 'independent re-check', info: 'The Verification Agent checks the action held. It is independent of the agent that made the change, so a failed fix cannot mark itself done.', ref: 'VerificationAgent' },
  n14: { x: 90, y: 270, icon: 'kb', title: 'Learn', sub: 'knowledge base', info: 'When a case closes, the Knowledge Base Agent stores the attack as a pattern and the Detection and Learning Agent tunes noisy rules. The next similar alert is triaged faster.', ref: 'KnowledgeBaseAgent · DetectionLearningAgent' },
};

// Place the nodes on a 6-column, 3-row grid (the original layout used a 190px column pitch).
Object.values(FLOW_NODES).forEach((n) => {
  n.x = X[Math.round((n.x - 90) / 190)];
  n.y = n.y === 80 ? Y1 : n.y === 270 ? Y2 : Y3;
});

const G = 8; // gap between an arrow tip and the circle it points at
const cIn = R + G; // just outside a circle
const below = R + LABEL_H + 6; // just under a circle's label

const hEdge = (y, x1, x2) => ({ d: `M${x1},${y} H${x2}`, mx: (x1 + x2) / 2, my: y });
const vEdge = (x, y1, y2) => ({ d: `M${x},${y1} V${y2}`, mx: x, my: (y1 + y2) / 2 });
const LOOP_Y = (Y1 + below + Y2 - cIn) / 2;

// Path kinds, shown in the legend under the chart.
const FLOW_TONES = [
  ['flow', 'Signal flow'],
  ['threat', 'Threat path'],
  ['ok', 'Automated containment'],
  ['crit', 'Needs a person'],
  ['learn', 'Learning loop'],
];

const FLOW_EDGES = [
  { a: 'n1', b: 'n2', tone: 'flow', ...hEdge(Y1, X[0] + cIn, X[1] - cIn) },
  { a: 'n2', b: 'n3', tone: 'flow', ...hEdge(Y1, X[1] + cIn, X[2] - cIn) },
  { a: 'n3', b: 'n4', tone: 'flow', ...hEdge(Y1, X[2] + cIn, X[3] - cIn) },
  { a: 'n4', b: 'n5', tone: 'flow', ...hEdge(Y1, X[3] + cIn, X[4] - cIn) },
  { a: 'n5', b: 'n6', tone: 'ok', ...hEdge(Y1, X[4] + cIn, X[5] - cIn), label: 'benign', lx: (X[4] + X[5]) / 2, ly: Y1 - 12 },
  { a: 'n5', b: 'n7', tone: 'threat', ...vEdge(X[4], Y1 + below, Y2 - cIn), label: 'suspicious', lx: X[4] + 14, ly: (Y1 + below + Y2 - cIn) / 2 + 5, anchor: 'start' },
  { a: 'n7', b: 'n8', tone: 'threat', ...hEdge(Y2, X[4] - cIn, X[3] + cIn) },
  { a: 'n8', b: 'n9', tone: 'threat', ...hEdge(Y2, X[3] - cIn, X[2] + cIn) },
  { a: 'n9', b: 'n10', tone: 'ok', ...hEdge(Y2, X[2] - cIn, X[1] + cIn), label: 'L1 · L2', lx: (X[1] + X[2]) / 2, ly: Y2 - 12 },
  { a: 'n9', b: 'n11', tone: 'crit', ...vEdge(X[2], Y2 + below, Y3 - cIn), label: 'L3', lx: X[2] + 14, ly: (Y2 + below + Y3 - cIn) / 2 + 5, anchor: 'start' },
  { a: 'n10', b: 'n12', tone: 'ok', ...vEdge(X[1], Y2 + below, Y3 - cIn) },
  { a: 'n11', b: 'n12', tone: 'crit', ...hEdge(Y3, X[2] - cIn, X[1] + cIn), label: 'approved', lx: (X[1] + X[2]) / 2, ly: Y3 - 12 },
  { a: 'n12', b: 'n13', tone: 'ok', ...hEdge(Y3, X[1] - cIn, X[0] + cIn) },
  { a: 'n13', b: 'n14', tone: 'learn', ...vEdge(X[0], Y3 - cIn, Y2 + below) },
  {
    a: 'n14', b: 'n3', tone: 'learn',
    d: `M${X[0]},${Y2 - cIn} C${X[0]},${LOOP_Y} ${X[0]},${LOOP_Y} ${X[0] + 60},${LOOP_Y} H${X[2] - 60} C${X[2]},${LOOP_Y} ${X[2]},${LOOP_Y} ${X[2]},${Y1 + below}`,
    mx: X[1], my: LOOP_Y, label: 'memory sharpens the next triage', lx: X[1], ly: LOOP_Y - 10,
  },
];

// Ring colour of each step; neutral steps are plain.
const NODE_TONE = {
  n1: 'flow', n2: 'flow', n3: 'flow', n4: 'flow', n5: 'dec', n6: 'ok',
  n7: 'threat', n8: 'threat', n9: 'dec', n10: 'ok', n11: 'crit', n12: 'ok', n13: 'ok', n14: 'learn',
};
const GLOW = new Set(['n13']); // the outcome the main path leads to

/* ------------------------------------- section 1: discovery to prevention */

// One picture of the whole preventive path: asset data in, discovery, vulnerability findings and
// identity behaviour, paired into attack paths, a live signal predicted along the path, the path cut.
const PA_SOURCES = [
  ['cloud', 'AWS', 'EC2 · IAM · S3 · RDS'],
  ['cloud', 'Microsoft Azure', 'Resource Graph'],
  ['users', 'Entra ID · AD', 'users · roles · sign-ins'],
  ['terminal', 'EDR agents', 'endpoints · software'],
  ['db', 'CMDB', 'ServiceNow export'],
  ['network', 'DNS · DHCP · flows', 'who talks to whom'],
  ['radar', 'Scanners', 'authenticated · external'],
];
const PA_SY = PA_SOURCES.map((_, i) => 92 + i * 66);
const PR = 36; // main node radius
const PG = PR + 8; // just outside a main node
const PY = 290; // the main line
const DX = 372; // asset discovery

const PA_NODES = [
  { id: 'disc', n: 1, x: DX, y: PY, tone: 'asset', icon: 'discovery', title: 'Asset discovery', sub: 'hosts · apps · data · roles', info: 'The Asset Discovery Agent merges every source into one inventory and keeps the knowledge graph true: what exists, who owns it, what can reach what.' },
  { id: 'find', n: 2, x: 530, y: 150, tone: 'vuln', icon: 'findings', title: 'Vulnerability findings', sub: 'CVE · KEV · EPSS · misconfig', info: 'The Vulnerability Scanner Agent matches the software on every asset to CVEs, checks CISA KEV and EPSS, and records cloud misconfigurations.' },
  { id: 'ident', n: 3, x: 530, y: 430, tone: 'ident', icon: 'baseline', title: 'Identity behaviour', sub: 'new country · new IP · odd hour · new privilege', info: 'Each identity gets a learned baseline. A first-seen country, IP, hour, host, role or data store is a departure, mapped to an ATT&CK tactic.' },
  { id: 'path', n: 4, x: 720, y: PY, tone: 'path', icon: 'paths', title: 'Attack paths', sub: 'knowledge graph pairs both', info: 'The knowledge graph joins vulnerable assets and risky identities: the strongest route from an identity to a crown jewel, and its choke points.' },
  { id: 'signal', x: 900, y: 70, r: 26, tone: 'flow', icon: 'live', title: 'Signal arrives', sub: 'sign-in · alert · log', info: 'A live event: a sign-in, a cloud log line, a detection.' },
  { id: 'pred', n: 5, x: 900, y: PY, tone: 'path', ring2: true, icon: 'sparkles', title: 'Predict next step', sub: 'next hop + target', info: 'The Behaviour Prediction Agent places the signal on a known path: which tactic this identity has shown, which hop comes next, and which asset it leads to.' },
  { id: 'block', n: 6, x: 1070, y: PY, tone: 'ok', icon: 'shield', title: 'Block · remediate', sub: 'block IP · revoke · patch', info: 'Prevention cuts the predicted path: block IP or egress, revoke sessions, step up MFA, microsegment the next hop, deploy a decoy, or patch.' },
  { id: 'jewel', x: 1230, y: PY, tone: 'ok', glow: true, icon: 'crown', title: 'Crown jewel', sub: 'protected', info: 'The asset the attack was heading for is never reached.' },
];

const PA_EDGES = [
  { tone: 'vuln', d: `M530,${46 + 26} V${150 - PG}` },
  { tone: 'vuln', d: `M${DX + PG},${PY} C450,${PY} 440,150 ${530 - PG},150` },
  { tone: 'ident', d: `M${DX + PG},${PY} C450,${PY} 440,430 ${530 - PG},430` },
  { tone: 'vuln', d: `M${530 + PG},150 C640,150 640,${PY} ${720 - PG},${PY}`, label: 'exposed asset', lx: 582, ly: 138 },
  { tone: 'ident', d: `M${530 + PG},430 C640,430 640,${PY} ${720 - PG},${PY}`, label: 'risky identity', lx: 582, ly: 452 },
  { tone: 'path', d: `M${720 + PG},${PY} H${900 - PG}`, pip: [810, PY], label: 'known paths', lx: 810, ly: PY - 12, anchor: 'middle' },
  { tone: 'flow', d: `M900,${70 + 26 + 56} V${PY - PG}`, pip: [900, 199] },
  { tone: 'path', d: `M${900 + PG},${PY} H${1070 - PG}`, pip: [985, PY], label: 'next hop', lx: 985, ly: PY - 12, anchor: 'middle' },
  { tone: 'ok', d: `M${1070 + PG},${PY} H${1230 - PG}`, pip: [1150, PY], label: 'path cut', lx: 1150, ly: PY - 12, anchor: 'middle' },
];

const PA_TONES = [
  ['flow', 'Asset and signal data'],
  ['vuln', 'Vulnerabilities'],
  ['ident', 'Identity behaviour'],
  ['path', 'Predicted attack path'],
  ['ok', 'Blocked · protected'],
];

function PreventionMap({ reduced }) {
  return html`
    <svg className="flow-svg pa-svg" viewBox="0 0 1290 540" role="img" aria-label="Architecture: asset data from cloud, identity, endpoint, CMDB, network and scanner sources feeds asset discovery; discovery yields vulnerability findings and identity behaviour; the knowledge graph pairs them into attack paths; a live signal is predicted along a path; the path is blocked before it reaches the crown jewel">
      <defs>
        ${PA_TONES.map(
          ([t]) => html`
            <marker key=${t} id=${`pa-${t}`} viewBox="0 0 10 10" refX="8" refY="5" markerUnits="userSpaceOnUse" markerWidth="11" markerHeight="11" orient="auto">
              <path d="M1.5,1.5 L8,5 L1.5,8.5" className=${`fa tn-${t}`} />
            </marker>
          `
        )}
        <radialGradient id="pa-glow">
          <stop offset="0" className="glow-0" />
          <stop offset="1" className="glow-1" />
        </radialGradient>
      </defs>

      <g className="pa-frame">
        <rect x="12" y="28" width="230" height="500" rx="18" />
        <text x="30" y="56">Where asset data comes from</text>
      </g>
      ${PA_SOURCES.map(
        ([ic, t, s], i) => {
          const d = `M238,${PA_SY[i]} C292,${PA_SY[i]} 270,${PY} ${DX - PG},${PY}`;
          const pid = `pa-src-${i}`;
          return html`
            <g key=${t} className="f-edge tn-flow">
              <path className="f-track" d=${d} />
              <path id=${pid} className="f-dash" d=${d} markerEnd=${i === 3 ? 'url(#pa-flow)' : null} />
              <${FlowPackets} pathId=${pid} tone="flow" count=${1} dur=${2.9} delay=${i * 0.42} reduced=${reduced} />
            </g>
          `;
        }
      )}
      ${PA_SOURCES.map(
        ([ic, t, s], i) => html`
          <g key=${t} className="f-node pa-src tn-flow">
            <circle className="f-dot" cx="48" cy=${PA_SY[i]} r="19" />
            <${SvgIcon} name=${ic} x=${48 - 10} y=${PA_SY[i] - 10} size=${20} />
            <text x="76" y=${PA_SY[i] - 2} className="f-t">${t}</text>
            <text x="76" y=${PA_SY[i] + 14} className="f-s">${s}</text>
          </g>
        `
      )}

      <g className="f-node pa-src tn-vuln">
        <title>CISA Known Exploited Vulnerabilities and FIRST EPSS, synced every 6 hours</title>
        <circle className="f-dot" cx="530" cy="46" r="19" />
        <${SvgIcon} name="intel" x=${520} y=${36} size=${20} />
        <text x="558" y="44" className="f-t">Threat intel</text>
        <text x="558" y="60" className="f-s">CISA KEV · EPSS</text>
      </g>

      ${PA_EDGES.map(
        (e, i) => {
          const pid = `pa-e-${i}`;
          return html`
            <g key=${i} className=${`f-edge tn-${e.tone}`}>
              <path className="f-track" d=${e.d} />
              <path id=${pid} className="f-dash" d=${e.d} markerEnd=${`url(#pa-${e.tone})`} />
              ${reduced && e.pip ? html`<circle className="f-pip" cx=${e.pip[0]} cy=${e.pip[1]} r="4" />` : null}
              <${FlowPackets} pathId=${pid} tone=${e.tone} count=${1} delay=${i * 0.37} reduced=${reduced} />
              ${e.label ? html`<text x=${e.lx} y=${e.ly} textAnchor=${e.anchor || 'start'}>${e.label}</text>` : null}
            </g>
          `;
        }
      )}

      ${PA_NODES.map((n) => {
        const r = n.r || PR;
        return html`
          <g key=${n.id} className=${`f-node tn-${n.tone}`}>
            <title>${n.info}</title>
            ${n.glow ? html`<circle className="f-glow-pulse" cx=${n.x} cy=${n.y} r=${r + 34} fill="url(#pa-glow)" />` : null}
            <circle className="f-dot" cx=${n.x} cy=${n.y} r=${r} />
            ${n.ring2 ? html`<circle className="f-ring2" cx=${n.x} cy=${n.y} r=${r - 6} />` : null}
            <${SvgIcon} name=${n.icon} x=${n.x - 13} y=${n.y - 13} size=${26} />
            ${n.n
              ? html`<g className="pa-num">
                  <circle cx=${n.x + r * 0.74} cy=${n.y - r * 0.74} r="10" />
                  <text x=${n.x + r * 0.74} y=${n.y - r * 0.74 + 4} textAnchor="middle">${n.n}</text>
                </g>`
              : null}
            <text x=${n.x} y=${n.y + r + 26} textAnchor="middle" className="f-t">${n.title}</text>
            <text x=${n.x} y=${n.y + r + 45} textAnchor="middle" className="f-s">${n.sub}</text>
          </g>
        `;
      })}
    </svg>
  `;
}

function PathSection({ reduced }) {
  return html`
    <section className="tv" id="path" data-sec="path">
      <div className="tv-head">
        <div>
          <span className="t-kicker"><b>01</b> The whole picture</span>
          <h1>From asset discovery to a <em>blocked</em> attack.</h1>
        </div>
        <p>
          We map every asset and its <b>vulnerabilities</b>, learn how each <b>identity behaves</b>, and pair the two into <b>attack paths</b>.
          When a signal arrives we already know where it leads, so we <b>cut the path</b> before it reaches a crown jewel.
        </p>
      </div>
      <div className="glass flow-card">
        <${PreventionMap} reduced=${reduced} />
        <div className="flow-legend">
          ${PA_TONES.map(([t, label]) => html`<span key=${t}><i className=${`tn-${t}`}></i>${label}</span>`)}
        </div>
      </div>
    </section>
  `;
}

/* ------------------------------------------------ section 2: how it works */

const OUTCOMES = [
  ['check', 'teal', 'Noise is suppressed', 'Planned changes and known-benign alerts are closed with the reason recorded. Nobody is paged.'],
  ['bolt', 'sky', 'Contained automatically', 'Level 1–2 actions (virtual patch, close port, block IP, revoke sessions) run within confidence and rate limits.'],
  ['personCheck', 'rose', 'A person approves', 'Level 3 actions and anything touching a crown jewel wait for an analyst, with the evidence attached.'],
  ['kb', 'violet', 'Verified, then learned', 'An independent agent checks the fix held; the case becomes a pattern that sharpens the next triage.'],
];

function StaticFlowchart({ reduced }) {
  return html`
    <svg className="flow-svg" viewBox="0 0 1120 618" role="img" aria-label="Flowchart: a signal is normalized, routed by the orchestrator, triaged, investigated by specialist agents, scored, decided by policy, acted on or sent for approval, verified, and learned from">
      <defs>
        ${FLOW_TONES.map(
          ([t]) => html`
            <marker key=${t} id=${`fa-${t}`} viewBox="0 0 10 10" refX="8" refY="5" markerUnits="userSpaceOnUse" markerWidth="11" markerHeight="11" orient="auto">
              <path d="M1.5,1.5 L8,5 L1.5,8.5" className=${`fa tn-${t}`} />
            </marker>
          `
        )}
        <radialGradient id="f-glow">
          <stop offset="0" className="glow-0" />
          <stop offset="1" className="glow-1" />
        </radialGradient>
      </defs>
      <g className="f-zones">
        <text x="14" y="22">1 · Intake</text>
        <text x=${X[5] + 60} y=${Y2 + 4} textAnchor="end">2 · Investigate</text>
        <text x=${X[5] + 60} y=${Y3 + 4} textAnchor="end">3 · Act, verify, learn</text>
      </g>
      ${FLOW_EDGES.map(
        (e, i) => {
          const pid = `fl-e-${i}`;
          const isLoop = e.a === 'n14' && e.b === 'n3';
          return html`
            <g key=${e.a + e.b} className=${`f-edge tn-${e.tone}`}>
              <path className="f-track" d=${e.d} />
              <path id=${pid} className="f-dash" d=${e.d} markerEnd=${`url(#fa-${e.tone})`} />
              ${reduced && e.tone !== 'flow' ? html`<circle className="f-pip" cx=${e.mx} cy=${e.my} r="4" />` : null}
              <${FlowPackets} pathId=${pid} tone=${e.tone} count=${isLoop ? 2 : 1} dur=${isLoop ? 4.8 : undefined} delay=${i * 0.31} reduced=${reduced} />
              ${e.label ? html`<text x=${e.lx} y=${e.ly} textAnchor=${e.anchor || 'middle'}>${e.label}</text>` : null}
            </g>
          `;
        }
      )}
      ${Object.entries(FLOW_NODES).map(([id, n]) => {
        const cls = `f-node tn-${NODE_TONE[id]} ${n.kind || 'step'}`;
        return html`
          <g key=${id} className=${cls}>
            <title>${n.info}</title>
            ${GLOW.has(id) ? html`<circle className="f-glow-pulse" cx=${n.x} cy=${n.y} r=${R + 30} fill="url(#f-glow)" />` : null}
            <circle className="f-dot" cx=${n.x} cy=${n.y} r=${R} />
            ${n.kind === 'decision' ? html`<circle className="f-ring2" cx=${n.x} cy=${n.y} r=${R - 6} />` : null}
            <${SvgIcon} name=${n.icon} x=${n.x - 13} y=${n.y - 13} size=${26} />
            <text x=${n.x} y=${n.y + R + 26} textAnchor="middle" className="f-t">${n.title}</text>
            <text x=${n.x} y=${n.y + R + 45} textAnchor="middle" className="f-s">${n.sub}</text>
          </g>
        `;
      })}
    </svg>
  `;
}

function HowSection({ reduced }) {
  return html`
    <section className="tv" id="how" data-sec="how">
      <div className="tv-head">
        <div>
          <span className="t-kicker"><b>02</b> How Forewarn works</span>
          <h2>Every signal, from arrival to a verified fix.</h2>
        </div>
        <p>
          <b>23 AI agents</b> in one hub watch AWS, Azure, GCP, GitHub and Kubernetes. Agents investigate; <b>fixed-rule policy decides</b> what they
          may do; <b>people approve</b> anything irreversible.
        </p>
      </div>
      <div className="glass flow-card">
        <${StaticFlowchart} reduced=${reduced} />
        <div className="flow-legend">
          ${FLOW_TONES.map(([t, label]) => html`<span key=${t}><i className=${`tn-${t}`}></i>${label}</span>`)}
          <span><i className="tn-dec"></i>Decision</span>
        </div>
      </div>
      <div className="outcomes">
        ${OUTCOMES.map(
          ([ic, tone, t, d]) => html`
            <div key=${t} className=${`glass outcome tone-${tone}`}>
              <span className=${`g-ic sm tone-${tone}`}><${TIcon} name=${ic} /></span>
              <div><b>${t}</b><small>${d}</small></div>
            </div>
          `
        )}
      </div>
    </section>
  `;
}

/* ------------------------------------------- section 2: data and identity */

// [provider, tone, icon, [[source, what we collect, how it arrives]]]. Arrival: push, pull or intel.
const SOURCES = [
  ['Microsoft Azure', 'sky', 'cloud', [
    ['Activity Log · Entra ID', 'Config changes, sign-ins, risky sign-ins, RBAC role assignments', ['push', 'pull']],
    ['Defender for Cloud', 'Security alerts, assessments, secure score', ['push', 'pull']],
    ['VNet flow logs', 'Who talks to whom: source, destination, port, bytes', ['pull']],
  ]],
  ['Amazon Web Services', 'amber', 'cloud', [
    ['CloudTrail', 'Every API call: who, what, from where', ['push', 'pull']],
    ['GuardDuty · Security Hub', 'Threat findings and posture checks', ['push', 'pull']],
  ]],
  ['Google Cloud', 'teal', 'cloud', [['Cloud Audit Logs', 'Admin-activity and data-access events', ['push']]]],
  ['GitHub', 'violet', 'github', [['Organisation audit log', 'Deploy keys, permission grants, branch protection', ['push']]]],
  ['Kubernetes & hosts', 'rose', 'box', [['Falco runtime', 'Container and host behaviour, e.g. an unexpected shell', ['push']]]],
  ['Threat intelligence', 'slate', 'intel', [
    ['CISA KEV · FIRST EPSS', 'Which CVEs are exploited now, and how likely next', ['intel']],
    ['MITRE ATT&CK', 'Attacker techniques used to label activity', ['intel']],
  ]],
];

const ARRIVAL = {
  push: ['Push', 'Real time via EventBridge + Lambda, Event Hubs + Function, Vector, Fluent Bit or Falcosidekick → POST /api/logs/ingest'],
  pull: ['Pull', 'Read-only connectors (Reader / Security Reader roles) poll every minute; no write access'],
  intel: ['Intel', 'Public feeds synced every 6 hours'],
};

const IDENTITY = [
  ['Departures from each person’s own baseline', 'Identity and Behaviour Agent · learned per user and host', 'users', 'violet', [
    ['map', 'Activity from a country this user has never worked from'],
    ['network', 'A new IP address for a user who normally uses only a few'],
    ['clock', 'Activity at an hour this user has never been active'],
    ['incidents', 'A detection firing on a host for the very first time'],
  ]],
  ['Privilege and access changes', 'AWS CloudTrail · Azure Activity Log · GuardDuty', 'lock', 'amber', [
    ['logs', 'New access keys created, or policies and roles attached'],
    ['personCheck', 'Azure RBAC role assignments, flagged high severity'],
    ['eye', 'Console sign-ins, and audit logging switched off'],
  ]],
  ['Privileged identities watched first', 'Admins and service accounts, ranked by privilege', 'prealert', 'rose', [
    ['box', 'An admin signing in from a device that is not their admin workstation'],
    ['bell', 'Weak MFA, risky Entra ID sign-ins, insider-risk context'],
    ['paths', 'Any identity with a path to a crown jewel is raised in priority'],
  ]],
];

function DataSection() {
  return html`
    <section className="tv" id="data" data-sec="data">
      <div className="tv-head">
        <div>
          <span className="t-kicker"><b>03</b> Where our data comes from</span>
          <h2>Six providers, eleven sources, one view of every identity.</h2>
        </div>
        <div className="arrivals">
          ${Object.entries(ARRIVAL).map(
            ([k, [label, how]]) => html`<span key=${k} className=${`arr arr-${k}`} title=${how}><i></i><b>${label}</b>${k === 'push' ? 'real time' : k === 'pull' ? 'read-only, every min' : 'every 6 h'}</span>`
          )}
        </div>
      </div>

      <div className="data-grid">
        <div className="glass src-card">
          <h3><span className="h-ic tone-amber"><${TIcon} name="db" /></span> Data sources</h3>
          <div className="src-cols">
            ${[SOURCES.slice(0, 2), SOURCES.slice(2)].map(
              (col, ci) => html`
                <div key=${ci} className="src-col">
                  ${col.map(
                    ([prov, tone, ic, items]) => html`
                      <div key=${prov} className=${`dprov tone-${tone}`}>
                        <div className="dprov-h"><${TIcon} name=${ic} />${prov}</div>
                        ${items.map(
                          ([name, what, how]) => html`
                            <div key=${name} className="dsrc">
                              <div className="dsrc-top">
                                <b>${name}</b>
                                <span className="badges">${how.map((h) => html`<em key=${h} className=${`bd bd-${h}`} title=${ARRIVAL[h][1]}>${ARRIVAL[h][0]}</em>`)}</span>
                              </div>
                              <small>${what}</small>
                            </div>
                          `
                        )}
                      </div>
                    `
                  )}
                </div>
              `
            )}
          </div>
          <p className="src-foot">
            <${TIcon} name="filter" />
            <span>
              Everything lands in <code>POST /api/logs/ingest</code>; the normalizer maps 7 log formats into one alert shape with the same
              <b> user, host, IP and resource</b> fields, so one identity can be followed across every cloud.
            </span>
          </p>
        </div>

        <div className="flow-arrow" aria-hidden="true"><${TIcon} name="arrow" /></div>

        <div className="glass id-card">
          <h3><span className="h-ic tone-violet"><${TIcon} name="users" /></span> Identity behaviours we pick up</h3>
          ${IDENTITY.map(
            ([title, src, ic, tone, items]) => html`
              <div key=${title} className=${`id-grp tone-${tone}`}>
                <div className="id-h">
                  <span className=${`g-ic sm tone-${tone}`}><${TIcon} name=${ic} /></span>
                  <div><b>${title}</b><small>${src}</small></div>
                </div>
                <ul>
                  ${items.map(([iic, t]) => html`<li key=${t}><${TIcon} name=${iic} />${t}</li>`)}
                </ul>
              </div>
            `
          )}
          <p className="id-resp">
            <b>Responses:</b> revoke sessions · step-up MFA · disable access key <span>(automatic, Level 2)</span> · disable account${' '}<span>(a person approves, Level 3)</span>
          </p>
        </div>
      </div>
    </section>
  `;
}

/* -------------------------------------------------- section 3: why */

const PROBLEMS = [
  ['bell', 'rose', 'Alert overload', 'Real threats wait behind noise'],
  ['clock', 'amber', 'Starts too late', 'Work begins after the breach'],
  ['bug', 'violet', 'Blind to zero-days', 'No signature, no detection'],
  ['layers', 'sky', 'Fragmented clouds', 'Every provider logs differently'],
];

// Vendors already doing user and entity behaviour analytics (UEBA), and the product that does it.
const UEBA = [
  ['Microsoft', 'Sentinel UEBA · Defender for Identity'],
  ['Exabeam', 'Security Operations Platform'],
  ['Securonix', 'Unified Defense SIEM · UEBA'],
  ['Splunk', 'User Behavior Analytics'],
  ['CrowdStrike', 'Falcon Identity Protection'],
  ['Darktrace', 'Self-learning AI'],
  ['Vectra AI', 'Identity threat detection'],
  ['Varonis', 'Data-centric UEBA'],
];

// What Forewarn adds on top of behaviour analytics (backend: kgraph.py, preventive.py, policy.py).
const DIFFERENTIATORS = [
  ['paths', 'violet', 'Behaviour paired with exposure', 'A behaviour change is joined to the vulnerabilities on every asset that identity can reach. The output is an attack path, not just a risk score.'],
  ['sparkles', 'rose', 'Predicts the next hop', 'Kill-chain progress, graph reachability and learned attack patterns give the next tactic and the asset it leads to.'],
  ['shield', 'teal', 'Cuts the path first', 'Step-up MFA, revoke sessions, microsegment the next hop or patch it, before the attacker gets there. Fixed policy limits apply, and a person approves anything high-impact.'],
  ['layers', 'sky', 'Agents do the work', '23 agents investigate in parallel across AWS, Azure, GCP, GitHub and Kubernetes, so an analyst gets a finished case, not a queue of alerts.'],
];

const VERSUS = [
  ['UEBA tools', 'Score risky users', 'Predicts and cuts the path'],
  ['SIEM & SOAR', 'React after alerts', 'Acts before the alert'],
  ['Posture tools', 'List weaknesses only', 'Also contains attacks'],
  ['AI copilots', 'Suggest; people act', 'Acts within code limits'],
];

function WhySection({ onOpenApp }) {
  const [mode, setMode] = useState('forewarn');
  const isF = mode === 'forewarn';
  return html`
    <section className="tv" id="why" data-sec="why">
      <div className="tv-head">
        <div>
          <span className="t-kicker"><b>04</b> Why Forewarn</span>
          <h2>The security team that starts <em>before</em> the alert.</h2>
        </div>
      </div>

      <div className="why-row">
        <div className="glass why-card">
          <h3><span className="h-ic tone-rose"><${TIcon} name="incidents" /></span> The business problem</h3>
          <ul className="prob-list">
            ${PROBLEMS.map(
              ([ic, tone, t, d]) => html`
                <li key=${t}>
                  <span className=${`g-ic sm tone-${tone}`}><${TIcon} name=${ic} /></span>
                  <div><b>${t}</b><small>${d}</small></div>
                </li>
              `
            )}
          </ul>
        </div>
        <div className="glass why-card">
          <h3><span className="h-ic tone-violet"><${TIcon} name="flow" /></span> How we differ</h3>
          <table className="vs">
            <thead><tr><th scope="col">Compared with</th><th scope="col">They typically…</th><th scope="col">Forewarn…</th></tr></thead>
            <tbody>
              ${VERSUS.map(
                ([who, they, us]) => html`
                  <tr key=${who}>
                    <th scope="row">${who}</th>
                    <td className="them"><${TIcon} name="x" />${they}</td>
                    <td className="us"><${TIcon} name="check" />${us}</td>
                  </tr>
                `
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="glass ueba-card">
        <div className="ueba-them">
          <h3><span className="h-ic tone-amber"><${TIcon} name="users" /></span> Who already does behaviour analytics</h3>
          <p>
            User and entity behaviour analytics (UEBA) is an established field. These tools learn a baseline for each user, spot anomalies and raise a
            <b> risk score or alert</b>. An analyst then has to work out what the person could reach, and what to do about it.
          </p>
          <ul className="ueba-list">
            ${UEBA.map(
              ([v, p]) => html`<li key=${v}><b>${v}</b><span>${p}</span></li>`
            )}
          </ul>
        </div>
        <div className="ueba-us">
          <h3><span className="h-ic tone-teal"><${TIcon} name="check" /></span> What makes Forewarn different</h3>
          <ul className="diff-list">
            ${DIFFERENTIATORS.map(
              ([ic, tone, t, d]) => html`
                <li key=${t}>
                  <span className=${`g-ic sm tone-${tone}`}><${TIcon} name=${ic} /></span>
                  <div><b>${t}</b><small>${d}</small></div>
                </li>
              `
            )}
          </ul>
          <p className="ueba-sum">They tell you <b>who looks risky</b>. Forewarn shows <b>where that identity can get to</b>, and closes the way.</p>
        </div>
      </div>

      <div className="glass gap-card">
        <div className="gap-head">
          <h3><span className="h-ic tone-sky"><${TIcon} name="target" /></span> The gap we fill: where work starts in an attack</h3>
          <div className="seg seg-sm" role="tablist" aria-label="Compare approaches">
            <button role="tab" aria-selected=${!isF} className=${!isF ? 'on' : ''} onClick=${() => setMode('traditional')}>Traditional SOC</button>
            <button role="tab" aria-selected=${isF} className=${isF ? 'on' : ''} onClick=${() => setMode('forewarn')}>Forewarn</button>
          </div>
        </div>
        <div className=${`chain ${isF ? 'is-f' : 'is-t'}`}>
          <div className="chain-track"><i></i></div>
          ${KILL_CHAIN.map(([ic, title, text], i) => {
            const covered = isF ? true : i >= 2;
            const active = isF ? i <= 1 : i === 2;
            return html`
              <div key=${title} className=${`chain-step ${covered ? 'cov' : ''} ${active ? 'act' : ''}`} style=${{ '--i': i }}>
                <div className="chain-dot"><${TIcon} name=${ic} /></div>
                <b>${title}</b>
                <span>${text}</span>
              </div>
            `;
          })}
        </div>
        <p className="gap-note">
          ${isF
            ? html`<span className="gap-pill good"><${TIcon} name="check" /> Forewarn starts at exposure</span> and covers the whole chain.`
            : html`<span className="gap-pill bad"><${TIcon} name="clock" /> Traditional tools start at initial access</span>, after the attacker is in.`}
        </p>
      </div>

      <div className="t-end">
        <p>That is the idea. Now let us see it running.</p>
        <button className="g-btn g-btn-main g-btn-lg" onClick=${onOpenApp}>Open the live console <${TIcon} name="arrow" /></button>
      </div>
    </section>
  `;
}

/* ----------------------------------------------------------- page shell */

const SECTIONS = [
  ['path', 'The whole picture'],
  ['how', 'How it works'],
  ['data', 'Where our data comes from'],
  ['why', 'Why Forewarn'],
];

export function WelcomeTour({ theme, onToggleTheme, onOpenApp, onOpenSite }) {
  const rootRef = useRef(null);
  const [active, setActive] = useState('path');
  const reduced = useReducedMotion();

  // Highlight the section in view.
  useEffect(() => {
    let raf = 0;
    const onScroll = () => {
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(() => {
        const secs = rootRef.current ? rootRef.current.querySelectorAll('[data-sec]') : [];
        let cur = 'how';
        secs.forEach((s) => {
          if (s.getBoundingClientRect().top <= window.innerHeight * 0.4) cur = s.dataset.sec;
        });
        setActive(cur);
      });
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => {
      window.removeEventListener('scroll', onScroll);
      cancelAnimationFrame(raf);
    };
  }, []);

  // Scroll without touching location.hash, which the app uses to choose the page.
  const go = (id, instant) => {
    const el = document.getElementById(id);
    if (!el) return;
    const nav = rootRef.current && rootRef.current.querySelector('.t-nav');
    const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    window.scrollTo({ top: el.getBoundingClientRect().top + window.scrollY - (nav ? nav.offsetHeight : 60), behavior: reduced || instant ? 'auto' : 'smooth' });
  };

  // ?section=data or ?section=why opens the page at that section (handy when presenting).
  useEffect(() => {
    const s = new URLSearchParams(window.location.search).get('section');
    if (s && SECTIONS.some(([id]) => id === s)) go(s, true);
  }, []);

  return html`
    <div id="tour" ref=${rootRef}>
      <div className="t-bg" aria-hidden="true">
        <i className="blob b1"></i><i className="blob b2"></i><i className="blob b3"></i><i className="t-grid"></i>
      </div>

      <header className="t-nav">
        <div className="t-nav-in">
          <a className="brand" href="#top" onClick=${(e) => { e.preventDefault(); onOpenSite(); }} aria-label="Forewarn home">
            <${BrandMark} /> Forewarn <span className="t-badge">Welcome</span>
          </a>
          <nav className="t-steps" aria-label="Sections">
            ${SECTIONS.map(
              ([id, label], i) => html`
                <button key=${id} className=${active === id ? 'on' : ''} aria-current=${active === id ? 'true' : undefined} onClick=${() => go(id)}>
                  <span className="num">${i + 1}</span><span className="lbl">${label}</span>
                </button>
              `
            )}
          </nav>
          <div className="t-nav-r">
            <button className="g-btn g-btn-icon" onClick=${onToggleTheme} aria-label=${`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`}>
              <${Icon} name=${theme === 'light' ? 'moon' : 'sun'} />
            </button>
            <button className="g-btn g-btn-main" onClick=${onOpenApp}>Open console</button>
          </div>
        </div>
      </header>

      <main className="t-main">
        <${PathSection} reduced=${reduced} />
        <${HowSection} reduced=${reduced} />
        <${DataSection} />
        <${WhySection} onOpenApp=${onOpenApp} />
      </main>
    </div>
  `;
}
