// Lanes of the agent flow in live mode: one per proactive agent the backend reports.
// Text that depends on the backend is computed from the live snapshot; an agent missing here still gets a lane.

const clip = (s, n = 90) => {
  const str = String(s || '');
  return str.length > n ? str.slice(0, n).replace(/\s+\S*$/, '') + '…' : str;
};
const plural = (n, w, many) => `${n} ${n === 1 ? w : many || `${w}s`}`;
const findingsBy = (d, agent, kinds) =>
  (d.findings || []).filter((f) => f.agent === agent && (!kinds || kinds.includes(f.kind)));
const openOf = (rows) => rows.filter((f) => f.status !== 'closed' && f.status !== 'resolved').length;

// Where an agent's data comes from, as the backend reports it: only non-tenant data gets a badge
const ESTATE_BADGE = { demo: 'Demo estate', mixed: 'Live + demo', local: 'Local app' };

// Backend name -> name the demo flow, FLOW_INFO and LIVE_INFO use for the same agent
export const LIVE_KEY = {
  'Deception Agent': 'Deception sensor',
  'Hardening Agent': 'Remediation Agent',
};

export const LIVE_LANE_ORDER = [
  'Identity and Behaviour Agent',
  'Behaviour Prediction Agent',
  'Asset Discovery Agent',
  'Asset and Telemetry Agent',
  'Vulnerability and Exposure Agent',
  'Vulnerability Scanner Agent',
  'Threat Intelligence Agent',
  'Attack Path Agent',
  'Network Traffic Agent',
  'Runtime Guard Agent',
  'Hunt Planner Agent',
  'Deception Agent',
  'Hardening Agent',
];

export const LIVE_LENSES = [
  { id: 'all', label: 'All lanes', summary: 'Every proactive agent the backend runs. Signals join at the Correlation Agent, the policy engine decides, and the Knowledge Base learns.' },
  { id: 'identity', label: 'Identity & behaviour', summary: 'Who normally does what in the tenant, and what falls outside it.' },
  { id: 'exposure', label: 'Exposure & attack paths', summary: 'Assets, known exploited flaws and the routes an attacker could take to critical assets.' },
  { id: 'network', label: 'Network & runtime', summary: 'Live VNet flows, sweeps and probes, and the runtime guard on the protected app.' },
  { id: 'deceive', label: 'Deception, hunting & hardening', summary: 'Decoys, scheduled hunts and rotations that remove what an attacker learned.' },
];

export const LIVE_LANE_META = {
  'Identity and Behaviour Agent': {
    cap: 'Identity behaviour', tone: 'blue', ic: 'behaviour', lens: 'identity', learn: 'Baselines', out: 'Departure',
    src: (a) => {
      const ok = Object.entries(a.sources || {}).filter(([, s]) => s.ok).map(([n]) => n);
      const learned = Object.values(a.records_learned || {}).reduce((x, y) => x + y, 0);
      const entra = (a.sources || {})['Entra sign-ins'];
      return [ok.join(', ') || 'Azure activity records', `${learned} records learned${entra && !entra.ok ? ' · Entra sign-ins not permitted' : ''}`];
    },
    outSub: (a) => `${a.departures_24h || 0} in 24 h · ${plural(a.people || 0, 'person', 'people')}, ${plural(a.identities || 0, 'identity', 'identities')}`,
    hot: (a) => (a.departures_24h || 0) > 0,
  },
  'Behaviour Prediction Agent': {
    cap: 'Behaviour prediction', tone: 'violet', ic: 'sparkles', lens: 'identity', learn: 'Predictions', out: 'Predicted next step',
    src: (a) => ['Behaviour knowledge graph', a.source || 'Identity departures and network flows'],
    outSub: (a, d) => `${openOf(findingsBy(d, a.name))} open predictions`,
  },
  'Asset Discovery Agent': {
    cap: 'Asset discovery', tone: 'teal', ic: 'discovery', lens: 'exposure', learn: 'Inventory', out: 'Asset inventory',
    src: (a) => ['Azure Resource Manager', a.source || 'Azure resources, RBAC and this host'],
    outSub: (a) => clip(a.last_action, 70),
  },
  'Asset and Telemetry Agent': {
    cap: 'Telemetry health', tone: 'teal', ic: 'cloud', lens: 'exposure', learn: 'Log sources', out: 'Silent-source finding',
    src: (a, d) => {
      const con = ((d.health && d.health.connectors) || []).filter((c) => c.connected).map((c) => c.name);
      return ['Cloud alerts and log sources', con.length ? `Polling ${con.join(', ')}` : 'No cloud account connected'];
    },
    outSub: (a, d) => `${findingsBy(d, a.name).length} blind spots found`,
  },
  'Vulnerability and Exposure Agent': {
    cap: 'Exposure checks', tone: 'green', ic: 'prealert', lens: 'exposure', learn: 'Exposure checks', out: 'Exposure finding',
    src: (a, d) => ['Inventory and cloud configuration', `${((d.config && d.config.inventory) || []).length} inventory items · NSG rules, Defender`],
    outSub: (a, d) => `${openOf(findingsBy(d, a.name))} open findings`,
    hot: (a, d) => openOf(findingsBy(d, a.name)) > 0,
  },
  'Vulnerability Scanner Agent': {
    cap: 'Vulnerability scanning', tone: 'green', ic: 'patching', lens: 'exposure', learn: 'Scans', out: 'Open vulnerability',
    src: (a) => ['Windows builds vs Microsoft updates', a.source ? 'Azure VMs and this host · CISA KEV, EPSS' : 'Matched to CISA KEV and EPSS'],
    outSub: (a) => clip(a.last_action, 70),
  },
  'Threat Intelligence Agent': {
    cap: 'Threat intelligence', tone: 'violet', ic: 'intel', lens: 'exposure', learn: 'Intel matching', out: 'Targeting signal',
    src: () => ['CISA KEV, FIRST EPSS', 'Refreshed every 6 hours'],
    outSub: (a) => clip(a.last_action, 70),
  },
  'Attack Path Agent': {
    cap: 'Attack paths', tone: 'violet', ic: 'paths', lens: 'exposure', learn: 'Path models', out: 'Attack path',
    src: () => ['Findings, cases, knowledge graph', 'Routes to critical assets'],
    outSub: (a, d) => `${openOf(findingsBy(d, a.name))} open paths`,
    hot: (a, d) => openOf(findingsBy(d, a.name)) > 0,
  },
  'Network Traffic Agent': {
    cap: 'Network traffic', tone: 'orange', ic: 'network', lens: 'network', learn: 'Flow baseline', out: 'Network anomaly',
    src: () => ['Azure VNet flow logs', 'Or flows pushed to /api/flows'],
    outSub: (a, d) => {
      const day = Date.now() / 1000 - 86400;
      const al = (d.alerts || []).filter((x) => x.source === a.name);
      return `${al.filter((x) => x.ts >= day).length} alerts in 24 h · ${al.length} in total`;
    },
    hot: (a, d) => (d.alerts || []).some((x) => x.source === a.name && x.ts >= Date.now() / 1000 - 3600),
  },
  'Runtime Guard Agent': {
    cap: 'Runtime guard', tone: 'red', ic: 'lock', lens: 'network', learn: 'Guard rules', out: 'Process blocked',
    src: () => ['App process and files', 'The protected app running on this host'],
    outSub: (a) => (a.last_action && a.last_action !== 'Nothing yet' ? clip(a.last_action, 70) : 'Nothing blocked'),
  },
  'Hunt Planner Agent': {
    cap: 'Threat hunting', tone: 'amber', ic: 'investigation', lens: 'deceive', learn: 'Hunts', out: 'Hunt result',
    src: () => ['Stored alerts and telemetry', 'Last 7 days'],
    outSub: (a, d) => `${(d.findings || []).filter((f) => f.kind === 'hunt').length} hunt findings`,
  },
  'Deception Agent': {
    cap: 'Deception', tone: 'amber', ic: 'decoy', lens: 'deceive', learn: 'Decoy placement', out: 'Decoy touch',
    src: (a, d) => ['Decoys', `${((d.config && d.config.decoys) || []).length} registered`],
    outSub: (a, d) => `${(d.alerts || []).filter((x) => /decoy/i.test(x.reason || '')).length} touches`,
  },
  'Hardening Agent': {
    cap: 'Moving target', tone: 'orange', ic: 'moving', lens: 'deceive', learn: 'Rotation', out: 'Rotation request',
    src: () => ['Rotation schedule', 'Credentials, images, addresses'],
    outSub: (a) => clip(a.last_action, 70),
  },
};

// One lane object, the same shape the demo lanes use
export function liveLane(a, d) {
  const m = LIVE_LANE_META[a.name] || {
    cap: a.name.replace(/ Agent$/, ''), tone: 'blue', ic: 'agents', lens: null, learn: a.name.replace(/ Agent$/, ''), out: 'Signal',
    src: () => ['Backend', a.role || ''], outSub: (x) => clip(x.last_action, 70),
  };
  const now = Date.now() / 1000;
  const window = Math.max(600, 3 * (a.interval_seconds || 60));
  const recent = a.last_ts && now - a.last_ts < window;
  const looping = !a.last_ts && (a.ticks || 0) > 0;          // agents on a tight loop count runs instead of noting each one
  const [src, srcSub] = m.src(a, d);
  return {
    key: LIVE_KEY[a.name] || a.name,
    name: a.name,
    cap: m.cap, tone: m.tone, ic: m.ic, lens: m.lens, learn: m.learn, demo: ESTATE_BADGE[a.estate] || '',
    src, srcSub,
    does: a.role,
    out: m.out,
    outSub: m.outSub(a, d),
    on: a.status === 'working' || recent || looping,
    hot: !!(m.hot && m.hot(a, d)),
    error: a.error || '',
    status: a.status === 'working'
      ? 'Working now'
      : a.last_ts
        ? `Acted ${ago(a.last_ts)}`
        : looping
          ? `Running · ${Number(a.ticks).toLocaleString()} checks`
          : 'Standing by',
    lastAction: a.last_action && a.last_action !== 'Nothing yet' ? a.last_action : '',
    can: [a.role].filter(Boolean),
    access: 'Read only',
    cannot: 'Change anything on its own: actions go through the policy engine.',
  };
}

export function liveLanes(d) {
  const all = ((d.agents && d.agents.long_lived) || []).filter((a) => a.mode === 'proactive');
  const rank = (n) => {
    const i = LIVE_LANE_ORDER.indexOf(n);
    return i < 0 ? 999 : i;
  };
  return all.sort((x, y) => rank(x.name) - rank(y.name)).map((a) => liveLane(a, d));
}

function ago(ts) {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 90) return 'just now';
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}
