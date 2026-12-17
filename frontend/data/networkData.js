// Network defence data source.
// PLACEHOLDER: these values are static. Replace getNetworkData() with a call to the backend
// (VNet flow logs + gateway actions) and keep the returned shape; the view needs no other change.

const NAMES = {
  t1: { gw: 'app-gateway-waf', vpn: 'vpn-gw', jump: 'jump-01', web: 'portal-web-01', batch: 'reports-batch', etl: 'svc-etl', db: 'portal-db', vault: 'cardholder-vault-sql', users: 'Customers & partners' },
  t2: { gw: 'storefront-waf', vpn: 'vpn-gw', jump: 'ops-jump-02', web: 'checkout-api-01', batch: 'search-indexer', etl: 'svc-dataexport', db: 'orders-db', vault: 'payments-vault-sql', users: 'Shoppers & partners' },
  live: { gw: 'agw-prod-01', vpn: 'vpn-gw-01', jump: 'vm-jump-01', web: 'vm-web-01', batch: 'vm-batch-01', etl: 'vm-etl-01', db: 'sql-app-prod', vault: 'sql-vault-prod', users: 'Users & partners' },
};

const SCANNER = '203.0.113.47';
const BEACON_DST = '198.51.100.23';

export const NET_ZONES = [
  { id: 'internet', label: 'Internet' },
  { id: 'perimeter', label: 'Perimeter' },
  { id: 'workloads', label: 'Workloads' },
  { id: 'critical', label: 'Critical assets' },
];

// What the layer protects: one card per part of the network
export const NET_PROTECTS = [
  { id: 'perimeter', icon: 'lock', color: 'var(--s-anomaly)', name: 'The perimeter', scope: 'Anything internet-facing',
    against: 'Open admin and database ports being found and used.', signal: 'Open inbound rule plus real traffic reaching it', now: '2 ports open to the internet' },
  { id: 'inside', icon: 'paths', color: 'var(--s-suspected)', name: 'The inside', scope: 'Workload to workload',
    against: 'Lateral movement toward critical assets.', signal: 'A path between two assets never seen in the baseline', now: '1 new path cut today' },
  { id: 'egress', icon: 'baseline', color: 'var(--s-confirmed)', name: 'The way out', scope: 'Outbound traffic',
    against: 'Command-and-control and data exfiltration.', signal: 'Regular beaconing or an outbound volume spike', now: '1 beacon under watch' },
  { id: 'recon', icon: 'discovery', color: 'var(--s-predictive)', name: 'The early stage', scope: 'Reconnaissance',
    against: 'Attackers mapping the estate before they move.', signal: 'Sweeps across hosts and probes of exposed services', now: '1 sweep blocked today' },
];

export function getNetworkData(tenant) {
  const n = NAMES[tenant] || NAMES.t1;
  const now = Math.floor(Date.now() / 1000);
  const ago = (min) => now - min * 60;

  return {
    kpis: {
      flows: '1.84', flowsUnit: 'M', vnets: 4,
      exposedPorts: 2, portsClosed: 1,
      blocked: 12,
      isolated: 1, isolatedHost: n.jump,
      anomalies: 5, awaiting: 1,
    },

    protects: NET_PROTECTS,

    outcome: [
      { value: '11 min', label: 'First signal to containment' },
      { value: '0 bytes', label: 'Left critical assets' },
      { value: '3 actions', label: 'All reversible, all logged' },
    ],

    // zone = column, y = vertical centre on the map
    nodes: [
      { id: 'users', zone: 'internet', y: 96, label: n.users, sub: 'Normal traffic' },
      { id: 'scanner', zone: 'internet', y: 236, label: SCANNER, sub: 'Outside address' },
      { id: 'gw', zone: 'perimeter', y: 96, label: n.gw, sub: 'Web application firewall' },
      { id: 'vpn', zone: 'perimeter', y: 166, label: n.vpn, sub: 'Staff VPN' },
      { id: 'jump', zone: 'perimeter', y: 236, label: n.jump, sub: 'Admin jump host' },
      { id: 'web', zone: 'workloads', y: 96, label: n.web, sub: 'Web tier' },
      { id: 'batch', zone: 'workloads', y: 166, label: n.batch, sub: 'Batch tier' },
      { id: 'db', zone: 'critical', y: 116, label: n.db, sub: 'Application database' },
      { id: 'vault', zone: 'critical', y: 236, label: n.vault, sub: 'Sensitive data store' },
    ],

    // A flow with a state here is always drawn; the others stay hidden until a beat gives them one.
    flows: [
      { id: 'u-gw', src: 'users', dst: 'gw', label: '443', state: 'normal' },
      { id: 'gw-web', src: 'gw', dst: 'web', label: '443', state: 'normal' },
      { id: 'web-db', src: 'web', dst: 'db', label: '1433', state: 'normal' },
      { id: 'vpn-batch', src: 'vpn', dst: 'batch', label: '22', state: 'normal' },
      { id: 'batch-db', src: 'batch', dst: 'db', label: '1433', state: 'normal' },
      { id: 's-gw', src: 'scanner', dst: 'gw' },
      { id: 's-vpn', src: 'scanner', dst: 'vpn' },
      { id: 's-jump', src: 'scanner', dst: 'jump' },
      { id: 'jump-vault', src: 'jump', dst: 'vault' },
      { id: 'exfil', src: 'vault', dst: 'scanner', route: 'under' },
    ],

    // The storyline. Each beat overrides node and flow states on the map.
    beats: [
      {
        id: 'exposure', title: 'Exposure', tag: 'A door left open', ts: ago(184), color: 'var(--s-anomaly)',
        what: `${n.jump} accepts RDP (port 3389) from any address on the internet.`,
        did: 'Raised as a posture finding and ranked high, because this host can reach a critical asset.',
        source: 'Network security group scan', agent: 'Vulnerability and Exposure Agent',
        nodes: { scanner: { hidden: true }, jump: { tone: 'warn', sub: 'RDP 3389 open to internet' } },
        flows: {},
      },
      {
        id: 'recon', title: 'Reconnaissance', tag: 'Someone finds it', ts: ago(42), color: 'var(--s-suspected)',
        what: `${SCANNER} sweeps 214 ports across 31 hosts in 90 seconds, then tries RDP on ${n.jump} 27 times.`,
        did: 'Joined the sweep, the probe and the open port into one weak signal. Nothing has reached the alert queue.',
        source: 'Virtual network flow logs', agent: 'Network Traffic Agent',
        nodes: { scanner: { tone: 'hostile', sub: 'Never seen before' }, jump: { tone: 'hostile', sub: '27 RDP attempts' } },
        flows: { 's-gw': { state: 'sweep', label: 'sweep' }, 's-vpn': { state: 'sweep' }, 's-jump': { state: 'hostile', label: 'RDP 3389' } },
      },
      {
        id: 'prediction', title: 'Prediction', tag: 'The next move is known', ts: ago(34), color: 'var(--s-predictive)',
        what: `${n.jump} opens a SQL connection to ${n.vault}. These two have never talked in the 30-day baseline.`,
        did: 'The knowledge graph shows this path ends at a critical asset. Predicted next step: exfiltration (T1041), probability 0.86.',
        source: 'Flow baseline and knowledge graph', agent: 'Threat Hunt Agent',
        nodes: { scanner: { tone: 'hostile', sub: 'Session on jump host' }, jump: { tone: 'hostile', sub: 'New path to data store' }, vault: { tone: 'predicted', sub: 'Predicted target' } },
        flows: { 's-jump': { state: 'hostile', label: 'RDP 3389' }, 'jump-vault': { state: 'anomaly', label: '1433 first seen' }, exfil: { state: 'predicted', label: 'predicted next: exfiltration' } },
      },
      {
        id: 'prevention', title: 'Prevention', tag: 'Cut before it happens', ts: ago(33), color: 'var(--blue)',
        what: 'Three reversible changes are made in under three minutes.',
        did: `Port 3389 closed and the address blocked by policy. ${n.jump} moved to a quarantine group once the on-call analyst approved.`,
        source: 'Policy engine and tool gateway', agent: 'Containment Agent',
        nodes: { scanner: { tone: 'cut', sub: 'Blocked at nsg-perimeter' }, jump: { tone: 'safe', sub: 'Quarantined, port closed' }, vault: { tone: 'safe', sub: 'Never reached' } },
        flows: { 's-jump': { state: 'cut', label: 'blocked' }, 'jump-vault': { state: 'cut', label: 'isolated' }, exfil: { state: 'cut', label: 'averted' } },
      },
      {
        id: 'proof', title: 'Proof', tag: 'The logs agree', ts: ago(31), color: 'var(--s-resolved)',
        what: `Since isolation, flow logs show zero packets from ${SCANNER} and zero bytes out of ${n.vault}.`,
        did: 'Verification passed. Every action is in the ledger below with the person or rule that allowed it, and its rollback.',
        source: 'Virtual network flow logs', agent: 'Verification Agent',
        nodes: { scanner: { tone: 'cut', sub: 'Blocked at nsg-perimeter' }, jump: { tone: 'safe', sub: 'Quarantined, port closed' }, vault: { tone: 'safe', sub: 'Never reached' } },
        flows: { 's-jump': { state: 'cut', label: '0 packets' }, 'jump-vault': { state: 'cut', label: '0 packets' }, exfil: { state: 'cut', label: '0 bytes out' } },
      },
    ],

    anomalies: [
      { id: 'NA-0412', ts: ago(12), severity: 'medium', type: 'Beaconing', src: n.etl, dst: `${BEACON_DST}:443`,
        detail: 'Outbound connection every 60 s (±2 s) for 3 hours; destination never seen before.', status: 'Awaiting approval', tone: 'warn' },
      { id: 'NA-0411', ts: ago(34), severity: 'critical', type: 'New lateral path', src: n.jump, dst: `${n.vault}:1433`,
        detail: 'First connection between these assets in the 30-day baseline; the path ends at a critical asset.', status: 'Host isolated', tone: 'ok' },
      { id: 'NA-0410', ts: ago(38), severity: 'high', type: 'Probe of exposed service', src: SCANNER, dst: `${n.jump}:3389`,
        detail: '27 RDP connection attempts against a port open to the internet.', status: 'Port closed', tone: 'ok' },
      { id: 'NA-0409', ts: ago(42), severity: 'high', type: 'Port sweep', src: SCANNER, dst: '10.20.0.0/24',
        detail: '214 ports across 31 hosts in 90 seconds; no prior history with this address.', status: 'Address blocked', tone: 'ok' },
      { id: 'NA-0408', ts: ago(187), severity: 'low', type: 'Egress spike', src: n.batch, dst: 'stbackupprod (Storage)',
        detail: '4.1 GB outbound against a 0.6 GB daily baseline; matches change window CHG-2291.', status: 'Benign', tone: '' },
    ],

    enforcement: [
      { id: 'NE-0093', ts: ago(11), action: 'Block address', target: BEACON_DST, how: 'Deny rule on nsg-workloads (outbound)', by: 'Waiting for a person', result: 'pending' },
      { id: 'NE-0092', ts: ago(31), action: 'Isolate host', target: n.jump, how: 'Network interface moved to nsg-quarantine', by: 'On-call analyst', result: 'verified' },
      { id: 'NE-0091', ts: ago(33), action: 'Block address', target: SCANNER, how: 'Deny rule, priority 100, on nsg-perimeter', by: 'Policy engine (Level 2)', result: 'verified' },
      { id: 'NE-0090', ts: ago(33), action: 'Close port', target: `${n.jump}:3389`, how: 'Inbound allow rule removed from nsg-perimeter', by: 'Policy engine (Level 1)', result: 'verified' },
    ],
  };
}
