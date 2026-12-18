"""Live network traffic: Azure VNet flow logs (or pushed flows) -> detections -> state for the Network defence page.

Two ways in:
  * AzureFlowLogSource reads the flow-log blobs Azure writes about once a minute to a storage account.
  * POST /api/flows accepts flows pushed by anything else (a forwarder, a script, a firewall).

Both feed NetworkMonitor.observe(), which keeps a rolling picture of who talks to whom and raises:
  port sweep, probe of an admin service from the internet, new lateral path, beaconing and egress spike.
Each anomaly is also sent to the orchestrator as a 'network' alert, so the existing agents, policy engine,
approvals and audit log handle it like any other alert.
"""
import email.utils
import ipaddress
import json
import os
import statistics
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict, deque

ADMIN_PORTS = {22: 'SSH', 23: 'Telnet', 445: 'SMB', 1433: 'SQL Server', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5985: 'WinRM', 5986: 'WinRM'}
SERVICES = {**ADMIN_PORTS, **{21: 'FTP', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 135: 'RPC', 139: 'NetBIOS', 143: 'IMAP', 443: 'HTTPS',
                                 1194: 'OpenVPN', 1521: 'Oracle', 2375: 'Docker', 5900: 'VNC', 6379: 'Redis', 8080: 'HTTP alt', 8443: 'HTTPS alt',
                                 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB'}}
PLATFORM_IPS = {'168.63.129.16', '169.254.169.254'}       # Azure platform endpoints every VM talks to
NET_ACTIONS = ('block_ip', 'isolate_host', 'close_port', 'apply_virtual_patch')
CONTAINER = 'insights-logs-flowlogflowevent'
WINDOW = 15 * 60          # seconds of traffic shown on the map
SEV_RANK = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}


_PRIVATE = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', 'fc00::/7', 'fe80::/10', '::1/128')]


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in _PRIVATE)


# ------------------------------------------------------------------ flow-log parsing
def parse_flow_log_records(doc):
    """Yield flows from one flow-log blob (VNet flow logs, or the older NSG flow logs version 2)."""
    for rec in (doc or {}).get('records', []):
        mac = rec.get('macAddress') or ''
        if 'flowRecords' in rec:                                   # VNet flow logs
            for fl in (rec.get('flowRecords') or {}).get('flows', []):
                for grp in fl.get('flowGroups', []):
                    for tup in grp.get('flowTuples', []):
                        f = _vnet_tuple(tup, mac, grp.get('rule', ''))
                        if f:
                            yield f
        else:                                                      # NSG flow logs v2
            mac = mac or (rec.get('properties') or {}).get('macAddress', '')
            for rule in (rec.get('properties') or {}).get('flows', []):
                for fl in rule.get('flows', []):
                    for tup in fl.get('flowTuples', []):
                        f = _nsg_tuple(tup, fl.get('mac') or mac, rule.get('rule', ''))
                        if f:
                            yield f


def _num(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _vnet_tuple(tup, mac, rule):
    # ms epoch, src ip, dst ip, src port, dst port, protocol (IANA), direction I/O, state B/C/E/D, encryption, pkts out, bytes out, pkts in, bytes in
    p = tup.split(',')
    if len(p) < 8:
        return None
    return dict(ts=_num(p[0]) / 1000.0, src=p[1], dst=p[2], sport=_num(p[3]), port=_num(p[4]),
                proto={'6': 'TCP', '17': 'UDP', '1': 'ICMP'}.get(p[5], p[5]), dir=p[6], state=p[7], denied=p[7] == 'D',
                bytes=(_num(p[10]) if len(p) > 10 else 0) + (_num(p[12]) if len(p) > 12 else 0), mac=mac, rule=rule)


def _nsg_tuple(tup, mac, rule):
    # s epoch, src ip, dst ip, src port, dst port, protocol T/U, direction I/O, decision A/D, state B/C/E, pkts out, bytes out, pkts in, bytes in
    p = tup.split(',')
    if len(p) < 8:
        return None
    denied = p[7] == 'D'
    state = 'D' if denied else (p[8] if len(p) > 8 and p[8] else 'B')
    return dict(ts=float(_num(p[0])), src=p[1], dst=p[2], sport=_num(p[3]), port=_num(p[4]),
                proto={'T': 'TCP', 'U': 'UDP'}.get(p[5], p[5]), dir=p[6], state=state, denied=denied,
                bytes=(_num(p[10]) if len(p) > 10 else 0) + (_num(p[12]) if len(p) > 12 else 0), mac=mac, rule=rule)


# ------------------------------------------------------------------ the monitor
class NetworkMonitor:
    def __init__(self, hub):
        self.hub, self.store = hub, hub.store
        self.cfg = hub.cfg.get('network') or {}
        self.lock = threading.RLock()
        self.started = time.time()
        self.assets = {}                       # ip -> dict(name, public, kind)
        self.inventory = {}                    # machine name -> dict(pip, pip_name, nsg, vnet, logged): from the cloud inventory
        self._crit = (0, [])                   # cached critical-asset nodes
        self.recent = deque(maxlen=6000)       # flows inside the map window
        self.pairs = {}                        # (src, dst, port) -> dict(first, last, count, bytes, denied)
        self.baseline = set(tuple(x) for x in (self.store.mem_get('netflow', 'baseline') or []))
        self.baseline_dirty = False
        self.minutes = defaultdict(lambda: dict(flows=0, denied=0, bytes=0))
        self.anomalies = deque(maxlen=200)
        self.seen = {}                         # anomaly key -> ts, so one condition is reported once per cool-down
        self.flagged = {}                      # ip or name -> ts of its latest anomaly
        self.total = 0
        self.learned = 0                       # flows used only to learn the baseline
        self.latest_ts = 0.0
        self.push_last = 0.0
        self.source = None                     # AzureFlowLogSource, when one is configured
        self._n = 0

    # ---------------------------------------------------------------- naming
    def name(self, ip):
        a = self.assets.get(ip)
        return a['name'] if a else ip

    def internal(self, ip):
        return ip in self.assets or (is_private(ip) and ip not in PLATFORM_IPS)

    # ---------------------------------------------------------------- intake
    def observe(self, f, live=True):
        """One flow: {ts, src, dst, port, bytes?, proto?, dir?, state?, denied?}. live=False only learns the baseline."""
        try:
            src, dst, port = str(f['src']), str(f['dst']), int(f.get('port') or 0)
        except (KeyError, TypeError, ValueError):
            return []
        if src in PLATFORM_IPS or dst in PLATFORM_IPS:
            return []
        ts = float(f.get('ts') or time.time())
        state = f.get('state') or ('D' if f.get('denied') else 'B')
        denied = bool(f.get('denied')) or state == 'D'
        nbytes = int(f.get('bytes') or 0)
        src_in, dst_in = self.internal(src), self.internal(dst)
        # A flow between two monitored interfaces is logged at both ends: keep the sender's record (and any denial).
        if src in self.assets and dst in self.assets and f.get('dir') == 'I' and not denied:
            return []
        new_conn = state in ('B', 'D')
        key = (self.name(src) if src_in else src, self.name(dst) if dst_in else dst, port)
        out = []
        with self.lock:
            p = self.pairs.get(key)
            first_time = p is None
            if first_time:
                p = self.pairs[key] = dict(first=ts, last=ts, count=0, bytes=0, denied=0, starts=deque(maxlen=40))
            p['last'] = max(p['last'], ts)
            p['bytes'] += nbytes
            if new_conn:
                p['count'] += 1
                p['starts'].append(ts)
            if denied:
                p['denied'] += 1
            lateral_key = key if (src_in and dst_in and not denied) else None
            known = lateral_key in self.baseline if lateral_key else True
            if lateral_key and not known:
                self.baseline.add(lateral_key)
                self.baseline_dirty = True
            if not live:
                self.learned += 1
                return []
            self.total += 1
            self.latest_ts = max(self.latest_ts, ts)
            m = self.minutes[int(ts // 60)]
            m['bytes'] += nbytes
            if new_conn:
                m['flows'] += 1
            if denied:
                m['denied'] += 1
            rec = dict(ts=ts, src=key[0], dst=key[1], src_ip=src, dst_ip=dst, port=port, proto=f.get('proto') or 'TCP', denied=denied,
                       bytes=nbytes, new=new_conn, src_in=src_in, dst_in=dst_in)
            self.recent.append(rec)
            out += self._detect(rec, p, lateral_key is not None and not known)
            self._n += 1
            if self._n % 500 == 0:
                self._prune()
        for a in out:
            self._raise(a)
        prev = getattr(self.hub, 'prevent', None)
        if prev is not None and getattr(prev, 'live_only', False):
            prev.live_flow(rec)
        return out

    def observe_many(self, flows, live=True):
        n = 0
        for f in flows:
            if isinstance(f, dict):
                self.observe(f, live=live)
                n += 1
        return n

    # ---------------------------------------------------------------- detections (called with the lock held)
    def _mature(self):
        return self.learned + self.total >= int(self.cfg.get('baseline_min_flows', 300))

    def _once(self, key, ts, cooldown=900):
        if ts - self.seen.get(key, 0) < cooldown:
            return False
        self.seen[key] = ts
        return True

    def _detect(self, r, pair, new_lateral):
        out, ts = [], r['ts']
        ext_in = (not r['src_in']) and r['dst_in']
        if ext_in and r['new']:
            win = [x for x in self.recent if x['src_ip'] == r['src_ip'] and x['new'] and ts - x['ts'] <= 120]
            targets = {(x['dst'], x['port']) for x in win}
            hosts = {x['dst'] for x in win}
            if len(targets) >= int(self.cfg.get('sweep_targets', 15)) and self._once(('sweep', r['src_ip']), ts):
                out.append(dict(type='Port sweep', severity='high', src=r['src_ip'], dst=f"{len(hosts)} host{'s' if len(hosts) != 1 else ''}",
                                detail=f"{len(targets)} ports across {len(hosts)} host{'s' if len(hosts) != 1 else ''} in 2 minutes from an outside address.",
                                ip=r['src_ip'], host=r['dst'], contain_host=False))
            if r['port'] in ADMIN_PORTS:
                tries = [x for x in win if x['dst'] == r['dst'] and x['port'] == r['port']]
                svc = ADMIN_PORTS[r['port']]
                if not r['denied'] and self._once(('reach', r['src_ip'], r['dst'], r['port']), ts, 3600):
                    out.append(dict(type='Admin service reached from the internet', severity='high', src=r['src_ip'], dst=f"{r['dst']}:{r['port']}",
                                    detail=f"{svc} on {r['dst']} accepted a connection from an outside address.", ip=r['src_ip'], host=r['dst']))
                elif r['denied'] and len(tries) >= int(self.cfg.get('probe_attempts', 5)) and self._once(('probe', r['src_ip'], r['dst'], r['port']), ts):
                    out.append(dict(type='Probe of admin service', severity='medium', src=r['src_ip'], dst=f"{r['dst']}:{r['port']}",
                                    detail=f"{len(tries)} {svc} attempts in 2 minutes, all denied by the network security group.", ip=r['src_ip'], host=r['dst'],
                                    contain_host=False))
            if r['denied']:
                mine = [x for x in self.recent if x['src_ip'] == r['src_ip'] and x['denied'] and x['new']]
                if len(mine) >= int(self.cfg.get('scanner_denied', 8)) and self._once(('scanner', r['src_ip']), ts, 3600):
                    ports = sorted({x['port'] for x in mine})
                    out.append(dict(type='Persistent scanner', severity='medium', src=r['src_ip'], dst=r['dst'],
                                    detail=f"{len(mine)} denied attempts on {len(ports)} port{'s' if len(ports) != 1 else ''} in 15 minutes "
                                           f"({', '.join(str(p) for p in ports[:6])}{'...' if len(ports) > 6 else ''}).",
                                    ip=r['src_ip'], host=r['dst'], contain_host=False))
                if r['port'] in ADMIN_PORTS:
                    admin = [x for x in self.recent if x['dst'] == r['dst'] and x['denied'] and x['new'] and not x['src_in'] and x['port'] in ADMIN_PORTS]
                    srcs = {x['src_ip'] for x in admin}
                    if len(srcs) >= int(self.cfg.get('admin_scan_sources', 8)) and self._once(('adminscan', r['dst']), ts, 3600):
                        svcs = sorted({ADMIN_PORTS[x['port']] for x in admin})
                        out.append(dict(type='Admin ports under scan', severity='medium', src=f'{len(srcs)} outside addresses', dst=r['dst'],
                                        detail=f"{len(admin)} attempts on {', '.join(svcs)} from {len(srcs)} different addresses in 15 minutes, all denied. "
                                               f"One permissive rule would expose this machine.", host=r['dst'], contain_host=False))
        if new_lateral and self._mature() and self._once(('lateral', r['src'], r['dst'], r['port']), ts, 86400):
            out.append(dict(type='New lateral path', severity='high', src=r['src'], dst=f"{r['dst']}:{r['port']}",
                            detail='First connection between these two assets on this port since the baseline was learned.', host=r['src']))
        if r['src_in'] and not r['dst_in'] and r['new'] and not r['denied']:
            starts = list(pair['starts'])
            if len(starts) >= 6:
                gaps = [b - a for a, b in zip(starts, starts[1:])]
                mean = statistics.fmean(gaps)
                if 10 <= mean <= 3600 and statistics.pstdev(gaps) / mean < 0.12 and self._once(('beacon', r['src'], r['dst_ip'], r['port']), ts, 3600):
                    out.append(dict(type='Beaconing', severity='medium', src=r['src'], dst=f"{r['dst_ip']}:{r['port']}",
                                    detail=f"{len(starts)} connections at a steady {mean:.0f} s interval to one outside address.", host=r['src'], ip=r['dst_ip']))
            if r['bytes']:
                recent_out = sum(x['bytes'] for x in self.recent if x['src'] == r['src'] and not x['dst_in'] and ts - x['ts'] <= 600)
                limit = int(self.cfg.get('egress_spike_mb', 200)) * 1_000_000
                if recent_out >= limit and self._once(('egress', r['src']), ts, 3600):
                    out.append(dict(type='Egress spike', severity='medium', src=r['src'], dst='internet',
                                    detail=f"{recent_out / 1e6:.0f} MB sent to outside addresses in 10 minutes.", host=r['src'], ip=r['dst_ip']))
        for a in out:
            a.update(id=f"NA-{int(ts) % 100000:05d}-{len(self.anomalies) + out.index(a):02d}", ts=ts, status='Under watch')
            self.anomalies.append(a)
            for k in (a.get('ip'), a.get('host'), a['src']):
                if k:
                    self.flagged[k] = ts
        return out

    def _raise(self, a):
        """Hand the anomaly to the orchestrator as an alert, so agents, policy and approvals take it from here."""
        if not self.cfg.get('raise_alerts', True):
            return
        try:
            self.store.event('NOTICE', 'Network Traffic Agent', 'network.anomaly', f"{a['type']}: {a['src']} -> {a['dst']}. {a['detail']}")
            ents = {k: v for k, v in (('ip', a.get('ip')), ('host', a.get('host') if a.get('contain_host', True) else None)) if v}
            self.hub.ingest_tracked(dict(source='Network Traffic Agent', rule=a['type'], severity=a['severity'], category='network',
                                         title=f"{a['type']}: {a['src']} to {a['dst']}", description=a['detail'], entities=ents))
        except Exception as e:                                       # detection must never stop the intake
            self.store.event('WARN', 'Network Traffic Agent', 'network.alert_failed', f'{type(e).__name__}: {e}')

    def _prune(self):
        horizon = self.latest_ts - WINDOW
        while self.recent and self.recent[0]['ts'] < horizon:
            self.recent.popleft()
        cut = int(self.latest_ts // 60) - 120
        for k in [k for k in self.minutes if k < cut]:
            del self.minutes[k]
        if len(self.pairs) > 20000:
            for k, _ in sorted(self.pairs.items(), key=lambda kv: kv[1]['last'])[:5000]:
                del self.pairs[k]

    def save_baseline(self):
        with self.lock:
            if not self.baseline_dirty:
                return
            data, self.baseline_dirty = [list(x) for x in list(self.baseline)[-5000:]], False
        self.store.mem_set('netflow', 'baseline', data)

    # ---------------------------------------------------------------- state for the page
    def state(self):
        now = time.time()
        with self.lock:
            self._prune()
            recent = list(self.recent)
            anomalies = sorted(self.anomalies, key=lambda a: -a['ts'])[:40]
            anomalies_today = sum(1 for a in self.anomalies if a['ts'] >= now - 86400)
            flagged = dict(self.flagged)
            minutes = dict(self.minutes)
            total, latest = self.total, self.latest_ts
        src = self.source.info() if self.source else None
        pushing = now - self.push_last < 300
        if src and src['connected']:
            mode = 'azure-flow-logs'
        elif pushing:
            mode = 'push'
        else:
            mode = 'none'
        this_min = int((latest or now) // 60)
        last5 = [minutes.get(this_min - i, {}) for i in range(1, 6)]
        series = [dict(t=(this_min - i) * 60, flows=minutes.get(this_min - i, {}).get('flows', 0), denied=minutes.get(this_min - i, {}).get('denied', 0))
                  for i in range(30, 0, -1)]
        acts = self.store.q(f"SELECT * FROM actions WHERE action IN ({','.join('?' * len(NET_ACTIONS))}) ORDER BY ts DESC LIMIT 40", NET_ACTIONS)
        pend = self.store.q(f"SELECT * FROM approvals WHERE status='pending' AND action IN ({','.join('?' * len(NET_ACTIONS))}) ORDER BY ts DESC LIMIT 20", NET_ACTIONS)
        exposed = self.store.q("SELECT COUNT(*) AS n FROM findings WHERE key LIKE 'az:nsg:%'")
        # The actions table also holds the built-in simulation's actions; keep only those on machines and addresses seen in real flows.
        real = {a['name'] for a in self.assets.values()} | set(flagged)
        acts = [a for a in acts if a['target'] in real]
        pend = [a for a in pend if a['target'] in real]
        nodes, edges = self._map(recent, flagged)
        inbound = [r for r in recent if r['new'] and not r['src_in'] and r['dst_in']]
        ports, sources = {}, {}
        for r in inbound:
            if r['denied']:
                e = ports.setdefault(r['port'], dict(port=r['port'], service=SERVICES.get(r['port'], ''), admin=r['port'] in ADMIN_PORTS, attempts=0, srcs=set()))
                e['attempts'] += 1
                e['srcs'].add(r['src_ip'])
            e = sources.setdefault(r['src_ip'], dict(ip=r['src_ip'], attempts=0, denied=0, ports=set(), admin=0, flagged=r['src_ip'] in flagged))
            e['attempts'] += 1
            e['denied'] += 1 if r['denied'] else 0
            e['admin'] += 1 if r['port'] in ADMIN_PORTS else 0
            e['ports'].add(r['port'])
        outb = {}
        for r in recent:
            if r['src_in'] and not r['dst_in'] and not r['denied']:
                e = outb.setdefault((r['dst_ip'], r['port']), dict(dst=r['dst_ip'], port=r['port'], service=SERVICES.get(r['port'], ''), connections=0, bytes=0, srcs=set()))
                e['connections'] += 1 if r['new'] else 0
                e['bytes'] += r['bytes']
                e['srcs'].add(r['src'])
        admin_hits = [r for r in inbound if r['port'] in ADMIN_PORTS]
        admin = dict(attempts=len(admin_hits), denied=sum(1 for r in admin_hits if r['denied']), sources=len({r['src_ip'] for r in admin_hits}),
                     allowed=sum(1 for r in admin_hits if not r['denied']),
                     services=sorted(({'service': k, 'attempts': v} for k, v in
                                      {svc: sum(1 for r in admin_hits if ADMIN_PORTS[r['port']] == svc) for svc in {ADMIN_PORTS[r['port']] for r in admin_hits}}.items()),
                                     key=lambda x: -x['attempts']))
        return dict(
            ts=now,
            source=dict(mode=mode, connected=mode != 'none', detail=(src or {}).get('detail') or ('Flows are being pushed to /api/flows' if pushing else 'No flow source is connected'),
                        account=(src or {}).get('account'), last_flow_ts=latest or None, lag_seconds=round(now - latest) if latest else None,
                        last_poll=(src or {}).get('last_poll'), error=(src or {}).get('error'), diag=(src or {}).get('diag')),
            kpis=dict(flows_total=total, flows_per_min=round(sum(m.get('flows', 0) for m in last5) / 5, 1),
                      denied_per_min=round(sum(m.get('denied', 0) for m in last5) / 5, 1),
                      bytes_per_min=round(sum(m.get('bytes', 0) for m in last5) / 5),
                      assets=len({r['src'] for r in recent if r['src_in']} | {r['dst'] for r in recent if r['dst_in']}),
                      outside_peers=len({r['src_ip'] for r in recent if not r['src_in']} | {r['dst_ip'] for r in recent if not r['dst_in']}),
                      anomalies_today=anomalies_today,
                      exposed_ports=(exposed[0]['n'] if exposed else 0),
                      blocked=sum(1 for a in acts if a['action'] == 'block_ip'), isolated=sum(1 for a in acts if a['action'] == 'isolate_host'),
                      awaiting=len(pend)),
            nodes=nodes, edges=edges, series=series, admin=admin,
            inbound=dict(attempts=len(inbound), denied=sum(1 for r in inbound if r['denied']), sources=len(sources), ports=len(ports)),
            top_ports=[dict(port=e['port'], service=e['service'], admin=e['admin'], attempts=e['attempts'], sources=len(e['srcs']))
                       for e in sorted(ports.values(), key=lambda e: (-e['attempts'], e['port']))[:8]],
            top_sources=[dict(ip=e['ip'], attempts=e['attempts'], denied=e['denied'], ports=len(e['ports']), admin=e['admin'], flagged=e['flagged'])
                         for e in sorted(sources.values(), key=lambda e: (-e['denied'], -e['attempts']))[:8]],
            top_outbound=[dict(dst=e['dst'], port=e['port'], service=e['service'], connections=e['connections'], bytes=e['bytes'], sources=sorted(e['srcs']))
                          for e in sorted(outb.values(), key=lambda e: (-e['connections'], -e['bytes']))[:8]],
            recent=[dict(ts=r['ts'], src=r['src'], dst=r['dst'], port=r['port'], proto=r['proto'], denied=r['denied'], bytes=r['bytes'],
                         direction='inbound' if (not r['src_in'] and r['dst_in']) else 'outbound' if (r['src_in'] and not r['dst_in']) else 'internal')
                    for r in sorted((r for r in recent if r['new']), key=lambda r: -r['ts'])[:40]],
            anomalies=anomalies,
            enforcement=[dict(id=a['id'], ts=a['ts'], action=a['action'], target=a['target'], how=a.get('detail') or '', by=a.get('allowed_by') or '',
                              result='pending', mode='') for a in pend] +
                        [dict(id=a['id'], ts=a['ts'], action=a['action'], target=a['target'], how=a.get('detail') or '', by=a.get('allowed_by') or '',
                              result=a.get('result') or '', mode=a.get('mode') or '') for a in acts],
        )

    def _critical_nodes(self):
        """Crown jewels from the asset inventory: storage and AI accounts rated High. Their traffic is not in VNet flow logs,
        so they carry their exposure finding instead of flow lines."""
        if time.time() - self._crit[0] < 60:
            return self._crit[1]
        nodes = []
        try:
            snap = self.store.mem_get('discovery', 'snapshot') or {}
            exposed = ' '.join(f['title'] for f in self.store.q("SELECT title FROM findings WHERE title LIKE '%public network%'"))
            kinds = {'microsoft.storage/storageaccounts': 'Storage account', 'microsoft.cognitiveservices/accounts': 'AI service'}
            for a in snap.get('assets', []):
                label = kinds.get(str(a.get('kind', '')).lower())
                if not label or str(a.get('criticality', '')).lower() not in ('high', 'critical'):
                    continue
                is_open = f" {a['name']} " in f' {exposed} '
                name = a['name'] if len(a['name']) <= 22 else '…' + a['name'][-20:]
                nodes.append(dict(id='crit:' + a['name'], label=name, zone='critical', tone='warn' if is_open else '',
                                  sub=f'{label} · open to internet' if is_open else label, title=a['name']))
            nodes.sort(key=lambda n: (n['tone'] != 'warn', 'Storage' not in n['sub'], n['label']))
        except Exception:
            nodes = []
        self._crit = (time.time(), nodes[:5])
        return self._crit[1]

    def _map(self, recent, flagged):
        """Nodes and edges for the traffic map, at most five nodes a zone.
        Internet -> perimeter (a machine's public address and its network security group) -> workloads (the machines) -> critical assets."""
        crit = set(self.hub.cfg.get('critical_assets', []))
        inv = self.inventory
        public = {a['name'] for a in self.assets.values() if a.get('public')}
        agg = {}
        for r in recent:
            if not r['new'] and not r['bytes']:
                continue
            e = agg.setdefault((r['src'], r['dst']), dict(count=0, denied=0, bytes=0, ports=set(), src_in=r['src_in'], dst_in=r['dst_in']))
            e['count'] += 1 if r['new'] else 0
            e['denied'] += 1 if r['denied'] else 0
            e['bytes'] += r['bytes']
            e['ports'].add(r['port'])
        inside, outside, outbound = {}, {}, defaultdict(int)
        for (s_, d), e in agg.items():
            for n, is_in in ((s_, e['src_in']), (d, e['dst_in'])):
                bucket = inside if is_in else outside
                b = bucket.setdefault(n, dict(count=0, denied=0, bytes=0, inbound=0))
                b['count'] += e['count']
                b['denied'] += e['denied']
                b['bytes'] += e['bytes']
            if e['src_in'] and not e['dst_in']:
                outbound[s_] += e['count']
            if not e['src_in'] and e['dst_in']:
                inside[d]['inbound'] += e['count']
        gate = lambda n: 'pip:' + n                                   # perimeter node of a machine with a public address
        nodes, shown = [], set()
        machines = sorted(set(inside) | set(inv), key=lambda n: (-(inside.get(n) or {}).get('count', 0), n))
        placed = defaultdict(int)
        for n in machines:
            known, seen = inv.get(n), inside.get(n)
            zone = 'critical' if n in crit else 'workloads' if known else ('perimeter' if n in public else 'workloads')
            if placed[zone] >= 5:
                continue
            placed[zone] += 1
            if seen:
                tone = 'warn' if n in flagged else ''
                sub = 'Involved in an anomaly' if tone else f"{outbound.get(n, 0)} outbound connection{'s' if outbound.get(n, 0) != 1 else ''}" if known else 'Private address'
            else:
                tone = 'cut'
                sub = 'No flow log on its network' if known and known.get('logged') is False else 'No traffic seen'
            nodes.append(dict(id=n, label=n, zone=zone, tone=tone, sub=sub))
            shown.add(n)
            if known and known.get('pip') and placed['perimeter'] < 5:
                placed['perimeter'] += 1
                d = (seen or {}).get('denied', 0)
                nodes.append(dict(id=gate(n), label=known.get('pip') or known.get('pip_name'), zone='perimeter', tone='' if seen else 'cut',
                                  sub=(f"{known['nsg']} · {d} denied" if d else known['nsg']) if known.get('nsg') else (f'{d} denied' if d else 'Public address')))
                shown.add(gate(n))
        rank = sorted(outside.items(), key=lambda kv: (kv[0] not in flagged, -kv[1]['denied'], -kv[1]['count']))
        inbound_src = {s_ for (s_, d), e in agg.items() if not e['src_in']}
        rank = [kv for kv in rank if kv[0] in inbound_src] or rank
        named = [n for n, _ in rank[:4]] if len(rank) > 5 else [n for n, _ in rank]
        for n in named:
            b = outside[n]
            tone = 'hostile' if n in flagged else 'warn' if b['denied'] else ''
            sub = 'Anomaly raised' if n in flagged else f"{b['denied']} denied" if b['denied'] else f"{b['count']} connection{'s' if b['count'] != 1 else ''}"
            nodes.append(dict(id=n, label=n, zone='internet', tone=tone, sub=sub))
            shown.add(n)
        rest = [n for n, _ in rank if n not in shown]
        if rest:
            nodes.append(dict(id='__other__', label=f'{len(rest)} other addresses', zone='internet', tone='', sub='Rest of the internet'))
        nodes += self._critical_nodes()
        merged = {}

        def add(s2, d2, count, denied, nbytes, ports, flag):
            if not s2 or not d2 or s2 == d2 or not count:
                return
            m = merged.setdefault((s2, d2), dict(count=0, denied=0, bytes=0, ports=set(), flag=False))
            m['count'] += count
            m['denied'] += denied
            m['bytes'] += nbytes
            m['ports'] |= ports
            m['flag'] = m['flag'] or flag

        for (s_, d), e in agg.items():
            flag = (s_ in flagged and d in flagged) or (not e['src_in'] and s_ in flagged) or (not e['dst_in'] and d in flagged)
            if not e['src_in'] and e['dst_in']:                       # from the internet
                s2 = s_ if s_ in shown else '__other__' if rest else None
                if gate(d) in shown:                                  # stops at, or passes, the machine's public address
                    add(s2, gate(d), e['count'], e['denied'], e['bytes'], e['ports'], flag)
                    add(gate(d), d if d in shown else None, e['count'] - e['denied'], 0, e['bytes'], e['ports'], flag)
                else:
                    add(s2, d if d in shown else None, e['count'], e['denied'], e['bytes'], e['ports'], flag)
            elif e['src_in'] and e['dst_in']:                         # machine to machine
                add(s_ if s_ in shown else None, d if d in shown else None, e['count'], e['denied'], e['bytes'], e['ports'], flag)
            elif s_ not in inv:                                       # outbound from a machine the inventory does not know: draw it
                add(s_ if s_ in shown else None, d if d in shown else '__other__' if rest else None, e['count'], e['denied'], e['bytes'], e['ports'], flag)
        edges = []
        for (s_, d), m in merged.items():
            all_denied = m['count'] and m['denied'] >= m['count']
            st = 'cut' if all_denied else 'hostile' if m['flag'] else 'anomaly' if m['denied'] else 'normal'
            ports = sorted(m['ports'])
            label = str(ports[0]) if len(ports) == 1 else f'{len(ports)} ports'
            edges.append(dict(id=f'{s_}>{d}', src=s_, dst=d, state=st, label=label, count=m['count'], denied=m['denied'], bytes=m['bytes']))
        edges.sort(key=lambda e: (e['state'] == 'normal', -e['count']))
        return nodes, edges[:28]

    # ---------------------------------------------------------------- lifecycle
    def start(self):
        acct = os.environ.get('SOC_FLOWLOG_STORAGE') or self.cfg.get('flow_log_storage_account')
        az = next((c for c in getattr(self.hub, 'connectors', []) if c.name == 'Azure' and c.connected), None)
        if az and self.cfg.get('azure_flow_logs', True):
            self.source = AzureFlowLogSource(self, az, acct)
            threading.Thread(target=self.source.run, name='netflow-azure', daemon=True).start()
        return self


# ------------------------------------------------------------------ Azure VNet flow logs from blob storage
class AzureFlowLogSource:
    def __init__(self, monitor, connector, account=None):
        self.mon, self.az, self.account = monitor, connector, account
        self.interval = int(monitor.cfg.get('poll_seconds', 30))
        self.connected, self.detail, self.error = False, 'Starting', None
        self.last_poll = None
        self.blobs = {}            # name -> dict(etag, done) : records already processed in each blob
        self.prefixes = set()      # one per flow log and interface, up to '/y='
        self._prefix_ts = 0
        self._assets_ts = 0
        self._first = True
        self.skew = 0.0            # Azure's clock minus this machine's clock, in seconds
        self.diag = dict(clock_skew_seconds=0, flow_logs=0, blobs_total=0, blobs_this_hour=0, newest_blob=None, records_read=0, tuples_read=0, tuples_baseline_only=0,
                         newest_flow_ts=None, last_parse_error=None)

    def info(self):
        return dict(connected=self.connected, detail=self.detail, account=self.account, last_poll=self.last_poll, error=self.error, diag=dict(self.diag))

    # ---- HTTP
    def _req(self, url, scope, headers=None):
        tok = self.az.cred.get_token(scope).token
        h = {'Authorization': 'Bearer ' + tok}
        h.update(headers or {})
        last = None
        for attempt in range(6):          # new connections to a storage endpoint can be dropped; a short timeout and a retry gets through
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=6 if attempt < 4 else 20) as r:
                    self._note_clock(r.headers.get('Date'))
                    return r.read()
            except urllib.error.HTTPError:
                raise
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                last = e
                self.diag['retries'] = self.diag.get('retries', 0) + 1
        raise last

    def _note_clock(self, date_header):
        """Flow-log folders and flow times follow Azure's clock. If this machine's clock is off, work in Azure's time
        and shift flow times onto the local clock so they line up with everything else the console shows."""
        try:
            skew = email.utils.parsedate_to_datetime(date_header).timestamp() - time.time()
        except (TypeError, ValueError):
            return
        self.skew = skew if abs(skew) > 30 else 0.0
        self.diag['clock_skew_seconds'] = round(self.skew)

    def _blob(self, path_and_query):
        return self._req(f'https://{self.account}.blob.core.windows.net/{path_and_query}', 'https://storage.azure.com/.default', {'x-ms-version': '2021-08-06'})

    # ---- discovery through the management API
    def _find_account(self):
        """Use the storage account of the first enabled flow log in the subscription."""
        for nw in self.az._get(f'/subscriptions/{self.az.sub}/providers/Microsoft.Network/networkWatchers?api-version=2023-09-01').get('value', []):
            for fl in self.az._get(nw['id'] + '/flowLogs?api-version=2023-09-01').get('value', []):
                p = fl.get('properties') or {}
                if p.get('enabled') and p.get('storageId'):
                    return p['storageId'].rstrip('/').split('/')[-1]
        return None

    def _load_assets(self):
        sub = self.az.sub
        net = f'/subscriptions/{sub}/providers/Microsoft.Network'
        pips = {p['id'].lower(): (p.get('name'), (p.get('properties') or {}).get('ipAddress'))
                for p in self.az._get(f'{net}/publicIPAddresses?api-version=2023-09-01').get('value', [])}
        logged = set()                                           # virtual networks that have an enabled flow log
        for nw in self.az._get(f'{net}/networkWatchers?api-version=2023-09-01').get('value', []):
            for fl in self.az._get(nw['id'] + '/flowLogs?api-version=2023-09-01').get('value', []):
                fp = fl.get('properties') or {}
                if fp.get('enabled') and '/virtualnetworks/' in (fp.get('targetResourceId') or '').lower():
                    logged.add(fp['targetResourceId'].lower().split('/virtualnetworks/')[1].split('/')[0])
        assets, inventory = {}, {}
        for nic in self.az._get(f'{net}/networkInterfaces?api-version=2023-09-01').get('value', []):
            p = nic.get('properties') or {}
            vm = ((p.get('virtualMachine') or {}).get('id') or '').split('/')[-1] or nic.get('name')
            nsg = ((p.get('networkSecurityGroup') or {}).get('id') or '').split('/')[-1]
            for ipc in p.get('ipConfigurations', []):
                ip = (ipc.get('properties') or {})
                pip_name, pub = pips.get((((ip.get('publicIPAddress') or {}).get('id')) or '').lower(), (None, None))
                subnet = ((ip.get('subnet') or {}).get('id') or '').lower()
                vnet = subnet.split('/virtualnetworks/')[1].split('/')[0] if '/virtualnetworks/' in subnet else ''
                if ip.get('privateIPAddress'):
                    assets[ip['privateIPAddress']] = dict(name=vm, public=bool(pub), kind='vm')
                if pub:
                    assets[pub] = dict(name=vm, public=True, kind='vm')
                inventory[vm] = dict(pip=pub, pip_name=pip_name, nsg=nsg, vnet=vnet, logged=vnet in logged if vnet else None)
        if assets:
            self.mon.assets, self.mon.inventory = assets, inventory

    # ---- blobs
    def _list(self, prefix=''):
        names, marker = [], ''
        while True:
            q = f'{CONTAINER}?restype=container&comp=list&maxresults=5000'
            if prefix:
                q += '&prefix=' + urllib.parse.quote(prefix, safe='')
            if marker:
                q += '&marker=' + urllib.parse.quote(marker, safe='')
            root = ET.fromstring(self._blob(q))
            for b in root.iter('Blob'):
                names.append((b.findtext('Name'), b.findtext('Properties/Etag'), int(b.findtext('Properties/Content-Length') or 0)))
            marker = root.findtext('NextMarker') or ''
            if not marker:
                return names

    def _hour_part(self, t):
        g = time.gmtime(t)
        return f'/y={g.tm_year}/m={g.tm_mon:02d}/d={g.tm_mday:02d}/h={g.tm_hour:02d}/'

    def _current_blobs(self):
        if time.time() - self._prefix_ts > 600 or not self.prefixes:      # learn which flow logs and interfaces exist
            every = [n for n, _, _ in self._list()]
            self.prefixes = {n.split('/y=')[0] for n in every if '/y=' in n}
            self._prefix_ts = time.time()
            self.diag.update(flow_logs=len(self.prefixes), blobs_total=len(every), newest_blob=max(every, key=lambda n: n.split('/y=')[-1]) if every else None)
        now = time.time() + self.skew                              # Azure's time: the folders are named by it
        hours = [self._hour_part(now), self._hour_part(now - 3600)]
        out = []
        for pre in self.prefixes:
            for h in hours:
                out += self._list(pre + h)
        return out

    def poll(self):
        if not self.account:
            self.account = self._find_account()
            if not self.account:
                self.connected, self.detail = False, 'No enabled flow log found in this subscription. Create one in Network Watcher.'
                return 0
        if time.time() - self._assets_ts > 600:
            try:
                self._load_assets()
            except Exception:
                pass
            self._assets_ts = time.time()
        n = 0
        current = self._current_blobs()
        self.diag['blobs_this_hour'] = len(current)
        for name, etag, size in current:
            st = self.blobs.setdefault(name, dict(etag=None, done=0))
            if st['etag'] == etag or size > 64_000_000:
                continue
            try:
                doc = json.loads(self._blob(f'{CONTAINER}/{urllib.parse.quote(name)}'))
            except ValueError as e:              # a blob caught mid-write; it is read again on the next poll
                self.diag['last_parse_error'] = f'{name[-60:]}: {e}'
                continue
            recs = doc.get('records', [])
            fresh = recs[st['done']:]
            # On the first pass, records older than 30 minutes only teach the baseline; afterwards everything new is live.
            live_from = time.time() - 1800 if self._first else 0
            for f in parse_flow_log_records({'records': fresh}):
                f['ts'] -= self.skew                               # onto the local clock
                live = f['ts'] >= live_from
                self.mon.observe(f, live=live)
                n += 1
                self.diag['tuples_read'] += 1
                self.diag['tuples_baseline_only'] += 0 if live else 1
                if not self.diag['newest_flow_ts'] or f['ts'] > self.diag['newest_flow_ts']:
                    self.diag['newest_flow_ts'] = f['ts']
            self.diag['records_read'] += len(fresh)
            st['etag'], st['done'] = etag, len(recs)
        self._first = False
        self.mon.save_baseline()
        return n

    def run(self):
        stop = self.mon.hub.stop
        while not stop.is_set():
            try:
                n = self.poll()
                self.last_poll = time.time()
                if self.account:
                    self.connected, self.error = True, None
                    d = self.diag
                    if not d['blobs_total']:
                        self.detail = (f'Storage account {self.account} is readable, but its {CONTAINER} container holds no flow-log files yet. '
                                       f'They appear a few minutes after a flow log is created.')
                    elif not d['blobs_this_hour']:
                        self.detail = (f'Storage account {self.account} holds {d["blobs_total"]} flow-log files, but none were written in the last two hours. '
                                       f'Check that the virtual machines are running.')
                    else:
                        self.detail = (f'Azure VNet flow logs from storage account {self.account}: {d["blobs_this_hour"]} files this hour, '
                                       f'{d["tuples_read"]} flow records read so far, {n} in the last poll')
                    if abs(self.skew) > 120:
                        self.detail += f". This machine's clock is {abs(self.skew) / 60:.0f} min {'behind' if self.skew > 0 else 'ahead of'} Azure's; times are adjusted."
            except urllib.error.HTTPError as e:
                self.connected, self.error = False, f'HTTP {e.code}'
                if e.code in (401, 403):
                    self.detail = (f'Storage account {self.account} refused the read (HTTP {e.code}). Give the service principal the '
                                   f'"Storage Blob Data Reader" role on it; the role can take 10 minutes to apply.')
                elif e.code == 404:
                    self.detail = f'Storage account {self.account} has no {CONTAINER} container yet. Flow logs appear a few minutes after they are created.'
                else:
                    self.detail = f'Reading flow logs from {self.account} failed with HTTP {e.code}.'
            except Exception as e:
                self.connected, self.error = False, type(e).__name__
                self.detail = f'Reading flow logs failed: {type(e).__name__}: {str(e)[:160]}'
            stop.wait(self.interval)
