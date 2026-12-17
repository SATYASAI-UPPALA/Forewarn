"""Behaviour knowledge graph: the memory the preventive SOC predicts from.

Every asset, identity, address and data store is a node. Every observed behaviour (a sign-in, an
access, a role assumption, a data read) is a time-stamped edge with a count. Discovery adds the
structure (what can reach what, who holds which privilege); telemetry adds behaviour on top of it.

Behaviour analytics work on edges, not on single alerts:
  - a first-seen edge for an identity with a mature baseline (a new host, role, country or data store)
  - an edge that no one in the identity's peer group has ever made
  - activity outside the identity's usual hours, or a data volume far above its usual
Each departure is mapped to an ATT&CK tactic. Prediction then combines three things:
  1. kill-chain progress: which tactics this identity has already shown, so which one comes next
  2. reachability: the strongest path from the identity to a critical asset over the graph
  3. learned attack templates: stage sequences of known attacks, matched against the progress
Prevention cuts the path: a blocked edge drops out of traversal, so the prediction shows as prevented.
"""
import json
import math
import threading
import time
from collections import defaultdict

import networkx as nx

STAGES = ['reconnaissance', 'initial_access', 'discovery', 'privilege_escalation', 'lateral_movement', 'command_and_control', 'collection', 'exfiltration', 'impact']
STAGE_INFO = {
    'reconnaissance': ('TA0043', 'Reconnaissance', 'T1595', 'Active scanning'),
    'initial_access': ('TA0001', 'Initial access', 'T1078', 'Valid accounts'),
    'discovery': ('TA0007', 'Discovery', 'T1046', 'Network service / cloud discovery'),
    'privilege_escalation': ('TA0004', 'Privilege escalation', 'T1098', 'Account manipulation / role assumption'),
    'lateral_movement': ('TA0008', 'Lateral movement', 'T1021', 'Remote services'),
    'command_and_control': ('TA0011', 'Command and control', 'T1071', 'Application-layer protocol beaconing'),
    'collection': ('TA0009', 'Collection', 'T1530', 'Data from cloud storage / databases'),
    'exfiltration': ('TA0010', 'Exfiltration', 'T1048', 'Exfiltration over alternative protocol'),
    'impact': ('TA0040', 'Impact', 'T1486', 'Data encrypted for impact'),
}
# when the next hop carries an exploitable vulnerability, the predicted technique is the exploit
EXPLOIT_TECH = {'initial_access': ('T1190', 'Exploit public-facing application'), 'lateral_movement': ('T1210', 'Exploitation of remote services'),
                'privilege_escalation': ('T1068', 'Exploitation for privilege escalation'), 'discovery': ('T1190', 'Exploit public-facing application'),
                'reconnaissance': ('T1190', 'Exploit public-facing application')}
# how readily an attacker moves along each kind of edge
TRAVERSE = {'FLOW': 0.7, 'CAN_REACH': 0.75, 'LOGGED_IN_TO': 0.9, 'ACCESSED': 0.85, 'PRIVILEGE_ON': 0.95, 'ASSUMES': 0.9, 'CAN_ASSUME': 0.8,
            'CONNECTS_TO': 0.7, 'HOSTS': 0.9, 'READS': 0.85, 'STORES': 0.9, 'DEPLOYS_TO': 0.85}
# behaviour verb -> (edge relation, tactic it suggests when the edge is new, weight)
VERBS = {'login': ('LOGGED_IN_TO', 'initial_access', 0.25), 'access': ('ACCESSED', 'lateral_movement', 0.35),
         'remote': ('ACCESSED', 'lateral_movement', 0.4), 'enumerate': ('ACCESSED', 'discovery', 0.3),
         'assume_role': ('ASSUMES', 'privilege_escalation', 0.45), 'grant': ('PRIVILEGE_ON', 'privilege_escalation', 0.45),
         'read': ('READS', 'collection', 0.35), 'download': ('READS', 'collection', 0.35), 'upload_external': ('CONNECTS_TO', 'exfiltration', 0.55),
         'exec': ('ACCESSED', 'impact', 0.4), 'connect': ('CONNECTS_TO', 'lateral_movement', 0.25)}
# known attack shapes; the Knowledge Base Agent adds more from closed cases
TEMPLATES = [
    dict(name='External exploit of a known vulnerability', stages=['reconnaissance', 'initial_access', 'lateral_movement', 'collection', 'exfiltration']),
    dict(name='Privileged account takeover', stages=['initial_access', 'lateral_movement', 'discovery', 'privilege_escalation', 'collection']),
    dict(name='Cloud account takeover to data theft', stages=['initial_access', 'discovery', 'privilege_escalation', 'collection', 'exfiltration']),
    dict(name='Ransomware precursor', stages=['initial_access', 'lateral_movement', 'privilege_escalation', 'command_and_control', 'impact']),
    dict(name='Insider data staging', stages=['discovery', 'collection', 'exfiltration']),
]
PREVENT = {   # next tactic -> preventive actions (action, target kind)
    'reconnaissance': [('block_ip', 'actor')],
    'command_and_control': [('block_egress', 'actor'), ('microsegment', 'hop')],
    'initial_access': [('step_up_mfa', 'actor')],
    'discovery': [('step_up_mfa', 'actor'), ('deploy_decoy', 'target')],
    'privilege_escalation': [('revoke_sessions', 'actor'), ('step_up_mfa', 'actor'), ('microsegment', 'hop'), ('deploy_decoy', 'target')],
    'lateral_movement': [('microsegment', 'hop'), ('revoke_sessions', 'actor')],
    'collection': [('revoke_sessions', 'actor'), ('microsegment', 'hop'), ('deploy_decoy', 'target')],
    'exfiltration': [('block_egress', 'actor'), ('revoke_sessions', 'actor')],
    'impact': [('microsegment', 'hop'), ('revoke_sessions', 'actor')],
}
HALF_LIFE = 6 * 3600


class KnowledgeGraph:
    def __init__(self, store, cfg):
        self.store, self.cfg = store, cfg
        self.g = nx.MultiDiGraph()
        self.lock = threading.RLock()
        self.min_obs = int(cfg.get('baseline_min_observations', 5))
        self.signals = defaultdict(list)          # actor -> [signal]
        self.profiles = {}                        # actor -> behaviour profile
        self.templates = list(TEMPLATES)
        self.version = 0
        self._load()

    # ------------------------------------------------------------ persistence
    def _load(self):
        for r in self.store.q('SELECT * FROM kg_nodes'):
            self.g.add_node(r['id'], type=r['type'], label=r['label'], first_seen=r['first_seen'], last_seen=r['last_seen'], **json.loads(r['attrs'] or '{}'))
        for r in self.store.q('SELECT * FROM kg_edges'):
            self.g.add_edge(r['src'], r['dst'], key=r['rel'], rel=r['rel'], count=r['count'], first_seen=r['first_seen'], last_seen=r['last_seen'], **json.loads(r['attrs'] or '{}'))
        self.profiles = self.store.mem_get('kgraph', 'profiles', {}) or {}
        for k, v in (self.store.mem_get('kgraph', 'signals', {}) or {}).items():
            self.signals[k] = v

    def save(self):
        with self.lock:
            self.store.mem_set('kgraph', 'profiles', self.profiles)
            self.store.mem_set('kgraph', 'signals', {k: v[-60:] for k, v in self.signals.items()})

    def reset(self):
        with self.lock:
            self.g.clear()
            self.signals.clear()
            self.profiles.clear()
            self.store.x('DELETE FROM kg_nodes')
            self.store.x('DELETE FROM kg_edges')
            self.save()
            self.version += 1

    def flush(self):
        """Write the whole graph in one transaction (used after bulk loads with persist=False)."""
        with self.lock, self.store.lock:
            rows_n, rows_e = [], []
            for nid, d in self.g.nodes(data=True):
                d = dict(d)
                b = {k: d.pop(k, None) for k in ('type', 'label', 'first_seen', 'last_seen')}
                rows_n.append((nid, b['type'], b['label'], json.dumps(d, default=str), b['first_seen'], b['last_seen']))
            for u, v, k, d in self.g.edges(keys=True, data=True):
                d = dict(d)
                b = {x: d.pop(x, None) for x in ('rel', 'count', 'first_seen', 'last_seen')}
                rows_e.append((u, k, v, b['count'], b['first_seen'], b['last_seen'], json.dumps(d, default=str)))
            self.store.db.executemany('INSERT OR REPLACE INTO kg_nodes(id,type,label,attrs,first_seen,last_seen) VALUES(?,?,?,?,?,?)', rows_n)
            self.store.db.executemany('INSERT OR REPLACE INTO kg_edges(src,rel,dst,count,first_seen,last_seen,attrs) VALUES(?,?,?,?,?,?,?)', rows_e)
            self.store.db.commit()
        self.save()

    def _persist_node(self, nid):
        d = dict(self.g.nodes[nid])
        base = {k: d.pop(k, None) for k in ('type', 'label', 'first_seen', 'last_seen')}
        self.store.x('INSERT INTO kg_nodes(id,type,label,attrs,first_seen,last_seen) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET '
                     'type=excluded.type,label=excluded.label,attrs=excluded.attrs,last_seen=excluded.last_seen',
                     (nid, base['type'], base['label'], json.dumps(d, default=str), base['first_seen'], base['last_seen']))

    def _persist_edge(self, u, v, rel):
        d = dict(self.g.edges[u, v, rel])
        base = {k: d.pop(k, None) for k in ('rel', 'count', 'first_seen', 'last_seen')}
        self.store.x('INSERT INTO kg_edges(src,rel,dst,count,first_seen,last_seen,attrs) VALUES(?,?,?,?,?,?,?) ON CONFLICT(src,rel,dst) DO UPDATE SET '
                     'count=excluded.count,last_seen=excluded.last_seen,attrs=excluded.attrs',
                     (u, rel, v, base['count'], base['first_seen'], base['last_seen'], json.dumps(d, default=str)))

    # ------------------------------------------------------------ structure
    def upsert_node(self, nid, type_, label=None, ts=None, persist=True, **attrs):
        ts = ts or time.time()
        with self.lock:
            new = nid not in self.g
            if new:
                self.g.add_node(nid, type=type_, label=label or nid, first_seen=ts, last_seen=ts, **attrs)
            else:
                n = self.g.nodes[nid]
                if type_ and type_ not in ('unknown', 'asset') and n.get('type') in ('unknown', 'asset', None):
                    n['type'] = type_
                n.update({k: v for k, v in attrs.items() if v is not None})
                n['last_seen'] = max(n.get('last_seen') or ts, ts)
                if label:
                    n['label'] = label
            if persist:
                self._persist_node(nid)
            self.version += 1
            return new

    def add_edge(self, u, rel, v, ts=None, persist=True, **attrs):
        ts = ts or time.time()
        with self.lock:
            for n in (u, v):
                if n not in self.g:
                    self.upsert_node(n, 'unknown', ts=ts, persist=persist)
            new = not self.g.has_edge(u, v, rel)
            if new:
                self.g.add_edge(u, v, key=rel, rel=rel, count=1, first_seen=ts, last_seen=ts, **attrs)
            else:
                e = self.g.edges[u, v, rel]
                e['count'] = e.get('count', 0) + 1
                e['last_seen'] = max(e.get('last_seen') or ts, ts)
                e.update(attrs)
            if persist:
                self._persist_edge(u, v, rel)
            self.version += 1
            return new

    def block_edge(self, u, v, reason):
        """Prevention: cut every edge between u and v (both ways), so paths no longer run through it."""
        n = 0
        with self.lock:
            for a, b in ((u, v), (v, u)):
                if self.g.has_node(a) and self.g.has_node(b):
                    for k in list(self.g[a][b].keys()) if self.g.has_edge(a, b) else []:
                        self.g.edges[a, b, k]['blocked'] = reason
                        self._persist_edge(a, b, k)
                        n += 1
            self.version += 1
        return n

    def set_node(self, nid, **attrs):
        with self.lock:
            if nid in self.g:
                self.g.nodes[nid].update(attrs)
                self._persist_node(nid)
                self.version += 1

    # ------------------------------------------------------------ behaviour
    def _profile(self, actor):
        return self.profiles.setdefault(actor, {'n': 0, 'hours': [0] * 24, 'countries': {}, 'ips': {}, 'bytes_n': 0, 'bytes_sum': 0.0, 'last_ts': 0})

    def observe(self, ev, persist=True, live=True):
        """One behaviour event: {ts, actor, action, target, target_type?, ip?, country?, bytes?, group?}.
        Returns the departures found (empty while the actor's baseline is immature)."""
        ts = float(ev.get('ts') or time.time())
        actor, target, verb = str(ev['actor']), str(ev.get('target') or ''), str(ev.get('action', 'access'))
        rel, tactic, weight = VERBS.get(verb, ('ACCESSED', 'lateral_movement', 0.2))
        out = []
        with self.lock:
            p = self._profile(actor)
            mature = p['n'] >= self.min_obs
            self.upsert_node(actor, ev.get('actor_type', 'user'), ts=ts, persist=persist, group=ev.get('group'))
            if target:
                self.upsert_node(target, ev.get('target_type') or (self.g.nodes[target]['type'] if target in self.g else 'asset'), ts=ts, persist=persist)
                if mature and not self.g.has_edge(actor, target, rel):
                    peers = [n for n, d in self.g.nodes(data=True) if d.get('group') and d.get('group') == self.g.nodes[actor].get('group') and n != actor]
                    peer_seen = any(self.g.has_edge(pn, target, rel) for pn in peers)
                    w = weight + (0 if peer_seen else 0.15)
                    out.append(self._signal(actor, ts, tactic, w, f"first {verb.replace('_', ' ')} of {target}" + ('' if peer_seen else ' (no peer has ever done this)'), target))
                if verb == 'enumerate' and mature:
                    out.append(self._signal(actor, ts, 'discovery', 0.25, f'enumerated {target}', target))
                self.add_edge(actor, rel, target, ts=ts, persist=persist, verb=verb)
            ip, country = ev.get('ip'), ev.get('country')
            if ip:
                if mature and ip not in p['ips'] and len(p['ips']) <= 6:
                    out.append(self._signal(actor, ts, 'initial_access', 0.12, f'new source address {ip}', ip))
                p['ips'][ip] = p['ips'].get(ip, 0) + 1
                self.upsert_node(ip, 'ip', ts=ts, persist=persist)
                self.add_edge(actor, 'FROM', ip, ts=ts, persist=persist)
                if country:
                    self.upsert_node('geo:' + country, 'country', label=country, ts=ts, persist=persist)
                    self.add_edge(ip, 'LOCATED_IN', 'geo:' + country, ts=ts, persist=persist)
            if country:
                if mature and country not in p['countries']:
                    out.append(self._signal(actor, ts, 'initial_access', 0.35, f"first activity from {country} (usual: {', '.join(sorted(p['countries'])) or 'none'})", 'geo:' + country))
                p['countries'][country] = p['countries'].get(country, 0) + 1
            hour = time.gmtime(ts).tm_hour
            if mature and p['n'] >= 2 * self.min_obs and p['hours'][hour] == 0 and not any(p['hours'][(hour + d) % 24] for d in (-1, 1)):
                out.append(self._signal(actor, ts, 'initial_access', 0.15, f'active at {hour:02d}:00 UTC, outside usual hours', None))
            b = float(ev.get('bytes') or 0)
            if b:
                mean = p['bytes_sum'] / p['bytes_n'] if p['bytes_n'] else 0
                if mature and p['bytes_n'] >= 3 and b > 8 * max(mean, 1):
                    out.append(self._signal(actor, ts, 'exfiltration' if verb == 'upload_external' else 'collection', 0.4, f'{b / 1e6:.0f} MB moved, {b / max(mean, 1):.0f}x usual', target))
                p['bytes_n'] += 1
                p['bytes_sum'] += b
            # who the identity is changes what a behaviour means
            me = self.g.nodes[actor]
            if mature and target and verb in ('remote', 'enumerate', 'assume_role', 'grant', 'exec') and me.get('technical') == 'non-technical':
                out.append(self._signal(actor, ts, VERBS[verb][1], 0.25, f"skill mismatch: a non-technical {me.get('role', 'user')} used {verb.replace('_', ' ')} (tools outside {', '.join(me.get('skills', [])[:3]) or 'their skills'})", target))
            if mature and me.get('status') == 'notice-period' and verb in ('read', 'download', 'upload_external') and b > 4 * max(p['bytes_sum'] / max(p['bytes_n'], 1), 1):
                out.append(self._signal(actor, ts, 'collection', 0.35, 'bulk data access during notice period (leaver risk)', target))
            if me.get('privilege') in ('admin', 'high'):   # privileged identities get the closest watch
                dev = ev.get('device')
                if mature and dev and me.get('paw') and dev != me.get('paw'):
                    out.append(self._signal(actor, ts, 'initial_access', 0.4, f"privileged sign-in from {dev}, not their privileged access workstation {me['paw']}", None))
                if mature and verb in ('assume_role', 'grant') and target and not self.g.has_edge(actor, target, 'ASSUMES'):
                    out.append(self._signal(actor, ts, 'privilege_escalation', 0.3, f'dormant privilege used: {target} never assumed by {actor} in 14 days', target))
                if mature and verb == 'remote' and me.get('type') == 'service':
                    out.append(self._signal(actor, ts, 'lateral_movement', 0.45, f'service account opened an interactive remote session to {target}', target))
            if mature and me.get('type') == 'service' and ev.get('interactive'):
                out.append(self._signal(actor, ts, 'initial_access', 0.4, 'service account used interactively', target))
            p['n'] += 1
            p['hours'][hour] += 1
            p['last_ts'] = ts
            if out and live:
                self.store.event('NOTICE', 'Identity and Behaviour Agent', 'behaviour.departure', f'{actor}: ' + '; '.join(s['text'] for s in out))
        return out

    def _signal(self, actor, ts, tactic, weight, text, ref):
        s = dict(ts=ts, tactic=tactic, weight=round(min(weight, 0.9), 2), text=text, ref=ref)
        self.signals[actor].append(s)
        self.signals[actor] = self.signals[actor][-60:]
        return s

    # ------------------------------------------------------------ vulnerabilities on nodes
    @staticmethod
    def vuln_risk(v, public=False):
        """0..1: severity x known exploitation x exploit probability x exposure."""
        return round((v.get('cvss', 5) / 10) * (1.0 if v.get('kev') else 0.6) * (0.5 + 0.5 * float(v.get('epss') or 0)) * (1.0 if public else 0.75), 3)

    def open_vulns(self, nid):
        d = self.g.nodes[nid] if nid in self.g else {}
        return [v for v in d.get('vulns', []) if v.get('status') == 'open']

    def vuln_score(self, nid):
        d = self.g.nodes[nid] if nid in self.g else {}
        vs = self.open_vulns(nid)
        return max((self.vuln_risk(v, d.get('public')) for v in vs), default=0.0)

    def top_vuln(self, nid):
        d = self.g.nodes[nid] if nid in self.g else {}
        vs = sorted(self.open_vulns(nid), key=lambda v: -self.vuln_risk(v, d.get('public')))
        return vs[0] if vs else None

    # ------------------------------------------------------------ network traffic
    def observe_flow(self, f, persist=True, live=True):
        """One network flow: {ts, src, dst, port, bytes, external?}. Signals attach to the source (host or address).
        Detects: first connection to a new service for a mature host, a port sweep, probing of a vulnerable service,
        beaconing to an outside address and an egress volume spike."""
        ts = float(f.get('ts') or time.time())
        src, dst, port, b = str(f['src']), str(f['dst']), int(f.get('port') or 0), float(f.get('bytes') or 0)
        out = []
        with self.lock:
            key = 'flow:' + src
            p = self.profiles.setdefault(key, {'n': 0, 'pairs': {}, 'recent': [], 'ext': {}, 'bytes_n': 0, 'bytes_sum': 0.0})
            mature = p['n'] >= self.min_obs
            known_src = src in self.g and self.g.nodes[src].get('env')
            if src not in self.g:
                self.upsert_node(src, 'ip', ts=ts, persist=persist, external=bool(f.get('src_external')))
            if dst not in self.g:
                self.upsert_node(dst, 'ip', ts=ts, persist=persist, external=bool(f.get('external')))
            pair = f'{dst}:{port}'
            vuln = next((v for v in self.open_vulns(dst) if not v.get('port') or int(v['port']) == port), None)
            dd = self.g.nodes[dst]
            if pair not in p['pairs']:
                if vuln and (mature or not known_src):
                    tac = 'reconnaissance' if not known_src else 'lateral_movement'
                    out.append(self._signal(src, ts, tac, 0.5 if vuln.get('kev') else 0.4,
                                            f"{'probing' if not known_src else 'first connection to'} {dst}:{port}, which runs {vuln.get('product', '')} with {vuln['cve']}"
                                            f"{' (exploited in the wild, KEV)' if vuln.get('kev') else ''}", dst))
                elif mature and known_src:
                    out.append(self._signal(src, ts, 'lateral_movement', 0.3, f'first connection {src} -> {dst}:{port} in 14 days of flows', dst))
            p['pairs'][pair] = p['pairs'].get(pair, 0) + 1
            p['recent'] = [x for x in p['recent'] if ts - x[0] < 90] + [(ts, pair)]
            distinct = {x[1] for x in p['recent']}
            if len(distinct) >= 6 and not any(s['text'].startswith('port sweep') and ts - s['ts'] < 120 for s in self.signals.get(src, [])):
                out.append(self._signal(src, ts, 'reconnaissance' if not known_src else 'discovery', 0.45,
                                        f'port sweep: {len(distinct)} services on {len({x.split(":")[0] for x in distinct})} hosts in 90 s', dst))
            if f.get('external'):
                times = p['ext'].setdefault(dst, [])
                times.append(ts)
                del times[:-12]
                if len(times) >= 6:
                    gaps = [b2 - a2 for a2, b2 in zip(times, times[1:])]
                    mean = sum(gaps) / len(gaps)
                    sd = (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** 0.5
                    if mean > 0 and sd / mean < 0.15 and not any(s['text'].startswith('beaconing') and ts - s['ts'] < 300 for s in self.signals.get(src, [])):
                        out.append(self._signal(src, ts, 'command_and_control', 0.5, f'beaconing to {dst} every {mean:.0f} s (jitter {100 * sd / mean:.0f}%)', dst))
                if b and p['bytes_n'] >= 5 and b > 8 * max(p['bytes_sum'] / p['bytes_n'], 1):
                    out.append(self._signal(src, ts, 'exfiltration', 0.5, f'egress spike to {dst}: {b / 1e6:.0f} MB, {b / max(p["bytes_sum"] / p["bytes_n"], 1):.0f}x usual', dst))
                if b:
                    p['bytes_n'] += 1
                    p['bytes_sum'] += b
            p['n'] += 1
            e_new = self.add_edge(src, 'FLOW', dst, ts=ts, persist=persist and (pair not in p['pairs'] or p['pairs'][pair] <= 1), port=port, bytes=b)
            if out and live:
                self.store.event('NOTICE', 'Network Traffic Agent', 'network.anomaly', f'{src}: ' + '; '.join(s['text'] for s in out))
        return out

    def risk(self, actor, now=None):
        now = now or time.time()
        keep = 1.0
        sigs = self.signals.get(actor, [])
        for s in sigs:
            decay = 0.5 ** (max(0, now - s['ts']) / HALF_LIFE)
            keep *= 1 - s['weight'] * decay
        if sigs and actor in self.g:   # identity priors: phishing-prone users and high privilege make the same departures riskier
            me = self.g.nodes[actor]
            prior = (1 + 0.6 * float(me.get('phish_rate') or 0) + {'admin': 0.45, 'high': 0.3}.get(me.get('privilege'), 0)
                     + (0.2 if me.get('status') == 'notice-period' else 0) + (0.3 if me.get('external') else 0))
            keep = keep ** prior
        return round(1 - keep, 3)

    # ------------------------------------------------------------ prediction
    def _traversal(self):
        """A weighted view for path finding: cost = -log(strength). Blocked edges, revoked identities and isolated
        addresses drop out. A hop into an asset with an open, exploitable vulnerability is easier for an attacker."""
        h = nx.DiGraph()
        vs = {}
        for u, v, d in self.g.edges(data=True):
            if d.get('blocked'):
                continue
            w = TRAVERSE.get(d['rel'])
            if not w:
                continue
            nu, nv = self.g.nodes[u], self.g.nodes[v]
            if nu.get('revoked') or nu.get('isolated') or nv.get('isolated') or nv.get('revoked'):
                continue
            if v not in vs:
                vs[v] = self.vuln_score(v)
            w = min(0.98, w + 0.3 * vs[v])
            c = -math.log(w)
            if not h.has_edge(u, v) or h[u][v]['cost'] > c:
                h.add_edge(u, v, cost=c, rel=d['rel'], strength=w)
        return h

    def critical(self):
        return [n for n, d in self.g.nodes(data=True) if d.get('critical') and not d.get('decoy')]

    def predict(self, now=None):
        now = now or time.time()
        preds = []
        with self.lock:
            h = self._traversal()
            crit = self.critical()
            for actor, sigs in self.signals.items():
                r = self.risk(actor, now)
                recent = [s for s in sigs if now - s['ts'] < 3 * HALF_LIFE]
                if r < 0.3 or not recent:
                    continue
                seen = []
                for s in sorted(recent, key=lambda s: s['ts']):
                    if s['tactic'] not in seen:
                        seen.append(s['tactic'])
                furthest = max(STAGES.index(t) for t in seen)
                tmpl, score = self._match(seen)
                nxt = None
                if tmpl:
                    rest = [t for t in tmpl['stages'] if t not in seen]
                    nxt = rest[0] if rest else None
                if not nxt:
                    nxt = next((t for t in STAGES[furthest + 1:] if t not in seen), 'impact')
                best = None
                if actor in h:
                    for c in crit:
                        if c == actor or c not in h:
                            continue
                        try:
                            path = nx.shortest_path(h, actor, c, weight='cost')
                        except nx.NetworkXNoPath:
                            continue
                        strength = math.prod(h[a][b]['strength'] for a, b in zip(path, path[1:]))
                        if not best or strength > best[1]:
                            best = (path, strength)
                path, strength = best if best else ([actor], 0.0)
                touched = {v for _, v, d in self.g.out_edges(actor, data=True) if d['rel'] in ('ACCESSED', 'LOGGED_IN_TO', 'ASSUMES', 'READS')}
                hop = next((n for n in path[1:] if n not in touched), path[-1] if len(path) > 1 else None)
                prev_hop = path[path.index(hop) - 1] if hop and hop in path and path.index(hop) > 0 else actor
                me = self.g.nodes[actor] if actor in self.g else {}
                is_ip = me.get('type') == 'ip'
                path_vulns = []
                for n in path[1:]:
                    tv = self.top_vuln(n)
                    if tv:
                        path_vulns.append(dict(node=n, cve=tv['cve'], product=tv.get('product'), cvss=tv.get('cvss'), kev=bool(tv.get('kev')), epss=tv.get('epss'),
                                               score=self.vuln_risk(tv, self.g.nodes[n].get('public'))))
                vmax = max((v['score'] for v in path_vulns), default=0.0)
                stage_frac = len(seen) / max(len(tmpl['stages']) if tmpl else len(STAGES), 1)
                priv = {'admin': 1.0, 'high': 0.8}.get(me.get('privilege'), 0.6 if is_ip else 0.35)
                prob = (0.3 * r + 0.22 * strength + 0.14 * stage_frac * (1 + score) / 2 + 0.22 * vmax + 0.12 * priv) if best else round(0.4 * r, 3)
                prob = min(0.99, prob)
                gaps = [b['ts'] - a['ts'] for a, b in zip(recent, recent[1:])]
                eta = max(1, int((sum(gaps) / len(gaps) if gaps else 900) / 60))
                info = STAGE_INFO[nxt]
                tech_id, tech = info[2], info[3]
                hop_v = self.top_vuln(hop) if hop else None
                if hop_v and nxt in EXPLOIT_TECH:
                    tech_id, tech = EXPLOIT_TECH[nxt]
                    tech = f"{tech} ({hop_v['cve']} on {hop})"
                    if nxt == 'reconnaissance':
                        nxt, info = 'initial_access', STAGE_INFO['initial_access']
                acts = []
                if hop_v:
                    acts.append(dict(action='apply_virtual_patch', target=hop))
                if is_ip:
                    acts.append(dict(action='block_ip', target=actor))
                elif me.get('privilege') in ('admin', 'high') and len(seen) >= 2:   # a privileged identity off-baseline across tactics: end its sessions
                    acts.append(dict(action='revoke_sessions', target=actor))
                for action, kind in PREVENT.get(nxt, []):
                    if is_ip and action in ('step_up_mfa', 'revoke_sessions'):
                        continue
                    tgt = actor if kind == 'actor' else (f'{prev_hop}->{hop}' if kind == 'hop' and hop else (path[-1] if len(path) > 1 else None))
                    if tgt and not any(x['action'] == action and x['target'] == tgt for x in acts):
                        acts.append(dict(action=action, target=tgt))
                preds.append(dict(
                    actor=actor, actor_type=me.get('type'), privilege=me.get('privilege'), risk=r, probability=round(prob, 2), stages_seen=seen, next_stage=nxt,
                    tactic_id=info[0], tactic=info[1], technique_id=tech_id, technique=tech, target=path[-1] if best else None, path=path, next_hop=hop,
                    path_strength=round(strength, 2), eta_minutes=eta, template=tmpl['name'] if tmpl else None, template_match=round(score, 2),
                    vulns_on_path=path_vulns, vuln_max=round(vmax, 2), evidence=[s['text'] for s in recent[-7:]], prevent=acts,
                    prevented=not best and bool(crit), group=me.get('group')))
        return sorted(preds, key=lambda p: -p['probability'])

    def _match(self, seen):
        best, score = None, 0.0
        for t in self.templates:
            hit = sum(1 for s in seen if s in t['stages'])
            order = [t['stages'].index(s) for s in seen if s in t['stages']]
            in_order = all(a < b for a, b in zip(order, order[1:]))
            sc = hit / len(t['stages']) * (1 if in_order else 0.6)
            if sc > score:
                best, score = t, sc
        return (best, score) if score >= 0.25 else (None, 0.0)

    def learn_template(self, name, stages):
        stages = [s for s in stages if s in STAGES]
        if len(stages) >= 2 and not any(t['stages'] == stages for t in self.templates):
            self.templates.append(dict(name=name, stages=stages, learned=True))
            return True
        return False

    # ------------------------------------------------------------ views
    def snapshot(self):
        with self.lock:
            nodes = []
            for n, d in self.g.nodes(data=True):
                prof = {k: d.get(k) for k in ('role', 'department', 'technical', 'skills', 'tenure_days', 'status', 'privilege', 'device', 'phish_rate', 'manager') if d.get(k) is not None}
                nodes.append(dict(profile=prof or None, id=n, type=d.get('type'), label=d.get('label', n), env=d.get('env'), critical=bool(d.get('critical')), public=bool(d.get('public')),
                                  decoy=bool(d.get('decoy')), revoked=bool(d.get('revoked')), isolated=bool(d.get('isolated')), status=d.get('status'),
                                  risk=self.risk(n) if n in self.signals else 0, group=d.get('group'), source=d.get('source'), owner=d.get('owner'),
                                  first_seen=d.get('first_seen'), sources=d.get('sources'), edr=d.get('edr'), in_cmdb=d.get('in_cmdb'),
                                  vulns=[dict(cve=v['cve'], cvss=v.get('cvss'), kev=v.get('kev'), status=v.get('status')) for v in d.get('vulns', [])] or None,
                                  vscore=self.vuln_score(n) if d.get('vulns') else 0, privilege=d.get('privilege'), external=d.get('external')))
            edges = [dict(s=u, t=v, rel=d['rel'], count=d.get('count', 1), blocked=bool(d.get('blocked')), first_seen=d.get('first_seen'), last_seen=d.get('last_seen'))
                     for u, v, d in self.g.edges(data=True)]
            return dict(version=self.version, nodes=nodes, edges=edges)

    def stats(self):
        with self.lock:
            types = defaultdict(int)
            for _, d in self.g.nodes(data=True):
                types[d.get('type')] += 1
            mature = sum(1 for k, p in self.profiles.items() if p['n'] >= self.min_obs and not k.startswith('flow:'))
            return dict(nodes=self.g.number_of_nodes(), edges=self.g.number_of_edges(), types=dict(types), baselines=len(self.profiles), mature_baselines=mature,
                        behaviour_events=sum(p['n'] for p in self.profiles.values()), templates=len(self.templates))
