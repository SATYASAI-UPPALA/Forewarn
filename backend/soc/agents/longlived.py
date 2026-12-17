"""The twelve long-lived agents. Each keeps memory in the store and is driven by the orchestrator."""
import json
import time
import urllib.request
from collections import defaultdict

from . import prompts as P
from collections import Counter

from .base import BOOL, INT, STR, LongLived, brief, entity_values, enum, link_values, said, schema

KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS_URL = 'https://api.first.org/data/v1/epss?cve='
HOUR, DAY = 3600, 86400


# ------------------------------------------------------------------ reactive
class FalsePositiveAgent(LongLived):
    name = 'False Positive Agent'
    role = 'Learns which rules and entities produce harmless alerts and scores every new alert against that history.'
    interval = 300

    @staticmethod
    def key(alert):
        e = alert.get('entities') or {}
        return alert['rule'] + '|' + str(e.get('host') or e.get('user') or e.get('resource') or e.get('ip') or '')

    def assess(self, alert):
        r = self._rules(alert)
        if r['score'] >= self.cfg.get('fp_suppress_threshold', 0.9) and alert['severity'] != 'critical':
            # about to be suppressed: the model may stop that, never cause it
            v = self.think(P.FALSE_POSITIVE, lambda: dict(alert=brief(alert), history=r, recent_same_rule=[brief(a) for a in self.store.q(
                'SELECT * FROM alerts WHERE rule=? AND id!=? ORDER BY ts DESC LIMIT 10', (alert['rule'], alert['id']))]), schema(safe_to_suppress=BOOL, reason=STR))
            if v and not v['safe_to_suppress']:
                self.note(f"Not suppressing {alert['id']}: {said(v, 'reason')}", 'fp.second_look', 'NOTICE')
                return dict(score=0.5, samples=r['samples'], reason='History says harmless, but this one differs: ' + said(v, 'reason'))
        return r

    def _rules(self, alert):
        self.calls += 1
        vals = entity_values(alert.get('entities'))
        for a in self.cfg.get('allowlist', []):
            if a['rule'].lower() in alert['rule'].lower() and a['entity'] in vals:
                return dict(score=0.99, samples=0, reason='Allow-listed: ' + a.get('reason', 'approved exception'))
        need = self.cfg.get('fp_min_samples', 5)
        h = self.mem(self.key(alert), {'benign': 0, 'malicious': 0})
        n = h['benign'] + h['malicious']
        if n >= need:
            score = min(0.98, h['benign'] / n) if not h['malicious'] else min(0.5, h['benign'] / n)
            return dict(score=round(score, 2), samples=n, reason=f"This rule on this entity was harmless {h['benign']} of {n} times")
        r = self.mem('rule:' + alert['rule'], {'benign': 0, 'malicious': 0})
        rn = r['benign'] + r['malicious']
        if rn >= need * 2:
            return dict(score=round(0.8 * r['benign'] / rn, 2), samples=rn, reason=f"This rule was harmless {r['benign']} of {rn} times across all entities")
        return dict(score=0.0, samples=n, reason='Not enough history for this rule and entity')

    def learn(self, alert, benign):
        for k in (self.key(alert), 'rule:' + alert['rule']):
            h = self.mem(k, {'benign': 0, 'malicious': 0})
            h['benign' if benign else 'malicious'] += 1
            self.remember(k, h)

    def tick(self):
        self.note(f'{len(self.store.mem_keys(self.name))} learned patterns in memory')


CORR_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': ['case_index', 'reason'],
               'properties': {'case_index': {'type': 'integer'}, 'reason': {'type': 'string'}}}


class CorrelationAgent(LongLived):
    name = 'Correlation Agent'
    role = 'Joins alerts that share a user, host, address or resource into one case.'
    interval = 120

    def correlate(self, alert):
        self.calls += 1
        vals = set(link_values(alert.get('entities')))
        since = time.time() - self.cfg.get('correlation_window_hours', 6) * HOUR
        cases = self.store.q("SELECT * FROM cases WHERE status!='closed' AND updated>? ORDER BY updated DESC", (since,))
        for c in cases:
            shared = vals & set(link_values(c['entities']))
            if shared:
                self.note(f"Joined {alert['id']} to {c['id']} on {', '.join(sorted(shared))}", 'alert.correlated', case_id=c['id'])
                return c['id'], sorted(shared)
        # No shared entity. Ask the model whether it is the same activity under different names.
        cands = cases[:10]
        v = cands and self.hub.llm.ask(P.CORRELATION, dict(
            alert={k: alert.get(k) for k in ('source', 'rule', 'severity', 'category', 'title', 'description', 'entities')},
            open_cases=[dict(index=i, title=c['title'], category=c['category'], severity=c['severity'], entities=c['entities'], summary=c['summary'])
                        for i, c in enumerate(cands)]), CORR_SCHEMA, self.name)
        if v and isinstance(v.get('case_index'), int) and 0 <= v['case_index'] < len(cands):
            c = cands[v['case_index']]
            self.note(f"Joined {alert['id']} to {c['id']} on the model's judgement: {str(v.get('reason', ''))[:300]}", 'alert.correlated', case_id=c['id'])
            return c['id'], []
        return None, []

    def tick(self):
        n = self.store.one("SELECT COUNT(*) n FROM cases WHERE status!='closed'")['n']
        self.note(f'{n} open cases being watched for related alerts')


class DetectionLearningAgent(LongLived):
    name = 'Detection and Learning Agent'
    role = 'Measures how each detection rule performs and proposes tuning for noisy ones.'
    interval = 180

    def tick(self):
        stats = defaultdict(lambda: [0, 0])
        for a in self.store.q("SELECT rule, verdict FROM alerts WHERE verdict IS NOT NULL"):
            stats[a['rule']][0] += 1
            stats[a['rule']][1] += a['verdict'] in ('false_positive', 'benign')
        self.remember('rule_stats', {r: {'alerts': v[0], 'harmless': v[1]} for r, v in stats.items()})
        for rule, (n, harmless) in stats.items():
            if n >= 5 and harmless / n >= 0.8 and self.is_new('tuning:' + rule):
                v = self.think(P.DETECTION, lambda: dict(rule=rule, alerts=n, harmless=harmless, samples=[dict(brief(a), reason=a['reason']) for a in self.store.q(
                    'SELECT * FROM alerts WHERE rule=? ORDER BY ts DESC LIMIT 8', (rule,))]))
                self.hub.finding(self, 'tuning', 'tuning:' + rule, f'Rule "{rule}" is mostly noise', 'low', {},
                                 f'{harmless} of {n} alerts were harmless. Proposal: ' + (said(v, n=600) if v else 'narrow the rule or add an exception.') + ' A person must review before any change.')
        self.note(f'Scored {len(stats)} detection rules')


class KnowledgeBaseAgent(LongLived):
    name = 'Knowledge Base Agent'
    role = 'Stores every confirmed attack as a pattern when its case closes, and tells triage when a new alert matches one.'
    interval = 90

    def patterns(self):
        return self.mem('patterns', [])

    def match(self, alert):
        """Known attack patterns that used the same detection rule as this alert."""
        self.calls += 1
        return [p for p in self.patterns() if alert['rule'] in p['rules']][-3:]

    def tick(self):
        pats = self.patterns()
        known, new = {p['case'] for p in pats}, 0
        for c in self.store.q("SELECT * FROM cases WHERE status='closed' AND verdict='true_positive' ORDER BY closed"):
            if c['id'] in known:
                continue
            alerts = self.store.q('SELECT * FROM alerts WHERE case_id=? ORDER BY ts', (c['id'],))
            acts = self.store.q('SELECT action, target, mode, result FROM actions WHERE case_id=? ORDER BY ts', (c['id'],))
            rules, actions = sorted({a['rule'] for a in alerts}), sorted({a['action'] for a in acts})
            p = dict(case=c['id'], ts=time.time(), title=c['title'], category=c['category'], severity=c['severity'], rules=rules, actions=actions,
                     sources=sorted({a['source'] for a in alerts}), entity_kinds=sorted({k.split('_')[0] for k in c['entities']}),
                     summary=f"{c['category'].capitalize()} attack seen through {', '.join(rules[:4])}; answered with {', '.join(actions) or 'no action'}.", detect='')
            v = self.think(P.KNOWLEDGE_BASE, lambda: dict(case=c, alerts=[brief(a) for a in alerts], actions=acts), schema(pattern=STR, detect=STR), 'medium')
            if v:
                p['summary'], p['detect'] = said(v, 'pattern', 500), said(v, 'detect', 400)
            pats.append(p)
            new += 1
            self.store.event('NOTICE', self.name, 'kb.pattern_learned', f"Learned a new attack pattern from {c['id']}: {p['summary']}", c['id'])
        if new:
            self.remember('patterns', pats[-500:])
        self.note(f'{len(pats)} attack patterns in the knowledge base' + (f', {new} new' if new else ''))


# ------------------------------------------------------------------ proactive
class AssetTelemetryAgent(LongLived):
    name = 'Asset and Telemetry Agent'
    role = 'Keeps the inventory of everything seen, polls connected clouds for alerts, and flags log sources that go silent.'
    mode = 'proactive'
    interval = 60

    def __init__(self, hub):
        super().__init__(hub)
        self.sources = self.mem('sources', {})
        self.assets = self.mem('assets', {})

    def observe(self, alert):
        s = self.sources.setdefault(alert['source'], {'first': alert['ts'], 'last': alert['ts'], 'count': 0})
        s['last'], s['count'] = max(s['last'], alert['ts']), s['count'] + 1
        for kind, v in (alert.get('entities') or {}).items():
            if v and kind in ('host', 'user', 'resource', 'account'):
                a = self.assets.setdefault(str(v), {'kind': kind, 'first': alert['ts']})
                a['last'] = alert['ts']

    def tick(self):
        polled = 0
        for c in self.hub.connectors:
            if c.connected:
                for raw in c.poll():
                    self.hub.ingest(raw)
                    polled += 1
        now = time.time()
        for name, s in self.sources.items():
            limit = self.cfg.get('sources', {}).get(name)
            if limit is None and s['count'] >= 20:
                limit = max(60, 10 * (s['last'] - s['first']) / s['count'] / 60)   # ten times its usual gap
            if limit and now - s['last'] > limit * 60 and self.is_new(f"silent:{name}:{int(s['last'])}"):
                v = self.think(P.TELEMETRY, lambda: dict(source=name, minutes_silent=int((now - s['last']) / 60), usual_gap_minutes=int(limit), events_seen=s['count'],
                                                         open_cases=self.store.q("SELECT id, title, category, entities FROM cases WHERE status!='closed' LIMIT 15")))
                self.hub.finding(self, 'blind-spot', f"silent:{name}:{int(s['last'])}", f'Log source "{name}" has gone silent', 'medium', {},
                                 f"Last event {int((now - s['last']) / 60)} minutes ago; expected at least one every {int(limit)} minutes." + (' ' + said(v, n=600) if v else ''))
        try:
            from ..discovery import run_discovery_cycle
            from ..knowledge_graph import build_knowledge_graph
            run_discovery_cycle(self.hub, queue_hitl=False)
            kg = build_knowledge_graph(self.hub)
            kg_note = f", Knowledge Graph synced ({kg['node_count']} nodes, {kg['chain_count']} chains)"
        except Exception:
            kg_note = ''
        self.remember('sources', self.sources)
        self.remember('assets', self.assets)
        self.note(f'{len(self.assets)} assets and {len(self.sources)} log sources tracked' + (f', {polled} alerts pulled from cloud' if polled else '') + kg_note)


class ThreatIntelAgent(LongLived):
    name = 'Threat Intelligence Agent'
    role = 'Keeps the CISA catalogue of exploited vulnerabilities current and answers lookups on CVEs and addresses.'
    mode = 'proactive'
    interval = 6 * HOUR

    def __init__(self, hub):
        super().__init__(hub)
        self.kev = self.mem('kev', {})
        self.epss_cache = {}

    def tick(self):
        with urllib.request.urlopen(KEV_URL, timeout=30) as r:
            data = json.load(r)
        new = {v['cveID']: [v.get('vendorProject', ''), v.get('product', ''), v.get('vulnerabilityName', ''), v.get('dateAdded', ''),
                            v.get('knownRansomwareCampaignUse', '')] for v in data.get('vulnerabilities', [])}
        fresh = sorted(set(new) - set(self.kev)) if self.kev else []
        added = len(fresh)
        self.kev = new
        self.remember('kev', new)
        v = fresh and self.think(P.INTEL, lambda: dict(
            new_entries=[dict(cve=c, vendor=new[c][0], product=new[c][1], name=new[c][2], ransomware=new[c][4]) for c in fresh[:40]],
            inventory=self.cfg.get('inventory', []) + self.store.mem_get('Vulnerability and Exposure Agent', 'inventory', []),
            assets_seen=list(self.store.mem_get('Asset and Telemetry Agent', 'assets', {}))[:150]),
            schema(relevant={'type': 'array', 'items': schema(cve=STR, why=STR)}), 'medium')
        for r in (v or {}).get('relevant', [])[:10]:
            if r.get('cve') in fresh:   # only ids that really are new; the model cannot invent one
                self.hub.finding(self, 'intel', 'intel:' + r['cve'], f"{r['cve']} is newly exploited and may affect us", 'medium', {}, f"{new[r['cve']][2]}. " + said(r, 'why'))
        self.note(f"CISA KEV catalogue {data.get('catalogVersion', '')} loaded: {len(new)} exploited CVEs" + (f', {added} new' if added else ''), 'intel.kev_refreshed')

    def kev_lookup(self, cve):
        self.calls += 1
        v = self.kev.get(cve.upper())
        return dict(cve=cve.upper(), vendor=v[0], product=v[1], name=v[2], added=v[3], ransomware=v[4]) if v else None

    def kev_for_product(self, vendor, product):
        self.calls += 1
        vendor, product = vendor.lower(), product.lower()
        return [c for c, v in self.kev.items() if product and product in v[1].lower() and (not vendor or vendor in v[0].lower())]

    def epss(self, cve):
        """Probability of exploitation in the next 30 days, from FIRST.org. None if unreachable."""
        self.calls += 1
        if cve not in self.epss_cache:
            try:
                with urllib.request.urlopen(EPSS_URL + cve, timeout=10) as r:
                    d = json.load(r).get('data', [])
                self.epss_cache[cve] = float(d[0]['epss']) if d else None
            except Exception:
                return None
        return self.epss_cache[cve]

    def address_history(self, ip):
        self.calls += 1
        rows = self.store.q("SELECT verdict FROM alerts WHERE entities LIKE ? AND verdict IS NOT NULL", (f'%"{ip}"%',))
        return dict(seen=len(rows), malicious=sum(r['verdict'] == 'true_positive' for r in rows))


class VulnExposureAgent(LongLived):
    name = 'Vulnerability and Exposure Agent'
    role = 'Matches the software inventory against exploited CVEs and checks connected clouds for public exposure.'
    mode = 'proactive'
    interval = 900

    def kev_entry(self, cve):
        return self.hub.call('intel', 'kev_lookup', cve)

    def tick(self):
        inv = self.cfg.get('inventory', []) + self.mem('inventory', [])
        found = 0
        for item in inv:
            ent = {'host': item['asset']}
            for cve in item.get('cves', []):
                k = self.hub.call('intel', 'kev_lookup', cve)
                if k:
                    found += bool(self.hub.finding(self, 'vulnerability', f"vuln:{item['asset']}:{cve}", f"{item['asset']} has {cve}, which is being exploited", 'high',
                                                   ent, f"{k['name']}. In the CISA catalogue since {k['added']}." + (' Used in ransomware campaigns.' if k['ransomware'] == 'Known' else '')))
            if not item.get('cves') and item.get('product'):
                hits = self.hub.call('intel', 'kev_for_product', item.get('vendor', ''), item['product'])
                if hits and self.is_new(f"review:{item['asset']}:{item['product']}"):
                    v = self.think(P.VULNERABILITY, lambda: dict(item=item, catalogue_entries=[self.kev_entry(c) for c in sorted(hits)[-15:]]))
                    found += bool(self.hub.finding(self, 'vulnerability-review', f"review:{item['asset']}:{item['product']}", f"{item['asset']} runs {item['product']}, which has {len(hits)} exploited CVEs", 'medium',
                                                   ent, 'No version or scan result was supplied, so the version must be checked against: ' + ', '.join(sorted(hits)[-8:]) + '.' + (' ' + said(v, n=600) if v else '')))
        cloud = 0
        for c in self.hub.connectors:
            if c.connected:
                for ex in c.exposures():
                    cloud += bool(self.hub.finding(self, 'exposure', ex['key'], ex['title'], ex['severity'], ex['entities'], ex['detail']))
        connected = any(c.connected for c in self.hub.connectors)
        self.note(f'Checked {len(inv)} inventory items' + (f', {found} new weaknesses' if found else '') + (f', {cloud} new cloud exposures' if cloud else '') + ('' if connected else '. No cloud account connected'))


class IdentityBehaviourAgent(LongLived):
    name = 'Identity and Behaviour Agent'
    role = 'Builds a baseline for every user and host from what it sees, and reports what is new for them.'
    mode = 'proactive'
    interval = 120

    def __init__(self, hub):
        super().__init__(hub)
        self.base = self.mem('baselines', {})

    def deviations(self, alert):
        self.calls += 1
        e, out, need = alert.get('entities') or {}, [], self.cfg.get('baseline_min_observations', 5)
        u = self.base.get('user:' + str(e.get('user')))
        if u and u['n'] >= need:
            if e.get('country') and e['country'] not in u['countries']:
                out.append(f"First activity from {e['country']} for {e['user']} (usual: {', '.join(sorted(u['countries'])) or 'unknown'})")
            if e.get('ip') and e['ip'] not in u['ips'] and len(u['ips']) <= 3:
                out.append(f"New address for {e['user']}, who normally uses {len(u['ips'])}")
            hour = time.gmtime(alert['ts']).tm_hour
            if u['n'] >= 2 * need and not u['hours'][hour]:
                out.append(f"{e['user']} has never been active at {hour:02d}:00 UTC")
        h = self.base.get('host:' + str(e.get('host')))
        if h and h['n'] >= need and alert['rule'] not in h['rules']:
            out.append(f"First time \"{alert['rule']}\" has fired on {e['host']}")
        try:
            from ..knowledge_graph import query_entity_context
            kg_ctx = query_entity_context(self.hub, e)
            if kg_ctx.get('crown_jewel_touched') and out:
                out.append(f"Knowledge Graph: entity connects to crown jewel(s) ({', '.join(kg_ctx.get('matched_assets') or ['critical target'])})")
        except Exception:
            pass
        if out:
            v = self.think(P.BEHAVIOUR, lambda: dict(alert=brief(alert), departures=out, baseline=dict(
                user=u and dict(observations=u['n'], countries=u['countries'], addresses_used=len(u['ips']), active_hours_utc=[i for i, c in enumerate(u['hours']) if c]),
                host=h and dict(observations=h['n'], rules_seen=h['rules']))), schema(risk=enum('low', 'medium', 'high'), note=STR))
            if v:
                self.note(f"Departures for {e.get('user') or e.get('host')} rated {v['risk']}: {said(v)}", 'behaviour.assessed')
                if v['risk'] == 'high':   # the model may add to the evidence, never remove a departure
                    out.append('Assessment: ' + said(v))
        return out

    def observe(self, alert):
        e = alert.get('entities') or {}
        if e.get('user'):
            u = self.base.setdefault('user:' + str(e['user']), {'n': 0, 'countries': {}, 'ips': {}, 'hours': [0] * 24})
            u['n'] += 1
            u['hours'][time.gmtime(alert['ts']).tm_hour] += 1
            if e.get('country'):
                u['countries'][e['country']] = u['countries'].get(e['country'], 0) + 1
            if e.get('ip') and len(u['ips']) < 50:
                u['ips'][e['ip']] = u['ips'].get(e['ip'], 0) + 1
        if e.get('host'):
            h = self.base.setdefault('host:' + str(e['host']), {'n': 0, 'rules': {}})
            h['n'] += 1
            h['rules'][alert['rule']] = h['rules'].get(alert['rule'], 0) + 1

    def tick(self):
        self.remember('baselines', self.base)
        ready = sum(b['n'] >= self.cfg.get('baseline_min_observations', 5) for b in self.base.values())
        self.note(f'{len(self.base)} baselines, {ready} with enough history to judge against')


class AttackPathAgent(LongLived):
    name = 'Attack Path Agent'
    role = 'Chains open weaknesses and open cases through the entities they share, looking for a route to a critical asset.'
    mode = 'proactive'
    interval = 300

    def tick(self):
        from ..knowledge_graph import build_knowledge_graph
        kg = self.store.mem_get('knowledge_graph', 'graph') or build_knowledge_graph(self.hub)
        crit = set(self.cfg.get('critical_assets', [])) | set(kg.get('crown_jewel_names', []))
        items = [(f['id'], f['title'], set(link_values(f['entities']))) for f in self.store.q("SELECT * FROM findings WHERE status='open' AND kind!='attack-path'")]
        items += [(c['id'], c['title'], set(link_values(c['entities']))) for c in self.store.q("SELECT * FROM cases WHERE status!='closed'")]
        new = 0
        for start in items:
            # breadth-first over items that share an entity, at most three hops
            frontier, seen = [[start]], {start[0]}
            for _ in range(3):
                nxt = []
                for path in frontier:
                    reach = path[-1][2]
                    if len(path) >= 2 and reach & crit:
                        target = sorted(reach & crit)[0]
                        key = 'path:' + '>'.join(p[0] for p in path) + '>' + target
                        if self.is_new(key):
                            v = self.think(P.ATTACK_PATH, lambda: dict(target=target, steps=[dict(id=p[0], title=p[1], shares=sorted(p[2])) for p in path]),
                                           schema(narrative=STR, cut=STR), 'medium')
                            new += bool(self.hub.finding(self, 'attack-path', key, f'{len(path)} linked weaknesses lead to {target}', 'high', {'resource': target},
                                                         ' Then: '.join(f'{p[1]} ({p[0]})' for p in path) + f'. Together they reach the critical asset {target}.'
                                                         + (f" How an attacker would use it: {said(v, 'narrative', 700)} Best place to break it: {said(v, 'cut')}" if v else '')))
                        continue
                    for it in items:
                        if it[0] not in seen and it[2] & reach:
                            seen.add(it[0])
                            nxt.append(path + [it])
                frontier = nxt
        for ch in kg.get('chains', [])[:8]:
            key = f"kg:{ch['entry_id']}>{ch['target_id']}"
            if self.is_new(key):
                new += bool(self.hub.finding(
                    self,
                    'attack-path',
                    key,
                    f"Knowledge Graph path ({ch['hops']} hops) reaches {ch['target_label']}",
                    'high',
                    {'resource': ch['target_label']},
                    f"Discovered asset graph chain: {ch['summary']} (relations: {' -> '.join(ch.get('rels', []))}).",
                ))
        self.note(f"Modelled {len(items)} items & {kg.get('chain_count', 0)} Knowledge Graph chains across {len(crit)} critical/crown assets" + (f', {new} new paths' if new else ''))


class DeceptionAgent(LongLived):
    name = 'Deception Agent'
    role = 'Keeps the register of decoys. Any alert that touches one is treated as hostile.'
    mode = 'proactive'
    interval = 300

    def decoys(self):
        return self.cfg.get('decoys', []) + self.mem('decoys', [])

    def add(self, name):
        d = self.mem('decoys', [])
        if name not in d:
            self.remember('decoys', d + [name])
            self.note(f'Registered decoy {name}', 'decoy.registered')

    def check(self, alert):
        self.calls += 1
        text = ' '.join([alert.get('title', ''), alert.get('description', '')] + entity_values(alert.get('entities'))).lower()
        d = next((d for d in self.decoys() if d.lower() in text), None)
        if d:
            v = self.think(P.DECEPTION, lambda: dict(decoy=d, alert=brief(alert)))
            if v:
                self.note(f'Decoy {d} was touched. {said(v, n=600)}', 'decoy.assessed', 'NOTICE')
        return d

    def tick(self):
        self.note(f'{len(self.decoys())} decoys registered and watched')


class HardeningAgent(LongLived):
    name = 'Hardening Agent'
    role = 'Runs the schedule of credential rotations and rebuilds, asking the orchestrator for each change.'
    mode = 'proactive'
    interval = 300

    def tick(self):
        last, due = self.mem('last', {}), 0
        for h in self.cfg.get('hardening', []):
            k = h['action'] + ':' + h['target']
            if time.time() - last.get(k, 0) >= h.get('every_hours', 24) * HOUR:
                v = self.think(P.HARDENING, lambda: dict(item=h, open_cases_on_target=self.store.q(
                    "SELECT id, title, status FROM cases WHERE status!='closed' AND entities LIKE ?", (f'%"{h["target"]}"%',))))
                self.hub.request_action(h['action'], h['target'], 'Scheduled hardening: ' + h.get('name', k) + ('. Checks: ' + said(v, n=500) if v else ''), None, 1.0)
                last[k], due = time.time(), due + 1
        self.remember('last', last)
        self.note(f"{len(self.cfg.get('hardening', []))} scheduled items, {due} run this cycle")


class HuntPlannerAgent(LongLived):
    name = 'Hunt Planner Agent'
    role = 'Keeps the list of hunt ideas and asks the orchestrator to run one at a time.'
    mode = 'proactive'
    interval = 240
    HYPOTHESES = ['one-address-many-users', 'one-user-many-hosts', 'slow-repeat-offender', 'exploited-cve-mentioned']

    def tick(self):
        from .shortlived import ThreatHuntAgent
        i, why = self.mem('next', 0), ''
        idx, last = i % len(self.HYPOTHESES), self.mem('last_run', 0)
        recent = self.store.q('SELECT * FROM alerts WHERE ts>? ORDER BY ts DESC', (time.time() - DAY,))
        if any(a['ts'] > last for a in recent):   # only ask when something new has arrived
            v = self.think(P.HUNT_PLANNER, lambda: dict(hunts=[dict(index=n, name=x) for n, x in enumerate(self.HYPOTHESES)],
                                                        by_category=Counter(a['category'] for a in recent), by_verdict=Counter(str(a['verdict']) for a in recent),
                                                        latest_titles=[a['title'] for a in recent[:20]]), schema(index=INT, reason=STR))
            if v and isinstance(v.get('index'), int) and 0 <= v['index'] < len(self.HYPOTHESES):
                idx, why = v['index'], ' Chosen because: ' + said(v, 'reason', 200)
        h = self.HYPOTHESES[idx]
        self.remember('next', i + 1)
        self.remember('last_run', time.time())
        r = self.hub.spawn(ThreatHuntAgent, None, hypothesis=h)
        self.note(f"Hunt \"{h}\": {r.get('summary', 'no result')}.{why}")
