"""The twelve long-lived agents. Each keeps memory in the store and is driven by the orchestrator."""
import json
import threading
import time
import urllib.request
from collections import defaultdict, deque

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

    FEED_VERSION = 6      # raise to rebuild every baseline from the records again (2: weekdays, machines, operations, activity log; 3: 90 days of history; 4-5: object ids and resources)

    def __init__(self, hub):
        super().__init__(hub)
        self.lock = threading.RLock()          # alerts arrive on worker threads while tick() runs on the scheduler
        self.base = self.mem('baselines', {})
        self.feed = self.mem('feed', {})       # version, since, seen ids, records learned per source
        self.seen = set(self.feed.get('seen', []))
        self.recent = deque(self.feed.get('recent', []), maxlen=400)          # latest records, for the console
        self.flagged_log = deque(self.feed.get('departures', []), maxlen=200)  # departures found, newest last
        self.found = {}                        # record id -> departures the feed found, for the alert about the same record
        self.assessed = set()                  # record ids already judged through an alert
        self.sources = {}                      # state of each live source, for the console

    @staticmethod
    def kind_of(name, actor_type=None):
        """'person' or 'service'. Activity Log callers that are application ids, Microsoft's own services and
        machine accounts are services; a sign-in name or DOMAIN\\user is a person."""
        n = str(name or '')
        low = n.lower()
        if low.startswith('microsoft.') or low.endswith('@microsoft.com') or low in ('azure-control-plane',) or n.endswith('$'):
            return 'service'
        if '@' in n or '\\' in n:
            return 'person'
        return 'service' if actor_type in (None, 'service_acct') else 'person'

    def history_days(self):
        """How far back the baseline learns from: the Activity Log keeps 90 days, so by default all of it."""
        return max(1, min(90, int(self.cfg.get('behaviour_history_days', 90))))

    def _azure(self):
        return next((c for c in getattr(self.hub, 'connectors', []) if c.name == 'Azure' and c.connected and hasattr(c, 'identity_events')), None)

    def _departures(self, user, host, ip, country, ts, rule=None):
        """What is new for this user and this machine, judged against what has been seen before. Call with the lock held."""
        out, need = [], self.cfg.get('baseline_min_observations', 5)
        u = self.base.get('user:' + str(user)) if user else None
        if u and u['n'] >= need:
            if country and country not in u['countries']:
                out.append(f"First activity from {country} for {user} (usual: {', '.join(sorted(u['countries'])) or 'unknown'})")
            if ip and ip not in u['ips'] and 1 <= len(u['ips']) <= 3:
                out.append(f"New address {ip} for {user}, who normally uses {len(u['ips'])}")
            hour = time.gmtime(ts).tm_hour
            if u['n'] >= 2 * need and not u['hours'][hour]:
                out.append(f"{user} has never been active at {hour:02d}:00 UTC")
        h = self.base.get('host:' + str(host)) if host else None
        if h and h['n'] >= need:
            if rule and rule not in h['rules']:
                out.append(f"First time \"{rule}\" has been seen on {host}")
            if user and h.get('users') and user not in h['users']:
                out.append(f"First activity by {user} on {host}")
        return out

    @staticmethod
    def _bump(d, key, cap):
        if key and (key in d or len(d) < cap):
            d[key] = d.get(key, 0) + 1

    def _learn(self, user, host, ip, country, ts, rule=None, source=None, actor_type=None, oid=None, resource=None):
        if user:
            if oid or resource:
                u0 = self.base.setdefault('user:' + str(user), {'n': 0, 'countries': {}, 'ips': {}, 'hours': [0] * 24})
                if oid:
                    self._bump(u0.setdefault('oids', {}), oid, 5)          # directory object id: joins the identity to its Azure roles
                if resource and '/providers/' in resource:
                    self._bump(u0.setdefault('resources', {}), resource, 200)   # resources it actually changed
            u = self.base.setdefault('user:' + str(user), {'n': 0, 'countries': {}, 'ips': {}, 'hours': [0] * 24})
            g = time.gmtime(ts)
            u['n'] += 1
            u['hours'][g.tm_hour] += 1
            u.setdefault('days', [0] * 7)[g.tm_wday] += 1          # Monday is 0
            u['first'] = min(u.get('first') or ts, ts)
            u['last'] = max(u.get('last') or ts, ts)
            if actor_type and not u.get('type'):
                u['type'] = actor_type
            if country:
                u['countries'][country] = u['countries'].get(country, 0) + 1
            self._bump(u['ips'], ip, 50)
            if ip and country:
                u.setdefault('ip_country', {})[ip] = country
            self._bump(u.setdefault('hosts', {}), host, 50)
            self._bump(u.setdefault('ops', {}), rule, 100)
            self._bump(u.setdefault('sources', {}), source, 10)
        if host:
            h = self.base.setdefault('host:' + str(host), {'n': 0, 'rules': {}})
            h['n'] += 1
            if rule:
                h['rules'][rule] = h['rules'].get(rule, 0) + 1
            if user:
                users = h.setdefault('users', {})
                if user in users or len(users) < 200:
                    users[user] = users.get(user, 0) + 1

    def deviations(self, alert):
        self.calls += 1
        e = alert.get('entities') or {}
        raw = alert.get('raw') if isinstance(alert.get('raw'), dict) else {}
        rid = 'act:' + raw['azure_event_id'] if raw.get('azure_event_id') else raw.get('behaviour_record')
        with self.lock:
            if rid and rid in self.found:      # the feed has already learned this record; use what it saw before learning it
                out = list(self.found[rid])
            else:
                out = self._departures(e.get('user'), e.get('host'), e.get('ip'), e.get('country'), alert['ts'], alert['rule'])
                if out and alert.get('source') != self.name:
                    self.flagged_log.append(dict(ts=alert['ts'], user=e.get('user') or e.get('host'), source=alert.get('source'), rule=alert.get('rule'),
                                                 ip=e.get('ip'), host=e.get('host'), country=e.get('country'), items=list(out), alert=alert.get('id')))
            if rid:
                self.assessed.add(rid)
            u, h = self.base.get('user:' + str(e.get('user'))), self.base.get('host:' + str(e.get('host')))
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
        # Records the live feed reads itself are learned there, once, at the time they happened. Learning them
        # again from the alert about them would count them twice.
        if alert.get('source') == self.name or (alert.get('source') == 'Azure Activity Log' and self._azure()):
            return
        e = alert.get('entities') or {}
        with self.lock:
            self._learn(e.get('user'), e.get('host'), e.get('ip'), e.get('country'), alert['ts'], alert['rule'], alert.get('source'))

    def _pull(self, az):
        """Read new identity records from Azure, judge each against the baseline, then learn it."""
        prevent = getattr(self.hub, 'prevent', None)
        if prevent is not None and not prevent.ready.get('baseline'):
            return None                         # the knowledge graph is still loading; try again next tick
        kg = getattr(prevent, 'kg', None)
        first = self.feed.get('version') != self.FEED_VERSION
        now = time.time()
        in_graph = set()                        # records an earlier feed version already gave the knowledge graph
        if first:
            since = now - self.history_days() * 86400
        else:
            since = max(self.feed.get('since', now) - 3600, now - self.history_days() * 86400)     # an hour of overlap: records can arrive late
        events, sources = az.identity_events(since)
        if first and not (sources.get('Azure Activity Log') or {}).get('ok'):
            self.sources = sources               # nothing could be read: keep the baselines we have and rebuild on a later tick
            raise RuntimeError('rebuild postponed: no Azure source could be read (' +
                               '; '.join(f"{k}: {v.get('detail')}" for k, v in sources.items() if not v.get('ok'))[:240] + ')')
        self.sources = sources
        backfill = False
        if (sources.get('Entra sign-ins') or {}).get('ok') and not self.feed.get('signin_backfill'):
            if first:
                backfill = True                  # the rebuild window already covers them
            else:
                # Sign-ins have just become readable: read the ones from before the checkpoint once, and judge them in time order
                more, src2 = az.identity_events(now - min(self.history_days(), 30) * 86400)
                if (src2.get('Entra sign-ins') or {}).get('ok'):
                    have = {e['id'] for e in events}
                    events = sorted(events + [e for e in more if e['source'] == 'Entra sign-ins' and e['id'] not in have], key=lambda e: e['ts'])
                    sources['Entra sign-ins'] = src2['Entra sign-ins']
                    backfill = True
        if first:
            # Rebuild every baseline from the records themselves. The very first time, the baselines kept so far
            # were counted at the hour an alert was pulled, not the hour things happened: keep those aside.
            with self.lock:
                if self.base and self.mem('baselines_before_live_feed') is None and not self.feed.get('version'):
                    self.remember('baselines_before_live_feed', self.base)
                in_graph = set(self.feed.get('seen', []))
                self.base, self.seen, self.feed = {}, set(), {'counts': {}}
                self.recent.clear()
                self.flagged_log.clear()
        events = [e for e in events if e['id'] not in self.seen]
        geo = az.geo([e['ip'] for e in events if e.get('ip') and not e.get('country')]) if events else {}
        counts, flagged = self.feed.setdefault('counts', {}), 0
        for e in events:
            country = e.get('country') or geo.get(e.get('ip'))
            with self.lock:
                deps = [] if first else self._departures(e['user'], e.get('host'), e.get('ip'), country, e['ts'], e.get('rule'))
                self._learn(e['user'], e.get('host'), e.get('ip'), country, e['ts'], e.get('rule'), e['source'], e.get('actor_type'), e.get('oid'), e.get('resource'))
                self.seen.add(e['id'])
                self.recent.append(dict(id=e['id'], ts=e['ts'], user=e['user'], source=e['source'], rule=e.get('rule'), ip=e.get('ip'),
                                        country=country, host=e.get('host'), flagged=deps))
            counts[e['source']] = counts.get(e['source'], 0) + 1
            signals = []
            if kg is not None and e['id'] not in in_graph:
                try:
                    target = 'az:' + e['target'] if e.get('target') and e.get('target_type') != 'app' else e.get('target')
                    signals = kg.observe(dict(ts=e['ts'], actor=e['user'], actor_type=e.get('actor_type', 'user'), action=e.get('action', 'access'), target=target,
                                              target_type=e.get('target_type'), ip=e.get('ip'), country=country), persist=not first, live=False)
                    node = kg.g.nodes.get(e['user'])
                    if node is not None and not node.get('env'):      # mark it as a real identity, apart from the demo estate
                        if first:
                            node.update(env='Live Azure', source=e['source'] + ' (Live)')
                        else:
                            kg.set_node(e['user'], env='Live Azure', source=e['source'] + ' (Live)')
                except Exception:
                    signals = []
            if first:
                continue
            texts = deps + [s['text'] for s in signals if s.get('text')]
            if not texts or e['id'] in self.assessed:
                continue
            flagged += 1
            self.found[e['id']] = deps
            self.store.event('NOTICE', self.name, 'behaviour.departure', f"{e['user']} ({e['source']}): " + '; '.join(texts))
            alert_id = None
            if e['ts'] >= now - 86400 and (len(deps) >= 2 or any(d.startswith('First activity from') for d in deps)):     # older backfilled records are history, not alerts; one odd hour is a note; a new country or several changes at once is an alert
                alert_id, _ = self.hub.ingest_tracked(dict(
                    source=self.name, ts=e['ts'], rule='behaviour.departure', severity='medium', category='identity',
                    title=f"Unusual activity for {e['user']}", description=f"{e['source']} record \"{e.get('rule')}\": " + '; '.join(deps),
                    entities=dict(user=e['user'], host=e.get('host'), ip=e.get('ip'), country=country), raw={'id': e['id'], 'behaviour_record': e['id']}))
                self._ask_to_stop(e, country, deps)
            with self.lock:
                if self.recent and self.recent[-1].get('id') == e['id']:
                    self.recent[-1]['flagged'] = texts
                self.flagged_log.append(dict(ts=e['ts'], user=e['user'], source=e['source'], rule=e.get('rule'), ip=e.get('ip'), host=e.get('host'),
                                             country=country, items=texts, alert=alert_id))
        if first and kg is not None and events:
            kg.flush()
        if len(self.found) > 2000:
            self.found.clear()
        if len(self.assessed) > 5000:
            self.assessed.clear()
        if events:
            self.feed['since'] = max(self.feed.get('since', 0), events[-1]['ts'])
        self.feed.setdefault('since', since)
        self.feed['version'] = self.FEED_VERSION
        if backfill:
            self.feed['signin_backfill'] = True
        order = {e['id']: e['ts'] for e in events}
        self.feed['seen'] = (self.feed.get('seen', []) + sorted(order, key=order.get))[-8000:]
        self.seen = set(self.feed['seen'])
        with self.lock:
            self.feed['recent'] = list(self.recent)
            self.feed['departures'] = list(self.flagged_log)
        self.remember('feed', self.feed)
        return dict(new=len(events), flagged=flagged, first=first)

    def _ask_to_stop(self, e, country, deps):
        """A sign-in from a country the person has never used: ask a person to approve disabling the account.
        Protected identities are noted, never queued."""
        if e.get('source') != 'Entra sign-ins' or not any(d.startswith('First activity from') for d in deps):
            return
        try:
            from .. import identity_response
            if identity_response.is_protected(self.hub, e['user']):
                self.note(f"{e['user']} signed in from {country}, a new country, but is on the protected list: no disable requested", 'behaviour.protected', 'NOTICE')
                return
            if self.store.one("SELECT id FROM approvals WHERE action='disable_account' AND target=? AND status='pending'", (e['user'],)):
                return
            self.hub.request_action('disable_account', e['user'],
                                    f"Sign-in from {country or 'a new country'} ({e.get('ip')}) at {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(e['ts']))}: " + '; '.join(deps)[:300],
                                    None, 0.8)
        except Exception as ex:
            self.error = f'{type(ex).__name__}: {ex}'

    def state(self):
        """Everything the Identity behaviour page shows: one profile per identity and machine, recent records, departures."""
        need = int(self.cfg.get('baseline_min_observations', 5))
        with self.lock:
            base = json.loads(json.dumps(self.base))
            recent = list(self.recent)[-200:]
            flagged = list(self.flagged_log)[-80:]
        top = lambda d, n: [dict(name=k, count=v) for k, v in sorted((d or {}).items(), key=lambda kv: -kv[1])[:n]]
        dep_count = {}
        for f in flagged:
            dep_count[f.get('user')] = dep_count.get(f.get('user'), 0) + 1
        identities, machines = [], []
        for key, b in base.items():
            if key.startswith('user:'):
                name = key[5:]
                ipc = b.get('ip_country') or {}
                identities.append(dict(
                    id=name, kind=self.kind_of(name, b.get('type')), observations=b['n'], ready=b['n'] >= need, hours_ready=b['n'] >= 2 * need,
                    hours=b['hours'], days=b.get('days') or [0] * 7, first=b.get('first'), last=b.get('last'),
                    addresses=[dict(ip=k, count=v, country=ipc.get(k)) for k, v in sorted(b['ips'].items(), key=lambda kv: -kv[1])],
                    countries=top(b['countries'], 20), machines=top(b.get('hosts'), 12), operations=top(b.get('ops'), 8),
                    sources=top(b.get('sources'), 5), departures=dep_count.get(name, 0)))
            elif key.startswith('host:'):
                machines.append(dict(id=key[5:], observations=b['n'], ready=b['n'] >= need, users=top(b.get('users'), 20), rules=top(b.get('rules'), 10)))
        identities.sort(key=lambda i: (i['kind'] != 'person', -(i['last'] or 0)))
        machines.sort(key=lambda m: -m['observations'])
        return dict(
            min_observations=need, connected=bool(self._azure()), sources=self.sources, records_learned=dict(self.feed.get('counts', {})),
            since=self.feed.get('since'), last_tick=self.last_ts, status=self.last_action, error=self.error,
            identities=identities, machines=machines, recent=list(reversed(recent)), departures=list(reversed(flagged)),
            rules=[f'A country not seen before for that identity (needs {need} records)',
                   f'An address not seen before, for identities that normally use 1 to 3 (needs {need} records)',
                   f'An hour of day (UTC) the identity has never been active in (needs {2 * need} records)',
                   f'A machine used by someone who has never used it before (needs {need} records on the machine)'])

    def tick(self):
        az, pulled, err = self._azure(), None, None
        if az:
            try:
                pulled = self._pull(az)
            except Exception as ex:
                err = f'{type(ex).__name__}: {ex}'
        with self.lock:
            self.remember('baselines', self.base)
            need = self.cfg.get('baseline_min_observations', 5)
            users = sum(k.startswith('user:') for k in self.base)
            ready = sum(b['n'] >= need for b in self.base.values())
            total = len(self.base)
        if not az:
            self.note(f'{total} baselines, {ready} with enough history to judge against (from alerts only: no Azure account is connected)')
        elif err:
            self.note(f'{total} baselines, {ready} with enough history to judge against. Live Azure records could not be read: {err}'[:400])
        elif pulled is None:
            self.note(f'{total} baselines, {ready} with enough history to judge against. Waiting for the knowledge graph before reading Azure records')
        else:
            live = [n for n, s in self.sources.items() if s.get('ok')]
            learned = sum(self.feed.get('counts', {}).values())
            text = (f"{users} identit{'y' if users == 1 else 'ies'} and {total - users} machine{'' if total - users == 1 else 's'} baselined from {learned} "
                    f"live Azure records ({', '.join(live) or 'no source readable'}); "
                    f"{ready} with enough history to judge against")
            if pulled['first']:
                self.note(text + f". Rebuilt from the last {self.history_days()} days ({pulled['new']} records)", 'behaviour.baseline_rebuilt')
            else:
                self.note(text + f"; {pulled['new']} new record(s) this cycle" + (f", {pulled['flagged']} outside baseline" if pulled['flagged'] else ''))

    def info(self):
        d = super().info()
        d['sources'] = self.sources
        d['records_learned'] = dict(self.feed.get('counts', {}))
        day = time.time() - 86400
        with self.lock:
            users = [k[5:] for k in self.base if k.startswith('user:')]
            d['identities'] = len(users)
            d['people'] = sum(self.kind_of(u, self.base['user:' + u].get('type')) == 'person' for u in users)
            d['departures_24h'] = sum(1 for f in self.flagged_log if (f.get('ts') or 0) >= day)
        return d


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
        ip_new, ip_n = self.identity_paths_tick()
        self.note(f"Modelled {len(items)} items & {kg.get('chain_count', 0)} Knowledge Graph chains across {len(crit)} critical/crown assets"
                  + (f', {new} new paths' if new else '') + (f'; {ip_n} identity-to-vulnerability paths' + (f' ({ip_new} new findings)' if ip_new else '') if ip_n else ''))

    identity_paths = None

    def identity_paths_tick(self):
        """Join behaviour patterns, Azure roles and asset weaknesses into identity attack paths; each high or critical path is a finding."""
        from ..identity_paths import build
        try:
            res = build(self.hub)
        except Exception as e:
            self.error = f'identity paths: {type(e).__name__}: {e}'
            return 0, 0
        prev = self.identity_paths
        ok = bool(res['sources'].get('rbac')) and any(not i['dormant'] for i in res['identities'])
        if not ok and prev and prev.get('paths'):
            # roles or patterns could not be read this time (Azure unreachable): keep the last good paths and findings
            prev = dict(prev, stale=True, stale_reason='Azure roles or behaviour patterns could not be read on the last rebuild')
            self.identity_paths = prev
            return 0, len(prev['paths'])
        if not ok:
            self.identity_paths = dict(res, paths=[], counts=dict(res['counts'], paths=0, critical=0, high=0), stale=True, stale_reason='Azure roles or behaviour patterns are not available yet')
            return 0, 0
        self.identity_paths = res
        live = set()
        new = 0
        for p in res['paths']:
            if p['severity'] not in ('critical', 'high'):
                continue
            live.add(p['key'])
            chain = ' -> '.join(s['title'] for s in p['steps'])
            detail = (f"Path (score {p['score']}): {chain}. Why: {'; '.join(p['reasons']) or 'privileged access to a weak asset'}. "
                      f"Break it: {'; '.join(p['cut'][:3])}.")
            ent = {'user': p['identity'], 'resource': p['asset']}
            row = self.store.one('SELECT id, severity, status FROM findings WHERE key=?', (p['key'],))
            if row is None:
                new += bool(self.hub.finding(self, 'attack-path', p['key'], f"{p['identity_label']} -> {p['asset']}: {p['steps'][3]['title'][:90]}",
                                             p['severity'], ent, detail))
            else:
                self.store.x('UPDATE findings SET severity=?, detail=?, status=? WHERE id=?',
                             (p['severity'], detail, 'open' if row['status'] in ('open', 'closed') else row['status'], row['id']))
        for f in self.store.q("SELECT id, key FROM findings WHERE status='open' AND key LIKE 'ipath:%'"):
            if f['key'] not in live:                       # the chain no longer holds (patched, role removed, exposure fixed)
                self.store.x("UPDATE findings SET status='closed' WHERE id=?", (f['id'],))
        return new, len(res['paths'])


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
