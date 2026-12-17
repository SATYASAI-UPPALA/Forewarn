"""The short-lived agents. The orchestrator creates one for a single job; it ends when the job does."""
import re
import time
from collections import defaultdict

from . import prompts as P
from .base import BOOL, STR, ShortLived, brief, entity_values, enum, link_values, said, schema

CVE = re.compile(r'CVE-\d{4}-\d{4,7}', re.I)
HOUR, DAY = 3600, 86400
SEV_ORDER = ['low', 'medium', 'high', 'critical']
SEV_WEIGHT = {'critical': 0.5, 'high': 0.35, 'medium': 0.2, 'low': 0.1}
VERDICT_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': ['verdict', 'confidence', 'reason'], 'properties': {
    'verdict': {'type': 'string', 'enum': ['true_positive', 'needs_investigation', 'benign']},
    'confidence': {'type': 'number'}, 'reason': {'type': 'string'}}}
ASSESS_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': ['supports', 'assessment'], 'properties': {'supports': {'type': 'boolean'}, 'assessment': {'type': 'string'}}}
HUNT_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': ['reviews'], 'properties': {'reviews': {'type': 'array', 'items': {'type': 'object', 'additionalProperties': False, 'required': ['index', 'priority', 'note'], 'properties': {
    'index': {'type': 'integer'}, 'priority': {'type': 'string', 'enum': ['low', 'medium', 'high']}, 'note': {'type': 'string'}}}}}}
PATCH_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': ['steps', 'rollback', 'risk'], 'properties': {
    'steps': {'type': 'string'}, 'rollback': {'type': 'string'}, 'risk': {'type': 'string', 'enum': ['low', 'medium', 'high']}}}
ALERT_FIELDS = ('id', 'ts', 'source', 'rule', 'severity', 'category', 'title', 'description', 'entities', 'verdict')
REPORT_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': ['summary'], 'properties': {'summary': {'type': 'string'}}}


def related_alerts(store, alert_or_entities, since, exclude=None):
    vals = link_values(alert_or_entities)
    out = {}
    for v in vals:
        for a in store.q('SELECT * FROM alerts WHERE ts>? AND entities LIKE ?', (since, f'%"{v}"%')):
            if a['id'] != exclude:
                out[a['id']] = a
    return sorted(out.values(), key=lambda a: a['ts'])


class InfraAlertValidationAgent(ShortLived):
    name = 'Infra Alert Validation Agent'
    role = 'Checks whether one infrastructure alert is real: change windows, flapping and duplicates.'
    ttl = 15

    def run(self):
        a, now = self.ctx['alert'], time.time()
        vals = entity_values(a.get('entities'))
        for w in self.hub.change_windows():
            if w['start'] <= a['ts'] <= w['end'] and (w['target'] in vals or w['target'] == '*'):
                return dict(real=False, summary=f"Expected: inside change window {w.get('ref', '')} for {w['target']}".strip())
        key = (a.get('entities') or {}).get('host') or (a.get('entities') or {}).get('resource') or ''
        recent = self.store.q('SELECT id, status FROM alerts WHERE rule=? AND ts>? AND entities LIKE ? AND id!=?', (a['rule'], now - HOUR, f'%"{key}"%', a['id'])) if key else []
        if len(recent) >= 3:
            res = dict(real=True, flapping=True, summary=f'Real, and flapping: {len(recent) + 1} times in the last hour on {key}')
        elif recent:
            res = dict(real=True, summary=f'Real. Seen {len(recent)} other time(s) in the last hour on {key}')
        else:
            res = dict(real=True, summary='Real: no change window covers it and it is not a repeat')
        # the model names the likely cause; it cannot mark a real alert as not real
        v = self.think(P.INFRA_VALIDATION, lambda: dict(alert=brief(a), repeats_last_hour=len(recent),
                                                        same_host_last_day=[brief(r) for r in related_alerts(self.store, a.get('entities'), now - DAY, a['id'])[-15:]]),
                       schema(likely_cause=enum('capacity', 'failure', 'misconfiguration', 'possible_attack', 'unknown'), note=STR))
        if v:
            res['likely_cause'] = v['likely_cause']
            res['summary'] += f". Likely cause: {v['likely_cause'].replace('_', ' ')}. {said(v)}"
        return res


class TriageAgent(ShortLived):
    name = 'Triage Agent'
    role = 'Enriches one alert and gives a verdict with a confidence.'
    ttl = 60

    def run(self):
        a, hub = self.ctx['alert'], self.hub
        e = a.get('entities') or {}
        text = a.get('title', '') + ' ' + a.get('description', '')
        kev = [k for k in (hub.call('intel', 'kev_lookup', c) for c in set(CVE.findall(text))) if k]
        ip = hub.call('intel', 'address_history', e['ip']) if e.get('ip') else None
        rel = related_alerts(self.store, e, time.time() - DAY, a['id'])
        enrich = dict(decoy=self.ctx.get('decoy'), false_positive=self.ctx.get('fp'), deviations=self.ctx.get('deviations', []),
                      exploited_cves=kev, address_history=ip, related_alerts_24h=len(rel),
                      related_malicious=sum(r['verdict'] == 'true_positive' for r in rel),
                      known_attack_patterns=[dict(case=p['case'], summary=p['summary']) for p in self.ctx.get('known', [])])
        v = hub.llm.ask(P.TRIAGE, dict(alert={k: a[k] for k in ('source', 'rule', 'severity', 'category', 'title', 'description', 'entities')}, enrichment=enrich),
                        VERDICT_SCHEMA, self.name)
        by = 'model'
        if not v:
            v, by = self.rules(a, enrich), 'rules'
        if enrich['decoy']:   # a decoy touch is hostile by definition; the model cannot talk it down
            v = dict(verdict='true_positive', confidence=max(0.95, v.get('confidence', 0)), reason=f"Touched the decoy \"{enrich['decoy']}\", which nothing legitimate uses.")
        v['confidence'] = max(0.0, min(1.0, float(v['confidence'])))
        return dict(**v, decided_by=by, enrichment=enrich, summary=f"{v['verdict'].replace('_', ' ')} ({v['confidence']:.2f}, by {by}): {v['reason']}")

    @staticmethod
    def rules(a, en):
        score, why = SEV_WEIGHT.get(a['severity'], 0.2), [f"{a['severity']} severity"]
        if en['deviations']:
            score += 0.15 * min(2, len(en['deviations'])); why.append(en['deviations'][0])
        if en['address_history'] and en['address_history']['malicious']:
            score += 0.15; why.append('the address was malicious before')
        if en['related_alerts_24h'] >= 2:
            score += 0.15; why.append(f"{en['related_alerts_24h']} related alerts in 24 hours")
        if en['related_malicious']:
            score += 0.15; why.append('a related alert was confirmed malicious')
        if en.get('known_attack_patterns'):
            score += 0.15; why.append(f"the same rule fired in a confirmed attack ({en['known_attack_patterns'][-1]['case']})")
        if en['exploited_cves']:
            score += 0.2; why.append(f"{en['exploited_cves'][0]['cve']} is being exploited in the wild")
        fp = (en['false_positive'] or {}).get('score', 0)
        if fp:
            score -= 0.4 * fp; why.append('history suggests it is often harmless')
        score = max(0.0, min(1.0, score))
        verdict = 'true_positive' if score >= 0.6 else 'needs_investigation' if score >= 0.35 else 'benign'
        conf = score if verdict == 'true_positive' else 1 - score if verdict == 'benign' else 0.5
        return dict(verdict=verdict, confidence=round(conf, 2), reason='Rule score %.2f: %s.' % (score, '; '.join(why)))


class DomainInvestigatorAgent(ShortLived):
    name = 'Domain Investigator'
    role = 'Collects evidence for one case from one domain: identity, cloud, runtime, network, endpoint or email.'
    ttl = 60
    DOMAINS = {'identity': {'identity', 'email'}, 'cloud': {'cloud', 'data'}, 'runtime': {'workload', 'deception'}, 'network': {'network'},
               'endpoint': {'endpoint'}, 'email': {'email'}}

    def run(self):
        domain, a = self.ctx['domain'], self.ctx['alert']
        self.name = f'{domain.capitalize()} Investigator'
        rel = [r for r in related_alerts(self.store, a.get('entities'), time.time() - 7 * DAY, a['id']) if r['category'] in self.DOMAINS[domain]]
        day = [r for r in rel if r['ts'] > time.time() - DAY]
        evidence = [f"{r['id']}: {r['title']} ({r['verdict'] or 'unassessed'})" for r in rel[-6:]]
        if domain == 'cloud':
            for c in self.hub.connectors:
                if c.connected:
                    evidence += c.lookup(a.get('entities') or {})
        supports = any(r['verdict'] == 'true_positive' or r['severity'] in ('high', 'critical') for r in day) or len(day) >= 2
        # The model may add suspicion the rules missed. It cannot remove what the rules found.
        v = self.hub.llm.ask(P.INVESTIGATOR, dict(domain=domain, alert={k: a.get(k) for k in ALERT_FIELDS}, cloud_records=evidence[len(rel[-6:]):],
                                                  related_signals=[{k: r[k] for k in ALERT_FIELDS} for r in rel[-25:]]), ASSESS_SCHEMA, self.name)
        if v:
            supports = supports or bool(v['supports'])
            evidence.append('Assessment by the model: ' + str(v['assessment'])[:500])
            return dict(domain=domain, supports=supports, evidence=evidence, assessed_by='model',
                        summary=f"{len(rel)} related {domain} signals in 7 days. " + ('Supports compromise. ' if supports else 'Does not support compromise. ') + str(v['assessment'])[:500])
        return dict(domain=domain, supports=supports, evidence=evidence,
                    summary=f"{len(rel)} related {domain} signals in 7 days, {len(day)} in the last 24 hours. " + ('Supports compromise.' if supports else 'Nothing that supports compromise.'))


class ThreatHuntAgent(ShortLived):
    name = 'Threat Hunt Agent'
    role = 'Runs one hunt over stored telemetry and reports what it found.'
    mode = 'proactive'
    ttl = 60

    def run(self):
        h, since = self.ctx['hypothesis'], time.time() - DAY
        rows = self.store.q('SELECT * FROM alerts WHERE ts>?', (time.time() - 7 * DAY,))
        hits = []
        if h in ('one-address-many-users', 'one-user-many-hosts'):
            a, b = ('ip', 'user') if h == 'one-address-many-users' else ('user', 'host')
            groups = defaultdict(set)
            for r in rows:
                e = r['entities']
                if r['ts'] > since and e.get(a) and e.get(b):
                    groups[e[a]].add(e[b])
            hits = [(k, {a: k}, f'{k} touched {len(v)} different {b}s in 24 hours: ' + ', '.join(sorted(map(str, v))[:6])) for k, v in groups.items() if len(v) >= 5]
        elif h == 'slow-repeat-offender':
            days = defaultdict(set)
            for r in rows:
                if r['verdict'] != 'true_positive' and r['entities'].get('ip'):
                    days[r['entities']['ip']].add(int(r['ts'] // DAY))
            hits = [(k, {'ip': k}, f'{k} raised alerts on {len(v)} separate days this week, none confirmed') for k, v in days.items() if len(v) >= 3]
        elif h == 'exploited-cve-mentioned':
            for r in rows:
                if r['verdict'] != 'true_positive':
                    for c in set(CVE.findall(r['title'] + ' ' + (r['description'] or ''))):
                        if self.hub.call('intel', 'kev_lookup', c):
                            hits.append((f"{c}:{r['entities'].get('host', '')}", r['entities'], f"{r['id']} mentions {c}, which is in the exploited catalogue, and was not confirmed malicious"))
        elif h == 'sibling-exposure':
            src_rule = self.ctx.get('rule', '')
            src_cat = self.ctx.get('category', '')
            src_host = self.ctx.get('host', '')
            for r in rows:
                h_other = (r['entities'] or {}).get('host')
                if h_other and h_other != src_host and (r['rule'] == src_rule or r['category'] == src_cat):
                    hits.append((f"sib:{h_other}:{r['id']}", r['entities'], f"Sibling host {h_other} raised related {r['category']} alert {r['id']} ({r['rule']})"))
        reviews = {}
        if hits:   # the model ranks the hits and says what to check first; every hit is still recorded
            v = self.hub.llm.ask(P.HUNT, dict(hypothesis=h, hits=[dict(index=i, entities=e, detail=d) for i, (_, e, d) in enumerate(hits[:20])]),
                                 HUNT_SCHEMA, self.name, effort='medium')
            reviews = {r['index']: r for r in (v or {}).get('reviews', []) if isinstance(r.get('index'), int) and 0 <= r['index'] < len(hits)}
        for i, (key, ent, detail) in enumerate(hits):
            r = reviews.get(i)
            self.hub.finding(self, 'hunt', f'hunt:{h}:{key}', f'Hunt hit ({h.replace("-", " ")})', r['priority'] if r else 'medium', ent,
                             detail + (' Review by the model: ' + str(r['note'])[:300] if r else ''))
        return dict(hits=len(hits), summary=f'{len(hits)} hit(s) across {len(rows)} alerts from the last 7 days')


class ExposureValidationAgent(ShortLived):
    name = 'Exposure Validation Agent'
    role = 'Checks whether one reported weakness is reachable and likely to be exploited here.'
    mode = 'proactive'
    ttl = 30

    def run(self):
        from ..knowledge_graph import compute_contextual_risk, query_entity_context
        f = self.ctx['finding']
        asset = (f['entities'] or {}).get('host') or (f['entities'] or {}).get('resource')
        item = next((i for i in self.cfg.get('inventory', []) + self.store.mem_get('Vulnerability and Exposure Agent', 'inventory', []) if i['asset'] == asset), {})
        cve = (CVE.findall(f['title']) or [None])[0]
        epss = self.hub.call('intel', 'epss', cve) if cve else None
        kg_ctx = query_entity_context(self.hub, f.get('entities'))
        facing = bool(item.get('internet_facing')) or any('exposes' in n or 'easm' in n for n in kg_ctx.get('neighbors', []))
        crit = (asset in self.cfg.get('critical_assets', [])) or bool(kg_ctx.get('crown_jewel_touched'))
        sev_v = {'critical': 0.95, 'high': 0.78, 'medium': 0.55, 'low': 0.25}.get(f.get('severity', 'medium'), 0.55)
        if epss is not None:
            sev_v = max(sev_v, float(epss))
        ctx_risk = compute_contextual_risk(
            V=sev_v,
            E=0.92 if facing else 0.2,
            P=0.82 if kg_ctx.get('choke_point_chains', 0) else 0.35,
            B=0.65 if kg_ctx.get('attack_chains') else 0.15,
            I=0.95 if crit else 0.35,
            C=0.25 if facing else 0.65,
        )
        sev = ctx_risk['severity']
        note = (
            f"Contextual Risk R={ctx_risk['score']}/100 ({sev}). "
            f"Internet-facing: {'yes' if facing else 'no or unknown'}. Critical/Crown Jewel: {'yes' if crit else 'no'}. "
            + (f"Knowledge Graph neighbors: {len(kg_ctx.get('neighbors', []))}. " if kg_ctx.get('neighbors') else '')
            + (f'EPSS {epss:.2f}.' if epss is not None else 'EPSS not available.')
        )
        v = self.think(P.EXPOSURE_VALIDATION, lambda: dict(finding={k: f[k] for k in ('kind', 'title', 'entities', 'detail')}, internet_facing=facing,
                                                           critical_asset=crit, contextual_risk=ctx_risk, knowledge_graph=kg_ctx, exploitation_probability=epss, rating_from_rules=sev),
                       schema(severity=enum(*SEV_ORDER), note=STR))
        if v:   # the model may raise the rating, never lower it
            sev = max(sev, v['severity'], key=SEV_ORDER.index)
            note += ' ' + said(v)
        self.store.update('findings', f['id'], severity=sev, detail=f['detail'] + ' Validation: ' + note)
        return dict(severity=sev, summary=f'Rated {sev}. {note}')


class PatchPlannerAgent(ShortLived):
    name = 'Patch Planner Agent'
    role = 'Writes the fix and the rollback for one finding and asks for approval.'
    mode = 'proactive'
    ttl = 30
    ROUTES = {'vulnerability': ('Vendor patch', 'Snapshot the host first; restore the snapshot if health checks fail'),
              'exposure': ('Configuration change', 'Record the current rule or policy; re-apply it if the service breaks')}

    def run(self):
        from ..knowledge_graph import query_entity_context
        f = self.ctx['finding']
        route, rollback = self.ROUTES.get(f['kind'], ('Manual review', 'No change is made'))
        target = (f['entities'] or {}).get('host') or (f['entities'] or {}).get('resource') or f['id']
        kg_ctx = query_entity_context(self.hub, f.get('entities'))
        choke_hint = f" Knowledge Graph choke point cutting {kg_ctx['choke_point_chains']} chain(s)." if kg_ctx.get('choke_point_chains') else ''
        owner_hint = f" Owner: {', '.join(kg_ctx['owners'])}." if kg_ctx.get('owners') else ''
        plan = f'Route: {route}. Steps: test in staging, apply to {target}, rescan. Rollback: {rollback}.{choke_hint}{owner_hint}'
        v = self.hub.llm.ask(P.PATCH, dict(finding={k: f[k] for k in ('kind', 'title', 'severity', 'entities', 'detail')}, target=target,
                                           knowledge_graph=kg_ctx, default_route=route, default_rollback=rollback), PATCH_SCHEMA, self.name, effort='medium')
        if v:   # the plan is text for the approver to read; applying a patch still always needs a person
            plan = f"Route: {route}. Steps: {str(v['steps'])[:900]} Rollback: {str(v['rollback'])[:400]} Risk of making the change: {v['risk']}."
        self.store.update('findings', f['id'], detail=f['detail'] + ' Plan: ' + plan)
        self.hub.request_action('apply_patch', target, f"{f['id']}: {f['title']}. {plan}", None, 1.0)
        return dict(summary=plan)


class ContainmentAgent(ShortLived):
    name = 'Containment Agent'
    role = 'Carries out one approved action through the tool gateway, then ends.'
    ttl = 60

    def run(self):
        r = self.hub.gateway.execute(self.ctx['action'], self.ctx['target'], self.case_id, self.ctx['allowed_by'])
        summary = f"{self.ctx['action']} on {self.ctx['target']}: {r['result']}"
        # asked after the action has run, so the model can neither delay nor alter it
        v = self.think(P.CONTAINMENT, lambda: dict(action=self.ctx['action'], target=self.ctx['target'], dry_run=r.get('mode') == 'dry-run', result=r['result'],
                                                   case=self.case_id and self.store.one('SELECT title, category, severity, summary FROM cases WHERE id=?', (self.case_id,))))
        if v:
            summary += '. What to watch: ' + said(v, n=600)
        return dict(action_id=r['id'], result=r['result'], summary=summary)


class VerificationAgent(ShortLived):
    name = 'Verification Agent'
    role = 'Checks one action after it ran. It is independent of the agent that made the change.'
    ttl = 30

    def run(self):
        act = self.store.one('SELECT * FROM actions WHERE id=?', (self.ctx['action_id'],))
        if act['result'] == 'failed':
            return dict(verified=False, summary=f"Failed: {act['detail']}")
        if act['mode'] == 'dry-run':
            return dict(verified=None, summary='Not verifiable: the action was a dry run, so nothing changed')
        later = self.store.one('SELECT COUNT(*) n FROM alerts WHERE ts>? AND entities LIKE ?', (act['ts'], f'%"{act["target"]}"%'))['n']
        res = dict(verified=later == 0, summary='No new alerts for the target since the action' if not later else f'{later} new alert(s) for the target since the action')
        v = self.think(P.VERIFICATION, lambda: dict(action={k: act[k] for k in ('action', 'target', 'ts', 'result')}, alerts_since=[brief(a) for a in self.store.q(
            'SELECT * FROM alerts WHERE ts>? ORDER BY ts DESC LIMIT 30', (act['ts'],))]), schema(concern=BOOL, note=STR))
        if v:
            if v['concern']:   # the model may withdraw a pass, never grant one
                res['verified'] = False
            res['summary'] += '. Review: ' + said(v)
        return res


class CaseReportAgent(ShortLived):
    name = 'Case Report Agent'
    role = 'Writes the closing report for one case.'
    ttl = 90

    def run(self):
        c = self.store.one('SELECT * FROM cases WHERE id=?', (self.case_id,))
        alerts = self.store.q('SELECT id, ts, source, rule, severity, title, verdict, reason FROM alerts WHERE case_id=? ORDER BY ts', (self.case_id,))
        acts = self.store.q('SELECT action, target, mode, allowed_by, result FROM actions WHERE case_id=? ORDER BY ts', (self.case_id,))
        r = self.hub.llm.ask(P.REPORT, dict(case=c, alerts=alerts, actions=acts), REPORT_SCHEMA, self.name, effort='medium')
        text = r['summary'] if r else (
            f"{c['title']}. Verdict: {(c['verdict'] or 'undetermined').replace('_', ' ')}. {len(alerts)} alert(s) from "
            f"{', '.join(sorted({a['source'] for a in alerts}))}. Actions: "
            + ('; '.join(f"{a['action']} on {a['target']} ({a['result']}, allowed by {a['allowed_by']})" for a in acts) or 'none') + '.')
        self.store.update('cases', self.case_id, report=text)
        return dict(summary=text)


ZERO_DAY_SCHEMA = schema(mitigation=STR, rollback=STR, check_siblings=STR)


class ZeroDayMitigationAgent(ShortLived):
    name = 'Zero-Day Mitigation Agent'
    role = 'Designs a reversible virtual patch and identifies sibling assets when a confirmed threat has no CVE.'
    ttl = 45

    def run(self):
        from ..knowledge_graph import query_entity_context
        a = self.ctx['alert']
        e = a.get('entities') or {}
        target = e.get('host') or e.get('resource') or e.get('ip') or e.get('user') or self.case_id
        assets = self.store.mem_get('Asset and Telemetry Agent', 'assets', {})
        kg_ctx = query_entity_context(self.hub, e)
        prefix = str(target).rsplit('-', 1)[0] if '-' in str(target) else str(target)
        siblings = sorted(k for k in assets if k != target and prefix and prefix in k)[:10]

        if a['category'] in ('workload', 'endpoint', 'deception'):
            mitigation = f"Deploy temporary WAF/egress block on {target}, restrict outbound traffic, and disable the abused endpoint until vendor patch exists."
            rollback = f"Remove the temporary WAF/egress rule for {target} after clean-image rebuild and vendor patch verification."
        elif a['category'] == 'network':
            mitigation = f"Apply temporary ingress/egress deny rule for {e.get('ip') or target} and rate-limit the targeted port."
            rollback = f"Delete the temporary firewall rule once traffic normalizes and exposure is patched."
        else:
            mitigation = f"Apply temporary least-privilege restriction and conditional access block on {target} until root flaw is patched."
            rollback = f"Restore previous policy/role rule for {target} after vendor fix verification."
        kg_neighbors = kg_ctx.get('neighbors', [])
        sib_note = (f"Check sibling assets ({', '.join(siblings)}) " if siblings else 'Hunt peer hosts ') + (
            f"and Knowledge Graph neighbors ({'; '.join(kg_neighbors[:4])}) for matching behavior." if kg_neighbors else 'for matching rule/process activity.'
        )

        v = self.think(
            P.ZERO_DAY,
            lambda: dict(
                case_id=self.case_id,
                alert=brief(a),
                investigations=self.ctx.get('investigations', []),
                target=target,
                sibling_candidates=siblings,
                knowledge_graph=kg_ctx,
            ),
            ZERO_DAY_SCHEMA,
            effort='medium',
        )
        if v:
            mitigation = str(v.get('mitigation') or mitigation)[:500]
            rollback = str(v.get('rollback') or rollback)[:300]
            sib_note = str(v.get('check_siblings') or sib_note)[:300]

        self.hub.finding(
            self,
            'zero-day-watch',
            f'zeroday:{self.case_id}:{target}',
            f'Virtual patch active on {target} (no CVE yet)',
            a.get('severity', 'high'),
            {'host': e.get('host'), 'resource': e.get('resource'), 'ip': e.get('ip')},
            f"Mitigation: {mitigation} Rollback: {rollback} Siblings: {sib_note}",
        )
        return dict(target=target, mitigation=mitigation, rollback=rollback, siblings=siblings,
                    summary=f"Virtual patch planned for {target} (pending vendor CVE): {mitigation}")
