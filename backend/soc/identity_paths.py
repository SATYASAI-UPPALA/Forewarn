"""Identity x vulnerability attack paths.

Joins what each identity normally does (Identity and Behaviour Agent), what it can reach (Azure RBAC roles and
the machines and resources it has actually used), and what is weak on those assets (open CVEs from the
Vulnerability Scanner, Defender / NSG / storage exposures, internet exposure, probing seen in the flow logs).
Each joined chain is one path:

    Identity  ->  Access  ->  Asset  ->  Weakness  ->  Impact

Two directions are modelled:
  * insider / stolen identity: an identity with power over a weak asset (the asset is the way in, or the prize)
  * outside-in entry: a weak, internet-facing asset where a privileged identity works, so compromising the
    asset exposes that identity's session and, through its roles, everything it can reach
"""
import math
import re
import time

# Built-in roles, by what they let a holder do on the assets in their scope
GRANT = {'owner', 'user access administrator', 'role based access control administrator'}
CONTROL = {'owner', 'contributor', 'virtual machine contributor', 'classic virtual machine contributor'}
LOGIN = {'virtual machine administrator login', 'virtual machine user login', 'virtual machine local user login'}
DATA = re.compile(r'storage .*data (owner|contributor)|key vault (administrator|secrets officer|secrets user|crypto officer|certificates officer)|'
                  r'cognitive services (contributor|user|openai contributor|openai user)|cosmos db .*contributor|sql (db|server) contributor', re.I)

CROWN = re.compile(r'microsoft\.(keyvault|storage|sql|documentdb|cognitiveservices|dbfor)', re.I)
SEV_W = {'critical': 0.9, 'high': 0.7, 'medium': 0.4, 'low': 0.2}
GUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)


def _rg(rid):
    m = re.search(r'/resourcegroups/([^/]+)', rid or '', re.I)
    return m.group(1).lower() if m else None


def _covers(scope, rid):
    s, r = (scope or '').lower().rstrip('/'), (rid or '').lower()
    return bool(s) and (r == s or r.startswith(s + '/'))


def _label(name):
    return f'App {name[:8]}…' if GUID.match(name or '') else name


def _sev(score):
    return 'critical' if score >= 70 else 'high' if score >= 50 else 'medium' if score >= 30 else 'low'


def _identities(hub):
    """Every identity with a behaviour pattern, plus every RBAC principal without one (dormant)."""
    beh = hub.agents.get('behaviour')
    out, by_oid = {}, {}
    if beh is not None:
        with beh.lock:
            base = {k[5:]: dict(v) for k, v in beh.base.items() if k.startswith('user:')}
            flagged = list(beh.flagged_log)
        need = hub.cfg.get('baseline_min_observations', 5)
        for name, u in base.items():
            deps = [f for f in flagged if f.get('user') == name]
            rec = dict(id=name, label=_label(name), kind=beh.kind_of(name, u.get('type')), records=u.get('n', 0), ready=u.get('n', 0) >= need,
                       hours=[h for h, c in enumerate(u.get('hours') or []) if c], addresses=len(u.get('ips') or {}), countries=sorted(u.get('countries') or {}),
                       last=u.get('last'), first=u.get('first'), hosts=sorted(u.get('hosts') or {}), resources=sorted(u.get('resources') or {}),
                       oids=sorted(u.get('oids') or {}), departures=len(deps), departure_texts=[t for f in deps[-3:] for t in f.get('items', [])][-3:],
                       roles=[], dormant=False)
            out[name] = rec
            for o in rec['oids']:
                by_oid[o.lower()] = rec
    return out, by_oid


def _roles(az):
    defs = az.role_definitions() or {}
    res = {}
    for ra in az.role_assignments() or []:
        p = ra.get('properties') or {}
        pid = (p.get('principalId') or '').lower()
        if not pid:
            continue
        rname = defs.get((p.get('roleDefinitionId') or '').lower()) or (p.get('roleDefinitionId') or '').split('/')[-1]
        res.setdefault(pid, dict(type=p.get('principalType'), roles=[]))['roles'].append(dict(role=rname, scope=p.get('scope') or ''))
    return res


def _assets(hub):
    """Assets with something weak on them: open CVEs, exposure findings, internet exposure, probing."""
    prev = getattr(hub, 'prevent', None)
    kg = prev.kg if prev else None
    store = hub.store
    exposures = {}
    for f in store.q("SELECT id, agent, kind, key, title, severity, entities FROM findings WHERE status='open' AND kind!='attack-path'"):
        ents = f['entities'] if isinstance(f['entities'], dict) else {}
        name = ents.get('resource') or ents.get('host')
        if name and f['agent'] in ('Vulnerability and Exposure Agent', 'Asset and Telemetry Agent') and str(f['key']).startswith('az:'):
            exposures.setdefault(str(name).lower(), []).append(dict(id=f['id'], title=f['title'], severity=f['severity']))
    mon = getattr(hub, 'netmon', None)
    probed = {}
    for a in list(getattr(mon, 'anomalies', []) or [])[-200:]:
        for k in ('dst', 'host'):
            if a.get(k):
                probed[str(a[k]).lower()] = probed.get(str(a[k]).lower(), 0) + 1
    pips = {k.lower(): (v or {}).get('pip') for k, v in (getattr(mon, 'inventory', {}) or {}).items()}
    out = {}
    for aid, inv in (prev.inventory.items() if prev else []):
        if not aid.startswith('az:') or not inv.get('cloud_id'):
            continue
        name = aid[3:]
        d = kg.g.nodes.get(aid, {}) if kg else {}
        rid = inv['cloud_id']
        vulns = [v for v in d.get('vulns', []) if v.get('status') == 'open']
        vulns.sort(key=lambda v: (-(1 if v.get('kev') else 0), -float(v.get('cvss') or 0)))
        exp = exposures.get(name.lower(), [])
        public = bool(d.get('public')) or bool(pips.get(name.lower()))
        weak = bool(vulns or exp)
        out[rid.lower()] = dict(id=aid, name=name, rid=rid, rg=_rg(rid), type=d.get('type') or 'service', label=d.get('label') or name,
                                crown=bool(CROWN.search(rid)) or bool(d.get('critical')), public=public, probed=probed.get(name.lower(), 0),
                                vulns=vulns, kev=[v for v in vulns if v.get('kev')], critical_vulns=sum(1 for v in vulns if v.get('severity') == 'Critical'),
                                missing=d.get('missing_updates'), exposures=sorted(exp, key=lambda x: -SEV_W.get(x['severity'], 0.3)), weak=weak,
                                owner=inv.get('owner'), build=d.get('os_build'))
    return out


def _weakness(a):
    """The strongest weakness on an asset, 0..1, and how to describe and fix it."""
    best = (0.0, None, None, None)
    if a['vulns']:
        v = a['vulns'][0]
        w = (float(v.get('cvss') or 5) / 10) * (1.0 if v.get('kev') else 0.7)
        more = f" (+{len(a['vulns']) - 1} more critical)" if len(a['vulns']) > 1 else ''
        what = (f"{v['cve']}: {v.get('name') or 'vulnerability'}" + (' · exploited in the wild' if v.get('kev') else '') + more)
        best = (w, what, v.get('fix') or 'Install the latest cumulative update', dict(kind='cve', cve=v['cve'], cvss=v.get('cvss'), kev=bool(v.get('kev')),
                                                                                       count=len(a['vulns']), missing=a.get('missing')))
    for e in a['exposures'][:1]:
        w = SEV_W.get(e['severity'], 0.3)
        if w > best[0]:
            best = (w, e['title'], 'Fix the Defender recommendation: ' + e['title'], dict(kind='exposure', finding=e['id'], severity=e['severity'],
                                                                                         count=len(a['exposures'])))
    return best


def _impact(a, assets, ident=None):
    crowns = [x for x in assets.values() if x['crown'] and x['rid'] != a['rid'] and x['rg'] and x['rg'] == a['rg']]
    if a['type'] == 'host':
        users = ''
        if ident:
            users = f"; sessions of {ident['label']} on it can be stolen"
        reach = f"; from there {', '.join(c['name'] for c in crowns[:3])} in {a['rg']}" if crowns else ''
        return f"Run code on {a['name']}{users}{reach}", [c['name'] for c in crowns[:3]]
    if a['crown']:
        return f"Read or change the data in {a['name']}", [a['name']]
    if a['type'] == 'gateway':
        return f"Open network paths into {a['rg'] or 'the subscription'}", [c['name'] for c in crowns[:3]]
    return f"Take over {a['name']}", [c['name'] for c in crowns[:3]]


def build(hub):
    t0 = time.time()
    az = next((c for c in getattr(hub, 'connectors', []) if c.connected and c.name == 'Azure'), None)
    idents, by_oid = _identities(hub)
    roles = _roles(az) if az else {}
    for pid, r in roles.items():                       # join roles to patterns; principals with no pattern are dormant
        rec = by_oid.get(pid)
        if rec is None:
            rec = dict(id=pid, label=f"{r['type'] or 'Principal'} {pid[:8]}…", kind='person' if r['type'] == 'User' else 'service', records=0, ready=False,
                       hours=[], addresses=0, countries=[], last=None, first=None, hosts=[], resources=[], oids=[pid], departures=0, departure_texts=[],
                       roles=[], dormant=True, principal_type=r['type'])
            idents[pid] = rec
        rec['roles'] += r['roles']
    assets = _assets(hub)
    weak = {rid: a for rid, a in assets.items() if a['weak']}
    paths = []
    for ident in idents.values():
        rnames = {x['role'].lower() for x in ident['roles']}
        privileged = bool(rnames & (GRANT | CONTROL)) or any(DATA.search(x) for x in rnames)
        # identity risk from its pattern
        ir, why = 0.35, []
        if ident['dormant'] and privileged:
            ir += 0.35; why.append('privileged but no activity in 90 days: an unused account nobody would notice being used')
        if ident['departures']:
            ir += min(0.3, 0.1 * ident['departures']); why.append(f"{ident['departures']} departure(s) from its usual pattern")
        if ident['addresses'] >= 10:
            ir += 0.15; why.append(f"used from {ident['addresses']} different addresses")
        if ident['kind'] == 'person' and not ident['dormant']:
            ir += 0.05
        if ident['kind'] == 'service' and ident['records'] and not ident['ready']:
            why.append('too little history to judge its behaviour')
        ir = min(1.0, ir)
        for rid, a in weak.items():
            access, strength = [], 0.0
            for x in ident['roles']:
                rl = x['role'].lower()
                if not _covers(x['scope'], rid):
                    continue
                scope = 'subscription' if x['scope'].rstrip('/').count('/') <= 2 else x['scope'].rstrip('/').split('/')[-1]
                if rl in CONTROL:
                    access.append(f"{x['role']} on {scope}"); strength = max(strength, 1.0)
                elif rl in GRANT:
                    access.append(f"{x['role']} on {scope} (can grant itself more)"); strength = max(strength, 0.9)
                elif rl in LOGIN and a['type'] == 'host':
                    access.append(f"{x['role']} on {scope}"); strength = max(strength, 0.8)
                elif DATA.search(rl) and a['crown']:
                    access.append(f"{x['role']} on {scope}"); strength = max(strength, 0.8)
            used = a['name'] in ident['hosts'] or any(r_.endswith('/' + a['name'].lower()) or r_ == rid for r_ in ident['resources'])
            if used:
                access.append('has used it (seen in its activity)'); strength = max(strength, 0.7) if strength else 0.7
            if not access:
                continue
            w, what, fix, wd = _weakness(a)
            if not what:
                continue
            impact, reach = _impact(a, assets, ident if (used and a['type'] == 'host') else None)
            boost = 1 + (0.25 if a['public'] else 0) + (0.2 if a['probed'] else 0) + (0.15 if reach else 0)
            score = round(100 * min(1.0, ir * strength * w * boost * 1.2))
            direction = 'outside-in' if (a['public'] and used and a['type'] == 'host') else 'identity'
            reasons = list(why)
            if a['public']:
                reasons.append(f"{a['name']} is reachable from the internet")
            if a['probed']:
                reasons.append(f"{a['probed']} probe(s) against {a['name']} in the flow logs")
            if wd.get('kev'):
                reasons.append(f"{wd['cve']} is being exploited in the wild")
            if reach:
                reasons.append(f"crown-jewel data next to it: {', '.join(reach)}")
            cut = []
            if ident['dormant'] and privileged:
                cut.append(f"Remove the unused role(s) from {ident['label']}")
            cut.append(fix)
            if a['public'] and a['type'] == 'host':
                cut.append(f"Close internet access to {a['name']} (use Bastion or just-in-time access)")
            if ident['kind'] == 'person' and not ident['dormant'] and strength >= 0.9:
                cut.append(f"Require MFA / privileged access workstation for {ident['label']}")
            steps = [
                dict(kind='identity', title=ident['label'], sub=('No activity in 90 days' if ident['dormant'] else
                     f"{ident['records']} records · {ident['addresses']} addresses · {len(ident['hours'])} active hours"),
                     flags=(['dormant'] if ident['dormant'] else []) + (['departures'] if ident['departures'] else []) + ([ident['kind']])),
                dict(kind='access', title=access[0], sub='; '.join(access[1:3]) or ('privileged' if strength >= 0.9 else 'can act on it')),
                dict(kind='asset', title=a['name'], sub=' · '.join(filter(None, [a['type'], 'internet-facing' if a['public'] else None,
                                                                                 f"probed {a['probed']}x" if a['probed'] else None, f"rg {a['rg']}" if a['rg'] else None])),
                     flags=(['public'] if a['public'] else []) + (['probed'] if a['probed'] else [])),
                dict(kind='weakness', title=what, sub=(f"{wd['count']} critical/exploited CVEs open · {wd.get('missing') or 0} missing fixes" if wd['kind'] == 'cve'
                                                         else f"{wd['count']} open exposure finding(s)"), flags=['kev'] if wd.get('kev') else []),
                dict(kind='impact', title=impact, sub=f"reaches {', '.join(reach)}" if reach else ''),
            ]
            paths.append(dict(key=f"ipath:{ident['id']}:{a['name']}", identity=ident['id'], identity_label=ident['label'], asset=a['name'], score=score,
                              severity=_sev(score), direction=direction, steps=steps, reasons=reasons, cut=cut, weakness=wd, identity_risk=round(ir, 2),
                              access_strength=strength))
    paths.sort(key=lambda p: -p['score'])
    ids_out = sorted(({k: v for k, v in i.items() if k not in ('resources',)} for i in idents.values()), key=lambda i: (i['dormant'], -i['records']))
    assets_out = sorted(({k: v for k, v in a.items() if k != 'vulns'} | dict(top_vuln=(a['vulns'][0]['cve'] if a['vulns'] else None), vulns=len(a['vulns']))
                         for a in weak.values()), key=lambda a: (-len(a['kev']), -a['vulns'], -len(a['exposures'])))
    for a in assets_out:
        a['kev'] = len(a['kev'])
    return dict(generated=time.time(), took=round(time.time() - t0, 2), paths=paths, identities=ids_out, assets=assets_out,
                counts=dict(paths=len(paths), critical=sum(p['severity'] == 'critical' for p in paths), high=sum(p['severity'] == 'high' for p in paths),
                            identities=len({p['identity'] for p in paths}), assets=len({p['asset'] for p in paths}),
                            dormant_privileged=sum(1 for i in idents.values() if i['dormant'] and ({x['role'].lower() for x in i['roles']} & (GRANT | CONTROL)))),
                sources=dict(behaviour=bool(hub.agents.get('behaviour')), rbac=bool(roles), scanner=any(a['vulns'] for a in assets.values()),
                             exposure=any(a['exposures'] for a in assets.values())))
