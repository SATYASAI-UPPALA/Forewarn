"""Unified Security Knowledge Graph built from continuous Asset Discovery,
Findings, Alerts, Cases, and Knowledge Base lessons — feeding all SOC agents.
"""
import json
import time
from collections import Counter, defaultdict

from .discovery import run_discovery_cycle, scope_discovery


CANONICAL_REL = {
    'exposes': 'ASSET_EXPOSED_TO_INTERNET',
    'impacts': 'EVENT_OBSERVED_ON_ASSET',
    'acts_on': 'IDENTITY_HAS_ACCESS_TO_ASSET',
    'guards': 'CONTROL_BREAKS_ATTACK_PATH',
    'monitors': 'EVENT_OBSERVED_ON_ASSET',
    'deployed_on': 'ASSET_CONNECTED_TO_ASSET',
    'monitored_by': 'ASSET_CONNECTED_TO_ASSET',
    'has_vuln': 'ASSET_HAS_VULNERABILITY',
    'technique': 'TECHNIQUE_TARGETS_ASSET_TYPE',
    'reaches_crown': 'ATTACK_PATH_REACHES_CRITICAL_ASSET',
}

MITRE_RULES = [
    ('rdp', 'T1021.001', 'Remote Desktop Protocol Exposure'),
    ('3389', 'T1021.001', 'Remote Desktop Protocol Exposure'),
    ('storage', 'T1530', 'Data from Cloud Storage'),
    ('public', 'T1190', 'Exploit Public-Facing Application'),
    ('role', 'T1078.004', 'Valid Cloud Accounts & RBAC'),
    ('privileged', 'T1078.004', 'Valid Cloud Accounts & RBAC'),
    ('foundry', 'T1190', 'Exposed AI / Cognitive Endpoint'),
    ('shell', 'T1059.004', 'Command & Scripting Interpreter'),
]


def compute_contextual_risk(V=0.5, E=0.3, P=0.2, B=0.0, I=0.4, C=0.3):
    """Contextual risk model: R = f(V, E, P, B, I, C) normalized 0..100.

    V: vulnerability severity & exploitability (0..1)
    E: internet exposure & reachability (0..1)
    P: privilege & RBAC access relationships (0..1)
    B: behavioural anomaly evidence (0..1)
    I: business impact / crown jewel criticality (0..1)
    C: existing preventive control strength (0..1)
    """
    clamp = lambda x: max(0.0, min(1.0, float(x)))
    v, e, p, b, i, c = clamp(V), clamp(E), clamp(P), clamp(B), clamp(I), clamp(C)
    base = 0.24 * v + 0.22 * e + 0.18 * p + 0.16 * b + 0.20 * i
    mitigated = base * (1.0 - 0.35 * c)
    score = round(max(1.0, min(100.0, mitigated * 100.0)), 1)
    sev = 'critical' if score >= 75 else 'high' if score >= 55 else 'medium' if score >= 35 else 'low'
    return {
        'score': score,
        'severity': sev,
        'factors': {'V': round(v, 2), 'E': round(e, 2), 'P': round(p, 2), 'B': round(b, 2), 'I': round(i, 2), 'C': round(c, 2)},
    }


def _parse_entities(raw):
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            v = json.loads(raw)
            return v if isinstance(v, dict) else {}
        except Exception:
            return {}
    return {}


def build_knowledge_graph(hub, refresh_discovery=False, scope=None):
    """Build & persist the Security Knowledge Graph from live Discovery + Findings + Cases + KB.

    With an AccountScope, build it from that account's records only and return it without saving:
    the agents always work from the full graph."""
    store = hub.store
    now = time.time()

    disc = store.mem_get('discovery', 'snapshot')
    if refresh_discovery or not disc:
        disc = run_discovery_cycle(hub, queue_hitl=False)
    if scope:
        disc = scope_discovery(disc, scope.account)
    only = lambda table: (' AND ' + scope.where(table)[0], (scope.where(table)[1],)) if scope else ('', ())

    cfg_crit = set(hub.cfg.get('critical_assets', []))
    nodes = {}
    edges = []
    seen_edges = set()

    def add_edge(src, dst, rel, weight=1, provenance='discovery', confidence=0.9):
        if not src or not dst or src == dst:
            return
        k = (src, dst, rel)
        if k in seen_edges:
            return
        seen_edges.add(k)
        edges.append({
            'from': src,
            'to': dst,
            'rel': rel,
            'canonical_rel': CANONICAL_REL.get(rel, 'ASSET_CONNECTED_TO_ASSET'),
            'weight': weight,
            'provenance': provenance,
            'confidence': round(float(confidence), 2),
            'ts': now,
        })

    # 1. Discovered Assets (8 domains) -> Graph Nodes + Structural Edges
    name_to_id = {}
    crown_jewels = set()
    for a in disc.get('assets', []):
        is_ident = a.get('domain') == 'identities'
        is_crown = (
            (
                a['name'] in cfg_crit
                or a['domain'] in ('data_assets', 'ai_assets')
                or a['criticality'] == 'Critical'
                or 'storage' in a['kind'].lower()
            )
            and not is_ident
        )
        if is_crown:
            crown_jewels.add(a['id'])
        nodes[a['id']] = {
            'id': a['id'],
            'label': a['name'],
            'node_type': 'identity' if is_ident else ('crown_jewel' if is_crown else 'asset'),
            'domain': a['domain'],
            'kind': a['kind'],
            'criticality': a['criticality'],
            'owner': a['owner'],
            'sensitivity': a['sensitivity'],
            'exposure': a['exposure'],
            'privilege_tier': a.get('privilege_tier'),
            'roles': a.get('roles') or [],
            'target_scopes': a.get('target_scopes') or [],
            'shadow': bool(a.get('shadow')),
            'risk_score': a.get('risk_score', 40),
            'crown_jewel': is_crown,
        }
        name_to_id[a['name'].lower()] = a['id']

    for e in (disc.get('graph') or {}).get('edges', []):
        if e['from'] in nodes and e['to'] in nodes:
            add_edge(e['from'], e['to'], e['rel'], weight=2)

    # Helper to match entity strings to Asset Graph Node IDs
    def match_asset_ids(ent_dict):
        hits = []
        for k, v in (ent_dict or {}).items():
            if not v or k == 'account':
                continue
            vl = str(v).strip().lower()
            if vl in name_to_id:
                hits.append(name_to_id[vl])
            else:
                for aname, aid in name_to_id.items():
                    if len(vl) >= 4 and (vl in aname or aname in vl):
                        hits.append(aid)
        return list(dict.fromkeys(hits))

    # 2. Link Open Findings onto Target Assets
    cond, args = only('findings')
    findings = store.q(f"SELECT id, title, kind, severity, entities, status FROM findings WHERE status='open' AND kind!='attack-path'{cond} ORDER BY ts DESC LIMIT 200", args)
    finding_deg = Counter()
    for f in findings:
        ent = _parse_entities(f.get('entities'))
        targets = match_asset_ids(ent)
        fid = f"fnd:{f['id']}"
        nodes[fid] = {
            'id': fid,
            'label': f['id'],
            'title': f['title'],
            'node_type': 'finding',
            'domain': f.get('kind', 'exposure'),
            'severity': f.get('severity', 'medium'),
            'risk_score': 90 if f.get('severity') == 'critical' else 78 if f.get('severity') == 'high' else 55,
            'crown_jewel': False,
        }
        for tid in targets:
            add_edge(fid, tid, 'exposes', weight=3, provenance='defender_or_scanner', confidence=0.92)
            finding_deg[tid] += 1
        title_l = (f.get('title') or '').lower()
        for kw, tid_mitre, tname in MITRE_RULES:
            if kw in title_l:
                mnode = f"mitre:{tid_mitre}"
                if mnode not in nodes:
                    nodes[mnode] = {
                        'id': mnode,
                        'label': f"{tid_mitre} · {tname}",
                        'node_type': 'technique',
                        'canonical_type': 'AttackTechnique',
                        'domain': 'mitre_attack',
                        'kind': 'MITRE ATT&CK',
                        'risk_score': 78,
                        'crown_jewel': False,
                    }
                add_edge(fid, mnode, 'technique', weight=2, provenance='mitre_mapper', confidence=0.86)
                for tid in targets[:2]:
                    add_edge(mnode, tid, 'technique', weight=2, provenance='mitre_mapper', confidence=0.82)
                break

    # 3. Link Alerts & Callers (Azure Activity / Security Actors -> Resources)
    cond, args = only('alerts')
    alerts = store.q(f"SELECT id, source, rule, severity, title, entities, case_id FROM alerts WHERE 1=1{cond} ORDER BY ts DESC LIMIT 120", args)
    for al in alerts:
        ent = _parse_entities(al.get('entities'))
        targets = match_asset_ids(ent)
        user = ent.get('user')
        if user:
            uid = f"actor:{user}"
            if uid not in nodes:
                nodes[uid] = {
                    'id': uid,
                    'label': user,
                    'node_type': 'identity',
                    'domain': 'identities',
                    'kind': 'Observed Actor',
                    'risk_score': 65,
                    'crown_jewel': False,
                }
            for tid in targets:
                add_edge(uid, tid, 'acts_on', weight=2)
        if al.get('case_id'):
            cid = f"case:{al['case_id']}"
            if cid not in nodes:
                nodes[cid] = {
                    'id': cid,
                    'label': al['case_id'],
                    'node_type': 'case',
                    'domain': 'respond',
                    'severity': al.get('severity', 'medium'),
                    'risk_score': 85,
                    'crown_jewel': False,
                }
            for tid in targets:
                add_edge(cid, tid, 'impacts', weight=3)

    # 3b. Privileged vs Non-Privileged Identity Patterns -> Knowledge Graph Pattern Nodes
    priv_identities = []
    nonpriv_identities = []
    priv_pattern_rules = Counter()
    nonpriv_pattern_rules = Counter()

    def _ensure_pattern_node(pid, label, tier, risk_score, exposure):
        if pid not in nodes:
            nodes[pid] = {
                'id': pid,
                'label': label,
                'node_type': 'pattern',
                'canonical_type': 'AttackPattern',
                'domain': 'identities',
                'kind': f"{'Privileged' if tier == 'privileged' else 'Non-Privileged'} Pattern",
                'privilege_tier': tier,
                'exposure': exposure,
                'risk_score': risk_score,
                'crown_jewel': False,
            }

    for nid, nd in list(nodes.items()):
        if nd.get('node_type') != 'identity':
            continue
        tier = nd.get('privilege_tier') or (
            'privileged'
            if any(k in ((nd.get('kind') or '') + ' ' + (nd.get('exposure') or '')).lower()
                   for k in ('owner', 'contributor', 'admin', 'privileged'))
            else 'non_privileged'
        )
        nd['privilege_tier'] = tier
        roles = nd.get('roles') or []
        roles_str = ' '.join(roles).lower() + ' ' + (nd.get('exposure') or '').lower()

        entry = {
            'id': nid,
            'name': nd['label'],
            'kind': nd.get('kind', 'Identity'),
            'roles': roles,
            'scopes': nd.get('target_scopes') or [],
            'privilege_tier': tier,
            'risk_score': nd.get('risk_score', 40),
            'matched_patterns': [],
        }

        if tier == 'privileged':
            if any(k in roles_str for k in ('owner', 'user access administrator', 'global administrator', 'role based access')):
                pname = 'Subscription Owner / Access Admin Escalation'
                _ensure_pattern_node('pat:priv:sub-owner', 'PRIV: Owner / Access Admin', 'privileged', 90, pname)
                add_edge(nid, 'pat:priv:sub-owner', 'technique', weight=3, provenance='iam_pattern_engine', confidence=0.95)
                if 'mitre:T1078.004' in nodes:
                    add_edge('pat:priv:sub-owner', 'mitre:T1078.004', 'technique', weight=2, provenance='iam_pattern_engine', confidence=0.9)
                priv_pattern_rules[pname] += 1
                entry['matched_patterns'].append(pname)
            if any(k in roles_str for k in ('contributor', 'writer', 'key vault', 'storage blob data', 'responder', 'operator')):
                pname = 'Privileged Data & Compute Write Plane'
                _ensure_pattern_node('pat:priv:write-plane', 'PRIV: Data / Compute Contributor', 'privileged', 82, pname)
                add_edge(nid, 'pat:priv:write-plane', 'acts_on', weight=3, provenance='iam_pattern_engine', confidence=0.92)
                priv_pattern_rules[pname] += 1
                entry['matched_patterns'].append(pname)
            if not entry['matched_patterns']:
                pname = 'Privileged Control-Plane Role'
                _ensure_pattern_node('pat:priv:control', 'PRIV: Privileged Role', 'privileged', 76, pname)
                add_edge(nid, 'pat:priv:control', 'acts_on', weight=2, provenance='iam_pattern_engine', confidence=0.88)
                priv_pattern_rules[pname] += 1
                entry['matched_patterns'].append(pname)
            priv_identities.append(entry)
        else:
            # Check whether this non-privileged identity was observed in anomalous alerts / write operations
            observed_alert = any(e['from'] == nid and e['rel'] in ('acts_on', 'impacts') for e in edges if e['to'] in crown_jewels)
            if observed_alert or nd.get('risk_score', 0) >= 60:
                pname = 'Non-Privileged Anomaly / Unexpected Access Watch'
                _ensure_pattern_node('pat:nonpriv:anomaly', 'NON-PRIV: Unusual Access Watch', 'non_privileged', 66, pname)
                add_edge(nid, 'pat:nonpriv:anomaly', 'monitors', weight=2, provenance='iam_pattern_engine', confidence=0.85)
                nonpriv_pattern_rules[pname] += 1
                entry['matched_patterns'].append(pname)
            else:
                pname = 'Least-Privilege Reader Baseline'
                _ensure_pattern_node('pat:nonpriv:reader', 'NON-PRIV: Least-Privilege Reader', 'non_privileged', 28, pname)
                add_edge(nid, 'pat:nonpriv:reader', 'guards', weight=1, provenance='iam_pattern_engine', confidence=0.93)
                nonpriv_pattern_rules[pname] += 1
                entry['matched_patterns'].append(pname)
            nonpriv_identities.append(entry)

    # 4. Compute Adjacency, Multi-Hop Attack Chains & Choke Points
    adj = defaultdict(list)
    rev_adj = defaultdict(list)
    for e in edges:
        adj[e['from']].append((e['to'], e['rel']))
        rev_adj[e['to']].append((e['from'], e['rel']))

    # Entry points: internet-facing assets, shadows, high-severity findings, or actors touching targets
    entry_ids = [
        nid for nid, n in nodes.items()
        if n.get('domain') == 'easm'
        or n.get('shadow')
        or (n.get('node_type') == 'finding' and n.get('severity') in ('critical', 'high'))
        or n.get('node_type') == 'identity'
    ]

    chains = []
    choke_counts = Counter()
    seen_chain_sigs = set()

    for start in entry_ids[:40]:
        queue = [([start], [])]
        visited = {start}
        while queue:
            path, rels = queue.pop(0)
            cur = path[-1]
            if len(path) >= 2 and cur in crown_jewels:
                sig = f"{path[0]}->{cur}"
                if sig not in seen_chain_sigs:
                    seen_chain_sigs.add(sig)
                    labels = [nodes[p]['label'] for p in path]
                    chains.append({
                        'id': f"kgp:{len(chains) + 1}",
                        'entry_id': path[0],
                        'target_id': cur,
                        'target_label': nodes[cur]['label'],
                        'hops': len(path) - 1,
                        'path_ids': path,
                        'path_labels': labels,
                        'rels': rels,
                        'summary': ' -> '.join(labels),
                    })
                    for mid in path[1:]:
                        choke_counts[mid] += 1
                continue
            if len(path) >= 4:
                continue
            neighbors = adj[cur] + [(src, f"via:{r}") for src, r in rev_adj[cur] if nodes[src]['node_type'] in ('asset', 'crown_jewel')]
            for nxt, rel in neighbors:
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((path + [nxt], rels + [rel]))

    choke_points = [
        {
            'id': nid,
            'label': nodes[nid]['label'],
            'domain': nodes[nid].get('domain', ''),
            'chains_cut': cnt,
            'open_findings': finding_deg.get(nid, 0),
        }
        for nid, cnt in choke_counts.most_common(8)
        if nid in nodes
    ]

    # Attach live Knowledge Graph stats for every agent in the ecosystem
    agent_feeds = [
        {
            'agent': 'Attack Path Agent',
            'reads': f"{len(chains)} graph attack chains · {len(crown_jewels)} crown jewels · {len(choke_points)} choke points",
            'effect': 'Replaces static critical_assets config with live multi-hop discovery paths',
        },
        {
            'agent': 'Exposure Validation Agent',
            'reads': f"{len(entry_ids)} exposed entry points + node criticality & public reachability",
            'effect': 'Boosts severity automatically when a finding touches a graph crown jewel or EASM edge',
        },
        {
            'agent': 'Patch Planner Agent',
            'reads': f"Top choke point: {choke_points[0]['label']} ({choke_points[0]['chains_cut']} paths)" if choke_points else 'Node blast-radius scores',
            'effect': 'Prioritizes remediation plans that sever the highest number of graph attack chains',
        },
        {
            'agent': 'Hunt Planner Agent',
            'reads': f"{len([n for n in nodes.values() if n['node_type'] == 'identity'])} graph actors & connected host neighbors",
            'effect': 'Focuses threat hunts on graph hubs touched by recent IAM/activity bursts',
        },
        {
            'agent': 'Zero-Day Mitigation Agent',
            'reads': '1-hop sibling & upstream/downstream neighbors for virtual patch isolation',
            'effect': 'Targets WAF/NSG isolation on graph neighbors without waiting for a CVE',
        },
        {
            'agent': 'Identity and Behaviour Agent',
            'reads': f"{len(priv_identities)} privileged & {len(nonpriv_identities)} non-privileged identities mapped to pattern nodes",
            'effect': 'Separates Privileged escalation risk from Non-Privileged baseline & flags privilege abuse immediately',
        },
    ]

    kg = {
        'ts': now,
        'schema_version': 'hybrid-azure-kg-v2',
        'node_count': len(nodes),
        'edge_count': len(edges),
        'crown_jewel_count': len(crown_jewels),
        'technique_count': sum(1 for n in nodes.values() if n.get('node_type') == 'technique'),
        'chain_count': len(chains),
        'choke_point_count': len(choke_points),
        'nodes': list(nodes.values()),
        'edges': edges,
        'chains': chains[:20],
        'choke_points': choke_points,
        'agent_feeds': agent_feeds,
        'crown_jewel_names': sorted(nodes[cid]['label'] for cid in crown_jewels),
        'identity_summary': {
            'privileged_count': len(priv_identities),
            'non_privileged_count': len(nonpriv_identities),
            'total_identities': len(priv_identities) + len(nonpriv_identities),
            'entra_graph_connected': bool(disc.get('entra_graph_connected')),
        },
        'privileged_patterns': {
            'rules': [{'name': k, 'count': v} for k, v in priv_pattern_rules.most_common()],
            'identities': sorted(priv_identities, key=lambda x: -x['risk_score'])[:60],
        },
        'non_privileged_patterns': {
            'rules': [{'name': k, 'count': v} for k, v in nonpriv_pattern_rules.most_common()],
            'identities': sorted(nonpriv_identities, key=lambda x: -x['risk_score'])[:60],
        },
    }

    if scope:
        return kg
    store.mem_set('knowledge_graph', 'graph', kg)
    store.event(
        'INFO',
        'Knowledge Graph',
        'kg.updated',
        f"Security Knowledge Graph built: {len(nodes)} nodes, {len(edges)} edges, {len(chains)} attack chains across {len(crown_jewels)} crown jewels",
    )
    return kg


def query_entity_context(hub, entities):
    """Return instant 1-hop/2-hop Knowledge Graph intelligence for any agent."""
    kg = hub.store.mem_get('knowledge_graph', 'graph')
    if not kg:
        kg = build_knowledge_graph(hub)

    nodes_by_id = {n['id']: n for n in kg.get('nodes', [])}
    vals = {str(v).strip().lower() for k, v in (entities or {}).items() if v and k != 'account'}
    matched = [
        n for n in kg.get('nodes', [])
        if any(v in n['label'].lower() or n['label'].lower() in v for v in vals if len(v) >= 3)
    ]
    matched_ids = {n['id'] for n in matched}

    neighbors = []
    related_findings = []
    for e in kg.get('edges', []):
        if e['from'] in matched_ids and e['to'] in nodes_by_id:
            nb = nodes_by_id[e['to']]
            neighbors.append(f"{e['rel']} -> {nb['label']} ({nb.get('domain', nb.get('node_type'))})")
            if nb['node_type'] == 'finding':
                related_findings.append(nb.get('title', nb['label']))
        elif e['to'] in matched_ids and e['from'] in nodes_by_id:
            nb = nodes_by_id[e['from']]
            neighbors.append(f"{nb['label']} -> {e['rel']}")
            if nb['node_type'] == 'finding':
                related_findings.append(nb.get('title', nb['label']))

    chains = [c for c in kg.get('chains', []) if any(pid in matched_ids for pid in c.get('path_ids', []))]
    choke_match = [cp for cp in kg.get('choke_points', []) if cp['id'] in matched_ids]

    return {
        'matched_assets': [n['label'] for n in matched][:6],
        'crown_jewel_touched': any(n.get('crown_jewel') for n in matched) or bool(chains),
        'neighbors': list(dict.fromkeys(neighbors))[:10],
        'open_findings': list(dict.fromkeys(related_findings))[:6],
        'attack_chains': [c['summary'] for c in chains[:4]],
        'choke_point_chains': sum(cp['chains_cut'] for cp in choke_match),
        'owners': sorted({n.get('owner') for n in matched if n.get('owner')}),
    }
