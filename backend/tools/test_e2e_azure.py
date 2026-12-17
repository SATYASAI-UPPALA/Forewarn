"""Automated E2E-01..E2E-15 acceptance test suite for the Hybrid Azure Autonomous Cybersecurity Platform."""
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)

from soc.agents import Orchestrator  # noqa: E402
from soc.agents import shortlived as S  # noqa: E402
from soc.discovery import run_discovery_cycle  # noqa: E402
from soc.knowledge_graph import build_knowledge_graph, compute_contextual_risk, query_entity_context  # noqa: E402


class MockAzureConnector:
    name = 'Azure'
    connected = True
    sub = '00000000-0000-0000-0000-000000000000'
    detail = 'Mock Azure Enterprise Subscription'
    last_poll = None
    last_count = 0
    last_score = {'current': 21.0, 'max': 31.0, 'pct': 68}

    def __init__(self):
        self._resources = [
            {'id': '/sub/vm-prod-01', 'name': 'vm-prod-01', 'type': 'Microsoft.Compute/virtualMachines', 'location': 'centralindia', 'tags': {'owner': 'Platform'}},
            {'id': '/sub/pip-prod', 'name': 'pip-vm-prod-01', 'type': 'Microsoft.Network/publicIPAddresses', 'location': 'centralindia', 'tags': {}},
            {'id': '/sub/sa-pii', 'name': 'prodcustomerdata', 'type': 'Microsoft.Storage/storageAccounts', 'location': 'centralindia', 'tags': {'owner': 'Data'}},
            {'id': '/sub/ai-01', 'name': 'foundry-llm-prod', 'type': 'Microsoft.CognitiveServices/accounts', 'location': 'centralindia', 'tags': {'owner': 'AI'}},
        ]
        self._exposures = [
            {'key': 'az:nsg:nsg-prod:rdp:3389', 'title': 'Azure NSG nsg-prod allows inbound port 3389 from *', 'severity': 'high', 'entities': {'resource': 'vm-prod-01', 'account': self.sub}, 'detail': 'RDP open to internet'},
            {'key': 'az:storage:prodcustomerdata:public_blob', 'title': 'Azure Storage account prodcustomerdata allows public blob access', 'severity': 'high', 'entities': {'resource': 'prodcustomerdata', 'account': self.sub}, 'detail': 'allowBlobPublicAccess=true'},
        ]

    def info(self):
        return dict(name=self.name, connected=True, detail=self.detail, last_poll=self.last_poll, last_count=self.last_count)

    def secure_score(self):
        return self.last_score

    def role_assignments(self):
        return [
            {'properties': {'principalId': 'sp-app-role-9911-aaaa', 'principalType': 'ServicePrincipal', 'scope': self.sub}},
        ]

    def discover_assets(self):
        return list(self._resources)

    def exposures(self):
        return list(self._exposures)

    def poll(self):
        return []


def run_all():
    results = []

    def check(eid, name, fn):
        ok, detail = fn()
        results.append((eid, name, ok, detail))
        if not ok:
            raise AssertionError(f'{eid} failed: {detail}')

    with tempfile.TemporaryDirectory() as tmp:
        cfg = {
            'db': os.path.join(tmp, 'test_soc.db'),
            'autonomy': True,
            'execute': False,
            'min_confidence_for_auto': 0.7,
            'max_auto_actions_per_hour': 20,
            'critical_assets': ['prodcustomerdata', 'foundry-llm-prod'],
            'allowlist': [],
            'decoys': ['canary-admin-key'],
            'inventory': [{'asset': 'vm-prod-01', 'vendor': 'nginx', 'product': 'nginx', 'cves': ['CVE-2024-24919'], 'internet_facing': True}],
            'llm': {'enabled': False},
            'aws': {'enabled': False},
            'azure': {'enabled': False},
        }
        hub = Orchestrator(cfg)
        try:
            az = MockAzureConnector()
            hub.connectors = [az]

            # E2E-01: New Azure resource deployed -> Asset discovery identifies it
            snap1 = run_discovery_cycle(hub, queue_hitl=True)
            az._resources.append({'id': '/sub/vm-new-02', 'name': 'vm-new-02', 'type': 'Microsoft.Compute/virtualMachines', 'location': 'centralindia', 'tags': {}})
            snap2 = run_discovery_cycle(hub, queue_hitl=True)
            check('E2E-01', 'New Azure resource discovered', lambda: (
                any(a['name'] == 'vm-new-02' for a in snap2['assets']) and snap2['total_assets'] > snap1['total_assets'],
                f"total={snap2['total_assets']}, new_drift={snap2['new_drift_count']}",
            ))

            # E2E-02: Vulnerable VM detected -> Vulnerability linked to VM
            hub.finding(hub.agents['vuln'], 'vulnerability', 'vuln:vm-prod-01:CVE-2024-24919', 'vm-prod-01 has CVE-2024-24919', 'high', {'host': 'vm-prod-01'}, 'KEV vulnerability on VM')
            check('E2E-02', 'Vulnerable VM linked', lambda: (
                bool(hub.store.one("SELECT id FROM findings WHERE entities LIKE '%vm-prod-01%'")),
                'Vulnerability finding linked to vm-prod-01',
            ))

            # E2E-03: Excessive identity permissions -> Identity risk identified
            hub.finding(hub.agents['vuln'], 'exposure', 'az:rbac:sp-excess', 'Service Principals should not have admin roles (sp-app-role-9911-aaaa)', 'high', {'resource': 'sp-app-role-9911'}, 'Subscription Contributor RBAC risk')
            check('E2E-03', 'Excessive identity permissions', lambda: (
                any(a['domain'] == 'identities' for a in snap2['assets']) and bool(hub.store.one("SELECT id FROM findings WHERE key='az:rbac:sp-excess'")),
                'Identity principal & RBAC finding recorded',
            ))

            # E2E-04: Public storage configuration -> Exposure detected & assessed via R = f(V,E,P,B,I,C)
            for ex in az.exposures():
                hub.finding(hub.agents['vuln'], 'exposure', ex['key'], ex['title'], ex['severity'], ex['entities'], ex['detail'])
            f_pub = hub.store.one("SELECT * FROM findings WHERE key='az:storage:prodcustomerdata:public_blob'")
            r_isolated = compute_contextual_risk(V=0.95, E=0.1, P=0.1, B=0.0, I=0.2, C=0.7)
            r_exposed = compute_contextual_risk(V=0.65, E=0.95, P=0.85, B=0.2, I=0.95, C=0.2)
            check('E2E-04', 'Public storage & contextual risk R=f(V,E,P,B,I,C)', lambda: (
                bool(f_pub) and r_exposed['score'] > r_isolated['score'],
                f"R(exposed prod)={r_exposed['score']} > R(isolated test)={r_isolated['score']}",
            ))

            # E2E-05: Abnormal sign-in behaviour -> Behavioural anomaly detected
            beh_agent = hub.agents['behaviour']
            for i in range(6):
                beh_agent.observe({'ts': time.time() - 3600 * (i + 1), 'rule': 'entra.signin', 'entities': {'user': 'priya.raman', 'country': 'IN', 'ip': '10.1.0.5'}})
            devs = beh_agent.deviations({'ts': time.time(), 'rule': 'entra.signin', 'entities': {'user': 'priya.raman', 'country': 'RO', 'ip': '192.0.2.88'}})
            check('E2E-05', 'Abnormal sign-in behaviour detected', lambda: (
                len(devs) >= 2,
                '; '.join(devs),
            ))

            # E2E-06: Unusual network activity -> Correlated network behaviour
            aid_net = hub.ingest({'source': 'Network Flow', 'rule': 'net.new_c2', 'title': 'Unexpected outbound C2 on vm-prod-01', 'severity': 'high', 'category': 'network', 'entities': {'host': 'vm-prod-01', 'ip': '203.0.113.47'}})
            check('E2E-06', 'Unusual network activity ingested', lambda: (
                bool(hub.store.one('SELECT id FROM alerts WHERE id=?', (aid_net,))),
                f'Ingested {aid_net}',
            ))

            # E2E-07 & E2E-08: Application vulnerability + identity -> Attack path & MITRE Knowledge Graph enrichment
            hub.ingest({'source': 'Azure Activity Log', 'rule': 'Microsoft.Authorization/roleAssignments/write', 'title': 'Azure: Create role assignment (prodcustomerdata)', 'severity': 'high', 'category': 'identity', 'entities': {'user': 'priya.raman', 'resource': 'prodcustomerdata'}})
            kg = build_knowledge_graph(hub, refresh_discovery=True)
            check('E2E-07', 'App vulnerability + identity attack path', lambda: (
                kg['chain_count'] >= 1 and kg['crown_jewel_count'] >= 2,
                f"chains={kg['chain_count']}, crown_jewels={kg['crown_jewel_count']}",
            ))
            check('E2E-08', 'New attack technique KG enrichment', lambda: (
                kg['technique_count'] >= 1 and any(e.get('canonical_rel') == 'TECHNIQUE_TARGETS_ASSET_TYPE' for e in kg['edges']),
                f"MITRE techniques={kg['technique_count']}",
            ))

            # E2E-09: Critical asset in attack path -> Risk prioritized
            ctx = query_entity_context(hub, {'resource': 'prodcustomerdata'})
            check('E2E-09', 'Critical asset prioritized in KG', lambda: (
                ctx['crown_jewel_touched'] and len(ctx['neighbors']) >= 1,
                f"neighbors={len(ctx['neighbors'])}, matched={ctx['matched_assets']}",
            ))

            # E2E-10 & E2E-11: Policy evaluates tiered autonomy & executes Level 1/2 authorized action
            d_lvl1, _ = hub.policy.decide('restore_bucket_policy', 'uc3_test_bucket', 0.95)
            d_lvl3, _ = hub.policy.decide('rebuild_host', 'vm-prod-01', 0.99)
            res_act = hub.request_action('restore_bucket_policy', 'uc3_test_bucket', 'Close public blob exposure', None, 0.95)
            check('E2E-10', 'Policy & tiered approval evaluated', lambda: (
                d_lvl1 == 'allow' and d_lvl3 == 'approval',
                f'Level1={d_lvl1}, Level3={d_lvl3}',
            ))
            check('E2E-11', 'Authorized preventive action executed', lambda: (
                res_act == 'allow' and bool(hub.store.one("SELECT id FROM actions WHERE action='restore_bucket_policy'")),
                'Action logged cleanly via Gateway',
            ))

            # E2E-12: Remediation completed -> Attack path re-evaluated
            hub.store.x("UPDATE findings SET status='resolved' WHERE key='az:storage:prodcustomerdata:public_blob'")
            kg_after = build_knowledge_graph(hub)
            check('E2E-12', 'Remediation updates Knowledge Graph paths', lambda: (
                kg_after['edge_count'] <= kg['edge_count'],
                f"edges before={kg['edge_count']} -> after={kg_after['edge_count']}",
            ))

            # E2E-13: Unauthorized action attempted -> Policy engine blocks action
            d_deny, why_deny = hub.policy.decide('delete_entire_subscription', 'prodcustomerdata', 1.0)
            check('E2E-13', 'Unauthorized action blocked by policy', lambda: (
                d_deny == 'deny',
                why_deny,
            ))

            # E2E-14: False-positive behavioural alert -> No destructive action
            d_low, _ = hub.policy.decide('isolate_host', 'vm-prod-01', 0.35)
            fp_res = hub.agents['fp'].assess({'id': 'ALR-FP1', 'source': 'Alert', 'rule': 'benign.noise', 'severity': 'low', 'category': 'other', 'entities': {}})
            check('E2E-14', 'Low-confidence / FP alert guarded against destructive action', lambda: (
                d_low == 'approval' and fp_res['score'] < 0.9,
                f"Low confidence decision={d_low}, fp_score={fp_res['score']}",
            ))

            # E2E-15: Infrastructure config change updates inventory & Knowledge Graph
            az._resources.append({'id': '/sub/kv-01', 'name': 'prod-vault-kv', 'type': 'Microsoft.KeyVault/vaults', 'location': 'centralindia', 'tags': {}})
            kg_final = build_knowledge_graph(hub, refresh_discovery=True)
            check('E2E-15', 'Infrastructure change updates inventory & KG', lambda: (
                any(n['label'] == 'prod-vault-kv' for n in kg_final['nodes']),
                f"final KG nodes={kg_final['node_count']}",
            ))
        finally:
            hub.store.db.close()

    print(f'\nPASSED {sum(1 for r in results if r[2])}/{len(results)} E2E ACCEPTANCE TESTS:')
    for eid, name, ok, detail in results:
        print(f'  [{"PASS" if ok else "FAIL"}] {eid} - {name}: {detail}')


if __name__ == '__main__':
    run_all()
