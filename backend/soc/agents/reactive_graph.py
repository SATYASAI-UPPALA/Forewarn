"""Reactive Alert & Case Investigation LangGraph.

Graph topology:
  START
    -> behaviour_and_telemetry   (IdentityBehaviourAgent + AssetTelemetryAgent)
    -> deception_and_fp          (DeceptionAgent + FalsePositiveAgent)
    --[route_after_fp]-->
        'suppress'       -> fp_suppress -> END
        'infra_validate' -> infra_validate (InfraAlertValidationAgent) --[route_after_infra]-->
            'benign'     -> END
            'triage'     -> triage
        'triage'         -> triage (TriageAgent)
    --[route_after_triage]-->
        'benign'         -> benign_close -> END
        'correlate'      -> correlate_case (CorrelationAgent)
    --[fanout_investigators (Send)]-->
        parallel domain_investigator (DomainInvestigatorAgent x N domains)
    -> correlate_evidence
    --[route_after_evidence]-->
        'needs_review'   -> mark_needs_review -> END
        'policy_gate'    -> policy_gate (Policy.decide + auto ContainmentAgent & VerificationAgent)
    --[route_after_policy]-->
        'wait_approval'  -> approval_interrupt_gate (LangGraph interrupt())
                         -> execute_approved_action (ContainmentAgent + VerificationAgent)
                         --[route_after_approval_exec]--> loop or close_and_report
        'close'          -> close_and_report (CaseReportAgent + FalsePositiveAgent.learn + KnowledgeBaseAgent)
    -> END
"""
import time
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send, interrupt

from . import shortlived as S
from .state import AlertGraphState, InvestigatorTaskState

SEVERITIES = ['low', 'medium', 'high', 'critical']
CATEGORIES = {'identity', 'cloud', 'workload', 'endpoint', 'network', 'email', 'data', 'deception', 'infra', 'other'}
INVESTIGATE = {
    'identity': ['identity'],
    'cloud': ['cloud', 'identity'],
    'workload': ['runtime', 'network', 'cloud'],
    'endpoint': ['endpoint', 'identity'],
    'network': ['network', 'runtime'],
    'email': ['email', 'identity'],
    'data': ['cloud', 'identity'],
    'deception': ['runtime', 'network', 'identity'],
}
PLAYBOOK = {
    'identity': [('revoke_sessions', 'user'), ('block_ip', 'ip'), ('reset_password', 'user')],
    'cloud': [('disable_access_key', 'user'), ('block_ip', 'ip')],
    'workload': [('isolate_host', 'host'), ('block_ip', 'ip'), ('rebuild_host', 'host')],
    'endpoint': [('isolate_host', 'host'), ('reset_password', 'user')],
    'network': [('block_ip', 'ip'), ('isolate_host', 'host')],
    'email': [('quarantine_email', 'user'), ('block_domain', 'domain'), ('reset_password', 'user')],
    'data': [('revoke_sessions', 'user'), ('disable_account', 'user')],
    'deception': [('isolate_host', 'host'), ('revoke_sessions', 'user'), ('block_ip', 'ip')],
}


def build_reactive_graph(hub, checkpointer):
    store = hub.store
    ag = hub.agents

    def _trace(node, detail=''):
        return [{'node': node, 'ts': time.time(), 'detail': detail}]

    def behaviour_and_telemetry(state: AlertGraphState):
        a = store.one('SELECT * FROM alerts WHERE id=?', (state['alert_id'],))
        store.event('NOTICE', hub.name, 'alert.received', f"{a['id']} from {a['source']}: {a['title']}")
        deviations = ag['behaviour'].deviations(a)
        ag['behaviour'].observe(a)
        ag['assets'].observe(a)
        return {
            'alert': a,
            'deviations': deviations,
            'trace': _trace('behaviour_and_telemetry', f'{len(deviations)} deviation(s)'),
        }

    def deception_and_fp(state: AlertGraphState):
        a = state['alert']
        decoy = ag['deception'].check(a)
        fp = None if decoy else ag['fp'].assess(a)
        known = ag['kb'].match(a)
        return {
            'decoy_hit': decoy,
            'fp_assessment': fp,
            'known_patterns': known,
            'trace': _trace('deception_and_fp', f"decoy={bool(decoy)}, fp={(fp or {}).get('score', 0)}"),
        }

    def route_after_fp(state: AlertGraphState):
        a = state['alert']
        fp = state.get('fp_assessment')
        if fp and fp['score'] >= hub.cfg.get('fp_suppress_threshold', 0.9) and a['severity'] != 'critical':
            return 'suppress'
        if a['category'] == 'infra':
            return 'infra_validate'
        return 'triage'

    def fp_suppress(state: AlertGraphState):
        a = state['alert']
        fp = state['fp_assessment']
        hub._close_alert(a, 'suppressed', 'false_positive', fp['score'], fp['reason'])
        return {
            'terminal_status': 'suppressed',
            'trace': _trace('fp_suppress', fp['reason']),
        }

    def infra_validate(state: AlertGraphState):
        a = state['alert']
        v = hub.spawn(S.InfraAlertValidationAgent, None, alert=a)
        if v.get('real') is False:
            ag['fp'].learn(a, True)
            hub._close_alert(a, 'closed', 'benign', 0.95, v['summary'])
            return {
                'infra_validation': v,
                'terminal_status': 'closed_benign',
                'trace': _trace('infra_validate', 'expected change window -> closed benign'),
            }
        return {
            'infra_validation': v,
            'trace': _trace('infra_validate', v.get('summary', 'real')),
        }

    def route_after_infra(state: AlertGraphState):
        return 'done' if state.get('terminal_status') == 'closed_benign' else 'triage'

    def triage(state: AlertGraphState):
        a = state['alert']
        t = hub.spawn(
            S.TriageAgent,
            None,
            alert=a,
            fp=state.get('fp_assessment'),
            decoy=state.get('decoy_hit'),
            deviations=state.get('deviations', []),
            known=state.get('known_patterns', []),
        )
        return {
            'triage': t,
            'trace': _trace('triage', t.get('summary', '')),
        }

    def route_after_triage(state: AlertGraphState):
        t = state.get('triage') or {}
        if t.get('skipped') or t.get('verdict') == 'benign':
            return 'close_early'
        return 'correlate'

    def benign_close(state: AlertGraphState):
        a = state['alert']
        t = state['triage']
        if t.get('skipped'):
            hub._close_alert(a, 'needs_review', None, None, 'Triage did not complete: ' + t['summary'])
            return {'terminal_status': 'needs_review', 'trace': _trace('benign_close', 'triage skipped')}
        ag['fp'].learn(a, True)
        hub._close_alert(a, 'closed', 'benign', t['confidence'], t['reason'])
        return {'terminal_status': 'closed_benign', 'trace': _trace('benign_close', t['reason'])}

    def correlate_case(state: AlertGraphState):
        a = state['alert']
        t = state['triage']
        case_id, shared = ag['corr'].correlate(a)
        if case_id:
            c = store.one('SELECT * FROM cases WHERE id=?', (case_id,))
            ents = dict(c['entities'])
            for k, v in a['entities'].items():
                if v not in ents.values():
                    ents[k if k not in ents else f'{k}_{len(ents)}'] = v
            sev = max(c['severity'], a['severity'], key=SEVERITIES.index)
            store.update('cases', case_id, updated=time.time(), entities=ents, severity=sev)
        else:
            case_id = store.new_id('CASE')
            store.insert(
                'cases',
                dict(
                    id=case_id, opened=time.time(), updated=time.time(), closed=None,
                    status='investigating', severity=a['severity'], title=a['title'],
                    category=a['category'], entities=a['entities'], verdict=None, summary='', report=None,
                ),
            )
            store.event('NOTICE', hub.name, 'case.opened', f"{case_id} opened for {a['id']}: {a['title']}", case_id)
        store.update('alerts', a['id'], case_id=case_id, status='in_case', verdict=t['verdict'], confidence=t['confidence'], reason=t['reason'])
        store.event('INFO', 'Triage Agent', 'alert.triaged', f"{a['id']}: {t['summary']}", case_id)
        hub._bind_case_thread(case_id, state['thread_id'])
        return {
            'case_id': case_id,
            'shared_entities': shared,
            'trace': _trace('correlate_case', f'{case_id}'),
        }

    def fanout_investigators(state: AlertGraphState):
        a = state['alert']
        case_id = state['case_id']
        domains = INVESTIGATE.get(a['category'], [])
        if not domains:
            return 'correlate_evidence'
        return [
            Send('domain_investigator', InvestigatorTaskState(alert_id=a['id'], case_id=case_id, domain=d, alert=a))
            for d in domains
        ]

    def domain_investigator(task: InvestigatorTaskState):
        res = hub.spawn(S.DomainInvestigatorAgent, task['case_id'], domain=task['domain'], alert=task['alert'])
        return {
            'investigations': [res],
            'trace': _trace(f"domain_investigator:{task['domain']}", res.get('summary', '')),
        }

    def correlate_evidence(state: AlertGraphState):
        a = state['alert']
        t = state['triage']
        case_id = state['case_id']
        results = state.get('investigations', [])
        supported = any(r.get('supports') for r in results)
        confirmed = t['verdict'] == 'true_positive' or supported
        conf = t['confidence'] if t['verdict'] == 'true_positive' else 0.7
        if not confirmed:
            store.update('cases', case_id, status='needs_review', summary='Suspicious but not confirmed. No action taken. A person should review.')
            store.event('WARN', hub.name, 'case.needs_review', f'{case_id}: evidence is inconclusive, so no action was taken', case_id)
            return {
                'confirmed': False,
                'confidence': conf,
                'terminal_status': 'needs_review',
                'trace': _trace('correlate_evidence', 'inconclusive -> needs_review'),
            }
        store.update('alerts', a['id'], verdict='true_positive', confidence=conf)
        store.update('cases', case_id, verdict='true_positive', summary=t['reason'])
        return {
            'confirmed': True,
            'confidence': conf,
            'trace': _trace('correlate_evidence', f'confirmed ({conf:.2f})'),
        }

    def route_after_evidence(state: AlertGraphState):
        if not state.get('confirmed'):
            return END
        t = state.get('triage') or {}
        cves = (t.get('enrichment') or {}).get('exploited_cves') or []
        a = state['alert']
        if not cves and a['category'] in ('workload', 'cloud', 'network', 'endpoint', 'deception'):
            return [
                Send('zero_day_mitigator', {'alert': a, 'case_id': state['case_id'], 'investigations': state.get('investigations', [])}),
                Send('sibling_hunter', {'alert': a, 'case_id': state['case_id']}),
            ]
        return 'policy_gate'

    def zero_day_mitigator(task: dict):
        res = hub.spawn(
            S.ZeroDayMitigationAgent,
            task['case_id'],
            alert=task['alert'],
            investigations=task.get('investigations', []),
        )
        return {
            'zero_day_mitigation': res,
            'trace': _trace('zero_day_mitigator', res.get('summary', '')),
        }

    def sibling_hunter(task: dict):
        a = task['alert']
        e = a.get('entities') or {}
        res = hub.spawn(
            S.ThreatHuntAgent,
            task['case_id'],
            hypothesis='sibling-exposure',
            rule=a.get('rule', ''),
            category=a.get('category', ''),
            host=e.get('host', ''),
        )
        return {
            'sibling_hunt': res,
            'trace': _trace('sibling_hunter', res.get('summary', '')),
        }

    def policy_gate(state: AlertGraphState):
        a = state['alert']
        case_id = state['case_id']
        conf = state['confidence']
        actions_taken = []
        verifications = []
        pending = []

        playbook = list(PLAYBOOK.get(a['category'], []))
        zd = state.get('zero_day_mitigation')
        if zd and zd.get('target'):
            playbook.append(('apply_virtual_patch', '_zd_target'))

        for action, key in playbook:
            target = zd['target'] if key == '_zd_target' else a['entities'].get(key)
            if not target or store.one('SELECT id FROM actions WHERE case_id=? AND action=? AND target=?', (case_id, action, target)):
                continue
            decision, why = hub.policy.decide(action, target, conf)
            store.event('INFO' if decision == 'allow' else 'NOTICE', 'Policy engine', 'policy.' + decision, f'{action} on {target}: {why}', case_id)
            if decision == 'allow':
                r = hub.spawn(S.ContainmentAgent, case_id, action=action, target=target, allowed_by='policy')
                actions_taken.append(r)
                if r.get('action_id'):
                    v = hub.spawn(S.VerificationAgent, case_id, action_id=r['action_id'])
                    verifications.append(v)
            elif decision == 'approval' and not store.one("SELECT id FROM approvals WHERE action=? AND target=? AND status='pending' AND case_id IS ?", (action, target, case_id)):
                apr_id = store.new_id('APR')
                row = dict(
                    id=apr_id, ts=time.time(), case_id=case_id, action=action, target=target,
                    reason=f"{case_id}: {a['title']} ({why})", status='pending', decided_by=None, decided_ts=None,
                )
                store.insert('approvals', row)
                pending.append(row)

        if store.one("SELECT id FROM approvals WHERE case_id=? AND status='pending'", (case_id,)):
            store.update('cases', case_id, status='waiting_approval', updated=time.time())

        return {
            'pending_approvals': pending,
            'actions_taken': actions_taken,
            'verifications': verifications,
            'trace': _trace('policy_gate', f'{len(actions_taken)} auto-executed, {len(pending)} awaiting approval'),
        }

    def route_after_policy(state: AlertGraphState):
        case_id = state['case_id']
        c = store.one('SELECT status FROM cases WHERE id=?', (case_id,))
        if c and c['status'] == 'closed':
            return 'done'
        if store.one("SELECT id FROM approvals WHERE case_id=? AND status='pending'", (case_id,)):
            return 'wait_approval'
        return 'close'

    def approval_interrupt_gate(state: AlertGraphState):
        """Pure interrupt boundary: zero DB writes before interrupt() so resumes are idempotent."""
        case_id = state['case_id']
        pend = store.q("SELECT * FROM approvals WHERE case_id=? AND status='pending' ORDER BY ts", (case_id,))
        if not pend:
            return {'trace': _trace('approval_interrupt_gate', 'no pending approvals')}
        decision = interrupt({
            'type': 'approval_required',
            'case_id': case_id,
            'pending': [dict(id=p['id'], action=p['action'], target=p['target'], reason=p['reason']) for p in pend],
        })
        return {
            'human_decisions': state.get('human_decisions', []) + [decision],
            'trace': _trace('approval_interrupt_gate', f"resumed {decision.get('approval_id')}"),
        }

    def execute_approved_action(state: AlertGraphState):
        case_id = state['case_id']
        decisions = state.get('human_decisions', [])
        latest = decisions[-1] if decisions else None
        actions_taken = []
        verifications = []

        if latest and latest.get('type') == 'manual_close':
            return {'terminal_status': 'closed', 'trace': _trace('execute_approved_action', 'manual case close')}

        if latest and latest.get('approval_id'):
            p = store.one('SELECT * FROM approvals WHERE id=?', (latest['approval_id'],))
            if p and p['status'] == 'approved':
                r = hub.spawn(S.ContainmentAgent, case_id, action=p['action'], target=p['target'], allowed_by=p['decided_by'] or 'analyst')
                actions_taken.append(r)
                if r.get('action_id'):
                    v = hub.spawn(S.VerificationAgent, case_id, action_id=r['action_id'])
                    verifications.append(v)

        return {
            'actions_taken': actions_taken,
            'verifications': verifications,
            'trace': _trace('execute_approved_action', f"ran={len(actions_taken)}"),
        }

    def route_after_approval_exec(state: AlertGraphState):
        case_id = state['case_id']
        c = store.one('SELECT status FROM cases WHERE id=?', (case_id,))
        if c and c['status'] == 'closed':
            return 'done'
        if store.one("SELECT id FROM approvals WHERE case_id=? AND status='pending'", (case_id,)):
            return 'wait_approval'
        return 'close'

    def close_and_report(state: AlertGraphState):
        case_id = state['case_id']
        c = store.one('SELECT * FROM cases WHERE id=?', (case_id,))
        if not c or c['status'] == 'closed':
            return {'terminal_status': 'closed', 'trace': _trace('close_and_report', 'already closed')}
        verdict = c['verdict'] or 'true_positive'
        hub.close_case(case_id, verdict, hub.name)
        updated_case = store.one('SELECT * FROM cases WHERE id=?', (case_id,))
        return {
            'case_report': updated_case.get('report') if updated_case else '',
            'terminal_status': 'closed',
            'trace': _trace('close_and_report', f'closed as {verdict}'),
        }

    g = StateGraph(AlertGraphState)
    g.add_node('behaviour_and_telemetry', behaviour_and_telemetry)
    g.add_node('deception_and_fp', deception_and_fp)
    g.add_node('fp_suppress', fp_suppress)
    g.add_node('infra_validate', infra_validate)
    g.add_node('triage', triage)
    g.add_node('benign_close', benign_close)
    g.add_node('correlate_case', correlate_case)
    g.add_node('domain_investigator', domain_investigator)
    g.add_node('correlate_evidence', correlate_evidence)
    g.add_node('zero_day_mitigator', zero_day_mitigator)
    g.add_node('sibling_hunter', sibling_hunter)
    g.add_node('policy_gate', policy_gate)
    g.add_node('approval_interrupt_gate', approval_interrupt_gate)
    g.add_node('execute_approved_action', execute_approved_action)
    g.add_node('close_and_report', close_and_report)

    g.add_edge(START, 'behaviour_and_telemetry')
    g.add_edge('behaviour_and_telemetry', 'deception_and_fp')
    g.add_conditional_edges('deception_and_fp', route_after_fp, {
        'suppress': 'fp_suppress',
        'infra_validate': 'infra_validate',
        'triage': 'triage',
    })
    g.add_edge('fp_suppress', END)
    g.add_conditional_edges('infra_validate', route_after_infra, {
        'done': END,
        'triage': 'triage',
    })
    g.add_conditional_edges('triage', route_after_triage, {
        'close_early': 'benign_close',
        'correlate': 'correlate_case',
    })
    g.add_edge('benign_close', END)
    g.add_conditional_edges('correlate_case', fanout_investigators, ['domain_investigator', 'correlate_evidence'])
    g.add_edge('domain_investigator', 'correlate_evidence')
    g.add_conditional_edges('correlate_evidence', route_after_evidence, ['zero_day_mitigator', 'sibling_hunter', 'policy_gate', END])
    g.add_edge('zero_day_mitigator', 'policy_gate')
    g.add_edge('sibling_hunter', 'policy_gate')
    g.add_conditional_edges('policy_gate', route_after_policy, {
        'wait_approval': 'approval_interrupt_gate',
        'close': 'close_and_report',
        'done': END,
    })
    g.add_edge('approval_interrupt_gate', 'execute_approved_action')
    g.add_conditional_edges('execute_approved_action', route_after_approval_exec, {
        'wait_approval': 'approval_interrupt_gate',
        'close': 'close_and_report',
        'done': END,
    })
    g.add_edge('close_and_report', END)

    return g.compile(checkpointer=checkpointer)
