"""Proactive Finding Validation & Patching LangGraph.

Graph topology:
  START
    -> exposure_validate  (ExposureValidationAgent)
    -> patch_plan         (PatchPlannerAgent -> Policy.decide for 'apply_patch')
    --[route_after_plan]-->
        'wait_approval' -> patch_approval_interrupt (LangGraph interrupt())
                        -> execute_patch_action (ContainmentAgent + VerificationAgent)
                        -> END
        'done'          -> END
"""
import time
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from . import shortlived as S
from .state import FindingGraphState


def build_finding_graph(hub, checkpointer):
    store = hub.store

    def _trace(node, detail=''):
        return [{'node': node, 'ts': time.time(), 'detail': detail}]

    def exposure_validate(state: FindingGraphState):
        f = store.one('SELECT * FROM findings WHERE id=?', (state['finding_id'],))
        if f['kind'] != 'vulnerability':
            return {
                'finding': f,
                'exposure_result': {'skipped': True},
                'trace': _trace('exposure_validate', f"kind={f['kind']} skipped"),
            }
        res = hub.spawn(S.ExposureValidationAgent, None, finding=f)
        return {
            'finding': store.one('SELECT * FROM findings WHERE id=?', (state['finding_id'],)),
            'exposure_result': res,
            'trace': _trace('exposure_validate', res.get('summary', '')),
        }

    def route_after_validate(state: FindingGraphState):
        f = state.get('finding') or {}
        return 'patch_plan' if f.get('kind') == 'vulnerability' else 'done'

    def patch_plan(state: FindingGraphState):
        f = store.one('SELECT * FROM findings WHERE id=?', (state['finding_id'],))
        res = hub.spawn(S.PatchPlannerAgent, None, finding=f)
        pend = store.one("SELECT * FROM approvals WHERE action='apply_patch' AND status='pending' AND reason LIKE ?", (f"{f['id']}:%",))
        return {
            'patch_plan': res,
            'pending_approval': pend,
            'trace': _trace('patch_plan', res.get('summary', '')[:120]),
        }

    def route_after_plan(state: FindingGraphState):
        return 'wait_approval' if state.get('pending_approval') else 'done'

    def patch_approval_interrupt(state: FindingGraphState):
        p = state.get('pending_approval')
        if not p:
            return {'trace': _trace('patch_approval_interrupt', 'no pending patch')}
        decision = interrupt({
            'type': 'patch_approval_required',
            'finding_id': state['finding_id'],
            'approval_id': p['id'],
            'action': p['action'],
            'target': p['target'],
            'reason': p['reason'],
        })
        return {
            'human_decision': decision,
            'trace': _trace('patch_approval_interrupt', f"resumed {decision.get('approval_id')}"),
        }

    def execute_patch_action(state: FindingGraphState):
        d = state.get('human_decision') or {}
        apr_id = d.get('approval_id')
        if not apr_id:
            return {'trace': _trace('execute_patch_action', 'no approval id')}
        p = store.one('SELECT * FROM approvals WHERE id=?', (apr_id,))
        actions_taken, verifications = [], []
        if p and p['status'] == 'approved':
            r = hub.spawn(S.ContainmentAgent, None, action=p['action'], target=p['target'], allowed_by=p['decided_by'] or 'analyst')
            actions_taken.append(r)
            if r.get('action_id'):
                v = hub.spawn(S.VerificationAgent, None, action_id=r['action_id'])
                verifications.append(v)
        return {
            'actions_taken': actions_taken,
            'verifications': verifications,
            'trace': _trace('execute_patch_action', f"executed={len(actions_taken)}"),
        }

    g = StateGraph(FindingGraphState)
    g.add_node('exposure_validate', exposure_validate)
    g.add_node('patch_plan', patch_plan)
    g.add_node('patch_approval_interrupt', patch_approval_interrupt)
    g.add_node('execute_patch_action', execute_patch_action)

    g.add_edge(START, 'exposure_validate')
    g.add_conditional_edges('exposure_validate', route_after_validate, {'patch_plan': 'patch_plan', 'done': END})
    g.add_conditional_edges('patch_plan', route_after_plan, {'wait_approval': 'patch_approval_interrupt', 'done': END})
    g.add_edge('patch_approval_interrupt', 'execute_patch_action')
    g.add_edge('execute_patch_action', END)

    return g.compile(checkpointer=checkpointer)
