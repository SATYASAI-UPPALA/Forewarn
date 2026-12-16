"""Proactive Preemptive Defence & Continuous Learning LangGraph.

Coordinates the 12 Long-Lived Agents in structured waves via parallel Send():
  Wave 1 (Intel & Telemetry):   ThreatIntelAgent, AssetTelemetryAgent
  Wave 2 (Exposure & Drift):    VulnExposureAgent, IdentityBehaviourAgent, DeceptionAgent
  Wave 3 (Paths, Hunts, Hard.): AttackPathAgent, HuntPlannerAgent (-> ThreatHuntAgent), HardeningAgent
  Wave 4 (Continuous Learning): DetectionLearningAgent, KnowledgeBaseAgent, FalsePositiveAgent, CorrelationAgent
"""
import time
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from .state import ProactiveCycleState

PROACTIVE_WAVES = [
    ['intel', 'assets'],
    ['vuln', 'behaviour', 'deception'],
    ['paths', 'hunts', 'hardening'],
    ['learn', 'kb', 'fp', 'corr'],
]


def build_proactive_graph(hub, checkpointer):
    def _run_agent_node(state: dict):
        key = state['agent_key']
        a = hub.agents[key]
        t0 = time.time()
        ok = True
        detail = ''
        a.status = 'working'
        try:
            a.tick()
            a.error = None
            detail = a.last_action
        except Exception as e:
            ok = False
            a.error = f'{type(e).__name__}: {e}'
            detail = a.error
            hub.store.event('WARN', a.name, 'agent.tick_failed', a.error)
        finally:
            a.ticks += 1
            a.status = 'idle'
            a.next_tick = time.time() + a.interval
        return {
            'results': [{'key': key, 'agent': a.name, 'ok': ok, 'detail': detail, 'duration_ms': int((time.time() - t0) * 1000)}],
            'trace': [{'node': f'tick:{key}', 'ts': time.time(), 'detail': detail}],
        }

    def fanout_wave(wave_idx):
        def _fan(state: ProactiveCycleState):
            requested = set(state.get('agent_keys') or [])
            keys = [k for k in PROACTIVE_WAVES[wave_idx] if not requested or k in requested]
            if not keys:
                return f'wave_{wave_idx + 1}_join'
            return [Send(f'wave_{wave_idx}_run', {'agent_key': k}) for k in keys]
        return _fan

    def wave_join(idx):
        def _join(state: ProactiveCycleState):
            return {'trace': [{'node': f'wave_{idx}_join', 'ts': time.time(), 'detail': 'wave complete'}]}
        return _join

    g = StateGraph(ProactiveCycleState)
    g.add_node('plan_cycle', lambda s: {'trace': [{'node': 'plan_cycle', 'ts': time.time(), 'detail': f"cycle {s.get('cycle_id')}"}]})
    g.add_edge(START, 'plan_cycle')

    prev_node = 'plan_cycle'
    for idx in range(len(PROACTIVE_WAVES)):
        run_node = f'wave_{idx}_run'
        join_node = f'wave_{idx + 1}_join'
        g.add_node(run_node, _run_agent_node)
        g.add_node(join_node, wave_join(idx + 1))
        g.add_conditional_edges(prev_node, fanout_wave(idx), [run_node, join_node])
        g.add_edge(run_node, join_node)
        prev_node = join_node

    g.add_edge(prev_node, END)
    return g.compile(checkpointer=checkpointer)
