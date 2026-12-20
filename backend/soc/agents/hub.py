"""LangGraph-powered SOC Hub (drop-in upgrade for Orchestrator).

Unifies:
  - reactive_graph  (Alerts -> Triage -> Parallel Investigators -> Policy -> Interrupt/Contain -> Report)
  - finding_graph   (Proactive Findings -> ExposureValidation -> PatchPlanner -> Interrupt/Execute)
  - proactive_graph (4-Wave Coordinated Long-Lived Preemptive + Learning Agents)
  - SqliteSaver checkpointing & full REST/SSE compatibility
"""
import hashlib
import json
import os
import queue
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

from . import longlived as L, shortlived as S
from ..connectors import AWSConnector, AzureConnector
from ..llm import LLM
from ..policy import Gateway, Policy
from ..store import Store
from .finding_graph import build_finding_graph
from .proactive_graph import PROACTIVE_WAVES, build_proactive_graph
from .reactive_graph import CATEGORIES, INVESTIGATE, PLAYBOOK, SEVERITIES, build_reactive_graph

ENTITY_KEYS = {'user', 'host', 'ip', 'resource', 'account', 'country', 'domain'}


class LangGraphOrchestrator:
    name = 'SOC Orchestrator (LangGraph)'
    engine = 'langgraph'

    def __init__(self, cfg):
        self.cfg = cfg
        db_path = cfg.get('db', 'data/soc.db')
        self.store = Store(db_path)

        ckpt_path = cfg.get('checkpoint_db') or os.path.join(os.path.dirname(os.path.abspath(db_path)), 'checkpoints.db')
        os.makedirs(os.path.dirname(os.path.abspath(ckpt_path)), exist_ok=True)
        self._ckpt_conn = sqlite3.connect(ckpt_path, check_same_thread=False)
        self.checkpointer = SqliteSaver(self._ckpt_conn)
        self.checkpointer.setup()

        self.policy, self.gateway, self.llm = Policy(cfg, self.store), Gateway(cfg, self.store), LLM(cfg, self.store)
        self.connectors = [AWSConnector(cfg, self.store), AzureConnector(cfg, self.store)]
        from .. import identity_response
        identity_response.register(self)
        self.agents = {
            'fp': L.FalsePositiveAgent(self),
            'corr': L.CorrelationAgent(self),
            'learn': L.DetectionLearningAgent(self),
            'assets': L.AssetTelemetryAgent(self),
            'intel': L.ThreatIntelAgent(self),
            'vuln': L.VulnExposureAgent(self),
            'behaviour': L.IdentityBehaviourAgent(self),
            'paths': L.AttackPathAgent(self),
            'deception': L.DeceptionAgent(self),
            'hardening': L.HardeningAgent(self),
            'hunts': L.HuntPlannerAgent(self),
            'kb': L.KnowledgeBaseAgent(self),
        }
        now = time.time()
        for i, (k, a) in enumerate(self.agents.items()):
            a.next_tick = now + (0 if k == 'intel' else 8 + 3 * i)

        self.q = queue.Queue()
        self.started, self.processed, self.current, self.stop = now, 0, None, threading.Event()
        self.short_pool = ThreadPoolExecutor(max_workers=cfg.get('max_short_lived', 8) * 3 + 4, thread_name_prefix='short')
        self.tick_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix='tick')
        self.slots = threading.Semaphore(cfg.get('max_short_lived', 8))
        self.active = {}

        self._dedup_lock = threading.Lock()
        self._ext_seen = {}
        self.ingest_stats = {}

        # Thread bindings for LangGraph checkpointed resume
        self._thread_lock = threading.RLock()
        self._runs_lock = threading.Lock()
        self._case_threads = {}     # case_id -> thread_id
        self._finding_threads = {}  # finding_id -> thread_id
        self._graph_runs = {}       # thread_id -> {'graph': ..., 'trace': [...], 'status': ...}

        # Compile all 3 LangGraph StateGraphs
        self.reactive_graph = build_reactive_graph(self, self.checkpointer)
        self.finding_graph = build_finding_graph(self, self.checkpointer)
        self.proactive_graph = build_proactive_graph(self, self.checkpointer)
        self._graph_topology = {
            'reactive_graph': {
                'nodes': list(self.reactive_graph.get_graph().nodes.keys()),
                'edges': [[e.source, e.target, bool(e.conditional)] for e in self.reactive_graph.get_graph().edges],
            },
            'finding_graph': {
                'nodes': list(self.finding_graph.get_graph().nodes.keys()),
                'edges': [[e.source, e.target, bool(e.conditional)] for e in self.finding_graph.get_graph().edges],
            },
            'proactive_graph': {
                'nodes': list(self.proactive_graph.get_graph().nodes.keys()),
                'waves': PROACTIVE_WAVES,
            },
        }

    def start(self):
        self.store.x("UPDATE runs SET status='interrupted', ts_end=? WHERE status='running'", (time.time(),))
        self.store.event(
            'INFO',
            self.name,
            'hub.started',
            f"LangGraph engine started with 1 hub, {len(self.agents)} long-lived agents, 9 short-lived specialist types. "
            f"Model: {'on' if self.llm.enabled else 'off'}. Actions: {'live where a handler exists' if self.cfg.get('execute') else 'dry run'}.",
        )
        for r in self.store.q("SELECT id FROM alerts WHERE status='new' ORDER BY ts"):
            self.q.put(('alert', r['id']))
        self._recover_approved()
        threading.Thread(target=self._work, daemon=True, name='lg-hub').start()
        threading.Thread(target=self._schedule, daemon=True, name='lg-scheduler').start()

    def close(self):
        self.stop.set()
        try:
            self._ckpt_conn.close()
        except Exception:
            pass
        try:
            self.store.db.close()
        except Exception:
            pass

    # ------------------------------------------------------------ spokes & short-lived
    def call(self, key, method, *args):
        return getattr(self.agents[key], method)(*args)

    MAX_DEPTH, MAX_PER_CASE = 3, 8

    def spawn(self, cls, case_id=None, _parent=None, _depth=1, _question='', **ctx):
        """Agent Factory: every agent is created here, by the hub, with its parent recorded,
        so agents that request agents still form one tree and one place enforces every limit."""
        if _depth > self.MAX_DEPTH:
            self.store.event('WARN', self.name, 'agent.refused', f'{cls.name} refused: depth {_depth} is over the limit of {self.MAX_DEPTH}', case_id)
            return {'summary': 'Refused: depth limit', 'skipped': True}
        if case_id and (self.store.one('SELECT COUNT(*) n FROM runs WHERE case_id=?', (case_id,)) or {'n': 0})['n'] >= self.MAX_PER_CASE * 3:
            self.store.event('WARN', self.name, 'agent.refused', f'{cls.name} refused: case {case_id} reached its agent budget', case_id)
            return {'summary': 'Refused: case budget', 'skipped': True}
        if not self.slots.acquire(timeout=30):
            self.store.event('WARN', self.name, 'agent.cap_reached', f'{cls.name} not created: the limit on short-lived agents is reached', case_id)
            return {'summary': 'Not run: agent limit reached', 'skipped': True}
        agent, rid, t0 = cls(self, case_id, **ctx), self.store.new_id('RUN'), time.time()
        agent.run_id, agent.depth = rid, _depth
        self.store.insert('runs', dict(id=rid, ts_start=t0, ts_end=None, agent=cls.name, case_id=case_id, status='running', summary='',
                                       parent_id=_parent, depth=_depth, question=str(_question)[:300]))
        self.active[rid] = dict(id=rid, agent=cls.name, case_id=case_id, started=t0, parent_id=_parent, depth=_depth)
        if _parent:
            self.store.event('INFO', self.name, 'agent.spawned', f'{cls.name} created for {_parent} (depth {_depth}): {_question}'[:400], case_id)
        status, res = 'done', {}
        try:
            res = self.short_pool.submit(agent.run).result(timeout=agent.ttl) or {}
        except FutureTimeout:
            status, res = 'timed-out', {'summary': f'Stopped waiting after {agent.ttl} seconds', 'skipped': True}
        except Exception as e:
            status, res = 'failed', {'summary': f'{type(e).__name__}: {e}', 'skipped': True}
        finally:
            self.slots.release()
            self.active.pop(rid, None)
        self.store.update('runs', rid, ts_end=time.time(), status=status, summary=res.get('summary', ''), agent=agent.name)
        self.store.event('INFO' if status == 'done' else 'WARN', agent.name, 'agent.' + status.replace('-', '_'), res.get('summary', ''), case_id)
        res['run_id'] = rid
        return res

    def change_windows(self):
        return self.cfg.get('change_windows', []) + self.store.mem_get('hub', 'change_windows', [])

    def _bind_case_thread(self, case_id, thread_id):
        with self._thread_lock:
            self._case_threads.setdefault(case_id, thread_id)
            self.store.mem_set('_lg_threads', f'case:{case_id}', self._case_threads[case_id])

    def _get_case_thread(self, case_id):
        with self._thread_lock:
            return self._case_threads.get(case_id) or self.store.mem_get('_lg_threads', f'case:{case_id}')

    # ------------------------------------------------------------ intake
    @staticmethod
    def _ext_key(raw_meta):
        if not isinstance(raw_meta, dict):
            return None
        for k in ('eventID', 'guardduty_id', 'defender_id', 'securityhub_id', 'correlationId', 'insertId', 'document_id', 'uuid', 'id'):
            v = raw_meta.get(k)
            if v:
                return f"{k}:{v}"
        return None

    def ingest(self, raw):
        aid, _ = self.ingest_tracked(raw)
        return aid

    def ingest_tracked(self, raw):
        if not isinstance(raw, dict) or not str(raw.get('title', '')).strip():
            raise ValueError('An alert needs at least a title')
        raw_meta = raw.get('raw') or {}
        now_ts = time.time()
        ext_key = self._ext_key(raw_meta)
        ts = raw.get('ts')
        if isinstance(ts, str):
            ts = datetime.fromisoformat(ts.replace('Z', '+00:00')).timestamp()
        sev = str(raw.get('severity', 'medium')).lower()
        sev = sev if sev in SEVERITIES else 'medium'
        cat = str(raw.get('category', 'other')).lower()
        cat = cat if cat in CATEGORIES else 'other'
        ents = {k: str(v)[:200] for k, v in (raw.get('entities') or {}).items() if k in ENTITY_KEYS and v}
        src = str(raw.get('source', 'api'))[:80]
        rule = str(raw.get('rule') or raw['title'])[:160]
        title = str(raw['title'])[:300]
        if ext_key:
            dedup_key = 'ext:' + ext_key
            ttl = float(self.cfg.get('ext_dedup_window_seconds', 86400))
        else:
            fp_src = json.dumps([src, rule, sev, cat, title, ents], sort_keys=True, separators=(',', ':'))
            dedup_key = 'fp:' + hashlib.sha256(fp_src.encode('utf-8')).hexdigest()
            ttl = float(self.cfg.get('dedup_window_seconds', 300))
        with self._dedup_lock:
            row = self.store.one('SELECT alert_id, ts FROM alert_dedup WHERE key=?', (dedup_key,))
            if row and (now_ts - float(row['ts'] or 0)) < ttl:
                return row['alert_id'], True
        a = dict(
            id=self.store.new_id('ALR'),
            ts=float(ts) if ts else now_ts,
            source=src,
            rule=rule,
            severity=sev,
            category=cat,
            title=title,
            description=str(raw.get('description', ''))[:4000],
            entities=ents,
            raw=raw_meta,
            case_id=None,
            status='new',
            verdict=None,
            confidence=None,
            reason=None,
        )
        self.store.insert('alerts', a)
        with self._dedup_lock:
            self.store.x(
                'INSERT INTO alert_dedup(key, alert_id, ts) VALUES(?,?,?) '
                'ON CONFLICT(key) DO UPDATE SET alert_id=excluded.alert_id, ts=excluded.ts',
                (dedup_key, a['id'], now_ts),
            )
            if self._ext_seen.get('_last_prune', 0) + 300 < now_ts:
                max_ttl = max(ttl, float(self.cfg.get('ext_dedup_window_seconds', 86400)))
                self.store.x('DELETE FROM alert_dedup WHERE ts < ?', (now_ts - max_ttl,))
                self._ext_seen['_last_prune'] = now_ts
            st = self.ingest_stats.setdefault(src, {'source': src, 'count': 0, 'last_ts': None, 'format': raw_meta.get('format', 'native')})
            st['count'] += 1
            st['last_ts'] = now_ts
            if raw_meta.get('format'):
                st['format'] = raw_meta['format']
        self.q.put(('alert', a['id']))
        return a['id'], False

    def finding(self, agent, kind, key, title, severity, entities, detail):
        if self.store.one('SELECT id FROM findings WHERE key=?', (key,)):
            return None
        fid = self.store.new_id('FND')
        self.store.x(
            'INSERT INTO findings(id,ts,agent,kind,key,title,severity,entities,detail,status) VALUES(?,?,?,?,?,?,?,?,?,?)',
            (fid, time.time(), agent.name, kind, key, title, severity, __import__('json').dumps(entities or {}), detail, 'open'),
        )
        self.store.event('NOTICE', agent.name, 'finding.raised', f'{fid}: {title}')
        self.q.put(('finding', fid))
        return fid

    # ------------------------------------------------------------ hub worker & scheduler
    def _work(self):
        while not self.stop.is_set():
            try:
                kind, id_ = self.q.get(timeout=1)
            except queue.Empty:
                continue
            self.current = f'{kind} {id_}'
            try:
                {'alert': self._run_alert_graph, 'finding': self._run_finding_graph, 'approved': self._resume_approved}[kind](id_)
            except Exception as e:
                self.store.event('ALERT', self.name, 'hub.error', f'{kind} {id_}: {type(e).__name__}: {e}')
            self.processed += 1
            self.current = None

    def busy(self):
        return self.q.qsize() > 5

    def _schedule(self):
        while not self.stop.wait(1):
            now = time.time()
            due = [k for k, a in self.agents.items() if now >= a.next_tick and a.status != 'working' and not (a.mode == 'proactive' and self.busy())]
            if due:
                for k in due:
                    self.agents[k].status = 'working'
                self.tick_pool.submit(self.run_proactive_cycle, due)

    def _record_graph_run(self, tid, entry):
        with self._runs_lock:
            self._graph_runs[tid] = entry

    def run_proactive_cycle(self, agent_keys=None):
        """Run a coordinated LangGraph proactive/learning wave over selected or all 12 long-lived agents."""
        cid = f"proactive:{int(time.time() * 1000)}"
        cfg = {'configurable': {'thread_id': cid}}
        with self._thread_lock:
            res = self.proactive_graph.invoke({'cycle_id': cid, 'agent_keys': list(agent_keys or [])}, config=cfg)
        self._record_graph_run(cid, {
            'graph': 'proactive_graph',
            'thread_id': cid,
            'status': 'completed',
            'trace': res.get('trace', []),
        })
        return res

    # ------------------------------------------------------------ graph runners
    def _close_alert(self, a, status, verdict, confidence, reason):
        self.store.update('alerts', a['id'], status=status, verdict=verdict, confidence=confidence, reason=reason)
        self.store.event('INFO', self.name, 'alert.' + status, f"{a['id']} {status}: {reason}")

    def _run_alert_graph(self, aid):
        tid = f'alert:{aid}'
        with self._thread_lock:
            res = self.reactive_graph.invoke({'alert_id': aid, 'thread_id': tid}, config={'configurable': {'thread_id': tid}})
        interrupted = '__interrupt__' in res
        self._record_graph_run(tid, {
            'graph': 'reactive_graph',
            'thread_id': tid,
            'case_id': res.get('case_id'),
            'status': 'interrupted' if interrupted else 'completed',
            'trace': res.get('trace', []),
        })

    def _run_finding_graph(self, fid):
        tid = f'finding:{fid}'
        with self._thread_lock:
            self._finding_threads[fid] = tid
            self.store.mem_set('_lg_threads', f'finding:{fid}', tid)
            res = self.finding_graph.invoke({'finding_id': fid, 'thread_id': tid}, config={'configurable': {'thread_id': tid}})
        interrupted = '__interrupt__' in res
        self._record_graph_run(tid, {
            'graph': 'finding_graph',
            'thread_id': tid,
            'status': 'interrupted' if interrupted else 'completed',
            'trace': res.get('trace', []),
        })

    def request_action(self, action, target, reason, case_id, confidence, parent=None):
        decision, why = self.policy.decide(action, target, confidence)
        self.store.event('INFO' if decision == 'allow' else 'NOTICE', 'Policy engine', 'policy.' + decision, f'{action} on {target}: {why}', case_id)
        if decision == 'allow':
            d = 2 if parent else 1
            r = self.spawn(S.ContainmentAgent, case_id, _parent=parent, _depth=d, _question=f'{action} on {target}' if parent else '', action=action, target=target, allowed_by='policy')
            if r.get('action_id'):
                self.spawn(S.VerificationAgent, case_id, _parent=r.get('run_id'), _depth=d + 1, _question=f'Did {action} on {target} work?', action_id=r['action_id'])
        elif decision == 'approval' and not self.store.one("SELECT id FROM approvals WHERE action=? AND target=? AND status='pending' AND case_id IS ?", (action, target, case_id)):
            self.store.insert(
                'approvals',
                dict(
                    id=self.store.new_id('APR'), ts=time.time(), case_id=case_id, action=action, target=target,
                    reason=f'{reason} ({why})', status='pending', decided_by=None, decided_ts=None,
                ),
            )
        return decision

    def decide_approval(self, apr_id, approve, by):
        p = self.store.one('SELECT * FROM approvals WHERE id=?', (apr_id,))
        if not p:
            raise KeyError('No such approval')
        if p['status'] != 'pending':
            raise ValueError(f"Approval is already {p['status']}")
        self.store.update('approvals', apr_id, status='approved' if approve else 'declined', decided_by=by, decided_ts=time.time())
        self.store.event('INFO' if approve else 'WARN', by, 'approval.' + ('approved' if approve else 'declined'), f"{apr_id}: {p['action']} on {p['target']}", p['case_id'])
        if self._standalone(p):
            # nothing to resume: carry the decision out now, not behind the alerts waiting in the queue
            threading.Thread(target=self._resume_now, args=(apr_id,), daemon=True, name='approved-' + apr_id).start()
        else:
            self.q.put(('approved', apr_id))

    @staticmethod
    def _standalone(p):
        """An approval raised outside a case or a finding thread (a proactive agent asked for it)."""
        return not p.get('case_id') and p.get('action') not in ('apply_patch', 'cmdb_reconcile')

    def _resume_now(self, apr_id):
        try:
            self._resume_approved(apr_id)
        except Exception as e:
            self.store.event('ALERT', self.name, 'hub.error', f'approved {apr_id}: {type(e).__name__}: {e}')

    def _recover_approved(self):
        """After a restart: carry out standalone approvals a person approved in the last six hours that never ran."""
        for p in self.store.q("SELECT * FROM approvals WHERE status='approved' AND decided_ts>? ORDER BY decided_ts", (time.time() - 6 * 3600,)):
            if self._standalone(p) and not self.store.one('SELECT id FROM actions WHERE action=? AND target=? AND ts>=?', (p['action'], p['target'], p['decided_ts'])):
                self.store.event('NOTICE', self.name, 'approval.recovered', f"{p['id']}: {p['action']} on {p['target']} was approved by {p['decided_by']} but had not run; running it now")
                threading.Thread(target=self._resume_now, args=(p['id'],), daemon=True, name='approved-' + p['id']).start()

    def _resume_approved(self, apr_id):
        p = self.store.one('SELECT * FROM approvals WHERE id=?', (apr_id,))
        if not p:
            return
        case_id = p.get('case_id')
        if case_id:
            tid = self._get_case_thread(case_id)
            if tid:
                with self._thread_lock:
                    snap = self.reactive_graph.get_state({'configurable': {'thread_id': tid}})
                    if snap and snap.next:
                        res = self.reactive_graph.invoke(
                            Command(resume={'approval_id': apr_id, 'approved': p['status'] == 'approved', 'by': p['decided_by']}),
                            config={'configurable': {'thread_id': tid}},
                        )
                self._record_graph_run(tid, {
                    'graph': 'reactive_graph',
                    'thread_id': tid,
                    'case_id': case_id,
                    'status': 'interrupted' if '__interrupt__' in res else 'completed',
                    'trace': res.get('trace', []),
                })
                return
        # Patch approval from finding_graph?
        if p.get('action') == 'apply_patch' and ':' in (p.get('reason') or ''):
            fid = p['reason'].split(':', 1)[0].strip()
            ftid = self._finding_threads.get(fid) or self.store.mem_get('_lg_threads', f'finding:{fid}')
            if ftid:
                with self._thread_lock:
                    snap = self.finding_graph.get_state({'configurable': {'thread_id': ftid}})
                    if snap and snap.next:
                        res = self.finding_graph.invoke(
                            Command(resume={'approval_id': apr_id, 'approved': p['status'] == 'approved', 'by': p['decided_by']}),
                            config={'configurable': {'thread_id': ftid}},
                        )
                self._record_graph_run(ftid, {
                    'graph': 'finding_graph',
                    'thread_id': ftid,
                    'status': 'interrupted' if '__interrupt__' in res else 'completed',
                    'trace': res.get('trace', []),
                })
                return
        # CMDB Reconciliation HITL approval?
        if p.get('action') == 'cmdb_reconcile':
            if p['status'] == 'approved':
                self.gateway.execute('cmdb_reconcile', p['target'], case_id or 'CMDB-SYNC', p['decided_by'])
                inv = self.store.mem_get('discovery', 'inventory', [])
                for item in inv:
                    item['cmdb_synced'] = True
                    item['drift'] = 'synced'
                    item['shadow'] = False
                self.store.mem_set('discovery', 'inventory', inv)
                from ..discovery import run_discovery_cycle
                run_discovery_cycle(self, queue_hitl=False)
                self.store.event('INFO', 'CMDB Reconciliation Agent', 'cmdb.synced', f"Approved by {p['decided_by']}: {p['target']} committed to CMDB")
            else:
                self.store.event('WARN', 'CMDB Reconciliation Agent', 'cmdb.declined', f"Declined by {p['decided_by']}: {p['target']}")
            return
        # Fallback for HardeningAgent scheduled approvals
        if p['status'] == 'approved':
            r = self.spawn(S.ContainmentAgent, case_id, action=p['action'], target=p['target'], allowed_by=p['decided_by'])
            if r.get('action_id'):
                self.spawn(S.VerificationAgent, case_id, action_id=r['action_id'])

    def close_case(self, case_id, verdict, by):
        self.store.update('cases', case_id, status='closed', closed=time.time(), updated=time.time(), verdict=verdict)
        self.store.x("UPDATE approvals SET status='expired' WHERE case_id=? AND status='pending'", (case_id,))
        self.store.event('INFO', by, 'case.closed', f"{case_id} closed as {verdict.replace('_', ' ')}", case_id)
        for a in self.store.q('SELECT * FROM alerts WHERE case_id=?', (case_id,)):
            self.agents['fp'].learn(a, verdict != 'true_positive')
            self.store.update('alerts', a['id'], status='closed', verdict=verdict)
        self.spawn(S.CaseReportAgent, case_id)

    # ------------------------------------------------------------ introspection
    def graph_info(self):
        with self._runs_lock:
            runs = list(self._graph_runs.values())[-30:]
        return {
            'engine': 'langgraph',
            'checkpointer': 'SqliteSaver',
            'graphs': self._graph_topology,
            'recent_threads': runs,
        }

    def info(self):
        return dict(
            name=self.name,
            engine='langgraph',
            role=f'LangGraph hub orchestrating {len(self.agents)} long-lived stateful agents and short-lived specialists with parallel Send() fan-out and interrupt() approval gates.',
            lifetime='permanent',
            status='working' if self.current else 'idle',
            current=self.current,
            queue=self.q.qsize(),
            processed=self.processed,
            started=self.started,
            autonomy=self.policy.autonomy,
        )
