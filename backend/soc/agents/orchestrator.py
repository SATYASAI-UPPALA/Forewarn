"""The hub. Every alert, finding and approval passes through here, and only the hub creates agents."""
import queue
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime

from . import longlived as L, shortlived as S
from ..connectors import AWSConnector, AzureConnector
from ..llm import LLM
from ..policy import Gateway, Policy
from ..store import Store

SEVERITIES = ['low', 'medium', 'high', 'critical']
CATEGORIES = {'identity', 'cloud', 'workload', 'endpoint', 'network', 'email', 'data', 'deception', 'infra', 'other'}
ENTITY_KEYS = {'user', 'host', 'ip', 'resource', 'account', 'country', 'domain'}
# which investigators the hub creates for each kind of alert
INVESTIGATE = {'identity': ['identity'], 'cloud': ['cloud', 'identity'], 'workload': ['runtime', 'network', 'cloud'], 'endpoint': ['endpoint', 'identity'],
               'network': ['network', 'runtime'], 'email': ['email', 'identity'], 'data': ['cloud', 'identity'], 'deception': ['runtime', 'network', 'identity']}
# the response playbook: (action, which entity it applies to). The policy engine still decides each one.
PLAYBOOK = {'identity': [('revoke_sessions', 'user'), ('block_ip', 'ip'), ('reset_password', 'user')],
            'cloud': [('disable_access_key', 'user'), ('block_ip', 'ip')],
            'workload': [('isolate_host', 'host'), ('block_ip', 'ip'), ('rebuild_host', 'host')],
            'endpoint': [('isolate_host', 'host'), ('reset_password', 'user')],
            'network': [('block_ip', 'ip'), ('isolate_host', 'host')],
            'email': [('quarantine_email', 'user'), ('block_domain', 'domain'), ('reset_password', 'user')],
            'data': [('revoke_sessions', 'user'), ('disable_account', 'user')],
            'deception': [('isolate_host', 'host'), ('revoke_sessions', 'user'), ('block_ip', 'ip')]}


class Orchestrator:
    name = 'SOC Orchestrator'

    def __init__(self, cfg):
        self.cfg = cfg
        self.store = Store(cfg.get('db', 'data/soc.db'))
        self.policy, self.gateway, self.llm = Policy(cfg, self.store), Gateway(cfg, self.store), LLM(cfg, self.store)
        self.connectors = [AWSConnector(cfg, self.store), AzureConnector(cfg, self.store)]
        self.agents = {'fp': L.FalsePositiveAgent(self), 'corr': L.CorrelationAgent(self), 'learn': L.DetectionLearningAgent(self),
                       'assets': L.AssetTelemetryAgent(self), 'intel': L.ThreatIntelAgent(self), 'vuln': L.VulnExposureAgent(self),
                       'behaviour': L.IdentityBehaviourAgent(self), 'paths': L.AttackPathAgent(self), 'deception': L.DeceptionAgent(self),
                       'hardening': L.HardeningAgent(self), 'hunts': L.HuntPlannerAgent(self), 'kb': L.KnowledgeBaseAgent(self)}
        now = time.time()
        for i, (k, a) in enumerate(self.agents.items()):
            a.next_tick = now + (0 if k == 'intel' else 8 + 3 * i)   # intel first, so lookups have data
        self.q = queue.Queue()
        self.started, self.processed, self.current, self.stop = now, 0, None, threading.Event()
        self.short_pool = ThreadPoolExecutor(max_workers=cfg.get('max_short_lived', 8) + 4, thread_name_prefix='short')
        self.tick_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix='tick')
        self.slots = threading.Semaphore(cfg.get('max_short_lived', 8))
        self.active = {}
        self._dedup_lock = threading.Lock()
        self._ext_seen = {}      # ext_id -> alert_id (bounded LRU-style)
        self.ingest_stats = {}   # source -> {count, last_ts, format}

    def start(self):
        self.store.x("UPDATE runs SET status='interrupted', ts_end=? WHERE status='running'", (time.time(),))
        self.store.event('INFO', self.name, 'hub.started', f"Started with {len(self.agents)} long-lived agents. Model: {'on' if self.llm.enabled else 'off'}. "
                         f"Actions: {'live where a handler exists' if self.cfg.get('execute') else 'dry run'}.")
        for r in self.store.q("SELECT id FROM alerts WHERE status='new' ORDER BY ts"):   # pick up anything left from a previous run
            self.q.put(('alert', r['id']))
        threading.Thread(target=self._work, daemon=True, name='hub').start()
        threading.Thread(target=self._schedule, daemon=True, name='scheduler').start()

    # ------------------------------------------------------------ spokes
    def call(self, key, method, *args):
        """A spoke asks the hub to consult a long-lived agent. Spokes never call each other."""
        return getattr(self.agents[key], method)(*args)

    def spawn(self, cls, case_id=None, **ctx):
        """Create a short-lived agent, wait for it up to its time limit, record the run."""
        if not self.slots.acquire(timeout=30):
            self.store.event('WARN', self.name, 'agent.cap_reached', f'{cls.name} not created: the limit on short-lived agents is reached', case_id)
            return {'summary': 'Not run: agent limit reached', 'skipped': True}
        agent, rid, t0 = cls(self, case_id, **ctx), self.store.new_id('RUN'), time.time()
        self.store.insert('runs', dict(id=rid, ts_start=t0, ts_end=None, agent=cls.name, case_id=case_id, status='running', summary=''))
        self.active[rid] = dict(id=rid, agent=cls.name, case_id=case_id, started=t0)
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
        return res

    def change_windows(self):
        return self.cfg.get('change_windows', []) + self.store.mem_get('hub', 'change_windows', [])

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
        """Ingest a normalized alert, returning (alert_id, was_deduplicated)."""
        if not isinstance(raw, dict) or not str(raw.get('title', '')).strip():
            raise ValueError('An alert needs at least a title')
        raw_meta = raw.get('raw') or {}
        ext_key = self._ext_key(raw_meta)
        if ext_key:
            with self._dedup_lock:
                if ext_key in self._ext_seen:
                    return self._ext_seen[ext_key], True
        ts = raw.get('ts')
        if isinstance(ts, str):
            ts = datetime.fromisoformat(ts.replace('Z', '+00:00')).timestamp()
        sev = str(raw.get('severity', 'medium')).lower()
        cat = str(raw.get('category', 'other')).lower()
        ents = {k: str(v)[:200] for k, v in (raw.get('entities') or {}).items() if k in ENTITY_KEYS and v}
        src = str(raw.get('source', 'api'))[:80]
        a = dict(id=self.store.new_id('ALR'), ts=float(ts) if ts else time.time(), source=src,
                 rule=str(raw.get('rule') or raw['title'])[:160], severity=sev if sev in SEVERITIES else 'medium',
                 category=cat if cat in CATEGORIES else 'other', title=str(raw['title'])[:300], description=str(raw.get('description', ''))[:4000],
                 entities=ents, raw=raw_meta, case_id=None, status='new', verdict=None, confidence=None, reason=None)
        self.store.insert('alerts', a)
        with self._dedup_lock:
            if ext_key:
                if len(self._ext_seen) > 10000:
                    self._ext_seen.clear()
                self._ext_seen[ext_key] = a['id']
            st = self.ingest_stats.setdefault(src, {'source': src, 'count': 0, 'last_ts': None, 'format': raw_meta.get('format', 'native')})
            st['count'] += 1
            st['last_ts'] = time.time()
            if raw_meta.get('format'):
                st['format'] = raw_meta['format']
        self.q.put(('alert', a['id']))
        return a['id'], False

    def finding(self, agent, kind, key, title, severity, entities, detail):
        """A proactive agent reports something. Returns the id if it is new."""
        if self.store.one('SELECT id FROM findings WHERE key=?', (key,)):
            return None
        fid = self.store.new_id('FND')
        self.store.x('INSERT INTO findings(id,ts,agent,kind,key,title,severity,entities,detail,status) VALUES(?,?,?,?,?,?,?,?,?,?)',
                     (fid, time.time(), agent.name, kind, key, title, severity, __import__('json').dumps(entities or {}), detail, 'open'))
        self.store.event('NOTICE', agent.name, 'finding.raised', f'{fid}: {title}')
        self.q.put(('finding', fid))
        return fid

    # ------------------------------------------------------------ the hub loop
    def _work(self):
        while not self.stop.is_set():
            try:
                kind, id_ = self.q.get(timeout=1)
            except queue.Empty:
                continue
            self.current = f'{kind} {id_}'
            try:
                {'alert': self._alert, 'finding': self._finding, 'approved': self._approved}[kind](id_)
            except Exception as e:
                self.store.event('ALERT', self.name, 'hub.error', f'{kind} {id_}: {type(e).__name__}: {e}')
            self.processed += 1
            self.current = None

    def busy(self):
        return self.q.qsize() > 5

    def _schedule(self):
        while not self.stop.wait(1):
            now = time.time()
            for a in self.agents.values():
                if now >= a.next_tick and a.status != 'working' and not (a.mode == 'proactive' and self.busy()):
                    a.status = 'working'
                    self.tick_pool.submit(self._tick, a)

    def _tick(self, a):
        try:
            a.tick()
            a.error = None
        except Exception as e:
            a.error = f'{type(e).__name__}: {e}'
            self.store.event('WARN', a.name, 'agent.tick_failed', a.error)
        a.ticks, a.status, a.next_tick = a.ticks + 1, 'idle', time.time() + a.interval

    # ------------------------------------------------------------ one alert, start to finish
    def _close_alert(self, a, status, verdict, confidence, reason):
        self.store.update('alerts', a['id'], status=status, verdict=verdict, confidence=confidence, reason=reason)
        self.store.event('INFO', self.name, 'alert.' + status, f"{a['id']} {status}: {reason}")

    def _alert(self, aid):
        a = self.store.one('SELECT * FROM alerts WHERE id=?', (aid,))
        ag = self.agents
        self.store.event('NOTICE', self.name, 'alert.received', f"{aid} from {a['source']}: {a['title']}")
        deviations = ag['behaviour'].deviations(a)
        ag['behaviour'].observe(a)
        ag['assets'].observe(a)
        decoy = ag['deception'].check(a)
        fp = None if decoy else ag['fp'].assess(a)
        if fp and fp['score'] >= self.cfg.get('fp_suppress_threshold', 0.9) and a['severity'] != 'critical':
            return self._close_alert(a, 'suppressed', 'false_positive', fp['score'], fp['reason'])
        if a['category'] == 'infra':
            v = self.spawn(S.InfraAlertValidationAgent, None, alert=a)
            if v.get('real') is False:
                ag['fp'].learn(a, True)
                return self._close_alert(a, 'closed', 'benign', 0.95, v['summary'])
        t = self.spawn(S.TriageAgent, None, alert=a, fp=fp, decoy=decoy, deviations=deviations, known=ag['kb'].match(a))
        if t.get('skipped'):
            return self._close_alert(a, 'needs_review', None, None, 'Triage did not complete: ' + t['summary'])
        if t['verdict'] == 'benign':
            ag['fp'].learn(a, True)
            return self._close_alert(a, 'closed', 'benign', t['confidence'], t['reason'])

        case_id, shared = ag['corr'].correlate(a)
        if case_id:
            c = self.store.one('SELECT * FROM cases WHERE id=?', (case_id,))
            ents = dict(c['entities'])
            for k, v in a['entities'].items():
                if v not in ents.values():
                    ents[k if k not in ents else f'{k}_{len(ents)}'] = v
            sev = max(c['severity'], a['severity'], key=SEVERITIES.index)
            self.store.update('cases', case_id, updated=time.time(), entities=ents, severity=sev)
        else:
            case_id = self.store.new_id('CASE')
            self.store.insert('cases', dict(id=case_id, opened=time.time(), updated=time.time(), closed=None, status='investigating', severity=a['severity'],
                                            title=a['title'], category=a['category'], entities=a['entities'], verdict=None, summary='', report=None))
            self.store.event('NOTICE', self.name, 'case.opened', f"{case_id} opened for {aid}: {a['title']}", case_id)
        self.store.update('alerts', aid, case_id=case_id, status='in_case', verdict=t['verdict'], confidence=t['confidence'], reason=t['reason'])
        self.store.event('INFO', 'Triage Agent', 'alert.triaged', f"{aid}: {t['summary']}", case_id)

        results = [self.spawn(S.DomainInvestigatorAgent, case_id, domain=d, alert=a) for d in INVESTIGATE.get(a['category'], [])]
        supported = any(r.get('supports') for r in results)
        confirmed = t['verdict'] == 'true_positive' or supported
        conf = t['confidence'] if t['verdict'] == 'true_positive' else 0.7
        if not confirmed:
            self.store.update('cases', case_id, status='needs_review', summary='Suspicious but not confirmed. No action taken. A person should review.')
            self.store.event('WARN', self.name, 'case.needs_review', f'{case_id}: evidence is inconclusive, so no action was taken', case_id)
            return
        self.store.update('alerts', aid, verdict='true_positive', confidence=conf)
        self.store.update('cases', case_id, verdict='true_positive', summary=t['reason'])
        for action, key in PLAYBOOK.get(a['category'], []):
            target = a['entities'].get(key)
            if target and not self.store.one('SELECT id FROM actions WHERE case_id=? AND action=? AND target=?', (case_id, action, target)):
                self.request_action(action, target, f"{case_id}: {a['title']}", case_id, conf)
        self._settle(case_id)

    def request_action(self, action, target, reason, case_id, confidence):
        decision, why = self.policy.decide(action, target, confidence)
        self.store.event('INFO' if decision == 'allow' else 'NOTICE', 'Policy engine', 'policy.' + decision, f'{action} on {target}: {why}', case_id)
        if decision == 'allow':
            self._execute(action, target, case_id, 'policy')
        elif decision == 'approval' and not self.store.one("SELECT id FROM approvals WHERE action=? AND target=? AND status='pending' AND case_id IS ?", (action, target, case_id)):
            self.store.insert('approvals', dict(id=self.store.new_id('APR'), ts=time.time(), case_id=case_id, action=action, target=target,
                                                reason=f'{reason} ({why})', status='pending', decided_by=None, decided_ts=None))
        return decision

    def _execute(self, action, target, case_id, allowed_by):
        r = self.spawn(S.ContainmentAgent, case_id, action=action, target=target, allowed_by=allowed_by)
        if r.get('action_id'):
            self.spawn(S.VerificationAgent, case_id, action_id=r['action_id'])

    def _settle(self, case_id):
        """Close the case when nothing is waiting on a person; otherwise mark what it is waiting for."""
        if not case_id:
            return
        c = self.store.one('SELECT * FROM cases WHERE id=?', (case_id,))
        if not c or c['status'] in ('closed', 'needs_review'):
            return
        if self.store.one("SELECT id FROM approvals WHERE case_id=? AND status='pending'", (case_id,)):
            return self.store.update('cases', case_id, status='waiting_approval', updated=time.time())
        self.close_case(case_id, c['verdict'] or 'true_positive', self.name)

    def close_case(self, case_id, verdict, by):
        self.store.update('cases', case_id, status='closed', closed=time.time(), updated=time.time(), verdict=verdict)
        self.store.x("UPDATE approvals SET status='expired' WHERE case_id=? AND status='pending'", (case_id,))
        self.store.event('INFO', by, 'case.closed', f"{case_id} closed as {verdict.replace('_', ' ')}", case_id)
        for a in self.store.q('SELECT * FROM alerts WHERE case_id=?', (case_id,)):
            self.agents['fp'].learn(a, verdict != 'true_positive')
            self.store.update('alerts', a['id'], status='closed', verdict=verdict)
        self.spawn(S.CaseReportAgent, case_id)

    # ------------------------------------------------------------ findings and approvals
    def _finding(self, fid):
        f = self.store.one('SELECT * FROM findings WHERE id=?', (fid,))
        if f['kind'] == 'vulnerability':
            self.spawn(S.ExposureValidationAgent, None, finding=f)
            self.spawn(S.PatchPlannerAgent, None, finding=self.store.one('SELECT * FROM findings WHERE id=?', (fid,)))

    def decide_approval(self, apr_id, approve, by):
        p = self.store.one('SELECT * FROM approvals WHERE id=?', (apr_id,))
        if not p:
            raise KeyError('No such approval')
        if p['status'] != 'pending':
            raise ValueError(f"Approval is already {p['status']}")
        self.store.update('approvals', apr_id, status='approved' if approve else 'declined', decided_by=by, decided_ts=time.time())
        self.store.event('INFO' if approve else 'WARN', by, 'approval.' + ('approved' if approve else 'declined'), f"{apr_id}: {p['action']} on {p['target']}", p['case_id'])
        self.q.put(('approved', apr_id))

    def _approved(self, apr_id):
        p = self.store.one('SELECT * FROM approvals WHERE id=?', (apr_id,))
        if p['status'] == 'approved':
            self._execute(p['action'], p['target'], p['case_id'], p['decided_by'])
        self._settle(p['case_id'])

    def info(self):
        return dict(name=self.name, role='Receives every alert and finding, decides which agents work on it, and tracks each case to its close.',
                    lifetime='permanent', status='working' if self.current else 'idle', current=self.current, queue=self.q.qsize(),
                    processed=self.processed, started=self.started, autonomy=self.policy.autonomy)
