"""HTTP API (standard library only). Binds to localhost unless config says otherwise.

Reads are open on the bound interface. Writes need "Authorization: Bearer <token>" when the
SOC_API_TOKEN environment variable is set; set it before exposing this beyond localhost.
"""
import hmac
import json
import mimetypes
import os
import queue
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .account_scope import EVENT_WINDOW, from_query, get_scope
from .agents import prompts as P, shortlived as S
from .auth import AuthManager, cookie_header, has_role
from .normalizer import normalize_batch
from .discovery import run_discovery_cycle, scope_discovery
from .knowledge_graph import build_knowledge_graph
from .onboarding import OnboardingError

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
SHORT_TYPES = [S.InfraAlertValidationAgent, S.TriageAgent, S.DomainInvestigatorAgent, S.ThreatHuntAgent, S.ExposureValidationAgent,
               S.PatchPlannerAgent, S.ContainmentAgent, S.VerificationAgent, S.CaseReportAgent, S.ZeroDayMitigationAgent]


def _query_filter(sql_base, params, qs, search_cols, extra_cols, only=None):
    where, args = [], list(params)
    if only:        # (condition, argument) from AccountScope.where
        where.append(only[0])
        args.append(only[1])
    for col, qk in extra_cols:
        val = (qs.get(qk) or [''])[0].strip()
        if val and val != 'all':
            if qk == 'status' and val == 'open':
                where.append(f"{col} != 'closed'")
            else:
                where.append(f"{col} = ?")
                args.append(val)
    q = (qs.get('q') or [''])[0].strip().lower()
    if q and search_cols:
        likes = ' OR '.join(f"LOWER(COALESCE({c}, '')) LIKE ?" for c in search_cols)
        where.append(f"({likes})")
        args.extend([f'%{q}%'] * len(search_cols))
    if where:
        sql_base += ' WHERE ' + ' AND '.join(where)
    return sql_base, tuple(args)


def make_handler(hub):
    store = hub.store
    token = os.environ.get('SOC_API_TOKEN', '')
    auth_reads = bool(token) and os.environ.get('SOC_AUTH_READS', '').lower() in ('1', 'true', 'yes')
    require_auth = os.environ.get('SOC_REQUIRE_AUTH', '').lower() in ('1', 'true', 'yes')
    auth = AuthManager(store, require_auth_env=require_auth)
    cookie_secure_env = os.environ.get('SOC_COOKIE_SECURE', '').lower() in ('1', 'true', 'yes')
    origins = set(hub.cfg.get('cors_origins', ['http://localhost:4173', 'http://127.0.0.1:4173']))
    local_bind = hub.cfg.get('bind', '127.0.0.1') in ('127.0.0.1', 'localhost')

    class H(BaseHTTPRequestHandler):
        server_version = 'soc'

        def log_message(self, *a):   # the audit log lives in the store, not on stderr
            pass

        def _is_secure(self):
            return cookie_secure_env or self.headers.get('X-Forwarded-Proto', '').lower() == 'https'

        def _bearer_ok(self):
            return bool(token) and hmac.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + token)

        def _identity(self):
            if self._bearer_ok():
                return dict(id='api-token', email='api-token', name='API Token', role='owner', active=True), True
            u = auth.user_from_cookie(self.headers.get('Cookie', ''))
            return u, False

        def _origin_ok(self, origin):
            if origin in origins:
                return True
            if local_bind and re.fullmatch(r'https?://(localhost|127\.0\.0\.1)(:\d+)?', origin):
                return True
            return False

        def send(self, code, body, ctype='application/json', set_cookie=None):
            data = body if isinstance(body, bytes) else json.dumps(body, default=str).encode()
            self.send_response(code)
            self.send_header('Content-Type', ctype + ('; charset=utf-8' if ('json' in ctype or 'html' in ctype or 'javascript' in ctype or 'css' in ctype) else ''))
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            if set_cookie:
                self.send_header('Set-Cookie', set_cookie)
            self.cors()
            self.end_headers()
            self.wfile.write(data)

        def cors(self):
            origin = self.headers.get('Origin', '')
            self.send_header('Vary', 'Origin')
            if origin and self._origin_ok(origin):
                self.send_header('Access-Control-Allow-Origin', origin)
                self.send_header('Access-Control-Allow-Credentials', 'true')
                self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
                self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
                self.send_header('Access-Control-Max-Age', '600')

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header('Content-Length', '0')
            self.cors()
            self.end_headers()

        def _serve_file(self, rel_path):
            full = os.path.abspath(os.path.join(ROOT, rel_path.lstrip('/')))
            if not full.startswith(ROOT) or not os.path.isfile(full):
                return self.send(404, {'error': 'Not found'})
            ctype, _ = mimetypes.guess_type(full)
            if full.endswith('.js'):
                ctype = 'application/javascript'
            with open(full, 'rb') as f:
                return self.send(200, f.read(), ctype or 'application/octet-stream')

        def _stream_sse(self):
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream; charset=utf-8')
            self.send_header('Cache-Control', 'no-cache')
            self.send_header('Connection', 'keep-alive')
            self.cors()
            self.end_headers()
            sub = store.subscribe()
            try:
                hello = json.dumps({'kind': 'connected', 'ts': time.time(), 'processed': hub.processed})
                self.wfile.write(f"data: {hello}\n\n".encode())
                self.wfile.flush()
                while not hub.stop.is_set():
                    try:
                        msg = sub.get(timeout=15)
                        while True:
                            try:
                                msg = sub.get(timeout=0.12)
                            except queue.Empty:
                                break
                        payload = json.dumps(msg, default=str)
                        self.wfile.write(f"data: {payload}\n\n".encode())
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                store.unsubscribe(sub)

        def do_GET(self):
            u = urlparse(self.path)
            qs = parse_qs(u.query)
            limit = min(500, max(1, int(qs.get('limit', ['100'])[0] or 100)))
            offset = max(0, int(qs.get('offset', ['0'])[0] or 0))
            p = u.path.rstrip('/') or '/'
            user, is_bearer = self._identity()
            if p == '/api/auth/status':
                return self.send(200, dict(
                    setup_required=auth.setup_required(),
                    enforced=auth.enforced(),
                    authenticated=bool(user and not is_bearer),
                    user=None if is_bearer else user,
                ))
            if p == '/api/auth/users':
                if not user:
                    return self.send(401, {'error': 'Sign in required'})
                if not has_role(user, 'owner'):
                    return self.send(403, {'error': 'Owner role required'})
                return self.send(200, auth.list_team())
            if p.startswith('/api/') and p != '/api/health':
                if auth.enforced() and not user:
                    return self.send(401, {'error': 'Sign in required'})
                if auth_reads and not user:
                    return self.send(401, {'error': 'Missing or wrong bearer token'})
            try:
                account = from_query(qs)        # '' means all accounts
            except ValueError as e:
                return self.send(400, {'error': str(e)})
            try:
                scope = get_scope(hub, account) if account and p.startswith('/api/') else None
                only = lambda table: scope.where(table) if scope else None
                if p == '/':
                    with open(os.path.join(HERE, 'live.html'), 'rb') as f:
                        return self.send(200, f.read(), 'text/html')
                if p == '/demo':
                    with open(os.path.join(HERE, 'demo.html'), 'rb') as f:
                        return self.send(200, f.read(), 'text/html')
                if p == '/api/demo/state':
                    return self.send(200, hub.prevent.state() if getattr(hub, 'prevent', None) else {'error': 'PreventiveSOC not started'})
                if p == '/api/demo/kg':
                    return self.send(200, hub.prevent.kg.snapshot() if getattr(hub, 'prevent', None) else {})
                if p == '/api/demo/predictions':
                    return self.send(200, hub.prevent.predictions if getattr(hub, 'prevent', None) else [])
                if p == '/console':
                    return self._serve_file('index.html')
                if p.startswith('/frontend/'):
                    return self._serve_file(p)
                if p == '/api/stream':
                    return self._stream_sse()
                if p == '/api/health':
                    conns = [c for c in (scope.connector(),) if c] if scope else list(hub.connectors)
                    score = next((c.secure_score() if hasattr(c, 'secure_score') else None for c in conns if c.connected), None)
                    return self.send(200, dict(
                        status='ok', engine=getattr(hub, 'engine', 'standard'), uptime_seconds=int(time.time() - hub.started), queue=hub.q.qsize(), processed=hub.processed,
                        autonomy=hub.policy.autonomy, actions='live' if hub.cfg.get('execute') and hub.gateway.handlers else 'dry-run',
                        model=dict(enabled=hub.llm.enabled, provider=getattr(hub.llm, 'provider', None) if hub.llm.enabled else None, name=hub.llm.model if hub.llm.enabled else None, note=hub.llm.why),
                        connectors=[c.info() for c in conns],
                        scope=scope.summary() if scope else None,
                        secure_score=score,
                        ingest_sources=sorted(hub.ingest_stats.values(), key=lambda x: x['last_ts'] or 0, reverse=True),
                        auth_required=bool(token),
                    ))
                if p == '/api/graph':
                    if hasattr(hub, 'graph_info'):
                        return self.send(200, hub.graph_info())
                    return self.send(200, {'engine': 'standard', 'graphs': {}, 'recent_threads': []})
                if p == '/api/config':
                    return self.send(200, dict(
                        autonomy=hub.policy.autonomy,
                        execute=bool(hub.cfg.get('execute')),
                        live_actions=sorted(a for a in hub.gateway.handlers if hub.gateway.is_live(a)),
                        protected_identities=hub.cfg.get('protected_identities', []),
                        min_confidence_for_auto=hub.cfg.get('min_confidence_for_auto', 0.7),
                        max_auto_actions_per_hour=hub.cfg.get('max_auto_actions_per_hour', 20),
                        critical_assets=hub.cfg.get('critical_assets', []),
                        decoys=hub.agents['deception'].decoys(),
                        inventory=hub.cfg.get('inventory', []) + hub.agents['vuln'].mem('inventory', []),
                        change_windows=hub.change_windows(),
                        allowlist=hub.cfg.get('allowlist', []),
                        autonomy_tiers=hub.policy.tiers_summary(),
                    ))
                if p == '/api/agents':
                    return self.send(200, dict(
                        orchestrator=hub.info(),
                        long_lived=[a.info() for a in hub.agents.values()],
                        short_lived=dict(
                            types=[dict(name=t.name, role=t.role, mode=t.mode, time_limit_seconds=t.ttl) for t in SHORT_TYPES],
                            active=list(hub.active.values()),
                            last_hour=store.one('SELECT COUNT(*) n FROM runs WHERE ts_start>?', (time.time() - 3600,))['n'],
                            recent=store.q('SELECT * FROM runs ORDER BY ts_start DESC LIMIT ?', (limit,)),
                        ),
                    ))
                if p == '/api/knowledge':
                    return self.send(200, dict(patterns=hub.agents['kb'].patterns()))
                if p == '/api/prompts':
                    return self.send(200, dict(model_enabled=hub.llm.enabled, guard=P.GUARD, agents=P.BY_AGENT))
                if p == '/api/alerts':
                    sql, args = _query_filter('SELECT * FROM alerts', (), qs, ('id', 'title', 'source', 'rule', 'entities', 'reason'),
                                              (('severity', 'severity'), ('category', 'category'), ('status', 'status'), ('verdict', 'verdict')), only('alerts'))
                    return self.send(200, store.q(sql + ' ORDER BY ts DESC LIMIT ? OFFSET ?', (*args, limit, offset)))
                if p == '/api/cases':
                    sql, args = _query_filter('SELECT * FROM cases', (), qs, ('id', 'title', 'entities', 'summary', 'report'),
                                              (('severity', 'severity'), ('category', 'category'), ('status', 'status'), ('verdict', 'verdict')), only('cases'))
                    return self.send(200, store.q(sql + ' ORDER BY opened DESC LIMIT ? OFFSET ?', (*args, limit, offset)))
                m = re.fullmatch(r'/api/cases/([\w-]+)', p)
                if m:
                    c = store.one('SELECT * FROM cases WHERE id=?', (m[1],))
                    if not c:
                        return self.send(404, {'error': 'No such case'})
                    return self.send(200, dict(
                        case=c,
                        alerts=store.q('SELECT * FROM alerts WHERE case_id=? ORDER BY ts', (m[1],)),
                        events=store.q('SELECT * FROM events WHERE case_id=? ORDER BY id', (m[1],)),
                        actions=store.q('SELECT * FROM actions WHERE case_id=? ORDER BY ts', (m[1],)),
                        approvals=store.q('SELECT * FROM approvals WHERE case_id=? ORDER BY ts', (m[1],)),
                        agent_runs=store.q('SELECT * FROM runs WHERE case_id=? ORDER BY ts_start', (m[1],)),
                    ))
                if p == '/api/events':
                    sql, args = _query_filter('SELECT * FROM events', (), qs, ('agent', 'event', 'message', 'case_id'), (('level', 'level'),))
                    if scope:
                        rows = store.q(sql + ' ORDER BY id DESC LIMIT ?', (*args, EVENT_WINDOW))
                        return self.send(200, scope.events(rows)[offset:offset + limit])
                    return self.send(200, store.q(sql + ' ORDER BY id DESC LIMIT ? OFFSET ?', (*args, limit, offset)))
                if p == '/api/findings':
                    sql, args = _query_filter('SELECT * FROM findings', (), qs, ('id', 'title', 'detail', 'agent', 'entities'),
                                              (('kind', 'kind'), ('severity', 'severity'), ('status', 'status')), only('findings'))
                    return self.send(200, store.q(sql + ' ORDER BY ts DESC LIMIT ? OFFSET ?', (*args, limit, offset)))
                if p == '/api/approvals':
                    rows = store.q('SELECT * FROM approvals ORDER BY ts DESC LIMIT ?', (limit,))
                    return self.send(200, scope.linked(rows) if scope else rows)
                if p == '/api/actions':
                    rows = store.q('SELECT * FROM actions ORDER BY ts DESC LIMIT ?', (limit,))
                    return self.send(200, scope.linked(rows) if scope else rows)
                if p == '/api/discovery':
                    snap = store.mem_get('discovery', 'snapshot')
                    if not snap:
                        snap = run_discovery_cycle(hub, queue_hitl=False)
                    return self.send(200, scope_discovery(snap, account) if scope else snap)
                if p == '/api/network':
                    mon = getattr(hub, 'netmon', None)
                    return self.send(200, mon.state()) if mon else self.send(503, {'error': 'Network monitor is not running'})
                if p == '/api/identity-paths':
                    ap = hub.agents.get('paths')
                    if ap is None or not hasattr(ap, 'identity_paths_tick'):
                        return self.send(503, {'error': 'Attack Path Agent is not running'})
                    cur = ap.identity_paths
                    if cur is None or time.time() - cur['generated'] > 120 or qs.get('refresh'):
                        ap.identity_paths_tick()          # also keeps the findings in step with the paths
                        cur = ap.identity_paths
                    return self.send(200, cur or {'paths': [], 'identities': [], 'assets': [], 'counts': {}, 'error': ap.error})
                if p == '/api/behaviour':
                    beh = hub.agents.get('behaviour')
                    return self.send(200, beh.state()) if beh and hasattr(beh, 'state') else self.send(503, {'error': 'Identity and Behaviour Agent is not running'})
                if p == '/api/onboarding':
                    ob = getattr(hub, 'onboarding', None)
                    return self.send(200, ob.list()) if ob else self.send(503, {'error': 'Onboarding is not running'})
                if p in ('/onboarding', '/onboarding.html'):
                    return self._serve_file('onboarding.html')
                if p == '/api/knowledge-graph':
                    if scope:
                        return self.send(200, build_knowledge_graph(hub, scope=scope))
                    kg = store.mem_get('knowledge_graph', 'graph')
                    if not kg:
                        kg = build_knowledge_graph(hub)
                    return self.send(200, kg)
                return self.send(404, {'error': 'Not found'})
            except Exception as e:
                return self.send(500, {'error': f'{type(e).__name__}: {e}'})

        def do_POST(self):
            p = urlparse(self.path).path.rstrip('/')
            user, is_bearer = self._identity()
            public_post = p in ('/api/auth/setup', '/api/auth/login', '/api/auth/logout', '/api/auth/accept-invite')
            if not public_post:
                if auth.enforced():
                    if not user:
                        return self.send(401, {'error': 'Sign in required'})
                elif token and not is_bearer:
                    return self.send(401, {'error': 'Missing or wrong bearer token'})
            ctype = self.headers.get('Content-Type', '')
            if 'json' not in ctype and 'text/plain' not in ctype:   # also stops cross-site form posts
                return self.send(415, {'error': 'Send application/json'})
            try:
                n = int(self.headers.get('Content-Length', 0))
                if n > 2_000_000:
                    return self.send(413, {'error': 'Body too large'})
                raw_bytes = self.rfile.read(n) or b'{}'
                if 'text/plain' in ctype:
                    body = raw_bytes.decode('utf-8')
                else:
                    body = json.loads(raw_bytes)
            except ValueError:
                return self.send(400, {'error': 'Body is not valid JSON'})
            # Auth endpoints (setup, login, logout, invite acceptance)
            ip = self.client_address[0] if self.client_address else ''
            ua = self.headers.get('User-Agent', '')
            if p == '/api/auth/setup':
                try:
                    if not isinstance(body, dict):
                        raise ValueError('Send JSON object')
                    u, tok = auth.setup_owner(body.get('name'), body.get('email'), body.get('password'), ip, ua)
                    return self.send(201, {'ok': True, 'user': u}, set_cookie=cookie_header(tok, secure=self._is_secure()))
                except PermissionError as e:
                    return self.send(409, {'error': str(e)})
                except ValueError as e:
                    return self.send(400, {'error': str(e)})
            if p == '/api/auth/login':
                try:
                    if not isinstance(body, dict):
                        raise ValueError('Send JSON object')
                    u, tok = auth.login(body.get('email'), body.get('password'), ip, ua)
                    return self.send(200, {'ok': True, 'user': u}, set_cookie=cookie_header(tok, secure=self._is_secure()))
                except RuntimeError as e:
                    return self.send(429, {'error': str(e)})
                except PermissionError as e:
                    return self.send(401, {'error': str(e)})
                except ValueError as e:
                    return self.send(400, {'error': str(e)})
            if p == '/api/auth/logout':
                auth.logout(self.headers.get('Cookie', ''), actor=None if is_bearer else user)
                return self.send(200, {'ok': True}, set_cookie=cookie_header('', secure=self._is_secure(), clear=True))
            if p == '/api/auth/accept-invite':
                try:
                    if not isinstance(body, dict):
                        raise ValueError('Send JSON object')
                    u, tok = auth.accept_invite(body.get('code'), body.get('name'), body.get('password'), ip, ua)
                    return self.send(201, {'ok': True, 'user': u}, set_cookie=cookie_header(tok, secure=self._is_secure()))
                except PermissionError as e:
                    return self.send(403, {'error': str(e)})
                except ValueError as e:
                    return self.send(400, {'error': str(e)})
            # RBAC enforcement when auth is active
            owner_only = (p in ('/api/autonomy', '/api/change-windows', '/api/decoys', '/api/inventory', '/api/auth/invites')
                          or p.startswith('/api/onboarding') or p.startswith('/api/auth/users/'))
            if auth.enforced() and user:
                need = 'owner' if owner_only else 'analyst'
                if not has_role(user, need):
                    return self.send(403, {'error': f'{need.title()} role required'})
            # Admin user/invite management
            if p == '/api/auth/invites':
                if not user or not has_role(user, 'owner'):
                    return self.send(403, {'error': 'Owner role required'})
                try:
                    inv = auth.create_invite(body.get('email'), body.get('role', 'analyst'), user)
                    return self.send(201, inv)
                except ValueError as e:
                    return self.send(400, {'error': str(e)})
            m = re.fullmatch(r'/api/auth/users/([\w-]+)', p)
            if m:
                if not user or not has_role(user, 'owner'):
                    return self.send(403, {'error': 'Owner role required'})
                try:
                    u = auth.update_user(m[1], role=body.get('role'), active=body.get('active'), actor=user)
                    return self.send(200, {'user': u})
                except KeyError as e:
                    return self.send(404, {'error': str(e).strip("'")})
                except ValueError as e:
                    return self.send(400, {'error': str(e)})
            if user and not is_bearer:
                by = f"{user['name']} ({user['email']})"[:60]
            else:
                by = str(body.get('by', 'analyst'))[:60] if isinstance(body, dict) else 'analyst'
            try:
                if p in ('/api/alerts', '/api/logs/ingest'):
                    alerts, fmts = normalize_batch(body)
                    if len(alerts) > 500:
                        return self.send(413, {'error': 'At most 500 alerts per request'})
                    accepted, deduped = [], 0
                    for item in alerts:
                        aid, is_dup = hub.ingest_tracked(item)
                        if is_dup:
                            deduped += 1
                        accepted.append(aid)
                    return self.send(202, {'accepted': accepted, 'normalized_count': len(accepted), 'deduplicated': deduped, 'formats': fmts})
                if p == '/api/flows':
                    mon = getattr(hub, 'netmon', None)
                    if not mon:
                        return self.send(503, {'error': 'Network monitor is not running'})
                    flows = body if isinstance(body, list) else body.get('flows', [body]) if isinstance(body, dict) else []
                    if len(flows) > 5000:
                        return self.send(413, {'error': 'At most 5000 flows per request'})
                    mon.push_last = time.time()
                    return self.send(202, {'accepted': mon.observe_many(flows)})
                if p == '/api/telemetry':
                    evs = body if isinstance(body, list) else body.get('events', [body])
                    out = [hub.prevent.kg.observe(e) for e in evs[:500] if getattr(hub, 'prevent', None) and isinstance(e, dict) and e.get('actor')]
                    return self.send(202, {'accepted': len(out), 'departures': sum(len(o) for o in out)})
                m = re.fullmatch(r'/api/demo/scenario/(\w+)', p)
                if m:
                    if not getattr(hub, 'prevent', None):
                        return self.send(400, {'error': 'PreventiveSOC not running'})
                    try:
                        sc = hub.prevent.run_scenario(m[1])
                    except KeyError as e:
                        return self.send(404, {'error': str(e)})
                    except ValueError as e:
                        return self.send(409, {'error': str(e)})
                    return self.send(202, {'ok': True, 'scenario': sc['name']})
                if p == '/api/connectors/poll':
                    polled, exposures = 0, 0
                    for c in hub.connectors:
                        if c.connected:
                            for raw in c.poll():
                                hub.ingest(raw)
                                polled += 1
                            for ex in c.exposures():
                                if hub.finding(hub.agents['vuln'], 'exposure', ex['key'], ex['title'], ex['severity'], ex['entities'], ex['detail']):
                                    exposures += 1
                    store.event('INFO', by, 'connectors.polled', f'Manual cloud poll: {polled} alerts, {exposures} new exposures')
                    return self.send(200, {'polled': polled, 'exposures': exposures, 'connectors': [c.info() for c in hub.connectors]})
                if p == '/api/proactive/run':
                    if hasattr(hub, 'run_proactive_cycle'):
                        res = hub.run_proactive_cycle()
                        return self.send(200, {'ok': True, 'cycle_id': res.get('cycle_id'), 'results': res.get('results', [])})
                    return self.send(400, {'error': 'Proactive LangGraph cycle requires langgraph engine'})
                if p == '/api/discovery/scan':
                    snap = run_discovery_cycle(hub, queue_hitl=bool(body.get('queue_hitl', True)))
                    build_knowledge_graph(hub)
                    return self.send(200, snap)
                if p == '/api/knowledge-graph/rebuild':
                    return self.send(200, build_knowledge_graph(hub, refresh_discovery=True))
                m = re.fullmatch(r'/api/approvals/([\w-]+)', p)
                if m:
                    if body.get('decision') not in ('approve', 'decline'):
                        return self.send(400, {'error': 'decision must be approve or decline'})
                    if not store.one('SELECT id FROM approvals WHERE id=?', (m[1],)):
                        return self.send(404, {'error': 'No such approval'})
                    hub.decide_approval(m[1], body['decision'] == 'approve', by)
                    return self.send(202, {'ok': True})
                m = re.fullmatch(r'/api/actions/([\w-]+)/undo', p)
                if m:
                    from . import identity_response
                    try:
                        row = identity_response.undo(hub, m[1], by)
                    except KeyError as e:
                        return self.send(404, {'error': str(e).strip("'")})
                    except ValueError as e:
                        return self.send(400, {'error': str(e)})
                    return self.send(200 if row['result'] == 'done' else 502, row)
                m = re.fullmatch(r'/api/cases/([\w-]+)/close', p)
                if m:
                    if body.get('verdict') not in ('true_positive', 'benign', 'false_positive'):
                        return self.send(400, {'error': 'verdict must be true_positive, benign or false_positive'})
                    if not store.one("SELECT id FROM cases WHERE id=? AND status!='closed'", (m[1],)):
                        return self.send(404, {'error': 'No open case with that id'})
                    hub.close_case(m[1], body['verdict'], by)
                    return self.send(200, {'ok': True})
                if p == '/api/autonomy':
                    hub.policy.autonomy = bool(body.get('enabled'))
                    store.event('WARN', by, 'policy.autonomy_' + ('resumed' if hub.policy.autonomy else 'paused'), 'Autonomous actions ' + ('resumed' if hub.policy.autonomy else 'paused'))
                    return self.send(200, {'autonomy': hub.policy.autonomy})
                if p.startswith('/api/onboarding'):
                    ob = getattr(hub, 'onboarding', None)
                    if not ob:
                        return self.send(503, {'error': 'Onboarding is not running'})
                    try:
                        if p == '/api/onboarding/test':
                            return self.send(200, ob.test(body))
                        if p == '/api/onboarding':
                            code, res = ob.onboard(body, by)
                            return self.send(code, res)
                        m = re.fullmatch(r'/api/onboarding/([\w-]+)/remove', p)
                        if m:
                            return self.send(200, {'ok': True}) if ob.remove(m[1], by) else self.send(404, {'error': 'No such account'})
                    except OnboardingError as e:
                        return self.send(400, {'ok': False, 'error': str(e)})
                    return self.send(404, {'error': 'Not found'})
                if p == '/api/change-windows':
                    w = dict(target=str(body['target']), start=float(body['start']), end=float(body['end']), ref=str(body.get('ref', '')))
                    store.mem_set('hub', 'change_windows', store.mem_get('hub', 'change_windows', []) + [w])
                    store.event('INFO', by, 'change_window.added', f"{w['target']} {w['ref']}")
                    return self.send(201, w)
                if p == '/api/decoys':
                    hub.agents['deception'].add(str(body['name'])[:120])
                    return self.send(201, {'decoys': hub.agents['deception'].decoys()})
                if p == '/api/inventory':
                    item = dict(asset=str(body['asset']), vendor=str(body.get('vendor', '')), product=str(body.get('product', '')),
                                cves=[str(c).upper() for c in body.get('cves', [])], internet_facing=bool(body.get('internet_facing')))
                    k = hub.agents['vuln']
                    k.remember('inventory', [i for i in k.mem('inventory', []) if i['asset'] != item['asset'] or i['product'] != item['product']] + [item])
                    k.next_tick = 0   # check it on the next scheduler pass
                    return self.send(201, item)
                return self.send(404, {'error': 'Not found'})
            except (KeyError, ValueError, TypeError) as e:
                return self.send(400, {'error': f'{type(e).__name__}: {e}'})
            except Exception as e:
                return self.send(500, {'error': f'{type(e).__name__}: {e}'})

    return H


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        import sys
        err = sys.exc_info()[1]
        if isinstance(err, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            return
        super().handle_error(request, client_address)


def serve(hub):
    return _Server((hub.cfg.get('bind', '127.0.0.1'), int(hub.cfg.get('port', 8787))), make_handler(hub))
