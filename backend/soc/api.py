"""HTTP API (standard library only). Binds to localhost unless config says otherwise.

Reads are open on the bound interface. Writes need "Authorization: Bearer <token>" when the
SOC_API_TOKEN environment variable is set; set it before exposing this beyond localhost.
"""
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import prompts as P
from .agents import shortlived as S

HERE = os.path.dirname(os.path.abspath(__file__))
SHORT_TYPES = [S.InfraAlertValidationAgent, S.TriageAgent, S.DomainInvestigatorAgent, S.ThreatHuntAgent, S.ExposureValidationAgent,
               S.PatchPlannerAgent, S.ContainmentAgent, S.VerificationAgent, S.CaseReportAgent]


def make_handler(hub):
    store = hub.store
    token = os.environ.get('SOC_API_TOKEN', '')
    # only these web pages may call the API from a browser (the console's own address by default)
    origins = set(hub.cfg.get('cors_origins', ['http://localhost:4173', 'http://127.0.0.1:4173']))

    class H(BaseHTTPRequestHandler):
        server_version = 'soc'

        def log_message(self, *a):   # the audit log lives in the store, not on stderr
            pass

        def send(self, code, body, ctype='application/json'):
            data = body if isinstance(body, bytes) else json.dumps(body, default=str).encode()
            self.send_response(code)
            self.send_header('Content-Type', ctype + ('; charset=utf-8' if 'json' in ctype or 'html' in ctype else ''))
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.cors()
            self.end_headers()
            self.wfile.write(data)

        def cors(self):
            origin = self.headers.get('Origin', '')
            self.send_header('Vary', 'Origin')
            if origin in origins:
                self.send_header('Access-Control-Allow-Origin', origin)
                self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
                self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
                self.send_header('Access-Control-Max-Age', '600')

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header('Content-Length', '0')
            self.cors()
            self.end_headers()

        def do_GET(self):
            u = urlparse(self.path)
            qs = parse_qs(u.query)
            limit = min(500, int(qs.get('limit', ['100'])[0] or 100))
            p = u.path.rstrip('/') or '/'
            try:
                if p == '/':
                    with open(os.path.join(HERE, 'live.html'), 'rb') as f:
                        return self.send(200, f.read(), 'text/html')
                if p == '/api/health':
                    return self.send(200, dict(status='ok', uptime_seconds=int(time.time() - hub.started), queue=hub.q.qsize(), processed=hub.processed,
                                               autonomy=hub.policy.autonomy, actions='live' if hub.cfg.get('execute') and hub.gateway.handlers else 'dry-run',
                                               model=dict(enabled=hub.llm.enabled, name=hub.llm.model if hub.llm.enabled else None, note=hub.llm.why),
                                               connectors=[c.info() for c in hub.connectors]))
                if p == '/api/agents':
                    return self.send(200, dict(orchestrator=hub.info(), long_lived=[a.info() for a in hub.agents.values()],
                                               short_lived=dict(types=[dict(name=t.name, role=t.role, mode=t.mode, time_limit_seconds=t.ttl) for t in SHORT_TYPES],
                                                                active=list(hub.active.values()),
                                                                recent=store.q('SELECT * FROM runs ORDER BY ts_start DESC LIMIT ?', (limit,)))))
                if p == '/api/knowledge':
                    return self.send(200, dict(patterns=hub.agents['kb'].patterns()))
                if p == '/api/prompts':
                    return self.send(200, dict(model_enabled=hub.llm.enabled, guard=P.GUARD, agents=P.BY_AGENT))
                if p == '/api/alerts':
                    return self.send(200, store.q('SELECT * FROM alerts ORDER BY ts DESC LIMIT ?', (limit,)))
                if p == '/api/cases':
                    return self.send(200, store.q('SELECT * FROM cases ORDER BY opened DESC LIMIT ?', (limit,)))
                m = re.fullmatch(r'/api/cases/([\w-]+)', p)
                if m:
                    c = store.one('SELECT * FROM cases WHERE id=?', (m[1],))
                    if not c:
                        return self.send(404, {'error': 'No such case'})
                    return self.send(200, dict(case=c, alerts=store.q('SELECT * FROM alerts WHERE case_id=? ORDER BY ts', (m[1],)),
                                               events=store.q('SELECT * FROM events WHERE case_id=? ORDER BY id', (m[1],)),
                                               actions=store.q('SELECT * FROM actions WHERE case_id=? ORDER BY ts', (m[1],)),
                                               approvals=store.q('SELECT * FROM approvals WHERE case_id=? ORDER BY ts', (m[1],)),
                                               agent_runs=store.q('SELECT * FROM runs WHERE case_id=? ORDER BY ts_start', (m[1],))))
                if p == '/api/events':
                    return self.send(200, store.q('SELECT * FROM events ORDER BY id DESC LIMIT ?', (limit,)))
                if p == '/api/findings':
                    return self.send(200, store.q('SELECT * FROM findings ORDER BY ts DESC LIMIT ?', (limit,)))
                if p == '/api/approvals':
                    return self.send(200, store.q('SELECT * FROM approvals ORDER BY ts DESC LIMIT ?', (limit,)))
                if p == '/api/actions':
                    return self.send(200, store.q('SELECT * FROM actions ORDER BY ts DESC LIMIT ?', (limit,)))
                return self.send(404, {'error': 'Not found'})
            except Exception as e:
                return self.send(500, {'error': f'{type(e).__name__}: {e}'})

        def do_POST(self):
            if token and not hmac.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + token):
                return self.send(401, {'error': 'Missing or wrong bearer token'})
            if 'json' not in self.headers.get('Content-Type', ''):   # also stops cross-site form posts
                return self.send(415, {'error': 'Send application/json'})
            try:
                n = int(self.headers.get('Content-Length', 0))
                if n > 2_000_000:
                    return self.send(413, {'error': 'Body too large'})
                body = json.loads(self.rfile.read(n) or b'{}')
            except ValueError:
                return self.send(400, {'error': 'Body is not valid JSON'})
            p = urlparse(self.path).path.rstrip('/')
            by = str(body.get('by', 'analyst'))[:60] if isinstance(body, dict) else 'analyst'
            try:
                if p == '/api/alerts':
                    items = body if isinstance(body, list) else [body]
                    if len(items) > 500:
                        return self.send(413, {'error': 'At most 500 alerts per request'})
                    return self.send(202, {'accepted': [hub.ingest(i) for i in items]})
                m = re.fullmatch(r'/api/approvals/([\w-]+)', p)
                if m:
                    if body.get('decision') not in ('approve', 'decline'):
                        return self.send(400, {'error': 'decision must be approve or decline'})
                    if not store.one('SELECT id FROM approvals WHERE id=?', (m[1],)):
                        return self.send(404, {'error': 'No such approval'})
                    hub.decide_approval(m[1], body['decision'] == 'approve', by)
                    return self.send(202, {'ok': True})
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


def serve(hub):
    srv = ThreadingHTTPServer((hub.cfg.get('bind', '127.0.0.1'), int(hub.cfg.get('port', 8787))), make_handler(hub))
    srv.daemon_threads = True
    return srv
