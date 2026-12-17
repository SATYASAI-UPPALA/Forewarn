"""Protected demo application: a small "Payments API" that the SOC guards, shuts down and restores.

It is deliberately weak in one place (POST /upload stores any file in the web root, and a stored
script answers a ?cmd= request) so a live attack can be shown. Everything stays on this machine.
Run by the SOC:  python app.py <port> <root folder>
"""
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9101
ROOT = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(__file__))
WWW, LOGS = (sys.argv[3] if len(sys.argv) > 3 else os.path.join(ROOT, 'www')), os.path.join(ROOT, 'logs')
BLOCKLIST = os.path.join(ROOT, 'blocklist.txt')
os.makedirs(LOGS, exist_ok=True)
STARTED = time.time()


def log(entry):
    entry['ts'] = time.time()
    with open(os.path.join(LOGS, 'access.log'), 'a', encoding='utf-8') as f:
        f.write(json.dumps(entry) + '\n')


def blocked(ip):
    try:
        with open(BLOCKLIST, encoding='utf-8') as f:
            return ip in {line.strip() for line in f}
    except OSError:
        return False


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def client(self):
        return self.headers.get('X-Forwarded-For') or self.client_address[0]

    def reply(self, code, body, ctype='application/json'):
        b = body if isinstance(body, bytes) else (json.dumps(body) if not isinstance(body, str) else body).encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Content-Length', str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u, ip = urlparse(self.path), self.client()
        q = parse_qs(u.query)
        if blocked(ip):
            log(dict(ip=ip, method='GET', path=u.path, status=403, note='blocked by SOC'))
            return self.reply(403, {'error': 'Blocked by the SOC'})
        if u.path == '/health':
            return self.reply(200, {'status': 'ok', 'service': 'payments-api', 'uptime_seconds': int(time.time() - STARTED), 'pid': os.getpid()})
        if u.path.startswith('/uploads/'):
            name = os.path.basename(u.path)
            full = os.path.join(WWW, 'uploads', name)
            if not os.path.isfile(full):
                return self.reply(404, {'error': 'not found'})
            cmd = q.get('cmd', [''])[0]
            log(dict(ip=ip, method='GET', path=u.path, query=u.query, status=200, cmd=cmd))
            if cmd:   # simulated web-shell execution: nothing is run, the request is only logged
                return self.reply(200, {'output': f'(simulated) executed: {cmd}'})
            with open(full, 'rb') as f:
                return self.reply(200, f.read(), 'text/plain')
        log(dict(ip=ip, method='GET', path=u.path, status=200))
        with open(os.path.join(WWW, 'index.html'), 'rb') as f:
            return self.reply(200, f.read(), 'text/html')

    def do_POST(self):
        u, ip = urlparse(self.path), self.client()
        if blocked(ip):
            log(dict(ip=ip, method='POST', path=u.path, status=403, note='blocked by SOC'))
            return self.reply(403, {'error': 'Blocked by the SOC'})
        n = int(self.headers.get('Content-Length', 0) or 0)
        data = self.rfile.read(min(n, 200_000))
        if u.path == '/upload':
            name = os.path.basename(parse_qs(u.query).get('name', ['file.txt'])[0])
            os.makedirs(os.path.join(WWW, 'uploads'), exist_ok=True)
            with open(os.path.join(WWW, 'uploads', name), 'wb') as f:   # the weakness: no type check
                f.write(data)
            log(dict(ip=ip, method='POST', path='/upload', name=name, bytes=len(data), status=201))
            return self.reply(201, {'stored': f'/uploads/{name}'})
        if u.path == '/pay':
            log(dict(ip=ip, method='POST', path='/pay', status=200))
            return self.reply(200, {'ok': True, 'txn': int(time.time() * 1000)})
        return self.reply(404, {'error': 'not found'})


if __name__ == '__main__':
    log(dict(event='started', pid=os.getpid(), port=PORT))
    ThreadingHTTPServer(('127.0.0.1', PORT), H).serve_forever()
