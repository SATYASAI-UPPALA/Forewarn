// Live backend API client with SSE real-time stream & bearer token support

export function defaultBackendUrl() {
  if (typeof window !== 'undefined' && window.location && window.location.port === '8787') {
    return window.location.origin;
  }
  try {
    const saved = localStorage.getItem('forewarn-api-url');
    if (saved) return saved.replace(/\/+$/, '');
  } catch (e) {}
  return 'http://127.0.0.1:8787';
}

export function getSavedToken() {
  try {
    return sessionStorage.getItem('forewarn-api-token') || '';
  } catch (e) {
    return '';
  }
}

export function saveConnectionSettings(url, token) {
  try {
    localStorage.setItem('forewarn-api-url', (url || 'http://127.0.0.1:8787').replace(/\/+$/, ''));
    if (token) sessionStorage.setItem('forewarn-api-token', token);
    else sessionStorage.removeItem('forewarn-api-token');
  } catch (e) {}
}

export class SocApiClient {
  constructor(baseUrl = defaultBackendUrl(), token = getSavedToken()) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.token = token || '';
  }

  headers(extra = {}) {
    const h = { ...extra };
    if (this.token) h['Authorization'] = `Bearer ${this.token}`;
    return h;
  }

  async get(path, timeoutMs = 10000) {
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    try {
      const r = await fetch(this.baseUrl + path, { headers: this.headers(), credentials: 'include', signal: ctrl ? ctrl.signal : undefined });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) {
        const err = new Error(data.error || `HTTP ${r.status}`);
        err.status = r.status;
        throw err;
      }
      return data;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async post(path, body, contentType = 'application/json') {
    const isText = contentType.includes('text/plain');
    const r = await fetch(this.baseUrl + path, {
      method: 'POST',
      headers: this.headers({ 'Content-Type': contentType }),
      credentials: 'include',
      body: isText ? String(body) : JSON.stringify(body),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) {
      const err = new Error(
        r.status === 401
          ? data.error || 'Sign in required.'
          : data.error || `HTTP ${r.status}`
      );
      err.status = r.status;
      throw err;
    }
    return data;
  }

  fetchAccounts() {
    return this.get('/api/onboarding', 5000);
  }

  // account: a subscription ID to limit the records to, or '' for every connected account
  async fetchSnapshot(selectedCaseId = null, account = '') {
    const safeGet = (p, fallback) => this.get(p).catch(() => fallback);
    const scoped = (p) => (account ? `${p}${p.includes('?') ? '&' : '?'}account=${encodeURIComponent(account)}` : p);
    const [
      health, agents, alerts, cases, findings, approvals, actions, events,
      kb, config, graph, discovery, knowledgeGraph, prevent, preventKg, preventPredictions,
    ] = await Promise.all([
      this.get(scoped('/api/health')),
      this.get('/api/agents?limit=80'),
      safeGet(scoped('/api/alerts?limit=500'), []),
      safeGet(scoped('/api/cases?limit=500'), []),
      safeGet(scoped('/api/findings?limit=500'), []),
      safeGet(scoped('/api/approvals?limit=500'), []),
      safeGet(scoped('/api/actions?limit=500'), []),
      safeGet(scoped('/api/events?limit=500'), []),
      safeGet('/api/knowledge', { patterns: [] }),
      safeGet('/api/config', null),
      safeGet('/api/graph', null),
      safeGet(scoped('/api/discovery'), null),
      safeGet(scoped('/api/knowledge-graph'), null),
      safeGet('/api/demo/state', null),
      safeGet('/api/demo/kg', null),
      safeGet('/api/demo/predictions', []),
    ]);

    let caseId = selectedCaseId;
    if (!caseId || !cases.some((c) => c.id === caseId)) {
      caseId = cases[0] ? cases[0].id : null;
    }
    const caseD = caseId ? await this.get('/api/cases/' + encodeURIComponent(caseId)).catch(() => null) : null;

    return {
      health,
      agents,
      alerts,
      cases,
      findings,
      approvals,
      actions,
      events,
      kb: (kb && kb.patterns) || [],
      config,
      graph,
      discovery,
      knowledgeGraph,
      prevent,
      preventKg,
      preventPredictions,
      caseSel: caseId,
      caseD,
    };
  }

  // Subscribe to SSE stream using fetch + ReadableStream (supports Bearer auth & instant updates)
  subscribeStream(onUpdate, onStatus) {
    const ctrl = new AbortController();
    let closed = false;

    const connect = async () => {
      while (!closed) {
        try {
          const res = await fetch(this.baseUrl + '/api/stream', {
            headers: this.headers({ Accept: 'text/event-stream' }),
            credentials: 'include',
            signal: ctrl.signal,
          });
          if (!res.ok || !res.body) throw new Error(`Stream HTTP ${res.status}`);
          onStatus && onStatus('streaming');
          const reader = res.body.getReader();
          const dec = new TextDecoder();
          let buf = '';
          while (!closed) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += dec.decode(value, { stream: true });
            let idx;
            while ((idx = buf.indexOf('\n\n')) >= 0) {
              const chunk = buf.slice(0, idx);
              buf = buf.slice(idx + 2);
              for (const line of chunk.split('\n')) {
                if (line.startsWith('data:')) {
                  try {
                    const payload = JSON.parse(line.slice(5).trim());
                    onUpdate && onUpdate(payload);
                  } catch (e) {}
                }
              }
            }
          }
        } catch (err) {
          if (closed || err.name === 'AbortError') break;
          onStatus && onStatus('reconnecting');
        }
        if (!closed) await new Promise((r) => setTimeout(r, 3000));
      }
    };

    connect();
    return () => {
      closed = true;
      ctrl.abort();
    };
  }

  decideApproval(id, ok) {
    return this.post('/api/approvals/' + encodeURIComponent(id), {
      decision: ok ? 'approve' : 'decline',
      by: 'Console analyst',
    });
  }

  undoAction(id) {
    return this.post('/api/actions/' + encodeURIComponent(id) + '/undo', { by: 'Console analyst' });
  }

  closeCase(id, verdict) {
    return this.post('/api/cases/' + encodeURIComponent(id) + '/close', {
      verdict,
      by: 'Console analyst',
    });
  }

  setAutonomy(enabled) {
    return this.post('/api/autonomy', { enabled, by: 'Console analyst' });
  }

  pollConnectors() {
    return this.post('/api/connectors/poll', { by: 'Console analyst' });
  }

  runProactiveCycle() {
    return this.post('/api/proactive/run', { by: 'Console analyst' });
  }

  runPreventiveScenario(name) {
    return this.post('/api/demo/scenario/' + encodeURIComponent(name), { by: 'Console analyst' });
  }

  runDiscoveryScan(queueHitl = true) {
    return this.post('/api/discovery/scan', { queue_hitl: queueHitl, by: 'Console analyst' });
  }

  rebuildKnowledgeGraph() {
    return this.post('/api/knowledge-graph/rebuild', { by: 'Console analyst' });
  }

  ingestRawLogs(payload) {
    const isString = typeof payload === 'string';
    return this.post('/api/logs/ingest', payload, isString ? 'text/plain' : 'application/json');
  }

  addDecoy(name) {
    return this.post('/api/decoys', { name, by: 'Console analyst' });
  }

  addInventory(item) {
    return this.post('/api/inventory', { ...item, by: 'Console analyst' });
  }

  addChangeWindow(win) {
    return this.post('/api/change-windows', { ...win, by: 'Console analyst' });
  }

  // Built-in auth, sessions, and invite-only team management
  authStatus() {
    return this.get('/api/auth/status', 5000);
  }

  authSetup(name, email, password) {
    return this.post('/api/auth/setup', { name, email, password });
  }

  authLogin(email, password) {
    return this.post('/api/auth/login', { email, password });
  }

  authLogout() {
    return this.post('/api/auth/logout', {});
  }

  authAcceptInvite(code, name, password) {
    return this.post('/api/auth/accept-invite', { code, name, password });
  }

  listTeam() {
    return this.get('/api/auth/users', 5000);
  }

  createInvite(email, role) {
    return this.post('/api/auth/invites', { email, role });
  }

  updateUser(id, patch) {
    return this.post('/api/auth/users/' + encodeURIComponent(id), patch);
  }
}
