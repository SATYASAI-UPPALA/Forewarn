"""Limit what the API returns to one onboarded cloud account (an Azure subscription).

Every connected account feeds the same store. A record belongs to an account when
  1. its entities.account holds the subscription ID (everything the Azure connector produces), or
  2. it names no account, but names a resource that discovery found in that subscription
     (attack paths, hunts and hand-sent logs), or
  3. it hangs off a case, alert or finding that belongs to the account.
Anything else (the built-in simulation, for example) shows up under "All accounts" only.
"""
import json
import re
import time

GUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
RECORD_ID = re.compile(r'\b(?:ALR|FND|CASE)-\d+\b')
EVENT_WINDOW = 2000     # newest audit events searched for one account's activity
CACHE_SECONDS = 1.0     # one console refresh makes several requests; let them share the same lookup
_cache = {}


def from_query(qs):
    """The requested subscription ID, or '' for all accounts. Raises ValueError when it is not a subscription ID."""
    val = (qs.get('account') or [''])[0].strip().lower()
    if val in ('', 'all'):
        return ''
    if not GUID.match(val):
        raise ValueError('account must be a subscription ID')
    return val


def get_scope(hub, account):
    hit = _cache.get(account)
    if hit and hit.hub is hub and time.time() - hit.built < CACHE_SECONDS:
        return hit
    _cache[account] = scope = AccountScope(hub, account)
    return scope


class AccountScope:
    """Which records belong to one account."""

    def __init__(self, hub, account):
        self.hub, self.store, self.account, self.built = hub, hub.store, account, time.time()
        snap = self.store.mem_get('discovery', 'snapshot') or {}
        self.names = {str(a['name']).lower() for a in snap.get('assets', []) if account in (a.get('accounts') or [])}

        alerts = self.store.q('SELECT id, case_id, entities FROM alerts')
        cases = self.store.q('SELECT id, entities FROM cases')
        findings = self.store.q('SELECT id, key, entities FROM findings')
        self.alerts = {a['id'] for a in alerts if self.owns(a['entities'])}
        in_case = {a['case_id'] for a in alerts if a['case_id'] and a['id'] in self.alerts}
        self.cases = {c['id'] for c in cases if c['id'] in in_case or self.owns(c['entities'])}
        mine = self.alerts | self.cases
        self.findings = {f['id'] for f in findings if self.owns(f['entities']) or mine & set(RECORD_ID.findall(f['key'] or ''))}
        self.foreign = {r['id'] for rows in (alerts, cases, findings) for r in rows} - mine - self.findings
        self.other_subs = {str(c.sub).lower() for c in hub.connectors if getattr(c, 'sub', None)} - {account}

    def owns(self, entities):
        ent = entities or {}
        if ent.get('account'):      # a merged case can name more than one
            return self.account in str(ent['account']).lower()
        return any(str(ent[k]).lower() in self.names for k in ('resource', 'host', 'user') if ent.get(k))

    def where(self, table):
        """SQL condition and its argument that keep only this account's rows of alerts, cases or findings."""
        return 'id IN (SELECT value FROM json_each(?))', json.dumps(sorted(getattr(self, table)))

    def connector(self):
        # config.json can name the same subscription with a sign-in that does not work: prefer the onboarded, connected one
        same = [c for c in self.hub.connectors if str(getattr(c, 'sub', None) or '').lower() == self.account]
        return max(same, key=lambda c: (bool(c.connected), bool(c.info().get('account_id'))), default=None)

    def linked(self, rows):
        """Approvals and actions: drop those raised for another source's record. Platform-wide ones stay."""
        return [r for r in rows if r.get('case_id') not in self.foreign]

    def events(self, rows):
        def keep(e):
            if e.get('case_id') in self.foreign:
                return False
            msg = e.get('message') or ''
            if any(i in self.foreign for i in RECORD_ID.findall(msg)):
                return False
            low = msg.lower()
            return not any(s in low for s in self.other_subs)
        return [e for e in rows if keep(e)]

    def summary(self):
        """What this view leaves out, so the console can say so."""
        n = lambda sql: self.store.one(sql)['n']
        pending = self.store.q("SELECT case_id FROM approvals WHERE status='pending'")
        return dict(
            account=self.account,
            hidden=dict(
                alerts=max(0, n('SELECT COUNT(*) AS n FROM alerts') - len(self.alerts)),
                findings=max(0, n('SELECT COUNT(*) AS n FROM findings') - len(self.findings)),
                cases=max(0, n('SELECT COUNT(*) AS n FROM cases') - len(self.cases)),
                pending_approvals=len(pending) - len(self.linked(pending)),
            ),
        )
