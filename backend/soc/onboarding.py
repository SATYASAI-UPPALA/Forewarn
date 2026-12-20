"""Customer onboarding: connect an Azure subscription with an app registration (client credentials).

A customer gives a tenant ID, an application (client) ID, a client secret and a subscription ID.
The backend signs in as that application, checks what it can read, and on success saves the account
and starts a read-only Azure connector for it.

The client secret is never returned by the API, written to the audit log, or stored in plain text.
On Windows it is encrypted with DPAPI (only this Windows user on this machine can decrypt it) and
saved in data/onboarded_accounts.json. Elsewhere it is kept in memory only and must be entered
again after a restart.
"""
import base64
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .connectors import AzureConnector

GUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
EMAIL = re.compile(r'^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$')
ENVIRONMENTS = ('Production', 'Staging', 'Development', 'Test')
ARM = 'https://management.azure.com'
ARM_SCOPE = ARM + '/.default'
LOGIN = 'https://login.microsoftonline.com'

# Sign-in errors a customer can fix, by Entra ID error code.
AADSTS_HINTS = {
    '900021': 'Tenant ID is not valid. Copy the Directory (tenant) ID from the app registration overview.',
    '90002': 'Tenant ID not found. Copy the Directory (tenant) ID from the app registration overview.',
    '900023': 'Tenant ID is not valid. Copy the Directory (tenant) ID from the app registration overview.',
    '700016': 'Client ID not found in this tenant. Copy the Application (client) ID of the app registration.',
    '7000215': 'Client secret is wrong. Use the secret Value, not the Secret ID.',
    '7000222': 'Client secret has expired. Create a new one under Certificates & secrets.',
    '700024': 'Client secret is not valid for this application.',
    '7000112': 'This application is disabled in the tenant.',
}


class OnboardingError(Exception):
    """A problem the customer can fix; the message is safe to show."""


# ---------------------------------------------------------------- secret storage (Windows DPAPI)

def _dpapi_available():
    return sys.platform == 'win32'


def _dpapi(data, entropy, protect):
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]

    def blob(b):
        buf = ctypes.create_string_buffer(b, len(b))
        return BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    data_in, _keep1 = blob(data)
    ent, _keep2 = blob(entropy)
    out = BLOB()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(data_in), None, ctypes.byref(ent), None, None, 0x01, ctypes.byref(out))  # 0x01: no UI
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def _entropy(account_id):
    return ('forewarn-onboarding:' + account_id).encode()


def seal(secret, account_id):
    return base64.b64encode(_dpapi(secret.encode('utf-8'), _entropy(account_id), True)).decode('ascii')


def unseal(sealed, account_id):
    return _dpapi(base64.b64decode(sealed), _entropy(account_id), False).decode('utf-8')


# ---------------------------------------------------------------- Azure sign-in and reads (stdlib only)

class _Token:
    def __init__(self, token, expires_on):
        self.token, self.expires_on = token, expires_on


class ClientSecretCredential:
    """Minimal client-credentials flow, enough for the connector's get_token(scope).token."""

    def __init__(self, tenant_id, client_id, client_secret):
        self.tenant_id, self.client_id = tenant_id, client_id
        self.__secret = client_secret
        self._cache = {}
        self._lock = threading.Lock()

    def get_token(self, *scopes, **_):
        scope = scopes[0] if scopes else ARM_SCOPE
        with self._lock:
            tok = self._cache.get(scope)
            if tok and tok.expires_on - 120 > time.time():
                return tok
            body = urllib.parse.urlencode(dict(client_id=self.client_id, client_secret=self.__secret,
                                               scope=scope, grant_type='client_credentials')).encode()
            req = urllib.request.Request(f'{LOGIN}/{self.tenant_id}/oauth2/v2.0/token', body,
                                         {'Content-Type': 'application/x-www-form-urlencoded'})
            try:
                with urllib.request.urlopen(req, timeout=20) as r:
                    data = json.load(r)
            except urllib.error.HTTPError as e:
                raise OnboardingError(_signin_message(e)) from None
            except urllib.error.URLError as e:
                raise OnboardingError(f'Could not reach Microsoft sign-in ({e.reason}). Check this machine can reach login.microsoftonline.com.') from None
            tok = _Token(data['access_token'], time.time() + int(data.get('expires_in', 3600)))
            self._cache[scope] = tok
            return tok


def _signin_message(err):
    try:
        data = json.loads(err.read().decode('utf-8', 'replace'))
    except Exception:
        data = {}
    codes = [str(c) for c in data.get('error_codes', [])]
    for c in codes:
        if c in AADSTS_HINTS:
            return AADSTS_HINTS[c]
    desc = (data.get('error_description') or data.get('error') or f'HTTP {err.code}').splitlines()[0]
    desc = re.sub(r'^AADSTS\d+:\s*', '', desc.split(' Trace ID')[0]).strip()
    return 'Sign-in failed: ' + desc[:220]


def _arm_get(cred, path):
    req = urllib.request.Request(ARM + path, headers={'Authorization': 'Bearer ' + cred.get_token(ARM_SCOPE).token})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read().decode('utf-8', 'replace')).get('error', {})
        except Exception:
            err = {}
        code = err.get('code', '')
        if e.code == 403 or code in ('AuthorizationFailed', 'InvalidAuthenticationToken'):
            raise PermissionError(code or 'Forbidden') from None
        if code in ('SubscriptionNotFound', 'InvalidSubscriptionId') or e.code == 404:
            raise LookupError(code or 'NotFound') from None
        raise OnboardingError(f"Azure returned {e.code}: {(err.get('message') or code or '').splitlines()[0][:200]}") from None
    except urllib.error.URLError as e:
        raise OnboardingError(f'Could not reach Azure Resource Manager ({e.reason}).') from None


def verify_azure(tenant_id, client_id, client_secret, subscription_id):
    """Run the onboarding checks. Returns (checks, info, credential); a check is {id, label, state, detail}.
    state is ok, warn or fail. The account may be saved when no check failed."""
    checks, info = [], {}

    def add(cid, label, state, detail):
        checks.append(dict(id=cid, label=label, state=state, detail=detail))

    cred = ClientSecretCredential(tenant_id, client_id, client_secret)
    try:
        cred.get_token(ARM_SCOPE)
        add('signin', 'Sign in as the application', 'ok', 'Access token issued by Microsoft Entra ID')
    except OnboardingError as e:
        add('signin', 'Sign in as the application', 'fail', str(e))
        return checks, info, None

    try:
        sub = _arm_get(cred, f'/subscriptions/{subscription_id}?api-version=2022-12-01')
        info['subscription_name'] = sub.get('displayName') or subscription_id
        state = sub.get('state', 'Unknown')
        if (sub.get('tenantId') or tenant_id).lower() != tenant_id.lower():
            add('subscription', 'Read the subscription', 'fail', 'This subscription belongs to a different tenant.')
            return checks, info, None
        if state not in ('Enabled', 'PastDue', 'Warned'):
            add('subscription', 'Read the subscription', 'fail', f"{info['subscription_name']} is {state}.")
            return checks, info, None
        add('subscription', 'Read the subscription', 'ok', f"{info['subscription_name']} · {state}")
    except (PermissionError, LookupError):
        add('subscription', 'Read the subscription', 'fail',
            'The app cannot see this subscription. Check the Subscription ID and assign the app the Reader role on it.')
        return checks, info, None
    except OnboardingError as e:
        add('subscription', 'Read the subscription', 'fail', str(e))
        return checks, info, None

    try:
        res = _arm_get(cred, f'/subscriptions/{subscription_id}/resources?api-version=2021-04-01&%24top=1000')
        n = len(res.get('value', []))
        info['resources'] = n
        add('resources', 'Discover resources (Reader)', 'ok', f"{n}{'+' if res.get('nextLink') else ''} resources visible")
    except PermissionError:
        add('resources', 'Discover resources (Reader)', 'fail', 'Assign the app the Reader role on this subscription.')
    except (LookupError, OnboardingError) as e:
        add('resources', 'Discover resources (Reader)', 'fail', str(e) or 'Could not list resources.')

    try:
        _arm_get(cred, f'/subscriptions/{subscription_id}/providers/Microsoft.Security/secureScores?api-version=2020-01-01')
        add('defender', 'Read Defender for Cloud (Security Reader)', 'ok', 'Alerts and secure score are readable')
    except PermissionError:
        add('defender', 'Read Defender for Cloud (Security Reader)', 'warn',
            'Optional: assign Security Reader to read Defender alerts and secure score.')
    except (LookupError, OnboardingError):
        add('defender', 'Read Defender for Cloud (Security Reader)', 'warn', 'Defender for Cloud is not available on this subscription.')

    # Probe Microsoft Graph read permissions (optional/recommended checks; never block basic subscription onboarding)
    graph_scope = 'https://graph.microsoft.com/.default'
    try:
        gtok = cred.get_token(graph_scope).token
        for cid, label, path, perm in (
            ('graph_users', 'Read Entra ID users (User.Read.All)', 'https://graph.microsoft.com/v1.0/users?$top=1&$select=id', 'User.Read.All / Directory.Read.All'),
            ('graph_signins', 'Read Entra sign-in logs (AuditLog.Read.All)', 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=1', 'AuditLog.Read.All'),
        ):
            try:
                greq = urllib.request.Request(path, headers={'Authorization': 'Bearer ' + gtok})
                with urllib.request.urlopen(greq, timeout=15):
                    add(cid, label, 'ok', 'Readable via Microsoft Graph')
            except urllib.error.HTTPError as e:
                if e.code in (401, 403):
                    add(cid, label, 'warn', f'Grant Microsoft Graph application permission {perm} with admin consent.')
                else:
                    add(cid, label, 'warn', f'Microsoft Graph returned HTTP {e.code}.')
            except urllib.error.URLError:
                add(cid, label, 'warn', 'Could not reach Microsoft Graph to verify this permission.')
    except OnboardingError:
        add('graph_users', 'Microsoft Graph permissions', 'warn', 'Could not obtain a Graph token. Grant User.Read.All and AuditLog.Read.All with admin consent.')

    passed = not any(c['state'] == 'fail' for c in checks)
    return checks, info, (cred if passed else None)


# ---------------------------------------------------------------- connector for an onboarded account

class OnboardedAzureConnector(AzureConnector):
    """The Azure connector, signed in with the customer's app registration instead of the default chain."""

    def __init__(self, cfg, store, account, credential):
        self.account, self._credential = account, credential
        super().__init__(cfg, store)

    def connect(self):
        self.cred, self.sub, self.last_score = self._credential, self.account['subscription_id'], None
        sub = self._get(f'/subscriptions/{self.sub}?api-version=2022-12-01')
        self.connected = True
        self.detail = f"{sub.get('displayName') or self.sub} ({self.sub}) · {self.account['org_name']}"

    def info(self):
        d = super().info()
        d['name'] = f"Azure · {self.account['display_name']}"
        d['account_id'] = self.account['id']
        return d

    def exposures(self):
        # Keys name the resource only. Two accounts can both have a "default-nsg", so add the subscription;
        # without it the second account's finding is dropped as a duplicate.
        return [dict(e, key=f"{e['key']}@{self.sub[:8]}") for e in super().exposures()]


# ---------------------------------------------------------------- the onboarding service

PUBLIC_FIELDS = ('id', 'provider', 'org_name', 'display_name', 'environment', 'contact_email', 'tenant_id', 'client_id',
                 'subscription_id', 'subscription_name', 'created_at', 'created_by', 'secret_storage')


class Onboarding:
    def __init__(self, hub):
        self.hub = hub
        self.path = os.path.join(os.path.dirname(os.path.abspath(hub.cfg.get('db', 'data/soc.db'))), 'onboarded_accounts.json')
        self.lock = threading.RLock()
        self.storage = 'dpapi' if _dpapi_available() else 'memory'
        self.accounts = self._load()
        self.connectors = {}      # account id -> connector
        self.status = {}          # account id -> (state, detail)
        self._mem_secrets = {}    # account id -> secret, only when DPAPI is unavailable

    # -- persistence
    def _load(self):
        try:
            with open(self.path, encoding='utf-8') as f:
                return json.load(f).get('accounts', [])
        except FileNotFoundError:
            return []
        except (OSError, ValueError):
            return []

    def _save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump({'version': 1, 'accounts': self.accounts}, f, indent=2)
        os.replace(tmp, self.path)

    # -- views
    def public(self, acct):
        d = {k: acct.get(k) for k in PUBLIC_FIELDS}
        conn = self.connectors.get(acct['id'])
        state, detail = self.status.get(acct['id'], ('starting', 'Connecting…'))
        if conn is not None:
            state, detail = ('connected', conn.detail) if conn.connected else ('error', conn.detail)
            d['last_poll'], d['last_count'] = conn.last_poll, conn.last_count
        d['state'], d['detail'] = state, detail
        return d

    def list(self):
        with self.lock:
            return dict(accounts=[self.public(a) for a in self.accounts], secret_storage=self.storage)

    # -- validation
    @staticmethod
    def validate(body):
        if not isinstance(body, dict):
            raise OnboardingError('Send the details as a JSON object.')
        s = lambda k: str(body.get(k) or '').strip()
        v = dict(org_name=s('org_name'), display_name=s('display_name'), environment=s('environment') or 'Production',
                 contact_email=s('contact_email'), tenant_id=s('tenant_id').lower(), client_id=s('client_id').lower(),
                 subscription_id=s('subscription_id').lower(), client_secret=str(body.get('client_secret') or ''))
        errors = {}
        if not 1 <= len(v['org_name']) <= 120:
            errors['org_name'] = 'Enter your organisation name.'
        if not 1 <= len(v['display_name']) <= 80:
            errors['display_name'] = 'Give this account a name your team will recognise.'
        if v['environment'] not in ENVIRONMENTS:
            errors['environment'] = 'Choose an environment.'
        if v['contact_email'] and (len(v['contact_email']) > 254 or not EMAIL.match(v['contact_email'])):
            errors['contact_email'] = 'Enter a valid email address, or leave it empty.'
        for k, label in (('tenant_id', 'Directory (tenant) ID'), ('client_id', 'Application (client) ID'), ('subscription_id', 'Subscription ID')):
            if not GUID.match(v[k]):
                errors[k] = f'{label} must look like 00000000-0000-0000-0000-000000000000.'
        if not 1 <= len(v['client_secret']) <= 512 or v['client_secret'] != v['client_secret'].strip():
            errors['client_secret'] = 'Enter the client secret value (no spaces at either end).'
        return v, errors

    # -- actions
    def test(self, body):
        v, errors = self.validate(body)
        if errors:
            return dict(ok=False, errors=errors, checks=[])
        checks, info, cred = verify_azure(v['tenant_id'], v['client_id'], v['client_secret'], v['subscription_id'])
        return dict(ok=cred is not None, errors={}, checks=checks, subscription_name=info.get('subscription_name'))

    def onboard(self, body, by='analyst'):
        v, errors = self.validate(body)
        if errors:
            return 400, dict(ok=False, errors=errors, checks=[])
        with self.lock:
            existing = next((a for a in self.accounts if a['subscription_id'] == v['subscription_id']), None)
            if existing and self.public(existing)['state'] == 'connected':
                return 409, dict(ok=False, error=f"This subscription is already connected as \"{existing['display_name']}\".", checks=[])
        others = [c for c in self.hub.connectors if getattr(c, 'sub', None) == v['subscription_id'] and c.connected
                  and not isinstance(c, OnboardedAzureConnector)]
        if others:
            return 409, dict(ok=False, error='This subscription is already connected through config.json.', checks=[])

        checks, info, cred = verify_azure(v['tenant_id'], v['client_id'], v['client_secret'], v['subscription_id'])
        if cred is None:
            return 422, dict(ok=False, error='Some checks failed. Fix them and try again.', checks=checks)

        with self.lock:
            if existing:
                self._remove_locked(existing['id'], by, quiet=True)
            acct = dict(id='az-' + secrets.token_hex(4), provider='azure', org_name=v['org_name'], display_name=v['display_name'],
                        environment=v['environment'], contact_email=v['contact_email'], tenant_id=v['tenant_id'],
                        client_id=v['client_id'], subscription_id=v['subscription_id'],
                        subscription_name=info.get('subscription_name'), created_at=time.time(), created_by=str(by)[:60],
                        secret_storage=self.storage)
            if self.storage == 'dpapi':
                acct['secret'] = seal(v['client_secret'], acct['id'])
            else:
                self._mem_secrets[acct['id']] = v['client_secret']
            self.accounts.append(acct)
            self._save()
            self._start(acct, cred)
            self.hub.store.event('INFO', str(by)[:60], 'onboarding.connected',
                                 f"Onboarded Azure subscription {acct['subscription_name']} ({acct['subscription_id']}) for {acct['org_name']}")
            return 201, dict(ok=True, account=self.public(acct), checks=checks)

    def remove(self, account_id, by='analyst'):
        with self.lock:
            if not any(a['id'] == account_id for a in self.accounts):
                return False
            self._remove_locked(account_id, by)
            return True

    def _remove_locked(self, account_id, by, quiet=False):
        acct = next(a for a in self.accounts if a['id'] == account_id)
        conn = self.connectors.pop(account_id, None)
        if conn is not None:
            conn.connected = False
            try:
                self.hub.connectors.remove(conn)
            except ValueError:
                pass
        self.status.pop(account_id, None)
        self._mem_secrets.pop(account_id, None)
        self.accounts = [a for a in self.accounts if a['id'] != account_id]
        self._save()
        if not quiet:
            self.hub.store.event('WARN', str(by)[:60], 'onboarding.removed',
                                 f"Removed Azure subscription {acct.get('subscription_name')} ({acct['subscription_id']}) for {acct['org_name']}")

    def _start(self, acct, cred):
        conn = OnboardedAzureConnector(self.hub.cfg, self.hub.store, acct, cred)
        self.connectors[acct['id']] = conn
        self.hub.connectors.append(conn)
        return conn

    def restore(self):
        """Reconnect saved accounts. Runs in the background at startup."""
        for acct in list(self.accounts):
            secret = None
            if acct.get('secret'):
                try:
                    secret = unseal(acct['secret'], acct['id'])
                except Exception:
                    self.status[acct['id']] = ('needs_secret', 'The saved secret could not be decrypted on this machine. Onboard the subscription again.')
                    continue
            if not secret:
                self.status[acct['id']] = ('needs_secret', 'Secret not saved across restarts. Onboard the subscription again.')
                continue
            cred = ClientSecretCredential(acct['tenant_id'], acct['client_id'], secret)
            with self.lock:
                if any(a['id'] == acct['id'] for a in self.accounts):
                    self._start(acct, cred)

    def restore_async(self):
        threading.Thread(target=self.restore, name='onboarding-restore', daemon=True).start()
        return self
