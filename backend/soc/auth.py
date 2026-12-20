"""Built-in authentication, sessions, invite-only onboarding, and RBAC (stdlib only).

Security choices:
  * Password hashing uses hashlib.scrypt with a random 16-byte salt per user.
  * Session tokens and invite codes are stored only as SHA-256 digests in SQLite.
  * Enforcement starts automatically once the first owner account exists, or when
    SOC_REQUIRE_AUTH=1 is set in the environment.
  * Roles: viewer (read), analyst (read + triage/respond), owner (full admin + users/invites).
"""
import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
from http.cookies import SimpleCookie

ROLES = ('viewer', 'analyst', 'owner')
ROLE_RANK = {'viewer': 1, 'analyst': 2, 'owner': 3}
COOKIE_NAME = 'forewarn_session'
SESSION_TTL = 7 * 86400
INVITE_TTL = 7 * 86400
MAX_FAILS = 10
FAIL_WINDOW = 300
MIN_PASSWORD_LEN = 10

EMAIL_RE = re.compile(r'^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$')
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 16384, 8, 1


def _sha256(val):
    return hashlib.sha256(val.encode('utf-8')).hexdigest()


def hash_password(password):
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode('utf-8'), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password, stored):
    try:
        scheme, n, r, p, salt_b64, dk_b64 = str(stored).split('$')
        if scheme != 'scrypt':
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(password.encode('utf-8'), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def public_user(row):
    if not row:
        return None
    return dict(
        id=row['id'],
        email=row['email'],
        name=row['name'],
        role=row['role'],
        active=bool(row['active']),
        created_at=row['created_at'],
        last_login=row['last_login'],
    )


def has_role(user, required_role):
    if not user:
        return False
    return ROLE_RANK.get(user.get('role'), 0) >= ROLE_RANK.get(required_role, 99)


def extract_cookie(cookie_header):
    if not cookie_header:
        return ''
    c = SimpleCookie()
    try:
        c.load(cookie_header)
    except Exception:
        return ''
    morsel = c.get(COOKIE_NAME)
    return morsel.value if morsel else ''


def cookie_header(raw_token, secure=False, clear=False):
    max_age = 0 if clear else SESSION_TTL
    val = '' if clear else raw_token
    parts = [f'{COOKIE_NAME}={val}', 'Path=/', 'HttpOnly', 'SameSite=Lax', f'Max-Age={max_age}']
    if secure:
        parts.append('Secure')
    return '; '.join(parts)


class AuthManager:
    def __init__(self, store, require_auth_env=False):
        self.store = store
        self.require_auth_env = bool(require_auth_env)
        self._lock = threading.Lock()
        self._fails = {}   # key -> list[ts]

    def user_count(self):
        return int((self.store.one('SELECT COUNT(*) AS n FROM users') or {}).get('n', 0))

    def setup_required(self):
        return self.user_count() == 0

    def enforced(self):
        return self.require_auth_env or self.user_count() > 0

    def _validate_creds(self, email, password, name=None, check_name=False):
        email = str(email or '').strip().lower()
        password = str(password or '')
        if not EMAIL_RE.match(email):
            raise ValueError('Enter a valid email address.')
        if len(password) < MIN_PASSWORD_LEN:
            raise ValueError(f'Password must be at least {MIN_PASSWORD_LEN} characters.')
        if len(password) > 256:
            raise ValueError('Password is too long.')
        if check_name:
            name = str(name or '').strip()
            if not 1 <= len(name) <= 80:
                raise ValueError('Enter your display name (1-80 characters).')
            return email, password, name
        return email, password

    def _check_rate(self, key):
        now = time.time()
        with self._lock:
            hits = [t for t in self._fails.get(key, []) if now - t < FAIL_WINDOW]
            self._fails[key] = hits
            return len(hits) < MAX_FAILS

    def _record_fail(self, key):
        now = time.time()
        with self._lock:
            hits = [t for t in self._fails.get(key, []) if now - t < FAIL_WINDOW]
            hits.append(now)
            self._fails[key] = hits

    def _clear_fail(self, key):
        with self._lock:
            self._fails.pop(key, None)

    def _create_session(self, user_id, ip='', ua=''):
        now = time.time()
        raw = secrets.token_urlsafe(32)
        self.store.x(
            'INSERT INTO sessions(token_hash, user_id, created_at, expires_at, ip, ua) VALUES(?,?,?,?,?,?)',
            (_sha256(raw), user_id, now, now + SESSION_TTL, str(ip)[:80], str(ua)[:180]),
        )
        self.store.x('DELETE FROM sessions WHERE expires_at < ?', (now,))
        return raw

    def user_from_cookie(self, cookie_str):
        raw = extract_cookie(cookie_str)
        if not raw:
            return None
        row = self.store.one(
            'SELECT u.id, u.email, u.name, u.role, u.active, u.created_at, u.last_login, s.expires_at '
            'FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?',
            (_sha256(raw),),
        )
        if not row or not row['active'] or float(row['expires_at']) < time.time():
            return None
        return public_user(row)

    def setup_owner(self, name, email, password, ip='', ua=''):
        email, password, name = self._validate_creds(email, password, name, check_name=True)
        with self._lock:
            if self.user_count() > 0:
                raise PermissionError('Initial setup is already complete. Sign in instead.')
            uid = 'usr-' + secrets.token_hex(4)
            now = time.time()
            self.store.x(
                'INSERT INTO users(id, email, name, role, password_hash, active, created_at, last_login) VALUES(?,?,?,?,?,?,?,?)',
                (uid, email, name, 'owner', hash_password(password), 1, now, now),
            )
            tok = self._create_session(uid, ip, ua)
            user = public_user(self.store.one('SELECT * FROM users WHERE id=?', (uid,)))
        self.store.event('NOTICE', email, 'auth.setup', f'Initial owner account created: {name} <{email}>')
        return user, tok

    def login(self, email, password, ip='', ua=''):
        email = str(email or '').strip().lower()
        password = str(password or '')
        rate_key = f'{ip}|{email}'
        if not self._check_rate(rate_key):
            raise RuntimeError('Too many failed sign-in attempts. Wait 5 minutes and try again.')
        row = self.store.one('SELECT * FROM users WHERE email=?', (email,))
        if not row or not row['active'] or not verify_password(password, row['password_hash']):
            self._record_fail(rate_key)
            self.store.event('WARN', email or 'unknown', 'auth.login_failed', f'Failed sign-in attempt from {ip or "local"}')
            raise PermissionError('Invalid email or password.')
        self._clear_fail(rate_key)
        now = time.time()
        self.store.x('UPDATE users SET last_login=? WHERE id=?', (now, row['id']))
        tok = self._create_session(row['id'], ip, ua)
        user = public_user(self.store.one('SELECT * FROM users WHERE id=?', (row['id'],)))
        self.store.event('INFO', user['email'], 'auth.login_ok', f"Signed in from {ip or 'local'} ({user['role']})")
        return user, tok

    def logout(self, cookie_str, actor=None):
        raw = extract_cookie(cookie_str)
        if raw:
            self.store.x('DELETE FROM sessions WHERE token_hash=?', (_sha256(raw),))
        if actor:
            self.store.event('INFO', actor['email'], 'auth.logout', 'Signed out')

    def create_invite(self, email, role, created_by):
        email = str(email or '').strip().lower()
        role = str(role or 'analyst').strip().lower()
        if not EMAIL_RE.match(email):
            raise ValueError('Enter a valid email address.')
        if role not in ROLES:
            raise ValueError('Role must be viewer, analyst, or owner.')
        if self.store.one('SELECT id FROM users WHERE email=?', (email,)):
            raise ValueError('A user with this email already exists.')
        now = time.time()
        raw_code = secrets.token_urlsafe(24)
        self.store.x(
            'INSERT INTO invites(code_hash, email, role, created_by, created_at, expires_at, used_at, used_by) VALUES(?,?,?,?,?,?,NULL,NULL)',
            (_sha256(raw_code), email, role, created_by['email'], now, now + INVITE_TTL),
        )
        self.store.event('INFO', created_by['email'], 'auth.invite_created', f'Invited {email} as {role}')
        return dict(email=email, role=role, code=raw_code, expires_at=now + INVITE_TTL)

    def accept_invite(self, code, name, password, ip='', ua=''):
        code = str(code or '').strip()
        if not code:
            raise ValueError('Invite code is required.')
        inv = self.store.one('SELECT * FROM invites WHERE code_hash=?', (_sha256(code),))
        if not inv or inv['used_at'] is not None or float(inv['expires_at']) < time.time():
            raise PermissionError('Invite link is invalid, already used, or expired.')
        email, password, name = self._validate_creds(inv['email'], password, name, check_name=True)
        with self._lock:
            if self.store.one('SELECT id FROM users WHERE email=?', (email,)):
                raise ValueError('An account with this email already exists.')
            uid = 'usr-' + secrets.token_hex(4)
            now = time.time()
            self.store.x(
                'INSERT INTO users(id, email, name, role, password_hash, active, created_at, last_login) VALUES(?,?,?,?,?,?,?,?)',
                (uid, email, name, inv['role'], hash_password(password), 1, now, now),
            )
            self.store.x('UPDATE invites SET used_at=?, used_by=? WHERE code_hash=?', (now, uid, inv['code_hash']))
            tok = self._create_session(uid, ip, ua)
            user = public_user(self.store.one('SELECT * FROM users WHERE id=?', (uid,)))
        self.store.event('NOTICE', email, 'auth.invite_accepted', f"Joined as {inv['role']} via invite")
        return user, tok

    def list_team(self):
        now = time.time()
        users = [public_user(r) for r in self.store.q('SELECT * FROM users ORDER BY created_at ASC')]
        invites = self.store.q(
            'SELECT email, role, created_by, created_at, expires_at FROM invites WHERE used_at IS NULL AND expires_at > ? ORDER BY created_at DESC',
            (now,),
        )
        return dict(users=users, invites=invites)

    def update_user(self, target_id, role=None, active=None, actor=None):
        row = self.store.one('SELECT * FROM users WHERE id=?', (target_id,))
        if not row:
            raise KeyError('No such user')
        new_role = row['role'] if role is None else str(role).strip().lower()
        if new_role not in ROLES:
            raise ValueError('Role must be viewer, analyst, or owner.')
        new_active = row['active'] if active is None else (1 if active else 0)
        # Never allow locking out the last active owner
        if row['role'] == 'owner' and row['active'] and (new_role != 'owner' or not new_active):
            owners = self.store.one("SELECT COUNT(*) AS n FROM users WHERE role='owner' AND active=1")['n']
            if owners <= 1:
                raise ValueError('Cannot remove or disable the last active owner.')
        self.store.x('UPDATE users SET role=?, active=? WHERE id=?', (new_role, new_active, target_id))
        if not new_active:
            self.store.x('DELETE FROM sessions WHERE user_id=?', (target_id,))
        updated = public_user(self.store.one('SELECT * FROM users WHERE id=?', (target_id,)))
        who = actor['email'] if actor else 'system'
        self.store.event('WARN', who, 'auth.user_updated', f"Updated {updated['email']}: role={new_role}, active={bool(new_active)}")
        return updated
