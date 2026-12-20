import { html, useEffect, useState } from '../lib/html.js';
import { BrandMark, Icon } from '../lib/icons.js';

const ROLE_DESC = {
  viewer: 'Read dashboards, findings, alerts & graph',
  analyst: 'Triage, close cases, approve L3 actions & ingest logs',
  owner: 'Full admin: manage team, invites, onboarding & autonomy',
};

export function AuthScreen({
  mode = 'login',
  inviteCode = '',
  initialEmail = '',
  notice = '',
  setupRequired = false,
  client,
  onAuthenticated,
  onRegistered,
  onSwitchMode,
  onBack,
  onSkipDemo,
  theme,
  onToggleTheme,
}) {
  const [name, setName] = useState('');
  const [email, setEmail] = useState(initialEmail || '');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [code, setCode] = useState(inviteCode || '');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  useEffect(() => {
    setCode(inviteCode || '');
    setErr('');
    if (initialEmail) setEmail(initialEmail);
  }, [mode, inviteCode, initialEmail]);

  const isSetup = mode === 'setup';
  const isInvite = mode === 'invite';
  const title = isSetup
    ? 'Create the owner account'
    : isInvite
    ? 'Accept your invitation'
    : 'Sign in to Forewarn';
  const subtitle = isSetup
    ? 'First-run setup. Creating this account protects the live console and enables invite-only access.'
    : isInvite
    ? 'Set your name and a strong password to join this Forewarn workspace.'
    : 'Access live security telemetry, attack paths, and response approvals.';

  const submit = async (e) => {
    e.preventDefault();
    setErr('');
    if ((isSetup || isInvite) && password.length < 10) {
      setErr('Password must be at least 10 characters.');
      return;
    }
    if ((isSetup || isInvite) && password !== confirm) {
      setErr('Passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      let res;
      if (isSetup) {
        res = await client.authSetup(name, email, password);
        setPassword('');
        setConfirm('');
        onRegistered && onRegistered(res.user);
        return;
      }
      if (isInvite) {
        res = await client.authAcceptInvite(code, name, password);
        setPassword('');
        setConfirm('');
        onRegistered && onRegistered(res.user);
        return;
      }
      res = await client.authLogin(email, password);
      onAuthenticated && onAuthenticated(res.user);
    } catch (ex) {
      setErr(ex.message || 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  };

  return html`
    <div className="auth-page">
      <div className="auth-top">
        <a className="brand" href="#top" onClick=${(e) => { e.preventDefault(); onBack && onBack(); }}>
          <${BrandMark} /> Forewarn
        </a>
        <button className="btn btn-ghost btn-sm" onClick=${onToggleTheme} aria-label="Toggle theme">
          <${Icon} name=${theme === 'light' ? 'moon' : 'sun'} />
          ${theme === 'light' ? 'Dark' : 'Light'}
        </button>
      </div>

      <div className="auth-card">
        <div className="auth-eyebrow">${isSetup ? 'Initial Setup' : isInvite ? 'Invite Only' : 'Workspace Access'}</div>
        <h1>${title}</h1>
        <p className="auth-sub">${subtitle}</p>

        <form className="auth-form" onSubmit=${submit}>
          ${isInvite
            ? html`
                <label className="auth-field">
                  <span>Invite code</span>
                  <input type="text" required autoComplete="off" value=${code} onInput=${(e) => setCode(e.target.value)} placeholder="Paste your invite code" />
                </label>
              `
            : null}

          ${isSetup || isInvite
            ? html`
                <label className="auth-field">
                  <span>Display name</span>
                  <input type="text" required autoComplete="name" value=${name} onInput=${(e) => setName(e.target.value)} placeholder="e.g. Alex Rivera" />
                </label>
              `
            : null}

          ${!isInvite
            ? html`
                <label className="auth-field">
                  <span>Work email</span>
                  <input type="email" required autoComplete="email" value=${email} onInput=${(e) => setEmail(e.target.value)} placeholder="you@company.com" />
                </label>
              `
            : null}

          <label className="auth-field">
            <span>Password</span>
            <input
              type="password"
              required
              autoComplete=${isSetup || isInvite ? 'new-password' : 'current-password'}
              value=${password}
              onInput=${(e) => setPassword(e.target.value)}
              placeholder=${isSetup || isInvite ? 'Minimum 10 characters' : 'Enter your password'}
            />
          </label>

          ${isSetup || isInvite
            ? html`
                <label className="auth-field">
                  <span>Confirm password</span>
                  <input
                    type="password"
                    required
                    autoComplete="new-password"
                    value=${confirm}
                    onInput=${(e) => setConfirm(e.target.value)}
                    placeholder="Re-enter password"
                  />
                </label>
              `
            : null}

          ${notice && !err ? html`<div className="auth-ok" role="status">${notice}</div>` : null}
          ${err ? html`<div className="auth-err" role="alert">${err}</div>` : null}

          <button type="submit" className="btn btn-lg auth-submit" disabled=${busy}>
            ${busy ? 'Please wait…' : isSetup ? 'Create owner account' : isInvite ? 'Create account' : 'Sign in'}
          </button>
        </form>

        <div className="auth-foot">
          ${mode === 'login' && setupRequired && onSwitchMode
            ? html`<button type="button" className="auth-link" onClick=${() => onSwitchMode('#setup')}>Need to set up? Register owner account</button>`
            : null}
          ${(isSetup || isInvite) && onSwitchMode
            ? html`<button type="button" className="auth-link" onClick=${() => onSwitchMode('#login')}>Already have an account? Sign in</button>`
            : null}
          ${onSkipDemo
            ? html`<button type="button" className="auth-link" onClick=${onSkipDemo}>Explore scripted demo instead</button>`
            : null}
          ${onBack
            ? html`<button type="button" className="auth-link" onClick=${onBack}>Back to overview site</button>`
            : null}
        </div>
      </div>
    </div>
  `;
}

export function TeamModal({ client, currentUser, onClose, onToast }) {
  const [team, setTeam] = useState(null);
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('analyst');
  const [inviteLink, setInviteLink] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  const load = async () => {
    try {
      setTeam(await client.listTeam());
      setErr('');
    } catch (e) {
      setErr(e.message || 'Could not load team');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const invite = async (e) => {
    e.preventDefault();
    setErr('');
    setInviteLink('');
    setBusy(true);
    try {
      const res = await client.createInvite(email, role);
      const url = `${window.location.origin}${window.location.pathname}#invite=${encodeURIComponent(res.code)}`;
      setInviteLink(url);
      setEmail('');
      onToast && onToast(`Invite created for ${res.email}`);
      load();
    } catch (ex) {
      setErr(ex.message);
    } finally {
      setBusy(false);
    }
  };

  const patch = async (id, update) => {
    setErr('');
    try {
      await client.updateUser(id, update);
      onToast && onToast('User updated');
      load();
    } catch (ex) {
      setErr(ex.message);
    }
  };

  const copyLink = async () => {
    try {
      await navigator.clipboard.writeText(inviteLink);
      onToast && onToast('Invite link copied');
    } catch (e) {
      onToast && onToast('Select and copy the link manually');
    }
  };

  return html`
    <div className="auth-modal-bg" role="dialog" aria-modal="true" aria-label="Team and access" onClick=${(e) => e.target === e.currentTarget && onClose()}>
      <div className="auth-modal">
        <div className="auth-modal-head">
          <div>
            <h2>Team & access</h2>
            <p className="auth-sub">Invite-only access control. Roles apply immediately across all API endpoints.</p>
          </div>
          <button className="btn btn-ghost btn-sm" onClick=${onClose} aria-label="Close">Close</button>
        </div>

        <form className="auth-invite-row" onSubmit=${invite}>
          <input type="email" required value=${email} onInput=${(e) => setEmail(e.target.value)} placeholder="colleague@company.com" aria-label="Invite email" />
          <select value=${role} onChange=${(e) => setRole(e.target.value)} aria-label="Role">
            <option value="viewer">Viewer</option>
            <option value="analyst">Analyst</option>
            <option value="owner">Owner</option>
          </select>
          <button type="submit" className="btn btn-sm" disabled=${busy}>Create invite</button>
        </form>
        <p className="auth-role-hint">${ROLE_DESC[role]}</p>

        ${inviteLink
          ? html`
              <div className="auth-invite-out">
                <div>
                  <b>One-time invite link</b>
                  <small>Shown once. Expires in 7 days.</small>
                </div>
                <div className="auth-invite-copy">
                  <input type="text" readOnly value=${inviteLink} onFocus=${(e) => e.target.select()} />
                  <button type="button" className="btn btn-ghost btn-sm" onClick=${copyLink}>Copy</button>
                </div>
              </div>
            `
          : null}

        ${err ? html`<div className="auth-err" role="alert">${err}</div>` : null}

        <div className="auth-table-wrap">
          <table className="auth-table">
            <thead><tr><th>Member</th><th>Role</th><th>Status</th><th></th></tr></thead>
            <tbody>
              ${((team && team.users) || []).map(
                (u) => html`
                  <tr key=${u.id}>
                    <td>
                      <b>${u.name}${currentUser && u.id === currentUser.id ? ' (you)' : ''}</b>
                      <small>${u.email}</small>
                    </td>
                    <td>
                      <select
                        value=${u.role}
                        aria-label=${`Role for ${u.email}`}
                        onChange=${(e) => patch(u.id, { role: e.target.value })}
                      >
                        <option value="viewer">Viewer</option>
                        <option value="analyst">Analyst</option>
                        <option value="owner">Owner</option>
                      </select>
                    </td>
                    <td>
                      <span className=${`auth-pill ${u.active ? 'on' : 'off'}`}>${u.active ? 'Active' : 'Disabled'}</span>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick=${() => patch(u.id, { active: !u.active })}
                      >
                        ${u.active ? 'Disable' : 'Enable'}
                      </button>
                    </td>
                  </tr>
                `
              )}
            </tbody>
          </table>
        </div>

        ${((team && team.invites) || []).length
          ? html`
              <div className="auth-pending">
                <b>Pending invites</b>
                <ul>
                  ${team.invites.map(
                    (inv) => html`<li key=${inv.email + inv.created_at}><span>${inv.email}</span><span className="auth-pill">${inv.role}</span></li>`
                  )}
                </ul>
              </div>
            `
          : null}
      </div>
    </div>
  `;
}
