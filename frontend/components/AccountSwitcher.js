import { html, ReactDOM, useState, useEffect, useLayoutEffect, useRef } from '../lib/html.js';
import { Icon } from '../lib/icons.js';

const STATE_TEXT = { connected: 'Connected', starting: 'Connecting', error: 'Needs attention', needs_secret: 'Re-enter secret' };

// The onboarding page sits next to the console, or at /onboarding when the backend serves both.
export function onboardingHref() {
  return window.location.pathname.replace(/\/+$/, '') === '/console' ? '/onboarding' : 'onboarding.html';
}

function initials(name) {
  const words = String(name || '').trim().split(/\s+/).filter(Boolean);
  const pick = words.length > 1 ? words[0][0] + words[1][0] : (words[0] || '?').slice(0, 2);
  return pick.toUpperCase();
}

export function AccountSwitcher({ accounts, failed, current, isLive, tenantLabel, onSelect, onOpen }) {
  const [pos, setPos] = useState(null); // menu position while open
  const btnRef = useRef(null);
  const menuRef = useRef(null);
  const list = accounts || [];

  const open = () => {
    const r = btnRef.current.getBoundingClientRect();
    const width = Math.min(300, window.innerWidth - 16);
    const narrow = r.width < 80; // icon-only rail: open beside it
    const left = Math.max(8, Math.min(narrow ? r.right + 8 : r.left, window.innerWidth - width - 8));
    const top = narrow ? r.top : r.bottom + 6;
    setPos({ left, top, width, maxHeight: Math.max(200, window.innerHeight - top - 12) });
    onOpen && onOpen();
  };
  const close = (refocus) => {
    setPos(null);
    if (refocus && btnRef.current) btnRef.current.focus();
  };

  // Move focus into the menu when it opens
  useLayoutEffect(() => {
    if (!pos || !menuRef.current) return;
    const el = menuRef.current.querySelector('[aria-checked="true"]') || menuRef.current.querySelector('[data-item]');
    if (el) el.focus();
  }, [!!pos]);

  useEffect(() => {
    if (!pos) return;
    const onDown = (e) => {
      if (menuRef.current && !menuRef.current.contains(e.target) && !btnRef.current.contains(e.target)) close(false);
    };
    // Phones resize when the address bar hides; only a width change moves the button
    const width = window.innerWidth;
    const onResize = () => window.innerWidth !== width && close(false);
    document.addEventListener('mousedown', onDown);
    window.addEventListener('resize', onResize);
    return () => {
      document.removeEventListener('mousedown', onDown);
      window.removeEventListener('resize', onResize);
    };
  }, [!!pos]);

  const onKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      close(true);
      return;
    }
    if (e.key === 'Tab') {
      close(false);
      return;
    }
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (!step && e.key !== 'Home' && e.key !== 'End') return;
    e.preventDefault();
    const items = [...menuRef.current.querySelectorAll('[data-item]')];
    const i = items.indexOf(document.activeElement);
    const next = e.key === 'Home' ? 0 : e.key === 'End' ? items.length - 1 : (i + step + items.length) % items.length;
    items[next].focus();
  };

  const pick = (id) => {
    close(true);
    onSelect(id);
  };

  const allOn = isLive && !current;
  const name = !isLive ? tenantLabel : current ? current.display_name : 'All accounts';
  const sub = !isLive
    ? 'Demo data'
    : current
    ? `${current.org_name} · ${current.environment}`
    : accounts === null
    ? 'Loading accounts'
    : `${list.length} onboarded`;
  const href = onboardingHref();

  const menu = pos
    ? html`
        <div
          ref=${menuRef}
          className="acct-menu"
          role="menu"
          aria-label="Switch account"
          style=${{ left: pos.left, top: pos.top, width: pos.width, maxHeight: pos.maxHeight }}
          onKeyDown=${onKeyDown}
        >
          <div className="acct-menu-head">Switch account</div>
          ${list.length
            ? html`
                <button type="button" className="acct-item" data-item role="menuitemradio" aria-checked=${allOn} onClick=${() => pick('')}>
                  <span className="acct-badge all"><${Icon} name="layers" /></span>
                  <span className="acct-text"><b>All accounts</b><small>Everything together</small></span>
                  ${allOn ? html`<${Icon} name="check" className="acct-check" />` : null}
                </button>
                ${list.map((a) => {
                  const on = isLive && current && current.id === a.id;
                  return html`
                    <button
                      key=${a.id}
                      type="button"
                      className="acct-item"
                      data-item
                      role="menuitemradio"
                      aria-checked=${!!on}
                      title=${a.subscription_id}
                      onClick=${() => pick(a.id)}
                    >
                      <span className="acct-badge">${initials(a.display_name)}</span>
                      <span className="acct-text">
                        <b>${a.display_name}</b>
                        <small>${a.org_name} · ${a.environment}</small>
                        <small className=${`acct-state ${a.state}`}>${STATE_TEXT[a.state] || a.state}</small>
                      </span>
                      ${on ? html`<${Icon} name="check" className="acct-check" />` : null}
                    </button>
                  `;
                })}
              `
            : html`<p className="acct-empty">
                ${accounts === null ? 'Loading accounts…' : failed ? 'Could not load accounts. Check that the Forewarn service is running.' : 'No accounts onboarded yet.'}
              </p>`}
          <div className="acct-sep" role="separator"></div>
          <a className="acct-item" data-item role="menuitem" href=${href}>
            <span className="acct-badge add"><${Icon} name="plus" /></span>
            <span className="acct-text"><b>Onboard another account</b><small>Connect an Azure subscription</small></span>
          </a>
          ${list.length
            ? html`<a className="acct-item slim" data-item role="menuitem" href=${`${href}#accounts`}>
                <span className="acct-badge add"><${Icon} name="settings" /></span>
                <span className="acct-text"><b>Manage or disconnect</b></span>
              </a>`
            : null}
        </div>
      `
    : null;

  return html`
    <div className="acct">
      <button
        ref=${btnRef}
        type="button"
        className="acct-btn"
        aria-haspopup="menu"
        aria-expanded=${!!pos}
        aria-label=${`Account: ${name}. Switch account`}
        title=${`${name} · Switch account`}
        onClick=${() => (pos ? close(true) : open())}
      >
        <span className=${`acct-badge ${isLive && !current ? 'all' : ''}`}>
          ${isLive && !current ? html`<${Icon} name="layers" />` : initials(name)}
        </span>
        <span className="acct-text"><b>${name}</b><small>${sub}</small></span>
        <${Icon} name="chevrons" className="acct-chev" />
      </button>
      ${menu ? ReactDOM.createPortal(menu, document.body) : null}
    </div>
  `;
}

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

// Says which account is on screen, and what this view leaves out
export function AccountNotice({ account, health, onShowAll }) {
  const scope = health && health.scope;
  const h = (scope && scope.hidden) || {};
  const hidden = [
    h.alerts ? plural(h.alerts, 'alert', 'alerts') : '',
    h.findings ? plural(h.findings, 'finding', 'findings') : '',
    h.cases ? plural(h.cases, 'case', 'cases') : '',
    h.pending_approvals ? plural(h.pending_approvals, 'pending approval', 'pending approvals') : '',
  ].filter(Boolean);
  const down = account.state !== 'connected' && account.state !== 'starting';
  const outdated = health && !scope; // a service from before account filtering ignores the filter

  return html`
    <div className=${`acct-note${down || outdated ? ' warn' : ''}`} role="status">
      <span>
        ${outdated
          ? html`<b>The Forewarn service needs a restart to show one account.</b> Records from every account are listed below.`
          : html`<b>Showing ${account.display_name} only.</b>${' '}
              ${hidden.length ? `Not shown: ${hidden.join(', ')} from other accounts and sources. ` : ''}Agents, network flows and
              prevention cover all accounts.`}
        ${down ? html`${' '}<b>${STATE_TEXT[account.state] || 'Not connected'}:</b> ${account.detail || 'no new data is arriving.'}` : null}
      </span>
      <button type="button" className="btn btn-ghost btn-sm" onClick=${onShowAll}>Show all accounts</button>
    </div>
  `;
}
