"""Stopping a user in the real directory (Microsoft Entra ID), and putting them back.

Two gateway actions are registered here:
  * disable_account: block sign-in for the user, then sign them out everywhere if the app is allowed to
  * enable_account:  the undo

They run for real only when the action is named in "live_actions" (or "execute" is on) in the config, and
never against an identity on the "protected_identities" list: one false alarm must not lock the tenant's
own administrators out. Both always need a person's approval (policy level 3).
"""

RESPONSE_ACTIONS = ('disable_account', 'enable_account')


def protected(hub):
    return {str(x).strip().lower() for x in (hub.cfg.get('protected_identities') or []) if str(x).strip()}


def is_protected(hub, who):
    return str(who or '').strip().lower() in protected(hub)


def _azure(hub):
    az = next((c for c in getattr(hub, 'connectors', []) if c.name == 'Azure' and c.connected and hasattr(c, 'set_user_enabled')), None)
    if az is None:
        raise RuntimeError('Azure is not connected, so the directory cannot be changed')
    return az


def _mark(hub, who, **attrs):
    """Mirror the state in the knowledge graph, so paths through a stopped identity are cut."""
    kg = getattr(getattr(hub, 'prevent', None), 'kg', None)
    try:
        if kg is not None and who in kg.g.nodes:
            kg.set_node(who, **attrs)
    except Exception:
        pass


def disable_account(hub, who):
    if is_protected(hub, who):
        raise PermissionError(f'{who} is on the protected list (protected_identities) and is never disabled automatically')
    az = _azure(hub)
    u = az.find_user(who)
    if is_protected(hub, u['upn']) or is_protected(hub, u['id']):
        raise PermissionError(f"{u['upn']} is on the protected list (protected_identities) and is never disabled automatically")
    az.set_user_enabled(u['id'], False)
    try:
        az.revoke_user_sessions(u['id'])
        signed_out = 'The user was also signed out everywhere'
    except PermissionError:
        signed_out = 'Open sessions run until their token expires (up to about an hour): grant User.RevokeSessions.All to sign the user out at once'
    except Exception as e:
        signed_out = f'Sign-out failed ({type(e).__name__}: {e})'[:200]
    _mark(hub, who, revoked=True, disabled=True)
    return f"Sign-in blocked for {u['upn']} in Entra ID. {signed_out}. Undo with enable_account."


def enable_account(hub, who):
    az = _azure(hub)
    u = az.set_user_enabled(who, True)
    _mark(hub, who, revoked=False, disabled=False)
    return f"Sign-in allowed again for {u['upn']} in Entra ID"


def register(hub):
    hub.gateway.handlers['disable_account'] = lambda who: disable_account(hub, who)
    hub.gateway.handlers['enable_account'] = lambda who: enable_account(hub, who)


def undo(hub, action_id, by):
    """Re-enable the account a live disable_account action blocked. Returns the new action row."""
    a = hub.store.one('SELECT * FROM actions WHERE id=?', (action_id,))
    if not a:
        raise KeyError('No such action')
    # a disable that reported a failure may still have gone through, and re-enabling an enabled account changes nothing
    if a['action'] != 'disable_account' or a['mode'] != 'live':
        raise ValueError('Only a live disable_account can be undone')
    later = hub.store.one("SELECT id FROM actions WHERE action='enable_account' AND target=? AND result='done' AND ts>?", (a['target'], a['ts']))
    if later:
        raise ValueError(f"Already undone by {later['id']}")
    return hub.gateway.execute('enable_account', a['target'], a.get('case_id'), by)
