"""Policy engine and tool gateway.

The policy engine is fixed rules, not an agent: no model output can change what is allowed.
The gateway is the only code path that may change a real system. It runs in dry-run mode
unless a live handler is registered for the action AND "execute" is true in the config.
"""
import time

# action -> (may run without a person, what it does)
ACTIONS = {
    'block_ip': (True, 'Block the address at the firewall or identity provider'),
    'block_domain': (True, 'Block the domain at the resolver'),
    'revoke_sessions': (True, 'Revoke active sessions for the identity'),
    'disable_access_key': (True, 'Deactivate the access key'),
    'isolate_host': (True, 'Move the host to a quarantine network group'),
    'quarantine_email': (True, 'Remove the message from mailboxes'),
    'restore_bucket_policy': (True, 'Re-enable the public access block'),
    'close_port': (True, 'Remove the open inbound rule'),
    'rotate_credentials': (True, 'Rotate the credential on schedule'),
    'apply_virtual_patch': (True, 'Apply a temporary WAF or network virtual patch until a vendor fix exists'),
    'reset_password': (False, 'Reset the password'),
    'disable_account': (False, 'Disable the account'),
    'rebuild_host': (False, 'Rebuild the host from a clean image'),
    'apply_patch': (False, 'Apply the planned fix'),
    'remove_role': (False, 'Remove the role assignment'),
    'suppress_rule': (False, 'Suppress or tune the detection rule'),
}


class Policy:
    def __init__(self, cfg, store):
        self.cfg, self.store = cfg, store
        self.autonomy = bool(cfg.get('autonomy', True))

    def decide(self, action, target, confidence=1.0):
        """Returns (decision, reason). decision is allow, approval or deny."""
        if action not in ACTIONS:
            return 'deny', 'Action is not on the allowed list'
        if not target:
            return 'deny', 'No target given'
        auto = ACTIONS[action][0]
        if not auto:
            return 'approval', 'This action always needs a person'
        if not self.autonomy:
            return 'approval', 'Autonomous actions are paused'
        if target in self.cfg.get('critical_assets', []):
            return 'approval', 'Target is a critical asset'
        if confidence < self.cfg.get('min_confidence_for_auto', 0.7):
            return 'approval', f'Confidence {confidence:.2f} is below the automatic threshold'
        recent = self.store.one("SELECT COUNT(*) n FROM actions WHERE ts>? AND allowed_by='policy'", (time.time() - 3600,))['n']
        if recent >= self.cfg.get('max_auto_actions_per_hour', 20):
            return 'approval', 'Hourly limit for automatic actions reached'
        return 'allow', 'Reversible and pre-approved by policy'


class Gateway:
    """Every change to a real system goes through here, and every call is recorded."""

    def __init__(self, cfg, store):
        self.cfg, self.store = cfg, store
        self.handlers = {}   # action -> callable(target) -> str. Register live handlers here.

    def execute(self, action, target, case_id, allowed_by):
        live = bool(self.cfg.get('execute')) and action in self.handlers
        if live:
            try:
                detail, result = self.handlers[action](target), 'done'
            except Exception as e:   # a failed change must be visible, never swallowed
                detail, result = f'{type(e).__name__}: {e}', 'failed'
        else:
            detail = f'Dry run. Would: {ACTIONS[action][1].lower()} ({target}).'
            result = 'dry-run'
        row = dict(id=self.store.new_id('ACT'), ts=time.time(), case_id=case_id, action=action, target=target,
                   mode='live' if live else 'dry-run', allowed_by=allowed_by, result=result, detail=detail)
        self.store.insert('actions', row)
        self.store.event('INFO' if result != 'failed' else 'ALERT', 'Tool gateway', 'action.' + result.replace('-', '_'),
                         f'{action} on {target}: {detail}', case_id)
        return row
