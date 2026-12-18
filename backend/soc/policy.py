"""Policy engine and tool gateway.

The policy engine is fixed rules, not an agent: no model output can change what is allowed.
The gateway is the only code path that may change a real system. It runs in dry-run mode
unless a live handler is registered for the action AND "execute" is true in the config.
"""
import time

# Tier definitions for 3-level autonomous prevention:
#   1 (Low risk):    Pre-approved reversible policies, safe configuration corrections, virtual patches
#   2 (Medium risk): Conditional autonomy — permitted if confidence >= threshold, non-critical, within hourly cap
#   3 (High impact): Mandatory human approval (HITL) before execution
ACTION_TIERS = {
    'apply_virtual_patch': 1,
    'restore_bucket_policy': 1,
    'close_port': 1,
    'block_ip': 2,
    'block_domain': 2,
    'revoke_sessions': 2,
    'disable_access_key': 2,
    'isolate_host': 2,
    'quarantine_email': 2,
    'rotate_credentials': 2,
    'reset_password': 3,
    'disable_account': 3,
    'enable_account': 3,
    'rebuild_host': 3,
    'apply_patch': 3,
    'remove_role': 3,
    'suppress_rule': 3,
    'cmdb_reconcile': 3,
}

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
    'enable_account': (False, 'Re-enable the account'),
    'rebuild_host': (False, 'Rebuild the host from a clean image'),
    'apply_patch': (False, 'Apply the planned fix'),
    'remove_role': (False, 'Remove the role assignment'),
    'suppress_rule': (False, 'Suppress or tune the detection rule'),
    'cmdb_reconcile': (False, 'Commit discovered asset & drift updates to the authoritative CMDB'),
}


class Policy:
    def __init__(self, cfg, store):
        self.cfg, self.store = cfg, store
        self.autonomy = bool(cfg.get('autonomy', True))

    @staticmethod
    def tier_for(action):
        return ACTION_TIERS.get(action, 3)

    @staticmethod
    def tiers_summary():
        return [
            {
                'tier': 1,
                'name': 'Level 1 — Autonomous Prevention (Low risk)',
                'actions': sorted(k for k, t in ACTION_TIERS.items() if t == 1),
                'rule': 'Reversible preventive controls & safe config fixes run autonomously when autonomy is on.',
            },
            {
                'tier': 2,
                'name': 'Level 2 — Conditional Autonomous Response (Medium risk)',
                'actions': sorted(k for k, t in ACTION_TIERS.items() if t == 2),
                'rule': 'Executes automatically only when confidence >= threshold, non-critical asset, and under hourly cap.',
            },
            {
                'tier': 3,
                'name': 'Level 3 — Human-Approved Response (High impact)',
                'actions': sorted(k for k, t in ACTION_TIERS.items() if t == 3),
                'rule': 'Always suspended for authorized security/infra operator approval before any change.',
            },
        ]

    def decide(self, action, target, confidence=1.0):
        """Returns (decision, reason). decision is allow, approval or deny."""
        if action not in ACTIONS:
            return 'deny', 'Action is not on the allowed list'
        if not target:
            return 'deny', 'No target given'
        tier = self.tier_for(action)
        auto = ACTIONS[action][0]
        if tier == 3 or not auto:
            return 'approval', f'Level {tier} (high impact): requires human operator approval'
        if not self.autonomy:
            return 'approval', f'Level {tier}: autonomous actions are paused'
        if target in self.cfg.get('critical_assets', []) and tier >= 2:
            return 'approval', f'Level {tier}: target is a critical asset'
        min_conf = self.cfg.get('min_confidence_for_auto', 0.7)
        if tier == 2 and confidence < min_conf:
            return 'approval', f'Level 2 conditional: confidence {confidence:.2f} < {min_conf:.2f}'
        if tier == 1 and confidence < 0.5:
            return 'approval', f'Level 1: confidence {confidence:.2f} is too low'
        recent = self.store.one("SELECT COUNT(*) n FROM actions WHERE ts>? AND allowed_by='policy'", (time.time() - 3600,))['n']
        if recent >= self.cfg.get('max_auto_actions_per_hour', 20):
            return 'approval', f'Level {tier}: hourly automatic action cap reached'
        return 'allow', f'Level {tier} approved by deterministic policy (reversible, confidence {confidence:.2f})'


class Gateway:
    """Every change to a real system goes through here, and every call is recorded."""

    def __init__(self, cfg, store):
        self.cfg, self.store = cfg, store
        self.handlers = {}   # action -> callable(target) -> str. Register live handlers here.

    def is_live(self, action):
        """Live when a handler exists and either everything is switched on ("execute") or this one action is ("live_actions")."""
        return action in self.handlers and (bool(self.cfg.get('execute')) or action in (self.cfg.get('live_actions') or []))

    def execute(self, action, target, case_id, allowed_by):
        live = self.is_live(action)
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
