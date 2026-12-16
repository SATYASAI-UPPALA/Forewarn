"""Agent base classes for the hub-and-spoke model.

LongLived agents stay in memory for the life of the service and keep what they learn in the store.
The orchestrator calls their methods and runs their tick() on its own schedule.
ShortLived agents are created by the orchestrator for one job, have a time limit, and end.
Spokes never call each other directly: they go through self.hub.
"""
import time


def entity_values(entities):
    return [str(v) for v in (entities or {}).values() if v]


def link_values(entities):
    """Only the values specific enough to join two records: not a country or an account."""
    return [str(v) for k, v in (entities or {}).items() if v and k.split('_')[0] in ('user', 'host', 'ip', 'resource', 'domain')]


class LongLived:
    name = 'Agent'
    role = ''
    mode = 'reactive'      # reactive: works on alerts. proactive: works before any alert exists.
    interval = 60          # seconds between ticks; the orchestrator owns the schedule

    def __init__(self, hub):
        self.hub, self.store, self.cfg = hub, hub.store, hub.cfg
        self.status, self.last_action, self.last_ts = 'idle', 'Nothing yet', None
        self.ticks, self.calls, self.next_tick, self.error = 0, 0, 0, None

    def tick(self):
        """Scheduled work. Override."""

    def note(self, text, event=None, level='INFO', case_id=None):
        self.last_action, self.last_ts = text, time.time()
        if event:
            self.store.event(level, self.name, event, text, case_id)

    def mem(self, key, default=None):
        return self.store.mem_get(self.name, key, default)

    def remember(self, key, value):
        self.store.mem_set(self.name, key, value)

    def info(self):
        return dict(name=self.name, role=self.role, lifetime='long-lived', mode=self.mode, status=self.status,
                    last_action=self.last_action, last_ts=self.last_ts, ticks=self.ticks, calls=self.calls,
                    interval_seconds=self.interval, error=self.error)


class ShortLived:
    name = 'Short-lived agent'
    role = ''
    mode = 'reactive'
    ttl = 30               # seconds before the orchestrator gives up on it

    def __init__(self, hub, case_id=None, **ctx):
        self.hub, self.store, self.cfg, self.case_id, self.ctx = hub, hub.store, hub.cfg, case_id, ctx

    def run(self):
        """Do the one job and return a dict with at least a 'summary'. Override."""
        raise NotImplementedError

    def log(self, event, text, level='INFO'):
        self.store.event(level, self.name, event, text, self.case_id)
