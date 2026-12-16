"""SQLite store: the one place every agent reads from and writes to."""
import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, ts REAL, source TEXT, rule TEXT, severity TEXT, category TEXT,
  title TEXT, description TEXT, entities TEXT, raw TEXT, case_id TEXT, status TEXT, verdict TEXT, confidence REAL, reason TEXT);
CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, opened REAL, updated REAL, closed REAL, status TEXT, severity TEXT,
  title TEXT, category TEXT, entities TEXT, verdict TEXT, summary TEXT, report TEXT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, level TEXT, agent TEXT, event TEXT, message TEXT, case_id TEXT);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, ts REAL, case_id TEXT, action TEXT, target TEXT, reason TEXT,
  status TEXT, decided_by TEXT, decided_ts REAL);
CREATE TABLE IF NOT EXISTS actions(id TEXT PRIMARY KEY, ts REAL, case_id TEXT, action TEXT, target TEXT, mode TEXT,
  allowed_by TEXT, result TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, ts_start REAL, ts_end REAL, agent TEXT, case_id TEXT, status TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY, ts REAL, agent TEXT, kind TEXT, key TEXT UNIQUE, title TEXT, severity TEXT,
  entities TEXT, detail TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS memory(agent TEXT, key TEXT, value TEXT, updated REAL, PRIMARY KEY(agent, key));
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS events_case ON events(case_id);
"""
JSON_COLS = {'entities', 'raw'}


class Store:
    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock:
            self.db.executescript(SCHEMA)
            self.db.commit()

    # ---- generic helpers
    def q(self, sql, params=()):
        with self.lock:
            rows = self.db.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            for k in JSON_COLS & d.keys():
                d[k] = json.loads(d[k]) if d[k] else {}
            out.append(d)
        return out

    def one(self, sql, params=()):
        rows = self.q(sql, params)
        return rows[0] if rows else None

    def x(self, sql, params=()):
        with self.lock:
            self.db.execute(sql, params)
            self.db.commit()

    def insert(self, table, row):
        row = {k: (json.dumps(v) if k in JSON_COLS else v) for k, v in row.items()}
        cols = ','.join(row)
        self.x(f"INSERT INTO {table}({cols}) VALUES({','.join('?' * len(row))})", tuple(row.values()))

    def update(self, table, id_, **fields):
        fields = {k: (json.dumps(v) if k in JSON_COLS else v) for k, v in fields.items()}
        self.x(f"UPDATE {table} SET {','.join(k + '=?' for k in fields)} WHERE id=?", (*fields.values(), id_))

    def new_id(self, prefix):
        with self.lock:
            n = (self.mem_get('_ids', prefix) or 0) + 1
            self.mem_set('_ids', prefix, n)
        return f'{prefix}-{n:05d}'

    # ---- agent memory (long-lived agents keep what they learn here)
    def mem_get(self, agent, key, default=None):
        with self.lock:
            r = self.db.execute('SELECT value FROM memory WHERE agent=? AND key=?', (agent, key)).fetchone()
        return json.loads(r['value']) if r else default

    def mem_set(self, agent, key, value):
        self.x('INSERT INTO memory(agent,key,value,updated) VALUES(?,?,?,?) ON CONFLICT(agent,key) DO UPDATE SET value=excluded.value, updated=excluded.updated',
               (agent, key, json.dumps(value), time.time()))

    def mem_keys(self, agent):
        with self.lock:
            return [r['key'] for r in self.db.execute('SELECT key FROM memory WHERE agent=?', (agent,)).fetchall()]

    # ---- audit log: every agent, policy and analyst action
    def event(self, level, agent, event, message, case_id=None):
        self.x('INSERT INTO events(ts,level,agent,event,message,case_id) VALUES(?,?,?,?,?,?)',
               (time.time(), level, agent, event, message, case_id))
