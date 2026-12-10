"""
Storage layer (SQLite database file: data/aegis.db).
Saves every request decision (the logs), IP lists, settings, custom rules,
AI training history and the samples the AI learns from.
"""
import json
import os
import sqlite3
import threading
import time

import config

_lock = threading.RLock()
_local = threading.local()
MAX_EVENTS = 60000

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    ip TEXT, method TEXT, path TEXT, query TEXT, body TEXT, ua TEXT, headers TEXT,
    action TEXT,            -- allowed | blocked | monitored
    status INTEGER,
    score INTEGER,
    category TEXT,          -- main attack category
    matches TEXT,           -- JSON list of matched rules
    evasions TEXT,          -- JSON list of evasion tricks
    ml_prob REAL, ml_label TEXT, ml_top TEXT,
    latency_ms REAL,
    label TEXT,             -- analyst feedback: attack | benign | NULL
    incident TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_action ON events(action);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);

CREATE TABLE IF NOT EXISTS ip_list (
    ip TEXT PRIMARY KEY,
    kind TEXT NOT NULL,     -- black | white
    reason TEXT,
    created REAL,
    expires REAL            -- NULL = permanent
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS rule_state (rule_id INTEGER PRIMARY KEY, enabled INTEGER);
CREATE TABLE IF NOT EXISTS custom_rules (
    id INTEGER PRIMARY KEY, category TEXT, name TEXT, severity INTEGER,
    pattern TEXT, targets TEXT, created REAL
);
CREATE TABLE IF NOT EXISTS model_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, version TEXT,
    metrics TEXT, samples INTEGER, learned INTEGER, notes TEXT
);
CREATE TABLE IF NOT EXISTS learned_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, text TEXT, label TEXT, source TEXT,
    UNIQUE(text, label)
);
"""


def conn():
    c = getattr(_local, "conn", None)
    if c is None:
        os.makedirs(config.DATA_DIR, exist_ok=True)
        c = sqlite3.connect(config.DB_PATH, timeout=15, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        _local.conn = c
    return c


def init():
    with _lock:
        c = conn()
        c.executescript(SCHEMA)
        c.commit()


# ------------------------------------------------------------------ settings
def get_settings():
    s = dict(config.DEFAULT_SETTINGS)
    for row in conn().execute("SELECT key, value FROM settings"):
        try:
            s[row["key"]] = json.loads(row["value"])
        except ValueError:
            pass
    return s


def save_settings(new):
    with _lock:
        c = conn()
        for k, v in new.items():
            if k in config.DEFAULT_SETTINGS:
                c.execute("REPLACE INTO settings(key, value) VALUES (?, ?)", (k, json.dumps(v)))
        c.commit()


def reset_settings():
    with _lock:
        conn().execute("DELETE FROM settings")
        conn().commit()


# ------------------------------------------------------------------ events
def add_event(ev):
    cols = ["ts", "ip", "method", "path", "query", "body", "ua", "headers", "action", "status",
            "score", "category", "matches", "evasions", "ml_prob", "ml_label", "ml_top",
            "latency_ms", "incident"]
    vals = []
    for col in cols:
        v = ev.get(col)
        if isinstance(v, (list, dict)):
            v = json.dumps(v)
        vals.append(v)
    with _lock:
        c = conn()
        cur = c.execute(f"INSERT INTO events({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", vals)
        c.commit()
        rid = cur.lastrowid
        if rid % 500 == 0:
            c.execute("DELETE FROM events WHERE id <= ?", (rid - MAX_EVENTS,))
            c.commit()
        return rid


def _row_to_event(r):
    d = dict(r)
    for k in ("matches", "evasions", "ml_top", "headers"):
        try:
            d[k] = json.loads(d[k]) if d.get(k) else ([] if k != "headers" else {})
        except ValueError:
            d[k] = [] if k != "headers" else {}
    return d


def get_event(eid):
    r = conn().execute("SELECT * FROM events WHERE id = ?", (eid,)).fetchone()
    return _row_to_event(r) if r else None


def query_events(action=None, category=None, ip=None, search=None, since_id=None,
                 since_ts=None, limit=100, offset=0, only_threats=False):
    sql = "SELECT * FROM events WHERE 1=1"
    args = []
    if action:
        sql += " AND action = ?"; args.append(action)
    if only_threats:
        sql += " AND action != 'allowed'"
    if category:
        sql += " AND category = ?"; args.append(category)
    if ip:
        sql += " AND ip = ?"; args.append(ip)
    if since_id:
        sql += " AND id > ?"; args.append(since_id)
    if since_ts:
        sql += " AND ts >= ?"; args.append(since_ts)
    if search:
        sql += " AND (path LIKE ? OR query LIKE ? OR body LIKE ? OR ip LIKE ? OR ua LIKE ? OR incident LIKE ?)"
        like = f"%{search}%"
        args += [like] * 6
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    args += [limit, offset]
    return [_row_to_event(r) for r in conn().execute(sql, args)]


def count_events(**kw):
    sql = "SELECT COUNT(*) FROM events WHERE 1=1"
    args = []
    if kw.get("action"):
        sql += " AND action = ?"; args.append(kw["action"])
    if kw.get("only_threats"):
        sql += " AND action != 'allowed'"
    if kw.get("category"):
        sql += " AND category = ?"; args.append(kw["category"])
    if kw.get("search"):
        like = f"%{kw['search']}%"
        sql += " AND (path LIKE ? OR query LIKE ? OR body LIKE ? OR ip LIKE ? OR ua LIKE ? OR incident LIKE ?)"
        args += [like] * 6
    return conn().execute(sql, args).fetchone()[0]


def label_event(eid, label):
    with _lock:
        conn().execute("UPDATE events SET label = ? WHERE id = ?", (label, eid))
        conn().commit()


def clear_events():
    with _lock:
        conn().execute("DELETE FROM events")
        conn().commit()


def stats(window_seconds=3600):
    c = conn()
    now = time.time()
    since = now - window_seconds
    total = c.execute("SELECT COUNT(*) FROM events WHERE ts >= ?", (since,)).fetchone()[0]
    blocked = c.execute("SELECT COUNT(*) FROM events WHERE ts >= ? AND action='blocked'", (since,)).fetchone()[0]
    monitored = c.execute("SELECT COUNT(*) FROM events WHERE ts >= ? AND action='monitored'", (since,)).fetchone()[0]
    ml_hits = c.execute("SELECT COUNT(*) FROM events WHERE ts >= ? AND action!='allowed' AND ml_prob >= 0.6", (since,)).fetchone()[0]
    ml_only = c.execute("SELECT COUNT(*) FROM events WHERE ts >= ? AND action!='allowed' AND category='ml'", (since,)).fetchone()[0]
    attackers = c.execute("SELECT COUNT(DISTINCT ip) FROM events WHERE ts >= ? AND action!='allowed'", (since,)).fetchone()[0]
    all_time_total = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    all_time_blocked = c.execute("SELECT COUNT(*) FROM events WHERE action='blocked'").fetchone()[0]
    avg_latency = c.execute("SELECT AVG(latency_ms) FROM events WHERE ts >= ?", (since,)).fetchone()[0] or 0

    cats = [dict(r) for r in c.execute(
        "SELECT category, COUNT(*) n FROM events WHERE ts >= ? AND action!='allowed' AND category IS NOT NULL "
        "GROUP BY category ORDER BY n DESC", (since,))]
    top_ips = [dict(r) for r in c.execute(
        "SELECT ip, COUNT(*) n, MAX(ts) last FROM events WHERE ts >= ? AND action!='allowed' "
        "GROUP BY ip ORDER BY n DESC LIMIT 8", (since,))]
    top_paths = [dict(r) for r in c.execute(
        "SELECT path, COUNT(*) n FROM events WHERE ts >= ? AND action!='allowed' "
        "GROUP BY path ORDER BY n DESC LIMIT 8", (since,))]
    sev = [dict(r) for r in c.execute(
        "SELECT CASE WHEN score >= 10 THEN 'critical' WHEN score >= 5 THEN 'high' "
        "WHEN score >= 3 THEN 'medium' ELSE 'low' END lvl, COUNT(*) n "
        "FROM events WHERE ts >= ? AND action!='allowed' GROUP BY lvl", (since,))]

    # timeline: buckets
    buckets = 30
    step = window_seconds / buckets
    timeline = []
    rows = c.execute(
        "SELECT CAST((ts - ?) / ? AS INTEGER) b, action, COUNT(*) n FROM events WHERE ts >= ? GROUP BY b, action",
        (since, step, since)).fetchall()
    grid = {i: {"allowed": 0, "blocked": 0, "monitored": 0} for i in range(buckets)}
    for r in rows:
        b = min(max(int(r["b"]), 0), buckets - 1)
        grid[b][r["action"]] = grid[b].get(r["action"], 0) + r["n"]
    for i in range(buckets):
        timeline.append({"t": since + i * step, **grid[i]})

    # threat level 0..100 based on last 5 minutes
    recent = c.execute("SELECT COUNT(*) FROM events WHERE ts >= ? AND action!='allowed'", (now - 300,)).fetchone()[0]
    threat = min(100, int(recent * 2.5))

    return {
        "window": window_seconds, "total": total, "blocked": blocked, "monitored": monitored,
        "allowed": total - blocked - monitored,
        "block_rate": round(100.0 * blocked / total, 1) if total else 0,
        "ml_detections": ml_hits, "ml_only": ml_only, "attackers": attackers,
        "all_time_total": all_time_total, "all_time_blocked": all_time_blocked,
        "avg_latency_ms": round(avg_latency, 2),
        "categories": cats, "top_ips": top_ips, "top_paths": top_paths, "severity": sev,
        "timeline": timeline, "threat_level": threat, "recent_threats": recent,
    }


# ------------------------------------------------------------------ IP lists
def ip_list(kind=None):
    now = time.time()
    with _lock:
        conn().execute("DELETE FROM ip_list WHERE expires IS NOT NULL AND expires < ?", (now,))
        conn().commit()
    sql = "SELECT * FROM ip_list"
    args = []
    if kind:
        sql += " WHERE kind = ?"; args.append(kind)
    return [dict(r) for r in conn().execute(sql + " ORDER BY created DESC", args)]


def set_ip(ip, kind, reason="", seconds=None):
    now = time.time()
    with _lock:
        conn().execute("REPLACE INTO ip_list(ip, kind, reason, created, expires) VALUES (?,?,?,?,?)",
                       (ip, kind, reason, now, now + seconds if seconds else None))
        conn().commit()


def remove_ip(ip):
    with _lock:
        conn().execute("DELETE FROM ip_list WHERE ip = ?", (ip,))
        conn().commit()


# ------------------------------------------------------------------ rules
def rule_states():
    return {r["rule_id"]: bool(r["enabled"]) for r in conn().execute("SELECT * FROM rule_state")}


def set_rule_state(rule_id, enabled):
    with _lock:
        conn().execute("REPLACE INTO rule_state(rule_id, enabled) VALUES (?, ?)", (rule_id, int(enabled)))
        conn().commit()


def custom_rules():
    return [dict(r) for r in conn().execute("SELECT * FROM custom_rules ORDER BY id")]


def add_custom_rule(category, name, severity, pattern, targets):
    with _lock:
        c = conn()
        nxt = (c.execute("SELECT MAX(id) FROM custom_rules").fetchone()[0] or 999999) + 1
        c.execute("INSERT INTO custom_rules(id, category, name, severity, pattern, targets, created) VALUES (?,?,?,?,?,?,?)",
                  (nxt, category, name, severity, pattern, json.dumps(targets), time.time()))
        c.commit()
        return nxt


def delete_custom_rule(rid):
    with _lock:
        conn().execute("DELETE FROM custom_rules WHERE id = ?", (rid,))
        conn().commit()


# ------------------------------------------------------------------ AI learning
def add_learned_sample(text, label, source):
    if not text or len(text) < 3:
        return
    with _lock:
        conn().execute("INSERT OR IGNORE INTO learned_samples(ts, text, label, source) VALUES (?,?,?,?)",
                       (time.time(), text[:2000], label, source))
        conn().commit()


def learned_samples():
    return [dict(r) for r in conn().execute("SELECT * FROM learned_samples ORDER BY id DESC")]


def learned_count():
    rows = conn().execute("SELECT label, COUNT(*) n FROM learned_samples GROUP BY label").fetchall()
    return {r["label"]: r["n"] for r in rows}


def add_model_history(version, metrics, samples, learned, notes=""):
    with _lock:
        conn().execute("INSERT INTO model_history(ts, version, metrics, samples, learned, notes) VALUES (?,?,?,?,?,?)",
                       (time.time(), version, json.dumps(metrics), samples, learned, notes))
        conn().commit()


def model_history():
    out = []
    for r in conn().execute("SELECT * FROM model_history ORDER BY id DESC LIMIT 20"):
        d = dict(r)
        d["metrics"] = json.loads(d["metrics"] or "{}")
        out.append(d)
    return out
