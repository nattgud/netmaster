from __future__ import annotations

import re
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT,
    source TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);

CREATE TABLE IF NOT EXISTS samples(
    ts REAL NOT NULL,
    target TEXT NOT NULL,
    ms REAL
);
CREATE INDEX IF NOT EXISTS ix_samples ON samples(target, ts);

CREATE TABLE IF NOT EXISTS syslog(
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    host TEXT NOT NULL,
    facility INTEGER,
    severity INTEGER,
    message TEXT
);
CREATE INDEX IF NOT EXISTS ix_syslog_ts ON syslog(ts);

CREATE TABLE IF NOT EXISTS devices(
    mac TEXT PRIMARY KEY,
    ip TEXT,
    hostname TEXT,
    vendor TEXT,
    name TEXT,
    trusted INTEGER NOT NULL DEFAULT 0,
    randomized INTEGER NOT NULL DEFAULT 0,
    first_seen REAL,
    last_seen REAL
);

CREATE TABLE IF NOT EXISTS usage(
    ts REAL NOT NULL,
    mac TEXT NOT NULL,
    down REAL NOT NULL,
    up REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_usage ON usage(mac, ts);
CREATE INDEX IF NOT EXISTS ix_usage_ts ON usage(ts);

CREATE TABLE IF NOT EXISTS speedtests(
    ts REAL NOT NULL,
    down_mbps REAL,
    up_mbps REAL,
    ping_ms REAL
);

CREATE TABLE IF NOT EXISTS wifi(
    ts REAL NOT NULL,
    mac TEXT NOT NULL,
    signal REAL,
    conn TEXT
);
CREATE INDEX IF NOT EXISTS ix_wifi ON wifi(mac, ts);

CREATE TABLE IF NOT EXISTS calls(
    ts REAL PRIMARY KEY,
    ms REAL, jitter REAL, loss REAL, load REAL, grade TEXT
);

CREATE TABLE IF NOT EXISTS meta(
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS push_subs(
    endpoint TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    created REAL,
    user_agent TEXT
);
"""

DEVICE_COLS = ("mac", "ip", "hostname", "vendor", "name", "trusted", "randomized", "first_seen", "last_seen", "watch", "share")


# Measurements and logs: nice to have, but a few lost minutes after a power cut do no harm.
# With delay_s set they are written to disk together, see Database.
LAZY = {"samples", "syslog", "usage", "wifi", "calls", "speedtests", "module_metrics", "geo", "dnsq"}
# What a backup without history leaves out. Everything else (devices, settings, passwords, keys) is always in it.
HISTORY = LAZY | {"events"}
_TABLE = re.compile(r"^\s*(?:INSERT(?:\s+OR\s+\w+)?\s+INTO|UPDATE|DELETE\s+FROM)\s+(\w+)", re.I)


def copy_tables(src, dst, skip_rows=frozenset(), only_if=lambda name: True) -> None:
    """Copies tables with their indexes from one connection to another, replacing those that exist. Does not commit."""
    items = src.execute("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL "
                        "AND name NOT LIKE 'sqlite_%' ORDER BY type != 'table'").fetchall()
    for kind, name, table, sql in items:
        if not only_if(table):
            continue
        if kind == "table":
            dst.execute(f'DROP TABLE IF EXISTS "{name}"')
        dst.execute(sql)
        if kind == "table" and name not in skip_rows:
            cur = src.execute(f'SELECT * FROM "{name}"')
            dst.executemany(f'INSERT INTO "{name}" VALUES ({",".join("?" * len(cur.description))})', cur)


class Database:
    """Thin SQLite wrapper. The calls are small and fast, so they run directly in the event loop.

    delay_s > 0 is the SD card mode: measurements stay in an open transaction (in memory) and reach the disk at most
    every delay_s seconds. Everything in the app reads through this one connection, so it sees them at once. Events,
    devices, settings and logins are still saved right away, and take the waiting measurements with them.
    """

    def __init__(self, path: Path, delay_s: float = 0):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.path = path
        self.delay_s = delay_s
        self._dirty_since: float | None = None
        self.commits = 0
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA temp_store=MEMORY")
        self._conn.execute("PRAGMA cache_spill=OFF")  # waiting rows must not be written early
        self._conn.execute("PRAGMA cache_size=-4000")  # 4 MB
        self._conn.executescript(SCHEMA)
        # Speed tests: what the test itself got, and what other devices used at the same time
        for col in ("test_down_mbps", "test_up_mbps", "others_down_mbps", "others_up_mbps"):
            try:
                self._conn.execute(f"ALTER TABLE speedtests ADD COLUMN {col} REAL")
            except sqlite3.OperationalError:
                pass
        # Older databases lack these columns: watch (presence alerts), share (shown in smart-home modules)
        for col in ("watch", "share"):
            try:
                self._conn.execute(f"ALTER TABLE devices ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0")
            except sqlite3.OperationalError:
                pass
        # Older versions used Swedish category names
        with self._conn:
            for old, new in (("intrång", "security"), ("störning", "disruption"), ("närvaro", "presence")):
                self._conn.execute("UPDATE events SET category = ? WHERE category = ?", (new, old))

    def close(self) -> None:
        with self._lock:
            self._commit()
            self._conn.close()

    # --- when things reach the disk ---
    def _commit(self) -> None:
        if self._conn.in_transaction:
            self.commits += 1
        self._conn.commit()
        self._dirty_since = None

    def _write(self, sql: str, rows, lazy: bool):
        """Runs sql for every row. A failing statement only undoes itself, not the measurements that are waiting."""
        if not self._conn.in_transaction:
            self._conn.execute("BEGIN")
        self._conn.execute("SAVEPOINT w")
        try:
            cur = self._conn.executemany(sql, rows) if isinstance(rows, list) else self._conn.execute(sql, rows)
        except BaseException:
            self._conn.execute("ROLLBACK TO w")
            self._conn.execute("RELEASE w")
            if not self._dirty_since:
                self._conn.rollback()
            raise
        self._conn.execute("RELEASE w")
        now = time.monotonic()
        if not lazy or not self.delay_s or now - (self._dirty_since or now) >= self.delay_s:
            self._commit()
        elif self._dirty_since is None:
            self._dirty_since = now
        return cur

    def flush(self, due_only: bool = False) -> None:
        """Saves everything that is waiting, or with due_only: only if it has waited long enough."""
        with self._lock:
            if not due_only or (self._dirty_since and time.monotonic() - self._dirty_since >= self.delay_s):
                self._commit()

    def snapshot(self, dest: Path, progress=lambda part: None) -> None:
        """A consistent copy of the whole database in one file (for the backup). Can take minutes, so it reads through
        its own connection: NetMaster keeps saving meanwhile, and the copy holds what was there at the start."""
        self.flush()
        con, out = sqlite3.connect(self.path), sqlite3.connect(dest)
        try:
            con.execute("PRAGMA query_only=ON")
            con.execute("BEGIN")
            con.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()  # from here on it sees no new writes
            out.execute("PRAGMA synchronous=OFF")  # a temporary file
            con.backup(out, pages=1024, progress=lambda _, left, total: progress(1 - left / max(1, total)))
        finally:
            out.close()
            con.close()

    def snapshot_without_history(self, dest: Path) -> None:
        """Like snapshot, but the history tables are left empty. Small, so it is done in a moment."""
        self.flush()
        con, out = sqlite3.connect(self.path), sqlite3.connect(dest)
        try:
            con.execute("BEGIN")
            copy_tables(con, out, skip_rows=HISTORY)
            out.commit()
        finally:
            out.close()
            con.close()

    # --- skrivning ---
    def insert_event(self, ts, category, severity, title, detail, source) -> int:
        with self._lock:
            return self._write(
                "INSERT INTO events(ts, category, severity, title, detail, source) VALUES (?,?,?,?,?,?)",
                (ts, category, severity, title, detail, source), lazy=False,
            ).lastrowid

    def insert_samples(self, rows: list[tuple[float, str, float | None]]) -> None:
        with self._lock:
            self._write("INSERT INTO samples(ts, target, ms) VALUES (?,?,?)", rows, lazy=True)

    def insert_syslog(self, ts, host, facility, severity, message) -> int:
        with self._lock:
            return self._write(
                "INSERT INTO syslog(ts, host, facility, severity, message) VALUES (?,?,?,?,?)",
                (ts, host, facility, severity, message), lazy=True,
            ).lastrowid

    def prune(self, sample_days: int, syslog_days: int) -> None:
        now = time.time()
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM samples WHERE ts < ?", (now - sample_days * 86400,))
            self._conn.execute("DELETE FROM syslog WHERE ts < ?", (now - syslog_days * 86400,))
            self._conn.execute("DELETE FROM usage WHERE ts < ?", (now - max(sample_days, 30) * 86400,))
            self._conn.execute("DELETE FROM wifi WHERE ts < ?", (now - 30 * 86400,))
            self._conn.execute("DELETE FROM calls WHERE ts < ?", (now - 30 * 86400,))
            self._conn.execute("DELETE FROM speedtests WHERE ts < ?", (now - 90 * 86400,))
            self._conn.execute("DELETE FROM events WHERE ts < ?", (now - 365 * 86400,))

    # --- generiskt ---
    def query(self, sql: str, params=()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params)]

    def execute(self, sql: str, rows, lazy: bool = False) -> None:
        """Runs sql for every row in rows (a list of tuples). lazy: may wait in SD card mode (measurements always may)."""
        m = _TABLE.match(sql)
        with self._lock:
            self._write(sql, list(rows), lazy=lazy or (bool(m) and m.group(1).lower() in LAZY))

    # --- meta (key/value) ---
    def get_meta(self, key: str) -> str | None:
        with self._lock:
            r = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return r["value"] if r else None

    def set_meta(self, key: str, value: str | None) -> None:
        # "Read until here" marks are saved together with the rows they belong to
        lazy = key.endswith(("_last_ts", "_log_last"))
        with self._lock:
            if value is None:
                self._write("DELETE FROM meta WHERE key = ?", (key,), lazy)
            else:
                self._write("INSERT INTO meta(key, value) VALUES (?, ?) "
                            "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value), lazy)

    # --- devices ---
    def devices(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute("SELECT * FROM devices")]

    def device_upsert(self, d: dict, lazy: bool = False) -> None:
        """lazy: only "last seen" changed, which may wait in SD card mode."""
        cols = ", ".join(DEVICE_COLS)
        marks = ", ".join("?" for _ in DEVICE_COLS)
        updates = ", ".join(f"{c} = excluded.{c}" for c in DEVICE_COLS if c != "mac")
        with self._lock:
            self._write(f"INSERT INTO devices({cols}) VALUES ({marks}) ON CONFLICT(mac) DO UPDATE SET {updates}",
                        tuple(int(bool(d.get(c))) if c in ("watch", "share") else d.get(c) for c in DEVICE_COLS), lazy)

    def device_delete(self, mac: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM devices WHERE mac = ?", (mac,))

    def move_history(self, old: str, new: str) -> None:
        """A device has changed MAC address: its history follows."""
        with self._lock:
            for sql in ("UPDATE usage SET mac = ? WHERE mac = ?", "UPDATE wifi SET mac = ? WHERE mac = ?",
                        "UPDATE events SET source = ? WHERE source = ?"):
                self._write(sql, (new, old), lazy=False)

    # --- push-prenumerationer ---
    def push_subs(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute("SELECT * FROM push_subs")]

    def push_add(self, endpoint: str, data: str, user_agent: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("INSERT INTO push_subs(endpoint, data, created, user_agent) VALUES (?,?,?,?) "
                               "ON CONFLICT(endpoint) DO UPDATE SET data = excluded.data",
                               (endpoint, data, time.time(), user_agent))

    def push_delete(self, endpoint: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM push_subs WHERE endpoint = ?", (endpoint,))

    # --- reading ---
    def events(self, limit: int = 200, category: str | None = None, before_id: int | None = None) -> list[dict]:
        sql = "SELECT * FROM events WHERE 1=1"
        args: list = []
        if category:
            sql += " AND category = ?"
            args.append(category)
        if before_id:
            sql += " AND id < ?"
            args.append(before_id)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args)]

    def syslog(self, limit: int = 300, host: str | None = None) -> list[dict]:
        sql = "SELECT * FROM syslog"
        args: list = []
        if host:
            sql += " WHERE host = ?"
            args.append(host)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args)]

    def samples(self, minutes: int, points: int = 300) -> dict:
        """Average and loss ratio per time bucket and target."""
        since = time.time() - minutes * 60
        bucket = max(5.0, minutes * 60 / points)
        sql = """
            SELECT target,
                   CAST(ts / ? AS INTEGER) * ? AS b,
                   AVG(ms) AS avg_ms,
                   SUM(CASE WHEN ms IS NULL THEN 1 ELSE 0 END) * 1.0 / COUNT(*) AS loss
            FROM samples WHERE ts >= ?
            GROUP BY target, b ORDER BY b
        """
        out: dict[str, list] = {}
        with self._lock:
            for r in self._conn.execute(sql, (bucket, bucket, since)):
                avg = round(r["avg_ms"], 2) if r["avg_ms"] is not None else None
                out.setdefault(r["target"], []).append([r["b"], avg, round(r["loss"], 3)])
        return {"bucket_s": bucket, "series": out}
