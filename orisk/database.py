from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import List, Optional
import sqlite3
import threading

from .constants import DB_FILE

# ═══════════════════════════════════════════════════════════════
# SQLite database
# ═══════════════════════════════════════════════════════════════


class Database:
    SCHEMA = """
    CREATE TABLE IF NOT EXISTS devices (
        fingerprint   TEXT PRIMARY KEY,
        vidpid        TEXT NOT NULL,
        description   TEXT,
        manufacturer  TEXT,
        serial        TEXT,
        first_seen    TEXT,
        last_seen     TEXT,
        seen_count    INTEGER DEFAULT 1,
        risk_level    TEXT,
        risk_score    INTEGER,
        trusted       INTEGER DEFAULT 0,
        quarantined   INTEGER DEFAULT 0,
        raw_json      TEXT
    );

    CREATE TABLE IF NOT EXISTS events (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp   TEXT NOT NULL,
        event_type  TEXT NOT NULL,
        fingerprint TEXT,
        vidpid      TEXT,
        description TEXT,
        risk_level  TEXT,
        risk_score  INTEGER,
        raw_json    TEXT
    );

    CREATE TABLE IF NOT EXISTS scans (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp   TEXT NOT NULL,
        duration_s  REAL,
        total       INTEGER,
        critical    INTEGER,
        high        INTEGER,
        medium      INTEGER,
        low         INTEGER,
        trusted     INTEGER,
        raw_json    TEXT
    );

    CREATE TABLE IF NOT EXISTS whitelist (
        vidpid      TEXT PRIMARY KEY,
        label       TEXT,
        added_at    TEXT,
        added_by    TEXT,
        notes       TEXT
    );

    CREATE TABLE IF NOT EXISTS blocklist (
        vidpid      TEXT PRIMARY KEY,
        description TEXT,
        severity    TEXT,
        source      TEXT DEFAULT 'builtin',
        added_at    TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_events_ts   ON events(timestamp);
    CREATE INDEX IF NOT EXISTS idx_events_fp   ON events(fingerprint);
    CREATE INDEX IF NOT EXISTS idx_devices_vp  ON devices(vidpid);
    """

    def __init__(self, path: Path = DB_FILE):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: Optional[sqlite3.Connection] = None
        self._lock = threading.Lock()
        self._connect()
        self._migrate()

    def _connect(self) -> None:
        self._conn = sqlite3.connect(
            str(self.path),
            check_same_thread=False,
            timeout=30,
            isolation_level=None,   # autocommit
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        # events of a device that was never scanned are kept too
        self._conn.execute("PRAGMA foreign_keys=OFF")

    def _migrate(self) -> None:
        with self._lock:
            self._conn.executescript(self.SCHEMA)

    @contextmanager
    def tx(self):
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, params)

    def fetchall(self, sql: str, params: tuple = ()) -> List[sqlite3.Row]:
        return self.execute(sql, params).fetchall()

    def fetchone(self, sql: str, params: tuple = ()) -> Optional[sqlite3.Row]:
        return self.execute(sql, params).fetchone()

    def close(self) -> None:
        if self._conn:
            self._conn.close()
