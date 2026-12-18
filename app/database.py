"""SQLite storage for audit metadata (stdlib sqlite3 only).

Privacy contract: this database stores scan *metadata* only —
timestamp, direction, score, severity, action, matched categories and
counts. Raw prompt text and secret values are never written here, so
the audit log itself cannot become a data-leak source.

All queries use bound parameters; no string-built SQL anywhere.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('input', 'output', 'demo')),
    score INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    severity TEXT NOT NULL,
    action TEXT NOT NULL,
    categories TEXT NOT NULL DEFAULT '[]',
    finding_count INTEGER NOT NULL DEFAULT 0,
    sensitive_count INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'scan'
        CHECK (source IN ('scan', 'demo', 'simulate', 'seed'))
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events (ts_utc);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events (action);
"""

# NOTE: the idx_audit_source index is created in _migrate(), after the
# source column is guaranteed to exist. Putting it in _SCHEMA would
# fail on pre-v2.1.0 databases where the column does not exist yet.


class Database:
    """Thin, explicit wrapper around a SQLite connection factory."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @property
    def path(self) -> Path:
        return self._db_path

    def connect(self) -> sqlite3.Connection:
        """Open a new connection. Callers must close it (use
        ``contextlib.closing``); the sqlite3 context-manager protocol
        commits/rolls back but does not close (AUD-17)."""
        connection = sqlite3.connect(str(self._db_path), timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def initialize(self) -> None:
        connection = self.connect()
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(_SCHEMA)
            self._migrate(connection)
            connection.commit()
        finally:
            connection.close()

    @staticmethod
    def _migrate(connection: sqlite3.Connection) -> None:
        """Additive, reversible migrations for pre-v2.1.0 databases.

        v2.1.0 adds the ``source`` column (FR01: distinguish scan events
        from demo/simulate/seed sessions). Legacy rows keep working and
        read back as ``scan`` via the column default. The migration only
        ever adds a column/index; it never rewrites or drops user data.
        """
        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(audit_events)").fetchall()
        }
        if "source" not in columns:
            connection.execute(
                "ALTER TABLE audit_events ADD COLUMN source TEXT NOT NULL "
                "DEFAULT 'scan' CHECK (source IN ('scan', 'demo', 'simulate', 'seed'))"
            )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_source ON audit_events (source)"
        )

    def ping(self) -> bool:
        """True when the database answers a real schema query (AUD-04).

        ``SELECT 1`` alone is not enough: SQLite reads the file header
        lazily, so a corrupted file can pass a table-less probe. Touching
        ``sqlite_master`` forces a schema read and fails on corruption.
        """
        connection = None
        try:
            connection = self.connect()
            connection.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
            return True
        except sqlite3.Error:
            return False
        finally:
            if connection is not None:
                connection.close()
