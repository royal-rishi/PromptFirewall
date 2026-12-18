"""Audit service: metadata-only event recording and analytics.

Records timestamp (UTC), direction, score, severity, action, matched
categories and counts. It deliberately has no parameter for raw text,
so callers *cannot* accidentally persist a prompt or a secret.
"""

from __future__ import annotations

import json
from contextlib import closing
from datetime import UTC, datetime, timedelta

from app.database import Database

# v2.1.0 (FR01): every event records which surface produced it, so the
# Overview can distinguish real scan traffic from demo sessions.
VALID_SOURCES = ("scan", "demo", "simulate", "seed")
DEMO_SOURCES = ("demo", "simulate", "seed")

MAX_PAGE_LIMIT = 200
# Analytics timeline covers the most recent week of hourly buckets;
# older history stays queryable via /api/logs pagination (AUD-15).
TIMELINE_MAX_HOURS = 168


class AuditService:
    def __init__(self, database: Database) -> None:
        self._db = database

    def record(
        self,
        *,
        direction: str,
        score: int,
        severity: str,
        action: str,
        categories: list[str],
        finding_count: int,
        sensitive_count: int,
        source: str = "scan",
    ) -> int:
        """Insert one metadata-only audit event; returns its row id."""
        if source not in VALID_SOURCES:
            raise ValueError(f"source must be one of {VALID_SOURCES}, got {source!r}.")
        ts_utc = datetime.now(UTC).isoformat(timespec="seconds")
        with closing(self._db.connect()) as connection, connection:
            cursor = connection.execute(
                """
                INSERT INTO audit_events
                    (ts_utc, direction, score, severity, action, categories,
                     finding_count, sensitive_count, source)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_utc,
                    direction,
                    int(score),
                    severity,
                    action,
                    json.dumps(sorted(set(categories))),
                    int(finding_count),
                    int(sensitive_count),
                    source,
                ),
            )
            return int(cursor.lastrowid)

    @staticmethod
    def _row_to_event(row) -> dict:
        return {
            "id": row["id"],
            "ts_utc": row["ts_utc"],
            "direction": row["direction"],
            "score": row["score"],
            "severity": row["severity"],
            "action": row["action"],
            "categories": json.loads(row["categories"]),
            "finding_count": row["finding_count"],
            "sensitive_count": row["sensitive_count"],
            # Additive in v2.1.0; the migration guarantees the column,
            # but stay defensive for hand-built rows in tests.
            "source": row["source"] if "source" in row.keys() else "scan",
        }

    def get_event(self, event_id: int) -> dict | None:
        """Return one event's metadata by id, or None when absent (v2.0.0)."""
        with closing(self._db.connect()) as connection:
            row = connection.execute(
                """
                SELECT id, ts_utc, direction, score, severity, action,
                       categories, finding_count, sensitive_count, source
                FROM audit_events
                WHERE id = ?
                """,
                (int(event_id),),
            ).fetchone()
        return self._row_to_event(row) if row is not None else None

    def reset_events(self) -> int:
        """Delete all audit events (local demo reset); returns row count."""
        with closing(self._db.connect()) as connection, connection:
            cursor = connection.execute("DELETE FROM audit_events")
            return int(cursor.rowcount)

    def list_events(
        self,
        *,
        action: str | None = None,
        direction: str | None = None,
        severity: str | None = None,
        min_score: int | None = None,
        category: str | None = None,
        date_range: str = "all",
        source: str | None = None,
        q: str | None = None,
        sort: str = "created_desc",
        limit: int = 50,
        offset: int = 0,
    ) -> dict:
        """Return filtered, paginated events plus the total match count."""
        # Defence in depth (AUD-18): the API clamps via Query bounds, but
        # the service must never pass LIMIT -1 (SQLite: unlimited) or a
        # negative OFFSET to the database.
        limit = max(1, min(int(limit), MAX_PAGE_LIMIT))
        offset = max(0, int(offset))
        clauses: list[str] = []
        params: list[object] = []
        if action is not None:
            clauses.append("action = ?")
            params.append(action)
        if direction is not None:
            clauses.append("direction = ?")
            params.append(direction)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity)
        if min_score is not None:
            clauses.append("score >= ?")
            params.append(int(min_score))
        if category:
            # Category search matches against the JSON category list via
            # json_each; LIKE wildcards in the term are escaped so the
            # search stays a plain substring match (v2.0.0).
            escaped = (
                category.strip().lower()
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            clauses.append(
                "EXISTS (SELECT 1 FROM json_each(audit_events.categories) AS je "
                "WHERE je.value LIKE ? ESCAPE '\\')"
            )
            params.append(f"%{escaped}%")
        if source is not None:
            if source not in VALID_SOURCES:
                raise ValueError(f"source must be one of {VALID_SOURCES}, got {source!r}.")
            clauses.append("source = ?")
            params.append(source)
        if date_range == "today":
            clauses.append("substr(ts_utc, 1, 10) = ?")
            params.append(datetime.now(UTC).strftime("%Y-%m-%d"))
        elif date_range == "7d":
            # Last 7 days including today (UTC), compared on the ISO
            # timestamp prefix so the ts index stays usable.
            cutoff = (datetime.now(UTC) - timedelta(days=6)).strftime("%Y-%m-%d")
            clauses.append("substr(ts_utc, 1, 10) >= ?")
            params.append(cutoff)
        elif date_range != "all":
            raise ValueError(f"date_range must be 'all', 'today' or '7d', got {date_range!r}.")
        if q:
            # Free-text search (v3.0.0) across safe metadata fields only:
            # action, direction, severity, source, the JSON category
            # text and the numeric id rendered as text. Wildcards are
            # escaped so the term stays a plain substring match.
            term = (
                q.strip().lower()
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            clauses.append(
                "(LOWER(action) LIKE ? ESCAPE '\\' OR LOWER(direction) LIKE ? ESCAPE '\\' "
                "OR LOWER(severity) LIKE ? ESCAPE '\\' OR LOWER(source) LIKE ? ESCAPE '\\' "
                "OR LOWER(categories) LIKE ? ESCAPE '\\' OR CAST(id AS TEXT) LIKE ? ESCAPE '\\')"
            )
            params.extend([f"%{term}%"] * 6)
        sort_sql = {
            "created_desc": "id DESC",
            "created_asc": "id ASC",
            "score_desc": "score DESC, id DESC",
            "score_asc": "score ASC, id DESC",
        }
        if sort not in sort_sql:
            raise ValueError(f"sort must be one of {tuple(sort_sql)}, got {sort!r}.")
        order_by = sort_sql[sort]
        # The WHERE clause is assembled only from the fixed literal
        # fragments above; every user-supplied value travels as a bound
        # parameter, so this is not string-built SQL injection surface.
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with closing(self._db.connect()) as connection:
            total = connection.execute(
                f"SELECT COUNT(*) AS n FROM audit_events {where}", params  # noqa: S608  # nosec B608
            ).fetchone()["n"]
            rows = connection.execute(
                f"""
                SELECT id, ts_utc, direction, score, severity, action,
                       categories, finding_count, sensitive_count, source
                FROM audit_events {where}
                ORDER BY {order_by}
                LIMIT ? OFFSET ?
                """,  # noqa: S608  # nosec B608
                [*params, int(limit), int(offset)],
            ).fetchall()

        events = [self._row_to_event(row) for row in rows]
        return {"total": int(total), "limit": int(limit), "offset": int(offset), "events": events}

    def analytics(self, series_range: str = "24h") -> dict:
        """Aggregate dashboard metrics: totals, actions, severity, timeline.

        ``series_range`` (v3.0.0) selects the multi-series activity
        buckets: ``"24h"`` hourly or ``"7d"`` daily, each bucket with
        allow/mask/prevented counts for the Command Center chart.
        """
        if series_range not in ("24h", "7d"):
            raise ValueError(f"series_range must be '24h' or '7d', got {series_range!r}.")
        with closing(self._db.connect()) as connection:
            totals = connection.execute(
                """
                SELECT COUNT(*) AS total,
                       COALESCE(AVG(score), 0) AS avg_score,
                       COALESCE(MAX(score), 0) AS max_score
                FROM audit_events
                """
            ).fetchone()
            action_rows = connection.execute(
                "SELECT action, COUNT(*) AS n FROM audit_events GROUP BY action"
            ).fetchall()
            severity_rows = connection.execute(
                "SELECT severity, COUNT(*) AS n FROM audit_events GROUP BY severity"
            ).fetchall()
            direction_rows = connection.execute(
                "SELECT direction, COUNT(*) AS n FROM audit_events GROUP BY direction"
            ).fetchall()
            source_rows = connection.execute(
                "SELECT source, COUNT(*) AS n FROM audit_events GROUP BY source"
            ).fetchall()
            # Most recent TIMELINE_MAX_HOURS hourly buckets, returned in
            # ascending order for charting (AUD-15).
            timeline_rows = list(reversed(connection.execute(
                """
                SELECT substr(ts_utc, 1, 13) AS hour, COUNT(*) AS n,
                       COALESCE(AVG(score), 0) AS avg_score
                FROM audit_events
                GROUP BY hour
                ORDER BY hour DESC
                LIMIT ?
                """,
                (TIMELINE_MAX_HOURS,),
            ).fetchall()))
            # Aggregate categories in SQL (json_each) instead of loading
            # the whole column into Python (AUD-15).
            category_rows = connection.execute(
                """
                SELECT je.value AS category, COUNT(*) AS n
                FROM audit_events, json_each(audit_events.categories) AS je
                GROUP BY je.value
                ORDER BY n DESC, category ASC
                """
            ).fetchall()
            # v2.0.0: fixed 24 hourly buckets ending at the current UTC
            # hour for the Overview sparkline. Empty hours are filled
            # with zeros below so the chart axis is stable.
            now_hour = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
            start_hour = now_hour - timedelta(hours=23)
            day_rows = connection.execute(
                """
                SELECT substr(ts_utc, 1, 13) AS hour, COUNT(*) AS n,
                       COALESCE(AVG(score), 0) AS avg_score,
                       SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END) AS blocked
                FROM audit_events
                WHERE substr(ts_utc, 1, 13) >= ?
                GROUP BY hour
                """,
                (start_hour.strftime("%Y-%m-%dT%H"),),
            ).fetchall()

            # v3.0.0: multi-series activity buckets (allow/mask/prevented).
            if series_range == "24h":
                series_start = start_hour
                series_keys = [
                    (series_start + timedelta(hours=i)).strftime("%Y-%m-%dT%H")
                    for i in range(24)
                ]
                series_rows = connection.execute(
                    """
                    SELECT substr(ts_utc, 1, 13) AS bucket,
                           SUM(CASE WHEN action = 'allow' THEN 1 ELSE 0 END) AS allowed,
                           SUM(CASE WHEN action = 'mask' THEN 1 ELSE 0 END) AS masked,
                           SUM(CASE WHEN action IN ('flag','hold','block') THEN 1 ELSE 0 END) AS prevented
                    FROM audit_events
                    WHERE substr(ts_utc, 1, 13) >= ?
                    GROUP BY bucket
                    """,
                    (series_start.strftime("%Y-%m-%dT%H"),),
                ).fetchall()
            else:
                series_start_day = (datetime.now(UTC) - timedelta(days=6)).date()
                series_keys = [
                    (series_start_day + timedelta(days=i)).strftime("%Y-%m-%d")
                    for i in range(7)
                ]
                series_rows = connection.execute(
                    """
                    SELECT substr(ts_utc, 1, 10) AS bucket,
                           SUM(CASE WHEN action = 'allow' THEN 1 ELSE 0 END) AS allowed,
                           SUM(CASE WHEN action = 'mask' THEN 1 ELSE 0 END) AS masked,
                           SUM(CASE WHEN action IN ('flag','hold','block') THEN 1 ELSE 0 END) AS prevented
                    FROM audit_events
                    WHERE substr(ts_utc, 1, 10) >= ?
                    GROUP BY bucket
                    """,
                    (series_start_day.strftime("%Y-%m-%d"),),
                ).fetchall()

        series_by_bucket = {row["bucket"]: row for row in series_rows}
        series = []
        for key in series_keys:
            row = series_by_bucket.get(key)
            series.append(
                {
                    "bucket_utc": key,
                    "allowed": int(row["allowed"]) if row is not None else 0,
                    "masked": int(row["masked"]) if row is not None else 0,
                    "prevented": int(row["prevented"]) if row is not None else 0,
                }
            )

        category_counts: dict[str, int] = {
            row["category"]: int(row["n"]) for row in category_rows
        }

        day_by_hour = {row["hour"]: row for row in day_rows}
        timeline_24h = []
        for offset_hours in range(24):
            bucket_hour = start_hour + timedelta(hours=offset_hours)
            key = bucket_hour.strftime("%Y-%m-%dT%H")
            row = day_by_hour.get(key)
            timeline_24h.append(
                {
                    "hour_utc": key,
                    "count": int(row["n"]) if row is not None else 0,
                    "average_score": round(float(row["avg_score"]), 2)
                    if row is not None
                    else 0.0,
                    "blocked": int(row["blocked"]) if row is not None else 0,
                }
            )

        actions = {row["action"]: int(row["n"]) for row in action_rows}
        severities = {row["severity"]: int(row["n"]) for row in severity_rows}
        for key in ("allow", "mask", "flag", "hold", "block"):
            actions.setdefault(key, 0)
        for key in ("low", "medium", "high", "critical"):
            severities.setdefault(key, 0)
        sources = {row["source"]: int(row["n"]) for row in source_rows}
        for key in VALID_SOURCES:
            sources.setdefault(key, 0)

        return {
            "total_scans": int(totals["total"]),
            "average_score": round(float(totals["avg_score"]), 2),
            "max_score": int(totals["max_score"]),
            "blocked": actions["block"],
            "held": actions["hold"],
            "flagged": actions["flag"],
            "masked": actions["mask"],
            "allowed": actions["allow"],
            "actions": actions,
            "severities": severities,
            "directions": {row["direction"]: int(row["n"]) for row in direction_rows},
            "categories": dict(sorted(category_counts.items(), key=lambda kv: -kv[1])),
            "timeline": [
                {
                    "hour_utc": row["hour"],
                    "count": int(row["n"]),
                    "average_score": round(float(row["avg_score"]), 2),
                }
                for row in timeline_rows
            ],
            # Additive in v2.0.0; existing keys above are unchanged.
            "timeline_24h": timeline_24h,
            # Additive in v2.1.0 (FR01): scan events vs demo sessions.
            "sources": sources,
            "sessions": {
                "scan_events": sources["scan"],
                "demo_sessions": sum(sources[key] for key in DEMO_SOURCES),
            },
            # Additive in v3.0.0: multi-series activity for the
            # Command Center chart (range echoed for the client).
            "series_range": series_range,
            "series": series,
        }
