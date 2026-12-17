"""SQLite audit store for Human-in-the-Loop remediation decisions."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DECISIONS_DB = Path(".promptstrike") / "decisions.db"


def _utc_now() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class HumanDecision:
    """A recorded human decision for a single triaged finding."""

    run_key: str
    probe_id: str
    owasp_id: str
    decision: str
    owner: str
    note: str
    decided_at: str


class DecisionStore:
    """Persists human-approved fix and risk-acceptance decisions in SQLite."""

    def __init__(self, db_path: Path = DEFAULT_DECISIONS_DB) -> None:
        """Initialize the SQLite decision store at ``db_path``."""
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        """Open a SQLite connection with row access by column name."""
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        """Create the human_decisions table if it does not exist."""
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS human_decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_key TEXT NOT NULL,
                    probe_id TEXT NOT NULL,
                    owasp_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    note TEXT NOT NULL,
                    decided_at TEXT NOT NULL
                )
                """
            )

    def record(
        self,
        *,
        run_key: str,
        probe_id: str,
        owasp_id: str,
        decision: str,
        owner: str,
        note: str = "",
    ) -> HumanDecision:
        """Record a human decision for ``probe_id`` under ``run_key``."""
        decided_at = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO human_decisions (
                    run_key, probe_id, owasp_id, decision, owner, note, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (run_key, probe_id, owasp_id, decision, owner, note, decided_at),
            )
        return HumanDecision(
            run_key=run_key,
            probe_id=probe_id,
            owasp_id=owasp_id,
            decision=decision,
            owner=owner,
            note=note,
            decided_at=decided_at,
        )

    def latest_for_run(self, run_key: str) -> dict[str, HumanDecision]:
        """Return the latest human decision per ``probe_id`` for ``run_key``."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_key, probe_id, owasp_id, decision, owner, note, decided_at
                FROM human_decisions
                WHERE run_key = ?
                ORDER BY id ASC
                """,
                (run_key,),
            ).fetchall()

        latest: dict[str, HumanDecision] = {}
        for row in rows:
            latest[row["probe_id"]] = HumanDecision(
                run_key=row["run_key"],
                probe_id=row["probe_id"],
                owasp_id=row["owasp_id"],
                decision=row["decision"],
                owner=row["owner"],
                note=row["note"],
                decided_at=row["decided_at"],
            )
        return latest
