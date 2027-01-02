"""Append-only analyst review history for grouped anomaly signals."""

import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

ALLOWED_DISPOSITIONS = {
    "expected_activity",
    "false_positive",
    "needs_investigation",
    "confirmed_issue",
}


def _database_path(db_path: str | Path | None = None) -> Path:
    return Path(db_path or os.getenv("NEXUS_DATABASE_PATH", "data/nexus.db"))


def _ensure_table(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS anomaly_signal_reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entity TEXT NOT NULL,
            category TEXT NOT NULL,
            source TEXT NOT NULL,
            disposition TEXT NOT NULL,
            notes TEXT NOT NULL,
            reviewed_at TEXT NOT NULL
        )"""
    )
    connection.execute(
        """CREATE INDEX IF NOT EXISTS idx_anomaly_signal_reviews_key
        ON anomaly_signal_reviews (entity, category, source, id)"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS prevent_anomaly_signal_review_update
        BEFORE UPDATE ON anomaly_signal_reviews
        BEGIN
            SELECT RAISE(ABORT, 'Analyst review history is append-only.');
        END"""
    )
    connection.execute(
        """CREATE TRIGGER IF NOT EXISTS prevent_anomaly_signal_review_delete
        BEFORE DELETE ON anomaly_signal_reviews
        BEGIN
            SELECT RAISE(ABORT, 'Analyst review history is append-only.');
        END"""
    )


def record_signal_review(
    entity: str,
    category: str,
    source: str,
    disposition: str,
    notes: str = "",
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Append an analyst-supplied disposition; never suppress or delete a signal."""
    raw_values = {"entity": entity, "category": category, "source": source}
    if any(not isinstance(value, str) for value in raw_values.values()):
        raise ValueError("Entity, category, and source must be strings.")
    values = {key: value.strip() for key, value in raw_values.items()}
    if any(not value for value in values.values()):
        raise ValueError("Entity, category, and source are required.")
    if any(len(value) > 200 for value in values.values()):
        raise ValueError("Entity, category, and source must be 200 characters or fewer.")
    if not isinstance(disposition, str):
        raise ValueError("Disposition must be a string.")
    disposition = disposition.strip()
    if disposition not in ALLOWED_DISPOSITIONS:
        raise ValueError(
            f"Disposition must be one of: {', '.join(sorted(ALLOWED_DISPOSITIONS))}."
        )
    if not isinstance(notes, str):
        raise ValueError("Notes must be a string.")
    cleaned_notes = notes.strip()
    if len(cleaned_notes) > 2000:
        raise ValueError("Notes must be 2000 characters or fewer.")

    path = _database_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    reviewed_at = datetime.now(UTC).isoformat()
    with sqlite3.connect(path) as connection:
        _ensure_table(connection)
        cursor = connection.execute(
            """INSERT INTO anomaly_signal_reviews
            (entity, category, source, disposition, notes, reviewed_at)
            VALUES (?, ?, ?, ?, ?, ?)""",
            (
                values["entity"], values["category"], values["source"],
                disposition, cleaned_notes, reviewed_at,
            ),
        )
    return {
        "id": cursor.lastrowid,
        **values,
        "disposition": disposition,
        "notes": cleaned_notes,
        "reviewed_at": reviewed_at,
    }


def get_signal_review_history(
    limit: int = 100,
    db_path: str | Path | None = None,
) -> dict[str, object]:
    """Return review records and latest disposition for each exact signal key."""
    path = _database_path(db_path)
    if not path.exists():
        return {"count": 0, "reviews": [], "latest_by_signal": []}
    with sqlite3.connect(path) as connection:
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='anomaly_signal_reviews'"
        ).fetchone()
        if not exists:
            return {"count": 0, "reviews": [], "latest_by_signal": []}
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """SELECT id, entity, category, source, disposition, notes, reviewed_at
            FROM anomaly_signal_reviews ORDER BY id DESC LIMIT ?""",
            (max(1, min(limit, 500)),),
        ).fetchall()
    reviews = [dict(row) for row in rows]
    latest: dict[tuple[str, str, str], dict[str, object]] = {}
    for review in reviews:
        key = (review["entity"], review["category"], review["source"])
        latest.setdefault(key, review)
    return {
        "count": len(reviews),
        "reviews": reviews,
        "latest_by_signal": list(latest.values()),
        "limitations": [
            "Dispositions are analyst-supplied and are not independently verified.",
            (
                "A false-positive or expected-activity label records a review decision; "
                "it does not delete or suppress future signals."
            ),
            (
                "Signal identity uses exact entity, category, and source strings; changed "
                "identifiers may create separate review histories."
            ),
        ],
    }
