"""SQLite credential issuance, scan telemetry, and real-time revocation ledger."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class CredentialLedger:
    """Thread-safe SQLite persistence layer for issued credentials and audit logs."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def init_db(self) -> None:
        """Create ledger and audit log tables if they do not exist."""
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS credentials (
                    jti TEXT PRIMARY KEY,
                    recipient_name TEXT NOT NULL,
                    recipient_email TEXT NOT NULL,
                    credential_title TEXT NOT NULL,
                    credential_type TEXT NOT NULL,
                    competency_level TEXT NOT NULL,
                    skills_json TEXT NOT NULL,
                    issuer TEXT NOT NULL,
                    kid TEXT NOT NULL,
                    payload_digest TEXT NOT NULL,
                    jws_token TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    revocation_reason TEXT,
                    revoked_at TEXT,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT,
                    scan_count INTEGER NOT NULL DEFAULT 0,
                    last_verified_at TEXT
                );

                CREATE TABLE IF NOT EXISTS verification_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    jti TEXT,
                    checked_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    crypto_valid INTEGER NOT NULL,
                    ledger_status TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    detail TEXT
                );
                """
            )

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    @staticmethod
    def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        try:
            data["skills"] = json.loads(data.get("skills_json") or "[]")
        except json.JSONDecodeError:
            data["skills"] = []
        return data

    def record_issuance(
        self,
        *,
        jti: str,
        recipient_name: str,
        recipient_email: str,
        credential_title: str,
        credential_type: str,
        competency_level: str,
        skills: list[str],
        issuer: str,
        kid: str,
        payload_digest: str,
        jws_token: str,
        issued_at: str,
        expires_at: str | None = None,
    ) -> None:
        """Persist a newly issued credential as ACTIVE."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO credentials (
                    jti, recipient_name, recipient_email, credential_title,
                    credential_type, competency_level, skills_json, issuer,
                    kid, payload_digest, jws_token, status, issued_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)
                """,
                (
                    jti,
                    recipient_name,
                    recipient_email,
                    credential_title,
                    credential_type,
                    competency_level,
                    json.dumps(skills),
                    issuer,
                    kid,
                    payload_digest,
                    jws_token,
                    issued_at,
                    expires_at,
                ),
            )

    def get_credential(self, jti: str) -> dict[str, Any] | None:
        """Fetch a single credential record by its `jti`."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM credentials WHERE jti = ?", (jti,)
            ).fetchone()
        return self._row_to_dict(row)

    def list_credentials(
        self,
        status_filter: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        """List credentials ordered newest-first with optional status and text filters."""
        query = "SELECT * FROM credentials WHERE 1=1"
        params: list[Any] = []

        if status_filter and status_filter in {"ACTIVE", "REVOKED"}:
            query += " AND status = ?"
            params.append(status_filter)

        if search and search.strip():
            term = f"%{search.strip()}%"
            query += (
                " AND (jti LIKE ? OR recipient_name LIKE ? "
                "OR recipient_email LIKE ? OR credential_title LIKE ?)"
            )
            params.extend([term, term, term, term])

        query += " ORDER BY issued_at DESC, rowid DESC"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_dict(r) for r in rows if r is not None]

    def record_verification_event(
        self,
        *,
        jti: str | None,
        source: str,
        crypto_valid: bool,
        ledger_status: str,
        outcome: str,
        detail: str = "",
        increment_scan: bool = True,
    ) -> dict[str, Any] | None:
        """Log a verification attempt and optionally increment scan_count on the credential."""
        now = self._utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO verification_logs (
                    jti, checked_at, source, crypto_valid, ledger_status, outcome, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    jti,
                    now,
                    source,
                    1 if crypto_valid else 0,
                    ledger_status,
                    outcome,
                    detail,
                ),
            )
            if jti and increment_scan:
                conn.execute(
                    """
                    UPDATE credentials
                    SET scan_count = scan_count + 1,
                        last_verified_at = ?
                    WHERE jti = ?
                    """,
                    (now, jti),
                )
        return self.get_credential(jti) if jti else None

    def revoke_credential(self, jti: str, reason: str) -> bool:
        """Mark an existing credential as REVOKED with timestamp and reason."""
        now = self._utc_now()
        cleaned_reason = reason.strip() or "Revoked by T&D Operations administrator."
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE credentials
                SET status = 'REVOKED',
                    revocation_reason = ?,
                    revoked_at = ?
                WHERE jti = ?
                """,
                (cleaned_reason, now, jti),
            )
            return cur.rowcount > 0

    def reinstate_credential(self, jti: str) -> bool:
        """Restore a REVOKED credential back to ACTIVE status."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE credentials
                SET status = 'ACTIVE',
                    revocation_reason = NULL,
                    revoked_at = NULL
                WHERE jti = ?
                """,
                (jti,),
            )
            return cur.rowcount > 0

    def get_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent verification audit logs newest-first."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM verification_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_metrics(self) -> dict[str, int]:
        """Compute summary KPIs for the dashboard."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_issued,
                    SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END) AS active_count,
                    SUM(CASE WHEN status = 'REVOKED' THEN 1 ELSE 0 END) AS revoked_count,
                    COALESCE(SUM(scan_count), 0) AS total_scans
                FROM credentials
                """
            ).fetchone()
            logs_row = conn.execute(
                "SELECT COUNT(*) AS total_verifications FROM verification_logs"
            ).fetchone()
        return {
            "total_issued": int(row["total_issued"] or 0) if row else 0,
            "active_count": int(row["active_count"] or 0) if row else 0,
            "revoked_count": int(row["revoked_count"] or 0) if row else 0,
            "total_scans": int(row["total_scans"] or 0) if row else 0,
            "total_verifications": int(logs_row["total_verifications"] or 0)
            if logs_row
            else 0,
        }
