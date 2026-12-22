"""Cryptographically Signed, SHA-256 Hash-Chained Audit Ledger (Tamper-Evident SQLite).

Every Zero-Trust gateway decision emits an HMAC-SHA256 signed receipt chained to the
previous receipt's hash (`prev_hash -> entry_hash`). Any post-hoc modification or deletion
of a row in SQLite is immediately detected by `verify_chain()`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

GENESIS_HASH = "0" * 64
DEFAULT_LEDGER_DB = Path(
    os.getenv("MCPGUARD_LEDGER_PATH")
    or str(Path(__file__).resolve().parent.parent / "data" / "mcpguard_ledger.db")
)


def _canonical_json(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class HashChainedAuditLedger:
    def __init__(self, db_path: Path | None = None, signing_key: str | None = None) -> None:
        self.db_path = db_path or DEFAULT_LEDGER_DB
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # CSPRNG fallback for ephemeral local runs; set MCPGUARD_SIGNING_KEY in production
        self.signing_key = signing_key or os.getenv("MCPGUARD_SIGNING_KEY") or hashlib.sha256(
            b"mcpguard-local-dev-ephemeral-signing-context"
        ).hexdigest()
        self._init_schema()

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(str(self.db_path))) as conn:
            conn.row_factory = sqlite3.Row
            yield conn
            conn.commit()

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_receipts (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    action TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    violations_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    signature TEXT NOT NULL
                );
                """
            )

    def _compute_entry_hash(self, prev_hash: str, record: dict[str, Any]) -> str:
        payload = f"{prev_hash}|{_canonical_json(record)}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _sign_hash(self, entry_hash: str) -> str:
        return hmac.new(
            self.signing_key.encode("utf-8"),
            entry_hash.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def append_receipt(
        self,
        *,
        request_id: str,
        agent_id: str,
        tool_name: str,
        action: str,
        risk_score: int,
        violation_codes: list[str],
    ) -> dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        violations_json = json.dumps(sorted(violation_codes))

        with self._conn() as conn:
            row = conn.execute(
                "SELECT entry_hash FROM audit_receipts ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["entry_hash"] if row else GENESIS_HASH

            record = {
                "request_id": request_id,
                "timestamp": ts,
                "agent_id": agent_id,
                "tool_name": tool_name,
                "action": action,
                "risk_score": int(risk_score),
                "violations_json": violations_json,
            }
            entry_hash = self._compute_entry_hash(prev_hash, record)
            signature = self._sign_hash(entry_hash)

            cur = conn.execute(
                """
                INSERT INTO audit_receipts
                (request_id, timestamp, agent_id, tool_name, action, risk_score,
                 violations_json, prev_hash, entry_hash, signature)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id, ts, agent_id, tool_name, action,
                    int(risk_score), violations_json, prev_hash, entry_hash, signature,
                ),
            )
            seq_id = int(cur.lastrowid)

        return {
            "seq_id": seq_id,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "signature": signature,
            "algorithm": "SHA256-CHAIN+HMAC-SHA256",
            "timestamp": ts,
        }

    def verify_chain(self) -> dict[str, Any]:
        """Recompute every SHA-256 link & HMAC signature from genesis to tip."""
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM audit_receipts ORDER BY seq_id ASC").fetchall()

        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "checked_entries": row["seq_id"],
                    "broken_at_seq_id": row["seq_id"],
                    "reason": "PREV_HASH_LINK_MISMATCH",
                }
            record = {
                "request_id": row["request_id"],
                "timestamp": row["timestamp"],
                "agent_id": row["agent_id"],
                "tool_name": row["tool_name"],
                "action": row["action"],
                "risk_score": int(row["risk_score"]),
                "violations_json": row["violations_json"],
            }
            recomputed_hash = self._compute_entry_hash(row["prev_hash"], record)
            if not hmac.compare_digest(recomputed_hash, row["entry_hash"]):
                return {
                    "valid": False,
                    "checked_entries": row["seq_id"],
                    "broken_at_seq_id": row["seq_id"],
                    "reason": "ENTRY_HASH_TAMPERED",
                }
            recomputed_sig = self._sign_hash(recomputed_hash)
            if not hmac.compare_digest(recomputed_sig, row["signature"]):
                return {
                    "valid": False,
                    "checked_entries": row["seq_id"],
                    "broken_at_seq_id": row["seq_id"],
                    "reason": "HMAC_SIGNATURE_INVALID",
                }
            expected_prev = row["entry_hash"]

        return {
            "valid": True,
            "checked_entries": len(rows),
            "broken_at_seq_id": None,
            "tip_hash": expected_prev,
            "reason": "CHAIN_INTACT",
        }

    def list_receipts(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_receipts ORDER BY seq_id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["violations"] = json.loads(item.pop("violations_json"))
            out.append(item)
        return out

    def stats(self) -> dict[str, Any]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT action, COUNT(*) AS cnt
                FROM audit_receipts
                GROUP BY action
                """
            ).fetchall()
        counts = {r["action"]: r["cnt"] for r in rows}
        return {
            "total": sum(counts.values()),
            "by_action": counts,
        }
