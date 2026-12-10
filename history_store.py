from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from typing import Any, Dict, List

DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "scan_history.db")


class HistoryStore:
    """Lightweight SQLite store for scan telemetry, dashboard KPIs, and audit history."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH) -> None:
        self.db_path = db_path
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    scan_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    label TEXT NOT NULL,
                    signals_json TEXT NOT NULL
                )
                """
            )

    def record_scan(
        self,
        scan_type: str,
        target: str,
        score: int,
        label: str,
        signals: List[str],
    ) -> int:
        now = datetime.now(timezone.utc).isoformat()
        trimmed_target = (target or "")[:240]
        with closing(self._connect()) as conn, conn:
            cur = conn.execute(
                """
                INSERT INTO scans (created_at, scan_type, target, score, label, signals_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (now, scan_type, trimmed_target, int(score), label, json.dumps(signals[:8])),
            )
            return int(cur.lastrowid or 0)

    def get_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, scan_type, target, score, label, signals_json
                FROM scans
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(limit, 200)),),
            ).fetchall()

        results: List[Dict[str, Any]] = []
        for row in rows:
            results.append({
                "id": row["id"],
                "created_at": row["created_at"],
                "scan_type": row["scan_type"],
                "target": row["target"],
                "score": row["score"],
                "label": row["label"],
                "signals": json.loads(row["signals_json"] or "[]"),
            })
        return results

    def get_stats(self) -> Dict[str, Any]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT scan_type, score, label, signals_json, created_at FROM scans ORDER BY id DESC"
            ).fetchall()

        total_scans = len(rows)
        by_type = {"url": 0, "message": 0, "file": 0, "batch": 0}
        verdicts = {"safe": 0, "suspicious": 0, "malicious": 0}
        signal_counts: Dict[str, int] = {}
        score_sum = 0

        for row in rows:
            stype = row["scan_type"]
            by_type[stype] = by_type.get(stype, 0) + 1
            score_sum += int(row["score"])

            lbl = (row["label"] or "").lower()
            if lbl in {"phishing", "high risk"}:
                verdicts["malicious"] += 1
            elif lbl == "suspicious":
                verdicts["suspicious"] += 1
            else:
                verdicts["safe"] += 1

            for sig in json.loads(row["signals_json"] or "[]"):
                if isinstance(sig, str) and sig:
                    signal_counts[sig] = signal_counts.get(sig, 0) + 1

        top_signals = [
            {"signal": k, "count": v}
            for k, v in sorted(signal_counts.items(), key=lambda item: item[1], reverse=True)[:6]
        ]

        avg_score = round(score_sum / total_scans, 1) if total_scans else 0.0
        threat_rate = round(((verdicts["malicious"] + verdicts["suspicious"]) / total_scans) * 100, 1) if total_scans else 0.0

        return {
            "total_scans": total_scans,
            "avg_score": avg_score,
            "threat_rate": threat_rate,
            "by_type": by_type,
            "verdicts": verdicts,
            "top_signals": top_signals,
        }

    def clear(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM scans")
