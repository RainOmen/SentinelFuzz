"""Artifact storage and SQLite metadata persistence."""

import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
from typing import List, Optional

from sentinelfuzz.models import CampaignState, Finding


class ArtifactStore:
    """Content-addressed filesystem artifact store indexed by SHA-256."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir.resolve()
        self.sha_dir = self.base_dir / "sha256"
        self.sha_dir.mkdir(parents=True, exist_ok=True)

    def put(self, data: bytes, suffix: str = ".bin") -> Path:
        """Atomically store binary data addressed by SHA-256."""
        sha = hashlib.sha256(data).hexdigest()
        dest_file = self.sha_dir / f"{sha}{suffix}"
        if dest_file.exists():
            return dest_file

        with tempfile.NamedTemporaryFile(dir=str(self.sha_dir), delete=False) as tf:
            tf.write(data)
            temp_path = Path(tf.name)

        temp_path.replace(dest_file)
        return dest_file

    def get(self, sha: str, suffix: str = ".bin") -> Optional[bytes]:
        """Retrieve stored content by SHA-256."""
        target_file = self.sha_dir / f"{sha}{suffix}"
        if target_file.exists():
            return target_file.read_bytes()
        return None


class SqliteWriter:
    """SQLite metadata store with WAL mode for thread-safe serialized persistence."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path.resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS campaigns (
                    campaign_id TEXT PRIMARY KEY,
                    status TEXT,
                    start_time REAL,
                    end_time REAL,
                    total_cases INTEGER,
                    exec_per_sec REAL,
                    timeouts INTEGER,
                    unique_findings INTEGER DEFAULT 0,
                    total_crashes INTEGER DEFAULT 0,
                    json_data TEXT
                );
            """)
            # Migration check for existing databases
            cursor = conn.execute("PRAGMA table_info(campaigns);")
            columns = [col[1] for col in cursor.fetchall()]
            if "json_data" not in columns:
                conn.execute("ALTER TABLE campaigns ADD COLUMN json_data TEXT;")
            if "unique_findings" not in columns:
                conn.execute("ALTER TABLE campaigns ADD COLUMN unique_findings INTEGER DEFAULT 0;")
            if "total_crashes" not in columns:
                conn.execute("ALTER TABLE campaigns ADD COLUMN total_crashes INTEGER DEFAULT 0;")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    campaign_id TEXT,
                    target_id TEXT,
                    kind TEXT,
                    subtype TEXT,
                    severity_hint TEXT,
                    confidence TEXT,
                    fingerprint_v1 TEXT,
                    occurrences INTEGER,
                    repro_success INTEGER,
                    repro_attempts INTEGER,
                    original_sha256 TEXT,
                    minimized_sha256 TEXT,
                    json_data TEXT
                );
            """)
            conn.commit()

    def save_campaign(self, state: CampaignState) -> None:
        json_data = json.dumps(state.model_dump(mode="json"))
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO campaigns
                (campaign_id, status, start_time, end_time, total_cases, exec_per_sec, timeouts,
                 unique_findings, total_crashes, json_data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    state.campaign_id,
                    state.status,
                    state.start_time,
                    state.end_time,
                    state.total_cases,
                    state.exec_per_sec,
                    state.timeouts,
                    state.unique_findings,
                    state.total_crashes,
                    json_data,
                ),
            )
            conn.commit()

    def save_finding(self, finding: Finding) -> None:
        json_data = json.dumps(finding.model_dump(mode="json"))
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO findings
                (finding_id, campaign_id, target_id, kind, subtype, severity_hint, confidence,
                 fingerprint_v1, occurrences, repro_success, repro_attempts, original_sha256,
                 minimized_sha256, json_data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding.finding_id,
                    finding.campaign_id,
                    finding.target_id,
                    finding.kind.value,
                    finding.subtype,
                    finding.severity_hint,
                    finding.confidence,
                    finding.fingerprint_v1,
                    finding.occurrences,
                    finding.repro_success,
                    finding.repro_attempts,
                    finding.original_input_sha256,
                    finding.minimized_input_sha256,
                    json_data,
                ),
            )
            conn.commit()

    def get_campaign(self, campaign_id: str) -> Optional[CampaignState]:
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                "SELECT json_data, status, start_time, end_time, total_cases, exec_per_sec, timeouts, unique_findings, total_crashes FROM campaigns WHERE campaign_id = ?",
                (campaign_id,),
            )
            row = cursor.fetchone()
            if not row:
                return None
            if row[0]:
                return CampaignState.model_validate(json.loads(row[0]))
            return CampaignState(
                campaign_id=campaign_id,
                target_ids=[],
                status=row[1] or "UNKNOWN",
                start_time=row[2],
                end_time=row[3],
                total_cases=row[4] or 0,
                exec_per_sec=row[5] or 0.0,
                timeouts=row[6] or 0,
                unique_findings=row[7] or 0,
                total_crashes=row[8] or 0,
            )

    def list_campaigns(self) -> List[CampaignState]:
        results: List[CampaignState] = []
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                "SELECT json_data, campaign_id, status, start_time, end_time, total_cases, exec_per_sec, timeouts, unique_findings, total_crashes FROM campaigns ORDER BY start_time DESC"
            )
            for row in cursor.fetchall():
                if row[0]:
                    results.append(CampaignState.model_validate(json.loads(row[0])))
                else:
                    results.append(
                        CampaignState(
                            campaign_id=row[1],
                            target_ids=[],
                            status=row[2] or "UNKNOWN",
                            start_time=row[3],
                            end_time=row[4],
                            total_cases=row[5] or 0,
                            exec_per_sec=row[6] or 0.0,
                            timeouts=row[7] or 0,
                            unique_findings=row[8] or 0,
                            total_crashes=row[9] or 0,
                        )
                    )
        return results

    def get_finding(self, finding_id: str) -> Optional[Finding]:
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                "SELECT json_data FROM findings WHERE finding_id = ?",
                (finding_id,),
            )
            row = cursor.fetchone()
            if not row or not row[0]:
                return None
            return Finding.model_validate(json.loads(row[0]))

    def list_all_findings(self) -> List[Finding]:
        results: List[Finding] = []
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("SELECT json_data FROM findings ORDER BY rowid DESC")
            for (raw_json,) in cursor.fetchall():
                if raw_json:
                    results.append(Finding.model_validate(json.loads(raw_json)))
        return results

    def get_findings_for_campaign(self, campaign_id: str) -> List[Finding]:
        results: List[Finding] = []
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute(
                "SELECT json_data FROM findings WHERE campaign_id = ?",
                (campaign_id,),
            )
            for (raw_json,) in cursor.fetchall():
                data = json.loads(raw_json)
                results.append(Finding.model_validate(data))
        return results

