"""Campaign lifecycle service managing scans, fuzzing execution, and forensics."""

import json
import logging
from pathlib import Path
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from sentinelfuzz.models import Candidate, CampaignState, Finding, InputMode, ScanStatus, TargetKind, TargetSpec
from sentinelfuzz.registry import get_registry
from sentinelfuzz.replay import replay_finding
from sentinelfuzz.reporter import export_json, export_markdown
from sentinelfuzz.scanner import scan_targets
from sentinelfuzz.scheduler import CampaignScheduler
from sentinelfuzz.storage import ArtifactStore, SqliteWriter
from sentinelfuzz.web.events import event_bus

logger = logging.getLogger(__name__)

TERMINAL_STATUSES = frozenset({"COMPLETED", "STOPPED", "FAILED"})
MAX_TIMELINE_POINTS = 1200
_CAMPAIGN_ID_RE = re.compile(r"^camp_[0-9a-f]{12}$")


class CampaignService:
    """Singleton service coordinating background campaign execution and artifact access."""

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        self.data_dir = (data_dir or Path("artifacts")).resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.artifact_store = ArtifactStore(self.data_dir)
        self.sqlite_writer = SqliteWriter(self.data_dir / "sentinelfuzz.sqlite3")

        self._schedulers: Dict[str, CampaignScheduler] = {}
        self._threads: Dict[str, threading.Thread] = {}
        self._last_tick_time: Dict[str, float] = {}
        self._configs: Dict[str, Dict[str, Any]] = {}
        self._errors: Dict[str, str] = {}
        # Cumulative [elapsed_sec, total_cases] samples, one per published tick.
        self._timelines: Dict[str, List[List[float]]] = {}
        # Measured [start, end] of each replay-and-minimise phase, in elapsed seconds.
        self._forensics: Dict[str, List[List[float]]] = {}

    @staticmethod
    def finding_summary(finding: Finding) -> Dict[str, Any]:
        """Fields the campaign page needs for one finding, live or reloaded."""
        return {
            "campaign_id": finding.campaign_id,
            "finding_id": finding.finding_id,
            "first_seen": finding.first_seen,
            "target_id": finding.target_id,
            "kind": finding.kind.value,
            "subtype": finding.subtype,
            "severity_hint": finding.severity_hint,
            "confidence": finding.confidence,
            "fingerprint": finding.fingerprint_v1,
            "repro_success": finding.original_repro_success or finding.repro_success,
            "repro_attempts": finding.original_repro_attempts or finding.repro_attempts,
            "minimization_status": finding.minimization_status,
            "taxonomy_candidates": finding.taxonomy_candidates,
        }

    def _validate_target_path(self, target_path_str: str) -> Path:
        """Validate and resolve target directory, rejecting non-existent, non-directory, or sensitive system paths."""
        if not target_path_str or not target_path_str.strip():
            raise ValueError("Target path must not be empty")

        target_path = Path(target_path_str).resolve()
        if not target_path.exists():
            raise FileNotFoundError(f"Target path does not exist: {target_path}")
        if not target_path.is_dir():
            raise ValueError(f"Target path must be a directory: {target_path}")

        # Security check: disallow system root and sensitive directories
        resolved_str = str(target_path).lower()
        blocked_prefixes = [
            "c:\\windows", "c:\\winnt", "c:\\program files", "c:\\program files (x86)",
            "/etc", "/sys", "/proc", "/root", "/boot", "/dev"
        ]
        if any(resolved_str.startswith(b) for b in blocked_prefixes):
            raise PermissionError(f"Access to sensitive system directory is restricted: {target_path}")

        return target_path

    def scan(self, target_path_str: str) -> List[Candidate]:
        """Scan a path on local filesystem for fuzzable software components."""
        target_path = self._validate_target_path(target_path_str)
        return scan_targets(target_path)

    def start_campaign(
        self,
        target_path_str: str,
        target_ids: Optional[List[str]] = None,
        seed: int = 42,
        budget_sec: float = 60.0,
        max_cases: int = 1000,
    ) -> CampaignState:
        """Create and launch a dynamic fuzzing campaign in background thread."""
        target_path = self._validate_target_path(target_path_str)
        candidates = scan_targets(target_path)
        ready = [c for c in candidates if c.status == ScanStatus.FOUND and c.spec is not None]

        if not ready:
            raise ValueError(f"No executable targets found in {target_path}")

        selected_specs: List[TargetSpec] = []
        if target_ids:
            target_ids_set = set(target_ids)
            selected_specs = [c.spec for c in ready if c.target_id in target_ids_set and c.spec is not None]
            if not selected_specs:
                raise ValueError(f"Requested target IDs not found: {target_ids}")
        else:
            selected_specs = [c.spec for c in ready if c.spec is not None]

        def _on_case_done(case: Any, result: Any) -> None:
            cid = scheduler.campaign_id
            now = time.time()
            last_tick = self._last_tick_time.get(cid, 0.0)
            if now - last_tick >= 0.1 or result.timed_out:
                self._last_tick_time[cid] = now
                elapsed = round(now - (scheduler.state.start_time or now), 2)
                self._record_sample(cid, elapsed, scheduler.state.total_cases)
                event_bus.publish(
                    event_type="EXEC_TICK",
                    data={
                        "campaign_id": cid,
                        "elapsed": elapsed,
                        "total_cases": scheduler.state.total_cases,
                        "exec_per_sec": scheduler.state.exec_per_sec,
                        "timeouts": scheduler.state.timeouts,
                        "unique_findings": scheduler.state.unique_findings,
                        "last_case_id": case.case_id,
                        "last_target_id": case.target_id,
                    },
                    campaign_id=cid,
                )

        def _on_finding_found(finding: Finding) -> None:
            cid = scheduler.campaign_id
            # The scheduler calls back once replay and minimisation are done; last_seen is
            # when the crashing execution itself ended, so the two bound the forensic phase.
            start = scheduler.state.start_time or finding.last_seen
            span = [round(max(finding.last_seen - start, 0.0), 2), round(time.time() - start, 2)]
            self._forensics.setdefault(cid, []).append(span)
            event_bus.publish(
                event_type="FINDING_DISCOVERED",
                data={**self.finding_summary(finding), "forensics": span},
                campaign_id=cid,
            )

        scheduler = CampaignScheduler(
            targets=selected_specs,
            seed=seed,
            budget_sec=budget_sec,
            max_cases=max_cases,
            data_dir=self.data_dir,
            auto_triage=True,
            auto_reproduce=True,
            auto_minimize=True,
            on_case_done=_on_case_done,
            on_finding_found=_on_finding_found,
        )

        cid = scheduler.campaign_id
        self._schedulers[cid] = scheduler
        self._configs[cid] = {"budget_sec": budget_sec, "max_cases": max_cases, "seed": seed}

        def _worker() -> None:
            try:
                scheduler.run()
            except Exception as exc:  # noqa: BLE001 - last-resort guard for the worker thread
                logger.exception("Campaign %s crashed", cid)
                # scheduler.run() marks FAILED inside its own try, but setup code before
                # that block (engine construction) can raise and leave status RUNNING.
                if scheduler.state.status not in TERMINAL_STATUSES:
                    scheduler.state.status = "FAILED"
                    scheduler.state.end_time = time.time()
                    try:
                        scheduler.sqlite_writer.save_campaign(scheduler.state)
                    except Exception:  # noqa: BLE001
                        logger.exception("Failed to persist FAILED state for %s", cid)
                self._errors[cid] = f"{type(exc).__name__}: {exc}"
            finally:
                self._last_tick_time.pop(cid, None)
                self._save_timeline(cid)
                event_bus.publish(
                    event_type="CAMPAIGN_STATUS",
                    data=self.snapshot(cid) or {"campaign_id": cid, "status": scheduler.state.status},
                    campaign_id=cid,
                )

        thread = threading.Thread(target=_worker, name=f"campaign_{cid}", daemon=True)
        self._threads[cid] = thread
        thread.start()

        event_bus.publish(
            event_type="CAMPAIGN_STARTED",
            data={
                "campaign_id": cid,
                "targets": [s.target_id for s in selected_specs],
                "budget_sec": budget_sec,
                "max_cases": max_cases,
                "seed": seed,
            },
            campaign_id=cid,
        )

        return scheduler.state

    def stop_campaign(self, campaign_id: str) -> Optional[CampaignState]:
        """Request active campaign to stop gracefully.

        Idempotent: stopping a campaign that already reached a terminal state (or is
        already stopping) returns its state unchanged instead of clobbering it.
        """
        scheduler = self._schedulers.get(campaign_id)
        if not scheduler:
            return None
        if scheduler.state.status in TERMINAL_STATUSES or scheduler.state.status == "STOPPING":
            return scheduler.state
        scheduler.request_stop()
        event_bus.publish(
            event_type="CAMPAIGN_STATUS",
            data={
                "campaign_id": campaign_id,
                "status": "STOPPING",
            },
            campaign_id=campaign_id,
        )
        return scheduler.state

    def _record_sample(self, campaign_id: str, elapsed: float, cases: int) -> None:
        samples = self._timelines.setdefault(campaign_id, [])
        samples.append([elapsed, cases])
        if len(samples) > MAX_TIMELINE_POINTS:
            # Halve the resolution but always keep the newest sample.
            samples[:] = samples[:-1:2] + samples[-1:]

    def _timeline_path(self, campaign_id: str) -> Optional[Path]:
        # The id reaches this method from URLs, so only the exact generated shape becomes a path.
        if not _CAMPAIGN_ID_RE.match(campaign_id):
            return None
        return self.data_dir / "timelines" / f"{campaign_id}.json"

    def _save_timeline(self, campaign_id: str) -> None:
        path = self._timeline_path(campaign_id)
        if path is None:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps({
                    "config": self._configs.get(campaign_id, {}),
                    "samples": self._timelines.get(campaign_id, []),
                    "forensics": self._forensics.get(campaign_id, []),
                }),
                encoding="utf-8",
            )
        except OSError:
            logger.exception("Failed to save timeline for %s", campaign_id)

    def _load_timeline(self, campaign_id: str) -> None:
        """Restore a finished campaign's samples and config after a server restart."""
        if campaign_id in self._configs:
            return
        path = self._timeline_path(campaign_id)
        if path is None or not path.is_file():
            return
        try:
            saved = json.loads(path.read_text(encoding="utf-8"))
            self._timelines[campaign_id] = saved["samples"]
            self._forensics[campaign_id] = saved.get("forensics", [])
            self._configs[campaign_id] = saved["config"]
        except (OSError, ValueError, KeyError, TypeError):
            logger.warning("Ignoring unreadable timeline file %s", path)

    def overview(self, campaigns: List[CampaignState]) -> Dict[str, int]:
        """Totals across recorded campaigns for the dashboard header."""
        return {
            "campaigns": len(campaigns),
            "cases": sum(c.total_cases for c in campaigns),
            "findings": sum(c.unique_findings for c in campaigns),
        }

    def snapshot(self, campaign_id: str) -> Optional[Dict[str, Any]]:
        """Current campaign metrics, sent to WebSocket clients on (re)connect."""
        camp = self.get_campaign(campaign_id)
        if not camp:
            return None
        data: Dict[str, Any] = {
            "campaign_id": campaign_id,
            "status": camp.status,
            "total_cases": camp.total_cases,
            "exec_per_sec": camp.exec_per_sec,
            "timeouts": camp.timeouts,
            "unique_findings": camp.unique_findings,
            "start_time": camp.start_time,
            "end_time": camp.end_time,
        }
        self._load_timeline(campaign_id)
        data.update(self._configs.get(campaign_id, {}))
        data["samples"] = list(self._timelines.get(campaign_id, []))
        data["forensics"] = list(self._forensics.get(campaign_id, []))
        if campaign_id in self._errors:
            data["error"] = self._errors[campaign_id]
        return data

    def get_campaign(self, campaign_id: str) -> Optional[CampaignState]:
        """Retrieve campaign state from active scheduler or persistent storage."""
        if campaign_id in self._schedulers:
            return self._schedulers[campaign_id].state
        return self.sqlite_writer.get_campaign(campaign_id)

    def list_campaigns(self) -> List[CampaignState]:
        """List all active and past campaigns."""
        persisted = self.sqlite_writer.list_campaigns()
        persisted_ids = {c.campaign_id for c in persisted}

        combined: List[CampaignState] = []
        # Add active schedulers that might not be finalized in DB yet
        for cid, sch in self._schedulers.items():
            if cid not in persisted_ids:
                combined.append(sch.state)
            else:
                # If still running, prioritize memory state
                if sch.state.status == "RUNNING":
                    combined = [c for c in combined if c.campaign_id != cid]
                    combined.append(sch.state)

        for p in persisted:
            if not any(c.campaign_id == p.campaign_id for c in combined):
                combined.append(p)

        combined.sort(key=lambda x: x.start_time or 0.0, reverse=True)
        return combined

    def get_findings(self, campaign_id: str) -> List[Finding]:
        """Get unique triaged findings for a campaign."""
        findings_map: Dict[str, Finding] = {}
        if campaign_id in self._schedulers:
            for f in self._schedulers[campaign_id].get_findings():
                findings_map[f.finding_id] = f

        for f in self.sqlite_writer.get_findings_for_campaign(campaign_id):
            if f.finding_id not in findings_map:
                findings_map[f.finding_id] = f

        return list(findings_map.values())

    def get_finding(self, finding_id: str) -> Optional[Finding]:
        """Retrieve finding by ID from active state or SQLite."""
        for sch in self._schedulers.values():
            for f in sch.get_findings():
                if f.finding_id == finding_id:
                    return f
        return self.sqlite_writer.get_finding(finding_id)

    def replay_finding_by_id(self, finding_id: str, attempts: int = 3) -> Dict[str, Any]:
        """Replay finding on demand and verify stability."""
        finding = self.get_finding(finding_id)
        if not finding:
            raise ValueError(f"Finding not found: {finding_id}")

        poc_path_str = finding.minimized_payload_path or finding.original_payload_path
        if not poc_path_str or not Path(poc_path_str).exists():
            raise FileNotFoundError(f"PoC payload artifact not found: {poc_path_str}")

        payload = Path(poc_path_str).read_bytes()
        recipe = finding.repro_recipe
        entrypoint = Path(recipe.get("entrypoint", ""))
        root = Path(recipe.get("cwd", "."))

        from sentinelfuzz.config import LimitsConfig
        limits_data = recipe.get("limits", {})
        limits = LimitsConfig(**limits_data) if limits_data else LimitsConfig()
        env_allowlist = recipe.get("env_allowlist", [])
        platforms = recipe.get("platforms", ["linux", "windows", "darwin"])
        kind_str = recipe.get("kind")
        if kind_str:
            kind = TargetKind(kind_str)
        else:
            kind = TargetKind.PYTHON_CLI if entrypoint.suffix == ".py" else TargetKind.NATIVE_CLI

        spec = TargetSpec(
            target_id=finding.target_id,
            kind=kind,
            root=Path(recipe.get("root", root)),
            entrypoint=entrypoint,
            argv_template=recipe.get("argv_template", ["{entrypoint}"]),
            input_mode=InputMode(recipe.get("input_mode", "stdin")),
            cwd=Path(recipe.get("cwd", str(root))),
            limits=limits,
            env_allowlist=env_allowlist,
            platforms=platforms,
        )

        registry = get_registry()
        adapter = registry.get(spec.kind)
        if not adapter:
            raise RuntimeError(f"No adapter registered for target kind: {spec.kind}")

        success, att, is_stable = replay_finding(finding, spec, adapter, payload, attempts=attempts)
        return {
            "finding_id": finding_id,
            "success": success,
            "attempts": att,
            "is_stable": is_stable,
        }

    def get_artifact(self, finding_id: str, artifact_type: str) -> Optional[Tuple[bytes, str, str]]:
        """Retrieve artifact bytes, media_type, and filename for download."""
        finding = self.get_finding(finding_id)
        if not finding:
            return None

        if artifact_type == "original":
            if finding.original_payload_path and Path(finding.original_payload_path).exists():
                return Path(finding.original_payload_path).read_bytes(), "application/octet-stream", f"{finding_id}_original.bin"
        elif artifact_type == "minimized":
            path = finding.minimized_payload_path or finding.original_payload_path
            if path and Path(path).exists():
                return Path(path).read_bytes(), "application/octet-stream", f"{finding_id}_minimized.bin"
        elif artifact_type == "report_json":
            data = [finding.model_dump(mode="json")]
            content = json.dumps({"schema_version": 1, "campaign_id": finding.campaign_id, "findings": data}, indent=2).encode("utf-8")
            return content, "application/json", f"report_{finding.campaign_id}_{finding_id}.json"
        elif artifact_type == "report_md":
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".md", delete=False) as tf:
                tmp_p = Path(tf.name)
            try:
                export_markdown(finding.campaign_id, [finding], tmp_p)
                content = tmp_p.read_bytes()
                return content, "text/markdown; charset=utf-8", f"report_{finding.campaign_id}_{finding_id}.md"
            finally:
                if tmp_p.exists():
                    tmp_p.unlink()

        return None


    def export_campaign_report(self, campaign_id: str, fmt: str) -> Optional[Tuple[bytes, str, str]]:
        """Export complete campaign report in json or markdown format."""
        findings = self.get_findings(campaign_id)
        fmt_lower = fmt.lower()
        if fmt_lower in ("json", "report_json"):
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
                tmp_p = Path(tf.name)
            try:
                export_json(campaign_id, findings, tmp_p)
                content = tmp_p.read_bytes()
                return content, "application/json", f"report_{campaign_id}.json"
            finally:
                if tmp_p.exists():
                    tmp_p.unlink()
        elif fmt_lower in ("md", "markdown", "report_md"):
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".md", delete=False) as tf:
                tmp_p = Path(tf.name)
            try:
                export_markdown(campaign_id, findings, tmp_p)
                content = tmp_p.read_bytes()
                return content, "text/markdown; charset=utf-8", f"report_{campaign_id}.md"
            finally:
                if tmp_p.exists():
                    tmp_p.unlink()
        return None

# Global service instance
service = CampaignService()
