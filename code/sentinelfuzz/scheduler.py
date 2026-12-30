"""Campaign scheduler managing task queues, execution budget, triage, and persistence."""

import hashlib
import tempfile
import time
import uuid
from pathlib import Path
from typing import Callable, Dict, List, Optional

from sentinelfuzz.corpus import hash_payload
from sentinelfuzz.detector import classify_result
from sentinelfuzz.fuzzer import FuzzEngine
from sentinelfuzz.minimizer import ddmin
from sentinelfuzz.models import CampaignState, ExecutionResult, Finding, FindingKind, TargetSpec, TestCase
from sentinelfuzz.registry import get_registry
from sentinelfuzz.replay import replay_finding
from sentinelfuzz.runner import execute_case
from sentinelfuzz.storage import ArtifactStore, SqliteWriter
from sentinelfuzz.triage import TriageManager, compute_fingerprint


class CampaignScheduler:
    """Coordinates fuzzing execution budgets, triage, reproduction, and persistence."""

    def __init__(
        self,
        targets: List[TargetSpec],
        seed: int = 42,
        budget_sec: float = 60.0,
        max_cases: int = 1000,
        data_dir: Optional[Path] = None,
        auto_triage: bool = True,
        auto_reproduce: bool = True,
        auto_minimize: bool = True,
        on_case_done: Optional[Callable[[TestCase, ExecutionResult], None]] = None,
        on_finding_found: Optional[Callable[[Finding], None]] = None,
    ) -> None:
        self.targets = targets
        self.seed = seed
        self.budget_sec = budget_sec
        self.max_cases = max_cases
        self.auto_triage = auto_triage
        self.auto_reproduce = auto_reproduce
        self.auto_minimize = auto_minimize
        self.on_case_done = on_case_done
        self.on_finding_found = on_finding_found

        self.campaign_id = f"camp_{uuid.uuid4().hex[:12]}"
        self.state = CampaignState(
            campaign_id=self.campaign_id,
            target_ids=[t.target_id for t in targets],
            status="PENDING",
        )
        self._stop_requested = False

        self.data_dir = (data_dir or Path("artifacts")).resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.artifact_store = ArtifactStore(self.data_dir)
        self.sqlite_writer = SqliteWriter(self.data_dir / "sentinelfuzz.sqlite3")
        self.triage_mgr = TriageManager()

    def request_stop(self) -> None:
        """Signal the scheduler to stop testing after the current case."""
        self._stop_requested = True
        self.state.status = "STOPPING"

    def get_findings(self) -> List[Finding]:
        """Return all unique findings triaged during this campaign."""
        return self.triage_mgr.get_all_findings()

    def run(self) -> CampaignState:
        """Execute campaign sequentially across targets until budget exhaustion."""
        self.state.status = "RUNNING"
        self.state.start_time = time.time()
        start_time = self.state.start_time
        registry = get_registry()

        engines: Dict[str, FuzzEngine] = {}
        for target in self.targets:
            engines[target.target_id] = FuzzEngine(target, seed=self.seed)

        cases_executed = 0
        timeouts_count = 0

        try:
            with tempfile.TemporaryDirectory(prefix="sf_campaign_") as tmp_dir_str:
                tmp_path = Path(tmp_dir_str)
    
                while not self._stop_requested:
                    now = time.time()
                    elapsed = now - start_time
                    if elapsed >= self.budget_sec or cases_executed >= self.max_cases:
                        break
    
                    for target in self.targets:
                        if self._stop_requested or cases_executed >= self.max_cases:
                            break
                        if (time.time() - start_time) >= self.budget_sec:
                            break
    
                        adapter = registry.get(target.kind)
                        if not adapter:
                            continue
    
                        engine = engines[target.target_id]
                        case = engine.next_case()
    
                        case_tmp = tmp_path / f"case_{cases_executed}"
                        case_tmp.mkdir(parents=True, exist_ok=True)
    
                        binding = adapter.encode_case(case, target, case_tmp)
                        launch_spec = adapter.prepare(target)
    
                        result = execute_case(
                            launch_spec=launch_spec,
                            binding=binding,
                            case=case,
                            target_id=target.target_id,
                        )
    
                        cases_executed += 1
                        if result.timed_out:
                            timeouts_count += 1
    
                        elapsed_tick = max(time.time() - start_time, 0.001)
                        self.state.total_cases = cases_executed
                        self.state.timeouts = timeouts_count
                        self.state.exec_per_sec = round(cases_executed / elapsed_tick, 2)
                        self.state.unique_findings = len(self.triage_mgr.get_all_findings())
    
                        # Triage and forensic analysis
                        if self.auto_triage:
                            hints = adapter.normalize_result(result)
                            detection = classify_result(result, hints)
    
                            if detection.kind is not None:
                                if detection.kind == FindingKind.ENVIRONMENT_ERROR:
                                    self.state.errors += 1
                                else:
                                    finding = self.triage_mgr.triage_result(
                                        self.campaign_id, target, case, result, detection
                                    )
                                    # A crash seen again only updates its counters. Its original input,
                                    # minimized input and replay results all stay with the first occurrence.
                                    is_new = finding.occurrences == 1
                                    if is_new:
                                        engine.report_interesting(case)
                                        orig_path = self.artifact_store.put(case.payload, suffix=".bin")
                                        finding.original_payload_path = str(orig_path)
                                        finding.original_input_sha256 = case.payload_sha256
    
                                    # Replay validation for original payload
                                    if is_new and self.auto_reproduce:
                                        replay_finding(finding, target, adapter, case.payload, attempts=3, is_minimized=False)
    
                                    # Minimization with strict fingerprint preservation
                                    if is_new and self.auto_minimize and finding.original_repro_success > 0 and len(case.payload) > 1:
                                        def predicate(cand: bytes) -> bool:
                                            cand_case = case.model_copy(update={"payload": cand})
                                            cb = adapter.encode_case(cand_case, target, case_tmp)
                                            cr = execute_case(launch_spec, cb, cand_case, target.target_id)
                                            cd = classify_result(cr, adapter.normalize_result(cr))
                                            if cd.kind is None or cd.kind == FindingKind.ENVIRONMENT_ERROR:
                                                return False
                                            cand_fp = compute_fingerprint(
                                                target_id=target.target_id,
                                                kind=cd.kind,
                                                subtype=cd.subtype,
                                                normalized_stack=cd.normalized_stack,
                                            )
                                            return cand_fp == finding.fingerprint_v1
    
                                        try:
                                            max_iter = 10 if finding.kind == FindingKind.HANG else 20
                                            min_payload = ddmin(case.payload, predicate, max_iterations=max_iter)
                                        except Exception:
                                            min_payload = case.payload
    
                                        if len(min_payload) < len(case.payload):
                                            min_succ = 0
                                            min_att = 0
                                            if self.auto_reproduce:
                                                min_succ, min_att, _ = replay_finding(
                                                    finding, target, adapter, min_payload, attempts=3, is_minimized=True
                                                )
                                            else:
                                                min_succ, min_att, _ = replay_finding(
                                                    finding, target, adapter, min_payload, attempts=1, is_minimized=True
                                                )

                                            if min_succ == min_att and min_att > 0:
                                                min_path = self.artifact_store.put(min_payload, suffix=".bin")
                                                finding.minimized_payload_path = str(min_path)
                                                finding.minimized_input_sha256 = hash_payload(min_payload)
                                                finding.minimization_status = "MINIMIZED"
                                            elif min_succ > 0:
                                                min_path = self.artifact_store.put(min_payload, suffix=".bin")
                                                finding.minimized_payload_path = str(min_path)
                                                finding.minimized_input_sha256 = hash_payload(min_payload)
                                                finding.minimization_status = "MINIMIZATION_FLAKY"
                                                finding.limitations.append(
                                                    f"Minimized PoC reproduced with intermittent success ({min_succ}/{min_att}) under identical environment."
                                                )
                                            else:
                                                finding.minimized_payload_path = finding.original_payload_path
                                                finding.minimized_input_sha256 = finding.original_input_sha256
                                                finding.minimization_status = "MINIMIZATION_FAILED"
                                                finding.limitations.append(
                                                    "Delta debugging reduced input size, but the reduced payload failed to reproduce the required failure fingerprint."
                                                )
                                        else:
                                            finding.minimized_payload_path = finding.original_payload_path
                                            finding.minimized_input_sha256 = finding.original_input_sha256
                                            finding.minimization_status = "MINIMIZATION_INCOMPLETE"
                                            finding.minimized_repro_success = finding.original_repro_success
                                            finding.minimized_repro_attempts = finding.original_repro_attempts
                                            finding.limitations.append(
                                                "Delta debugging did not reduce input size while strictly preserving the failure fingerprint."
                                            )
                                    elif is_new and self.auto_minimize and finding.original_repro_success == 0:
                                        finding.minimized_payload_path = finding.original_payload_path
                                        finding.minimized_input_sha256 = finding.original_input_sha256
                                        finding.minimization_status = "MINIMIZATION_SKIPPED_UNREPRODUCIBLE"
                                        finding.limitations.append("Minimization skipped because original payload did not reproduce.")
    
                                    self.sqlite_writer.save_finding(finding)
                                    if is_new and self.on_finding_found:
                                        self.on_finding_found(finding)
    
                        # Clean up case temp files
                        for f in binding.temp_files:
                            try:
                                if f.exists():
                                    f.unlink()
                            except Exception:
                                pass
    
                        if self.on_case_done:
                            self.on_case_done(case, result)
    
        except Exception as e:
            self.state.status = "FAILED"
            self.state.errors += 1
            self.state.end_time = time.time()
            self.sqlite_writer.save_campaign(self.state)
            raise

        self.state.end_time = time.time()
        total_time = max(self.state.end_time - start_time, 0.001)
        self.state.total_cases = cases_executed
        self.state.timeouts = timeouts_count
        self.state.exec_per_sec = round(cases_executed / total_time, 2)
        all_findings = self.triage_mgr.get_all_findings()
        self.state.unique_findings = len(all_findings)
        self.state.total_crashes = sum(f.occurrences for f in all_findings)
        self.state.status = "STOPPED" if self._stop_requested else "COMPLETED"

        self.sqlite_writer.save_campaign(self.state)
        return self.state
