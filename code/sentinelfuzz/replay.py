"""Replay engine for verifying finding reproducibility and stability."""

import tempfile
import time
from pathlib import Path
from typing import Tuple

from sentinelfuzz.adapters.base import TargetAdapter
from sentinelfuzz.detector import classify_result
from sentinelfuzz.models import Finding, TargetSpec, TestCase
from sentinelfuzz.runner import execute_case
from sentinelfuzz.triage import compute_fingerprint


def replay_finding(
    finding: Finding,
    spec: TargetSpec,
    adapter: TargetAdapter,
    payload: bytes,
    attempts: int = 3,
    is_minimized: bool = False,
) -> Tuple[int, int, bool]:
    """Replay finding payload for N attempts under identical conditions.
    
    Returns (success_count, attempts, is_stable).
    """
    success_count = 0

    with tempfile.TemporaryDirectory(prefix="sf_replay_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        launch_spec = adapter.prepare(spec)

        for i in range(attempts):
            case_tmp = tmp_dir / f"replay_{i}"
            case_tmp.mkdir(parents=True, exist_ok=True)

            case = TestCase(
                case_id=f"repro_{finding.finding_id}_{i}",
                target_id=spec.target_id,
                payload=payload,
                payload_sha256=finding.original_input_sha256,
                payload_size=len(payload),
                input_mode=spec.input_mode,
                generated_by="replay",
                creation_time=time.time(),
            )

            binding = adapter.encode_case(case, spec, case_tmp)
            result = execute_case(launch_spec, binding, case, spec.target_id)
            detection = classify_result(result, adapter.normalize_result(result))

            # Strict comparison using normalized failure fingerprint
            if detection.kind is not None:
                cand_fp = compute_fingerprint(
                    target_id=spec.target_id,
                    kind=detection.kind,
                    subtype=detection.subtype,
                    normalized_stack=detection.normalized_stack,
                )
                if cand_fp == finding.fingerprint_v1:
                    success_count += 1
                elif detection.kind == finding.kind:
                    # Low-confidence behavioral match (same fault kind, but different subtype, stack, or fingerprint)
                    # Recorded for diagnostic observation, but NOT counted as exact fingerprint reproduction
                    note = f"Observed low-confidence behavioral match during replay (kind={detection.kind}, cand_subtype={detection.subtype}, target_subtype={finding.subtype})."
                    if note not in finding.limitations:
                        finding.limitations.append(note)

            for f in binding.temp_files:
                try:
                    if f.exists():
                        f.unlink()
                except Exception:
                    pass

    if is_minimized:
        finding.minimized_repro_success = success_count
        finding.minimized_repro_attempts = attempts
    else:
        finding.original_repro_success = success_count
        finding.original_repro_attempts = attempts

    finding.repro_success = success_count
    finding.repro_attempts = attempts
    is_stable = (success_count == attempts and attempts > 0)
    return success_count, attempts, is_stable
