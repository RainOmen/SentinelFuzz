import sys
from pathlib import Path
from typing import List
import pytest

_code_dir = Path(__file__).resolve().parent.parent.parent
if str(_code_dir) not in sys.path:
    sys.path.insert(0, str(_code_dir))

from sentinelfuzz.models import Finding, FindingKind
from verify_acceptance import audit_findings, verify_campaign_acceptance


def _make_mock_finding(
    target_id: str,
    kind: FindingKind,
    subtype: str,
    orig_succ: int = 3,
    orig_att: int = 3,
    min_succ: int = 3,
    min_att: int = 3,
    min_status: str = "MINIMIZED",
    stderr_snippet: str = "",
    wall_ms: float = 50.0,
    timed_out: bool = False,
    stack_frames: List = None,
) -> Finding:
    return Finding(
        finding_id=f"camp_test-F0001",
        campaign_id="camp_test",
        target_id=target_id,
        kind=kind,
        subtype=subtype,
        fingerprint_v1=f"fp_{target_id}_{subtype}",
        stack_frames=stack_frames or [{"filename": f"{target_id}.py", "lineno": 10, "function": "test"}],
        raw_evidence={
            "stderr_snippet": stderr_snippet,
            "wall_ms": wall_ms,
            "timed_out": timed_out,
        },
        first_seen=1.0,
        last_seen=2.0,
        original_repro_success=orig_succ,
        original_repro_attempts=orig_att,
        minimized_repro_success=min_succ,
        minimized_repro_attempts=min_att,
        minimization_status=min_status,
    )


def test_acceptance_passes_on_authentic_evidence():
    """Verify acceptance passes when all 4 targets have authentic stderr and stable 3/3 repro."""
    findings = [
        _make_mock_finding(
            target_id="exception_parser",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="ZeroDivisionError",
            stderr_snippet="ZeroDivisionError: division by zero\n  Traceback (most recent call last):",
        ),
        _make_mock_finding(
            target_id="recursion_demo",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="RecursionError",
            stderr_snippet="RecursionError: maximum recursion depth exceeded",
        ),
        _make_mock_finding(
            target_id="redos_demo",
            kind=FindingKind.HANG,
            subtype="HANG",
            wall_ms=1025.0,
            timed_out=True,
        ),
        _make_mock_finding(
            target_id="overflow_demo",
            kind=FindingKind.SANITIZER_FINDING,
            subtype="stack-buffer-overflow",
            stderr_snippet="==123==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x123",
        ),
    ]

    ok, status, errors = audit_findings(findings, is_linux=True)
    assert ok is True
    assert len(errors) == 0
    assert status["exception_parser"]["verified"] is True
    assert status["recursion_demo"]["verified"] is True
    assert status["redos_demo"]["verified"] is True
    assert status["overflow_demo"]["verified"] is True


def test_acceptance_fails_on_zero_reproduction():
    """Verify acceptance strictly rejects findings with 0/3 original reproduction."""
    findings = [
        _make_mock_finding(
            target_id="exception_parser",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="ZeroDivisionError",
            orig_succ=0,
            orig_att=3,
            stderr_snippet="ZeroDivisionError: division by zero",
        ),
        _make_mock_finding(
            target_id="recursion_demo",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="RecursionError",
            stderr_snippet="RecursionError: maximum recursion depth exceeded",
        ),
        _make_mock_finding(
            target_id="redos_demo",
            kind=FindingKind.HANG,
            subtype="HANG",
            wall_ms=1025.0,
            timed_out=True,
        ),
    ]

    ok, status, errors = audit_findings(findings, is_linux=False)
    assert ok is False
    assert any("exception_parser" in e and "Original input reproduction is unstable" in e for e in errors)


def test_acceptance_rejects_fewer_than_three_original_attempts():
    """Admission requires >= 3 original replay attempts: 1/1 and 2/2 must be rejected even if all successful."""
    for succ, att in ((1, 1), (2, 2)):
        findings = [
            _make_mock_finding(
                target_id="exception_parser",
                kind=FindingKind.PYTHON_EXCEPTION,
                subtype="ZeroDivisionError",
                orig_succ=succ,
                orig_att=att,
                stderr_snippet="ZeroDivisionError: division by zero",
            ),
        ]
        ok, status, errors = audit_findings(findings, is_linux=False)
        assert ok is False, f"{succ}/{att} must not pass admission"
        assert status["exception_parser"]["verified"] is False
        assert any(
            "exception_parser" in e and "Original input reproduction is unstable" in e and ">= 3 attempts" in e
            for e in errors
        ), f"error for {succ}/{att} must state the >= 3 attempts requirement"


def test_acceptance_rejects_partial_original_success():
    """2/3 original reproduction (flaky) must fail admission."""
    findings = [
        _make_mock_finding(
            target_id="exception_parser",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="ZeroDivisionError",
            orig_succ=2,
            orig_att=3,
            stderr_snippet="ZeroDivisionError: division by zero",
        ),
    ]
    ok, status, errors = audit_findings(findings, is_linux=False)
    assert ok is False
    assert status["exception_parser"]["verified"] is False


def test_acceptance_original_stable_boundary_matrix():
    """is_original_stable boundary matrix: only >= 3 attempts with full success passes."""
    from verify_acceptance import is_original_stable

    def finding_with(succ: int, att: int) -> Finding:
        return _make_mock_finding(
            target_id="exception_parser",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="ZeroDivisionError",
            orig_succ=succ,
            orig_att=att,
            stderr_snippet="ZeroDivisionError: division by zero",
        )

    assert is_original_stable(finding_with(3, 3)) is True
    assert is_original_stable(finding_with(4, 4)) is True
    assert is_original_stable(finding_with(0, 3)) is False
    assert is_original_stable(finding_with(2, 3)) is False
    assert is_original_stable(finding_with(1, 1)) is False
    assert is_original_stable(finding_with(2, 2)) is False
    assert is_original_stable(finding_with(0, 0)) is False


def test_acceptance_fails_on_incomplete_or_fake_evidence():
    """Verify acceptance fails when sanitizer stderr evidence is absent or falsified."""
    findings = [
        _make_mock_finding(
            target_id="exception_parser",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="ZeroDivisionError",
            stderr_snippet="ZeroDivisionError: division by zero",
        ),
        _make_mock_finding(
            target_id="recursion_demo",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="RecursionError",
            stderr_snippet="RecursionError: maximum recursion depth exceeded",
        ),
        _make_mock_finding(
            target_id="redos_demo",
            kind=FindingKind.HANG,
            subtype="HANG",
            wall_ms=1025.0,
            timed_out=True,
        ),
        # overflow_demo with fake/clean output (no AddressSanitizer)
        _make_mock_finding(
            target_id="overflow_demo",
            kind=FindingKind.SANITIZER_FINDING,
            subtype="stack-buffer-overflow",
            stderr_snippet="Normal execution completed without error",
        ),
    ]

    ok, status, errors = audit_findings(findings, is_linux=True)
    assert ok is False
    assert any("overflow_demo" in e and "No valid AddressSanitizer finding" in e for e in errors)


def test_acceptance_fails_on_wrong_fault_classification():
    """Verify acceptance fails when a generic non-zero exit is reported instead of expected flaw."""
    findings = [
        _make_mock_finding(
            target_id="exception_parser",
            kind=FindingKind.NONZERO_EXIT,
            subtype="exit_1",
            stderr_snippet="Error: bad argument",
        ),
        _make_mock_finding(
            target_id="recursion_demo",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="RecursionError",
            stderr_snippet="RecursionError: maximum recursion depth exceeded",
        ),
        _make_mock_finding(
            target_id="redos_demo",
            kind=FindingKind.HANG,
            subtype="HANG",
            wall_ms=1025.0,
            timed_out=True,
        ),
    ]

    ok, status, errors = audit_findings(findings, is_linux=False)
    assert ok is False
    assert any("exception_parser" in e and "No valid Python unhandled exception finding" in e for e in errors)


def test_acceptance_distinguishes_orig_and_minimized_reproduction():
    """Verify acceptance preserves original 3/3 stability even if minimized payload fails (e.g. ReDoS length drop)."""
    findings = [
        _make_mock_finding(
            target_id="exception_parser",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="ZeroDivisionError",
            stderr_snippet="ZeroDivisionError: division by zero",
        ),
        _make_mock_finding(
            target_id="recursion_demo",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="RecursionError",
            stderr_snippet="RecursionError: maximum recursion depth exceeded",
        ),
        # ReDoS: original 3/3, minimized 0/3 with MINIMIZATION_FAILED
        _make_mock_finding(
            target_id="redos_demo",
            kind=FindingKind.HANG,
            subtype="HANG",
            orig_succ=3,
            orig_att=3,
            min_succ=0,
            min_att=3,
            min_status="MINIMIZATION_FAILED",
            wall_ms=1025.0,
            timed_out=True,
        ),
    ]

    ok, status, errors = audit_findings(findings, is_linux=False)
    assert ok is True
    red_detail = status["redos_demo"]["details"][0]
    assert red_detail["original_repro"] == "3/3"
    assert red_detail["minimized_repro"] == "0/3"
    assert red_detail["minimization_status"] == "MINIMIZATION_FAILED"


def test_verify_campaign_acceptance_missing_db(tmp_path: Path):
    """Verify verify_campaign_acceptance returns False on non-existent database."""
    missing_db = tmp_path / "non_existent.sqlite3"
    assert verify_campaign_acceptance(missing_db, tmp_path) is False


def test_acceptance_audits_todo_api_authenticity():
    """Verify acceptance audits Todo REST API findings for authentic server frames and 3/3 repro."""
    base_findings = [
        _make_mock_finding(
            target_id="exception_parser",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="ZeroDivisionError",
            stderr_snippet="ZeroDivisionError: division by zero",
        ),
        _make_mock_finding(
            target_id="recursion_demo",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="RecursionError",
            stderr_snippet="RecursionError: maximum recursion depth exceeded",
        ),
        _make_mock_finding(
            target_id="redos_demo",
            kind=FindingKind.HANG,
            subtype="HANG",
            wall_ms=1025.0,
            timed_out=True,
        ),
    ]

    # Valid authentic todo_api finding
    valid_todo = _make_mock_finding(
        target_id="todo_api",
        kind=FindingKind.HTTP_5XX,
        subtype="ZeroDivisionError",
        stack_frames=[{"file": "vulnerable_targets/todo_api/server.py", "line": 95, "function": "create_todo"}],
        stderr_snippet="ZeroDivisionError: division by zero in server.py",
        orig_succ=3,
        orig_att=3,
    )

    ok, status, errors = audit_findings(base_findings + [valid_todo], is_linux=False)
    assert ok is True
    assert status["todo_api"]["verified"] is True
    assert status["todo_api"]["details"][0]["original_repro"] == "3/3"

    # Flaky todo_api finding (1/3 repro) -> should fail
    flaky_todo = _make_mock_finding(
        target_id="todo_api",
        kind=FindingKind.HTTP_5XX,
        subtype="ZeroDivisionError",
        stack_frames=[{"file": "vulnerable_targets/todo_api/server.py", "line": 95, "function": "create_todo"}],
        orig_succ=1,
        orig_att=3,
    )
    ok_flaky, _, errors_flaky = audit_findings(base_findings + [flaky_todo], is_linux=False)
    assert ok_flaky is False
    assert any("todo_api" in e and "unstable" in e for e in errors_flaky)

    # Missing server.py frame -> should fail
    fake_frame_todo = _make_mock_finding(
        target_id="todo_api",
        kind=FindingKind.HTTP_5XX,
        subtype="ZeroDivisionError",
        stack_frames=[{"file": "other_file.py", "line": 1, "function": "foo"}],
        orig_succ=3,
        orig_att=3,
    )
    ok_fake, _, errors_fake = audit_findings(base_findings + [fake_frame_todo], is_linux=False)
    assert ok_fake is False
    assert any("todo_api" in e and "No valid HTTP_5XX finding" in e for e in errors_fake)


def test_verify_campaign_acceptance_full_e2e_linux_and_windows(tmp_path: Path):
    """Verify verify_campaign_acceptance runs end-to-end on SQLite DB with all 5 targets for both Linux and Windows."""
    from sentinelfuzz.models import CampaignState
    from sentinelfuzz.storage import SqliteWriter

    db_path = tmp_path / "sentinelfuzz.sqlite3"
    writer = SqliteWriter(db_path)
    state = CampaignState(
        campaign_id="camp_e2e",
        target_ids=["exception_parser", "recursion_demo", "redos_demo", "overflow_demo", "todo_api"],
        status="COMPLETED",
        total_cases=50,
    )
    writer.save_campaign(state)

    findings = [
        _make_mock_finding(
            target_id="exception_parser",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="ZeroDivisionError",
            stderr_snippet="ZeroDivisionError: division by zero\n  Traceback (most recent call last):",
        ),
        _make_mock_finding(
            target_id="recursion_demo",
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype="RecursionError",
            stderr_snippet="RecursionError: maximum recursion depth exceeded",
        ),
        _make_mock_finding(
            target_id="redos_demo",
            kind=FindingKind.HANG,
            subtype="HANG",
            wall_ms=1025.0,
            timed_out=True,
        ),
        _make_mock_finding(
            target_id="overflow_demo",
            kind=FindingKind.SANITIZER_FINDING,
            subtype="AddressSanitizer: stack-buffer-overflow",
            stderr_snippet="ERROR: AddressSanitizer: stack-buffer-overflow on address",
        ),
        _make_mock_finding(
            target_id="todo_api",
            kind=FindingKind.HTTP_5XX,
            subtype="ZeroDivisionError",
            stack_frames=[{"file": "vulnerable_targets/todo_api/server.py", "line": 95, "function": "create_todo"}],
            stderr_snippet="ZeroDivisionError: division by zero in server.py",
        ),
    ]
    for idx, f in enumerate(findings, 1):
        f.campaign_id = "camp_e2e"
        f.finding_id = f"camp_e2e-F{idx:04d}"
        writer.save_finding(f)

    # Test Linux audit
    ok_linux = verify_campaign_acceptance(db_path, tmp_path, target_platform="linux", require_todo_api=True)
    assert ok_linux is True
    assert (tmp_path / "ACCEPTANCE_SUMMARY.md").exists()
    assert (tmp_path / "ACCEPTANCE_SUMMARY.json").exists()

    # Test Windows audit
    ok_windows = verify_campaign_acceptance(db_path, tmp_path, target_platform="windows", require_todo_api=True)
    assert ok_windows is True
