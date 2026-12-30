"""Unit tests for fuzz engine coordination."""

from pathlib import Path
from sentinelfuzz.fuzzer import FuzzEngine
from sentinelfuzz.models import InputMode, TargetKind, TargetSpec


def test_fuzz_engine_generation_order(tmp_path: Path):
    script = tmp_path / "dummy.py"
    script.write_text("pass", encoding="utf-8")
    spec = TargetSpec(
        target_id="test_target",
        kind=TargetKind.PYTHON_CLI,
        root=tmp_path,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
    )

    engine = FuzzEngine(spec, seed=123)

    # First batch must be deterministic boundary cases
    case1 = engine.next_case()
    assert case1.generated_by == "boundary"
    assert case1.target_id == "test_target"

    # Drain deterministic boundary queue completely
    while engine._boundary_queue:
        c = engine.next_case()
        assert c.generated_by == "boundary"

    # Once boundary queue is exhausted, transitions to byte_mutator
    case_mut = engine.next_case()
    assert case_mut.generated_by == "byte_mutator"
    assert case_mut.mutation_operator == "mutate_bytes"
