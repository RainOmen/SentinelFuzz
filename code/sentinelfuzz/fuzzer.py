"""Fuzzing engine managing generation phases, seeds, and test case production."""

import random
import time
import uuid
from typing import List, Optional
from sentinelfuzz.corpus import CorpusStore, hash_payload
from sentinelfuzz.models import InputMode, TargetSpec, TestCase
from sentinelfuzz.mutators import boundary_cases, mutate_bytes


class FuzzEngine:
    """Orchestrates test case generation across deterministic boundary and stochastic mutation phases."""

    def __init__(self, spec: TargetSpec, seed: int = 42) -> None:
        self.spec = spec
        self.seed = seed
        self.rng = random.Random(seed)
        self.corpus = CorpusStore()

        # Load initial seeds if provided in spec
        initial_payloads: List[bytes] = []
        for seed_path in spec.seeds:
            if seed_path.exists() and seed_path.is_file():
                try:
                    payload = seed_path.read_bytes()
                    initial_payloads.append(payload)
                except Exception:
                    pass

        # If no seeds provided, use default sample
        if not initial_payloads:
            initial_payloads.append(b"initial_seed_123")

        # Register initial seeds in corpus
        for p in initial_payloads:
            cid = f"seed_{uuid.uuid4().hex[:8]}"
            tc = TestCase(
                case_id=cid,
                target_id=spec.target_id,
                payload=p,
                payload_sha256=hash_payload(p),
                payload_size=len(p),
                input_mode=spec.input_mode,
                generated_by="seed",
                creation_time=time.time(),
            )
            self.corpus.add(tc, interesting=True)

        # Generate deterministic boundary queue: test initial seeds first, then boundary variations
        self._boundary_queue: List[bytes] = []
        for p in initial_payloads:
            self._boundary_queue.append(p)
        for p in initial_payloads:
            self._boundary_queue.extend(boundary_cases(p))

        self._case_counter = 0

    def next_case(self) -> TestCase:
        """Produce the next test case in the fuzzing campaign."""
        self._case_counter += 1
        now = time.time()
        sub_seed = self.rng.randint(0, 2**31 - 1)

        # Phase 1: Deterministic boundary queue
        if self._boundary_queue:
            payload = self._boundary_queue.pop(0)
            cid = f"case_det_{self._case_counter:05d}"
            case = TestCase(
                case_id=cid,
                target_id=self.spec.target_id,
                payload=payload,
                payload_sha256=hash_payload(payload),
                payload_size=len(payload),
                input_mode=self.spec.input_mode,
                generated_by="boundary",
                rng_seed=sub_seed,
                creation_time=now,
            )
            self.corpus.add(case)
            return case

        # Phase 2: Stochastic mutation of corpus
        parent = self.corpus.choose_seed(self.rng)
        parent_payload = parent.payload if parent else b"default"
        parent_id = parent.case_id if parent else None

        mutated = mutate_bytes(
            payload=parent_payload,
            rng=self.rng,
            max_size=self.spec.limits.max_input_bytes,
        )

        cid = f"case_mut_{self._case_counter:05d}"
        case = TestCase(
            case_id=cid,
            target_id=self.spec.target_id,
            parent_id=parent_id,
            mutation_operator="mutate_bytes",
            payload=mutated,
            payload_sha256=hash_payload(mutated),
            payload_size=len(mutated),
            input_mode=self.spec.input_mode,
            generated_by="byte_mutator",
            rng_seed=sub_seed,
            creation_time=now,
        )
        self.corpus.add(case)
        return case

    def report_interesting(self, case: TestCase) -> None:
        """Tag a testcase as interesting so the mutator will prioritize it."""
        self.corpus.add(case, interesting=True)
