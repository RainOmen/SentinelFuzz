"""Corpus management and seed provenance tracking."""

import hashlib
import random
from typing import Dict, List, Optional
from sentinelfuzz.models import InputMode, TestCase


def hash_payload(payload: bytes) -> str:
    """Calculate SHA-256 hash of byte payload."""
    return hashlib.sha256(payload).hexdigest()


class CorpusStore:
    """Storage and selection pool for fuzzing seeds with lineage tracking."""

    def __init__(self) -> None:
        self._cases: Dict[str, TestCase] = {}  # case_id -> TestCase
        self._payload_hashes: Dict[str, str] = {}  # sha256 -> case_id
        self._interesting_case_ids: List[str] = []

    def add(self, case: TestCase, interesting: bool = False) -> bool:
        """Add a test case to the corpus. Returns True if payload is newly discovered."""
        if case.payload_sha256 in self._payload_hashes:
            return False

        self._cases[case.case_id] = case
        self._payload_hashes[case.payload_sha256] = case.case_id
        if interesting or len(self._interesting_case_ids) == 0:
            self._interesting_case_ids.append(case.case_id)
        return True

    def get(self, case_id: str) -> Optional[TestCase]:
        """Retrieve a testcase by ID."""
        return self._cases.get(case_id)

    def choose_seed(self, rng: random.Random) -> Optional[TestCase]:
        """Choose a seed testcase for mutation, favoring interesting seeds."""
        if not self._cases:
            return None

        # 70% probability to pick from interesting seeds, 30% from general corpus
        if self._interesting_case_ids and (rng.random() < 0.7 or len(self._cases) == len(self._interesting_case_ids)):
            cid = rng.choice(self._interesting_case_ids)
            return self._cases.get(cid)

        all_ids = list(self._cases.keys())
        return self._cases[rng.choice(all_ids)]

    def size(self) -> int:
        return len(self._cases)

    def all_cases(self) -> List[TestCase]:
        return list(self._cases.values())
