"""Unit tests for corpus store and deduplication."""

import random
from sentinelfuzz.corpus import CorpusStore, hash_payload
from sentinelfuzz.models import TestCase


def test_corpus_store_deduplication():
    store = CorpusStore()
    tc1 = TestCase(
        case_id="c1",
        target_id="t1",
        payload=b"same_payload",
        payload_sha256=hash_payload(b"same_payload"),
        payload_size=12,
        creation_time=0.0,
    )
    tc2 = TestCase(
        case_id="c2",
        target_id="t1",
        payload=b"same_payload",
        payload_sha256=hash_payload(b"same_payload"),
        payload_size=12,
        creation_time=1.0,
    )
    tc3 = TestCase(
        case_id="c3",
        target_id="t1",
        payload=b"different_payload",
        payload_sha256=hash_payload(b"different_payload"),
        payload_size=17,
        creation_time=2.0,
    )

    assert store.add(tc1) is True
    assert store.add(tc2) is False  # duplicate payload rejected
    assert store.add(tc3) is True
    assert store.size() == 2


def test_corpus_choose_seed():
    store = CorpusStore()
    tc1 = TestCase(
        case_id="c1",
        target_id="t1",
        payload=b"p1",
        payload_sha256=hash_payload(b"p1"),
        payload_size=2,
        creation_time=0.0,
    )
    store.add(tc1, interesting=True)

    rng = random.Random(42)
    chosen = store.choose_seed(rng)
    assert chosen is not None
    assert chosen.case_id == "c1"
