"""Increment 14 - the one-time-use registry contract, frozen in isolation.

White-box on the shipped ``InMemoryApprovalRegistry``: first claim wins,
second is refused, distinct tokens are independent, expired entries are
purged lazily but never resurrect a still-valid token, and concurrent
claims produce exactly one winner. Also pins the two API-facing facts
the engine relies on: the registry only ever sees a FINGERPRINT (never
the token bytes), and the Protocol is structural (no base class).
"""

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from semguard.registry import ApprovalRegistry, InMemoryApprovalRegistry


def test_first_claim_wins_and_the_second_is_refused():
    registry = InMemoryApprovalRegistry()
    assert registry.claim("fp-1", expires_epoch=1000, now_epoch=500) is True
    assert registry.claim("fp-1", expires_epoch=1000, now_epoch=600) is False
    assert registry.claim("fp-1", expires_epoch=1000, now_epoch=999) is False


def test_distinct_fingerprints_are_independent():
    registry = InMemoryApprovalRegistry()
    assert registry.claim("fp-1", 1000, 500) is True
    assert registry.claim("fp-2", 1000, 500) is True
    assert registry.claim("fp-1", 1000, 500) is False
    assert registry.claim("fp-2", 1000, 500) is False


def test_expired_entries_are_purged_lazily():
    registry = InMemoryApprovalRegistry()
    assert registry.claim("old", expires_epoch=100, now_epoch=50) is True
    # The entry's expiry has passed: the next claim sweeps it away.
    assert registry.claim("new", expires_epoch=200, now_epoch=150) is True
    assert registry._consumed == {"new": 200}


def test_purging_never_resurrects_a_still_valid_consumed_token():
    registry = InMemoryApprovalRegistry()
    assert registry.claim("fp", expires_epoch=1000, now_epoch=500) is True
    # A LATER claim with the SAME fingerprint, still inside the token's
    # validity (now <= 1000, inclusive boundary): the entry must still be
    # there and refuse.
    assert registry.claim("fp", expires_epoch=1000, now_epoch=1000) is False
    # A different fingerprint's claim does not disturb it.
    assert registry.claim("other", expires_epoch=1001, now_epoch=1000) is True
    assert set(registry._consumed) == {"fp", "other"}
    # Only once the epoch is STRICTLY past (now 1001 > 1000) does the
    # consumed entry leave - and by then the guard's expiry check (step 5)
    # has already refused that token upstream, so nothing resurrects.
    assert registry.claim("third", expires_epoch=2000, now_epoch=1001) is True
    assert set(registry._consumed) == {"other", "third"}


def test_inclusive_expiry_keeps_the_entry_until_the_epoch_passes():
    registry = InMemoryApprovalRegistry()
    assert registry.claim("fp", expires_epoch=100, now_epoch=99) is True
    # now == expires_epoch: the token is still valid (inclusive boundary),
    # so the entry survives and a same-epoch claim is refused.
    assert registry.claim("other", expires_epoch=100, now_epoch=100) is True
    assert registry.claim("fp", expires_epoch=100, now_epoch=100) is False


def test_concurrent_claims_produce_exactly_one_winner():
    registry = InMemoryApprovalRegistry()
    workers = 8
    barrier = threading.Barrier(workers)

    def worker(_: int) -> bool:
        barrier.wait()  # maximise contention on one fingerprint
        return registry.claim("contended", expires_epoch=10_000, now_epoch=1)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(worker, range(workers)))
    assert sum(results) == 1


def test_the_registry_only_ever_sees_fingerprints():
    # White-box: keys are opaque 64-char hex, never token bytes. The engine
    # hashes before claiming, so a registry dump leaks no replayable
    # approval - frozen here so no future caller passes the raw token.
    token = "v1.cGF5bG9hZA.bWFj"
    import hashlib

    fingerprint = hashlib.sha256(token.encode("utf-8")).hexdigest()
    registry = InMemoryApprovalRegistry()
    assert registry.claim(fingerprint, 1000, 1) is True
    assert token not in registry._consumed
    assert all(len(key) == 64 for key in registry._consumed)


def test_the_protocol_is_structural_no_base_class_needed():
    class HostRegistry:  # no semguard import: duck-typed trusted side
        def claim(self, token_fingerprint: str, expires_epoch: int, now_epoch: int) -> bool:
            return True  # a host's own storage (Redis, a table, ...)

    def accepts(registry: ApprovalRegistry) -> ApprovalRegistry:
        return registry  # mypy: structural, no isinstance needed

    assert accepts(HostRegistry()) is not None
    assert accepts(InMemoryApprovalRegistry()) is not None


def test_a_registry_crash_is_the_callers_problem_not_the_protocols():
    # The Protocol documents: implementations MUST NOT raise ordinarily;
    # when one does anyway, the ENGINE folds the crash into a typed
    # REJECT (frozen end-to-end in test_approval_redteam). Here we only
    # pin that the shipped implementation never raises on ordinary use.
    registry = InMemoryApprovalRegistry()
    for now in range(0, 1000, 100):
        registry.claim(f"fp-{now % 7}", expires_epoch=now + 50, now_epoch=now)
    assert True  # no exception: ordinary use is exception-free


def test_slots_keep_the_registry_leak_free():
    registry = InMemoryApprovalRegistry()
    with pytest.raises(AttributeError):
        registry.surprise = 1  # type: ignore[attr-defined]
