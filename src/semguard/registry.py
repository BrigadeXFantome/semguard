"""One-time-use registry for approval tokens (increment 14).

Increment 8 left the guard stateless ON PURPOSE and documented the hole:
inside its TTL a valid approved record resumed as many times as the host
let it. Increment 14 closes that hole without moving guard state
in-house - the host owns the state and hands it to the guard.

``ApprovalRegistry`` is the contract (a typing Protocol - structural, no
base class to import, no semguard dependency for the host):

    claim(token_fingerprint, expires_epoch, now_epoch) -> bool

- ATOMIC test-and-set: ``True`` means "this fingerprint was not consumed
  yet and is now"; ``False`` means "already consumed". Two concurrent
  resumes of the same approval must see exactly one ``True`` - the host
  guarantees the atomicity (a lock, a database row, Redis SETNX...);
- the guard only ever stores the SHA-256 FINGERPRINT of the token,
  never the token itself: an entry is inert material (it can verify
  nothing and mint nothing), so a registry that ends up in a log dump
  leaks no replayable approval;
- ``expires_epoch`` rides along so a durable registry can size its TTL
  (Redis EX, a purge job) instead of holding entries forever;
- ``now_epoch`` lets the implementation garbage-collect lazily.

Durability is the host's choice. The shipped ``InMemoryApprovalRegistry``
is process-local: a restart forgets the consumed set, and a forgotten
consumption is fail-open - a host that survives restarts or spans
processes implements the protocol against durable storage instead. That
restart gap is a deployment decision, documented here rather than hidden.

The guard's side of the contract (engine/approval.py, step 8): the
claim runs LAST, after every check that can refuse the resume, so a
refused resume never burns a token - only the verdict that releases
executable SQL consumes it. A denial never consumes (it is timeless and
idempotent by design); a STALE or rule-refused resume does not either.

Purge semantics of the shipped in-memory registry: a consumed entry whose
expiry has passed (``expires_epoch < now_epoch``) is dropped at the next
claim. That can never resurrect a consumed token: the guard's expiry
check (step 5) refuses an expired token BEFORE the claim, so an entry is
only purged once its token can no longer reach the registry.
"""

from __future__ import annotations

import threading
from typing import Protocol

__all__ = ["ApprovalRegistry", "InMemoryApprovalRegistry"]


class ApprovalRegistry(Protocol):
    """The host-owned state that makes an approval single-use.

    Trust boundary: the registry is TRUSTED SIDE, exactly like the
    ``ApprovalKey`` - a registry that lies (claiming ``True`` forever)
    voids one-time-use the same way a leaked key voids signatures, and
    the guard cannot defend against the host's own infrastructure. The
    guard does its half: it claims exactly once, at the last responsible
    moment, with a fingerprint that is useless outside this flow.
    """

    def claim(self, token_fingerprint: str, expires_epoch: int, now_epoch: int) -> bool:
        """Atomically mark ``token_fingerprint`` consumed.

        Returns ``True`` when this call is the first claim (the approval
        may execute exactly once), ``False`` when the fingerprint was
        already consumed (the resume must be refused as a replay). An
        implementation MUST NOT raise on ordinary operation; if it does,
        the guard folds the crash into a typed REJECT (fail-closed, the
        query never executes).
        """
        ...  # pragma: no cover - protocol signature only


class InMemoryApprovalRegistry:
    """Process-local registry: thread-safe, lazily purged.

    Good for tests, demos and single-process hosts. A host that survives
    restarts or serves from several processes implements the
    ``ApprovalRegistry`` protocol against durable storage instead - the
    restart gap is fail-open (a consumed token forgotten by a restart
    resumes once more inside its TTL), so durability is a deployment
    decision, not a detail.
    """

    __slots__ = ("_consumed", "_lock")

    _consumed: dict[str, int]  # fingerprint -> expires_epoch

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._consumed = {}

    def claim(self, token_fingerprint: str, expires_epoch: int, now_epoch: int) -> bool:
        with self._lock:
            # Lazy purge, under the same lock as the claim: an expired
            # entry leaves before the membership test below, so the map
            # stays bounded without a background thread. Only entries
            # strictly past their epoch go - the expiry check (step 5)
            # already refuses those tokens upstream, so purging them can
            # never un-consume a token that could still reach the claim.
            if any(exp < now_epoch for exp in self._consumed.values()):
                self._consumed = {
                    fp: exp for fp, exp in self._consumed.items() if exp >= now_epoch
                }
            if token_fingerprint in self._consumed:
                return False
            self._consumed[token_fingerprint] = expires_epoch
            return True
