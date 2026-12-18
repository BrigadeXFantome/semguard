"""Increment 8 - approval flow: nominal mint/resume, determinism, contracts.

The happy path, end to end: an agent's bypass query mints a SIGNED pending
action; a human approves it; the exact approved bytes execute once, and the
audit trace carries who decided, when, and for which original request.
Everything here runs on fixed clocks (no wall clock anywhere) so the flow
is reproducible byte for byte.
"""

from datetime import datetime, timedelta

import pytest
from conftest import (
    APPROVAL_SECRET,
    MINT_AT,
    RESUME_AT,
    approver,
    mint,
    propose,
    resume,
)
from pydantic import ValidationError

from semguard.approval import ApprovalAuthority, ApprovalKey
from semguard.contracts import (
    ApprovalDecision,
    GuardPolicy,
    PendingAction,
    RiskLevel,
    VerdictStatus,
)
from semguard.engine import evaluate
from semguard.registry import InMemoryApprovalRegistry

# A query needing no rewrite under bypass: the pending action binds the
# actor's own bytes, and the resume path re-runs the rules on them.
GUARDED_SQL = "SELECT id FROM users WHERE deleted_at IS NULL LIMIT 100"


def test_mint_stamps_a_signed_token_and_its_expiry(catalog):
    verdict = mint(catalog, GUARDED_SQL)
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED
    pending = verdict.pending_action
    assert pending is not None
    assert pending.approval_token is not None
    assert pending.approval_token.startswith("v1.")
    assert pending.expires_at == MINT_AT + timedelta(seconds=3600)
    assert any("approval token minted" in note for note in verdict.trace.notes)


def test_without_an_authority_the_pending_action_stays_unsigned(catalog):
    # V0.1 shape, frozen: no authority on evaluate -> no token, no expiry,
    # and the host binds the approval itself.
    verdict = evaluate(propose(GUARDED_SQL, bypass_tenant=True, actor_id="agent-7"), catalog)
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED
    pending = verdict.pending_action
    assert pending is not None
    assert pending.approval_token is None
    assert pending.expires_at is None


def test_unsigned_pending_cannot_enter_the_flow(catalog):
    unsigned = evaluate(propose(GUARDED_SQL, bypass_tenant=True, actor_id="agent-7"), catalog)
    verdict = resume(catalog, unsigned)
    assert verdict.status is VerdictStatus.REJECT
    assert verdict.violations[0].code.value == "APPROVAL_INVALID"
    assert "no signed token" in verdict.violations[0].message
    assert verdict.trace.approver is not None  # the identity is audited anyway


def test_approved_resume_executes_the_approved_bytes(catalog):
    minted = mint(catalog, GUARDED_SQL)
    pending = minted.pending_action

    verdict = resume(catalog, minted)
    assert verdict.status is VerdictStatus.ALLOW
    assert verdict.executable
    assert verdict.sql == pending.sql  # the approved bytes, unchanged
    assert verdict.violations == ()
    assert verdict.changes == ()
    assert verdict.pending_action is None
    assert verdict.clarification is None


def test_resume_trace_carries_approver_and_original_request(catalog):
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(catalog, minted)
    assert verdict.trace.approver == approver(RESUME_AT)
    assert verdict.trace.approved_request_id == "req-1"
    assert "executed under human approval" in verdict.trace.notes[-1]
    assert "rev-42" in verdict.trace.notes[-1]
    assert "req-1" in verdict.trace.notes[-1]


def test_resume_keeps_the_approved_risk_floor(catalog):
    verdict = resume(catalog, mint(catalog, GUARDED_SQL))
    assert verdict.trace.risk_level is RiskLevel.HIGH


def test_denied_resume_rejects_and_audits_the_denier(catalog):
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(catalog, minted, decision=ApprovalDecision.DENIED)
    assert verdict.status is VerdictStatus.REJECT
    assert not verdict.executable
    assert verdict.violations[0].code.value == "APPROVAL_DENIED"
    assert verdict.violations[0].risk is RiskLevel.HIGH  # the denied action's class
    assert verdict.trace.approver == approver(RESUME_AT)
    assert verdict.trace.approved_request_id == "req-1"


def test_denial_is_timeless_even_past_expiry(catalog):
    # a denial is honored no matter how much time passed: nothing that a
    # human refused may later turn executable by waiting.
    minted = mint(catalog, GUARDED_SQL, ttl=60)
    verdict = resume(catalog, minted, decision=ApprovalDecision.DENIED, at=RESUME_AT)
    assert verdict.violations[0].code.value == "APPROVAL_DENIED"


def test_expiry_boundary_is_inclusive(catalog):
    minted = mint(catalog, GUARDED_SQL, ttl=60)  # expires at 12:01:00
    verdict = resume(catalog, minted, at=MINT_AT + timedelta(seconds=60))
    assert verdict.status is VerdictStatus.ALLOW


def test_mint_is_deterministic_and_request_bound(catalog):
    a = mint(catalog, GUARDED_SQL).pending_action
    b = mint(catalog, GUARDED_SQL).pending_action
    c = mint(catalog, GUARDED_SQL, request_id="req-other").pending_action
    assert a is not None and b is not None and c is not None
    assert a.approval_token == b.approval_token  # same inputs -> same token
    assert a.approval_token != c.approval_token  # bound to the request


def test_resume_is_deterministic(catalog):
    minted = mint(catalog, GUARDED_SQL)
    first = resume(catalog, minted)
    second = resume(catalog, minted)
    assert first.status is second.status
    assert first.sql == second.sql
    assert first.trace.notes == second.trace.notes
    assert first.trace.approver == second.trace.approver
    assert first.trace.rules_triggered == second.trace.rules_triggered


def test_replay_within_ttl_executes_again_when_one_time_use_is_off(catalog):
    # Default-off compatibility (increment 14): without the switch and
    # without a registry, an approved record still resumes as often as
    # presented, inside its TTL - byte-for-byte the pre-increment
    # behaviour. Arming the switch (below) is what buys single execution.
    minted = mint(catalog, GUARDED_SQL)
    assert resume(catalog, minted).status is VerdictStatus.ALLOW
    assert resume(catalog, minted).status is VerdictStatus.ALLOW


# --------------------------------------------------------------------------- #
# One-time-use (increment 14): an armed policy plus a registry
# --------------------------------------------------------------------------- #
OTU = GuardPolicy(approval_one_time_use=True)


def test_one_time_use_resumes_exactly_once(catalog):
    minted = mint(catalog, GUARDED_SQL, policy=OTU)
    registry = InMemoryApprovalRegistry()
    first = resume(catalog, minted, policy=OTU, registry=registry)
    assert first.status is VerdictStatus.ALLOW
    assert first.sql == GUARDED_SQL
    replay = resume(catalog, minted, policy=OTU, registry=registry)
    assert replay.status is VerdictStatus.REJECT
    violation = replay.violations[0]
    assert violation.code.value == "APPROVAL_REPLAY"
    assert violation.risk is RiskLevel.HIGH
    assert "fresh approval" in violation.hint
    # the replay verdict is a resume verdict: the approver still rides
    assert replay.trace.approver is not None


def test_one_time_use_consumption_rides_in_the_allow_trace(catalog):
    minted = mint(catalog, GUARDED_SQL, policy=OTU)
    verdict = resume(catalog, minted, policy=OTU, registry=InMemoryApprovalRegistry())
    assert verdict.status is VerdictStatus.ALLOW
    assert any("single-use approval consumed" in note for note in verdict.trace.notes)
    # and the ordinary approval note is still there
    assert any("executed under human approval" in note for note in verdict.trace.notes)


def test_one_time_use_two_distinct_tokens_are_independent(catalog):
    registry = InMemoryApprovalRegistry()
    first = mint(catalog, GUARDED_SQL, policy=OTU, request_id="req-a")
    second = mint(catalog, GUARDED_SQL, policy=OTU, request_id="req-b")
    assert resume(catalog, first, policy=OTU, registry=registry).status is VerdictStatus.ALLOW
    assert resume(catalog, second, policy=OTU, registry=registry).status is VerdictStatus.ALLOW


def test_one_time_use_refusals_never_burn_the_token(catalog):
    minted = mint(catalog, GUARDED_SQL, policy=OTU)
    registry = InMemoryApprovalRegistry()
    # A STALE resume (policy drifted) is a refusal: it must NOT consume.
    drifted = GuardPolicy(approval_one_time_use=True, approval_cost_over=0)
    stale = resume(catalog, minted, policy=drifted, registry=registry)
    assert stale.violations[0].code.value == "APPROVAL_STALE"
    # Policy restored: the approval is whole and executes - once.
    ok = resume(catalog, minted, policy=OTU, registry=registry)
    assert ok.status is VerdictStatus.ALLOW
    replay = resume(catalog, minted, policy=OTU, registry=registry)
    assert replay.violations[0].code.value == "APPROVAL_REPLAY"


def test_one_time_use_expiry_precedes_the_replay_check(catalog):
    minted = mint(catalog, GUARDED_SQL, policy=OTU, ttl=60)  # expires 12:01
    registry = InMemoryApprovalRegistry()
    at_half = resume(
        catalog, minted, policy=OTU, registry=registry, at=MINT_AT + timedelta(seconds=30)
    )
    assert at_half.status is VerdictStatus.ALLOW
    expired_replay = resume(catalog, minted, policy=OTU, registry=registry)  # 12:30
    # The fixed order: the expiry check (step 5) names the true grievance
    # before the replay check (step 8) ever runs.
    assert expired_replay.violations[0].code.value == "APPROVAL_EXPIRED"


def test_expired_approval_is_refused(catalog):
    minted = mint(catalog, GUARDED_SQL, ttl=60)  # expires 12:01:00
    verdict = resume(catalog, minted, at=RESUME_AT)  # 12:30
    assert verdict.status is VerdictStatus.REJECT
    assert verdict.violations[0].code.value == "APPROVAL_EXPIRED"
    assert "expired at" in verdict.violations[0].message
    assert verdict.trace.approver is not None


# --------------------------------------------------------------------------- #
# Contract-level fail-closed checks
# --------------------------------------------------------------------------- #
def _pending_kwargs():
    return {
        "sql": "SELECT 1",
        "reasons": ("bypass_tenant is active",),
        "risk_level": RiskLevel.HIGH,
    }


def test_pending_action_rejects_half_a_token():
    with pytest.raises(ValidationError):
        PendingAction(approval_token="v1.a.b", **_pending_kwargs())


def test_pending_action_rejects_naive_expiry():
    with pytest.raises(ValidationError):
        PendingAction(
            approval_token="v1.a.b",
            expires_at=datetime(2026, 12, 17, 12, 0),
            **_pending_kwargs(),
        )


def test_approver_context_rejects_naive_datetime():
    with pytest.raises(ValidationError):
        approver(datetime(2026, 12, 17, 12, 0))


def test_authority_rejects_naive_clock_and_bad_ttl():
    key = ApprovalKey(APPROVAL_SECRET)
    with pytest.raises(ValueError, match="timezone"):
        ApprovalAuthority(key, 60, datetime(2026, 12, 17, 12, 0))
    with pytest.raises(ValueError, match="ttl_seconds"):
        ApprovalAuthority(key, 0, MINT_AT)


def test_key_rejects_short_and_string_secrets():
    with pytest.raises(ValueError, match="at least 16"):
        ApprovalKey(b"short")
    with pytest.raises(TypeError, match="bytes"):
        ApprovalKey("0123456789abcdef")  # type: ignore[arg-type]


def test_key_repr_hides_the_secret_and_key_is_immutable():
    key = ApprovalKey(APPROVAL_SECRET)
    assert repr(key) == "ApprovalKey(<redacted>)"
    assert repr(key) not in APPROVAL_SECRET.decode("ascii", "replace")
    assert APPROVAL_SECRET.decode("ascii", "replace") not in repr(key)
    with pytest.raises(AttributeError, match="immutable"):
        key._secret = b"x" * 32


def test_key_equality_hashability_and_generate():
    a = ApprovalKey(APPROVAL_SECRET)
    b = ApprovalKey(APPROVAL_SECRET)
    c = ApprovalKey.generate()
    assert a == b
    assert a != c
    assert len({a, b}) == 1
    assert {a, c} != {a, b}
    assert ApprovalKey.generate() != ApprovalKey.generate()
