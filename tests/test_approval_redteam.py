"""Increment 8 - approval red-team: every bypass attempt, refused.

The adversary is the agent: it SEES the APPROVAL_REQUIRED verdict (token
included) and tries to make approved-looking bytes execute - forged tokens,
foreign tokens, tampered records, drift at every seam, replay after the
world changed, time tricks. Every probe lands on a typed REJECT; the only
way to ALLOW is the exact approved bytes, the exact actor, the same key,
inside the TTL, under a world the rules still accept.
"""

import json
from base64 import b64decode, urlsafe_b64encode
from datetime import timedelta

import pytest
from conftest import APPROVAL_SECRET, mint, resume

from semguard.approval import ApprovalKey
from semguard.catalog import SemanticCatalog, load_catalog_from_dict
from semguard.contracts import (
    ApprovalDecision,
    GuardPolicy,
    PendingAction,
    RiskLevel,
    VerdictStatus,
)
from semguard.registry import InMemoryApprovalRegistry

GUARDED_SQL = "SELECT id FROM users WHERE deleted_at IS NULL LIMIT 100"


def _rebound(sql: str) -> tuple[SemanticCatalog, SemanticCatalog, str]:
    """Two catalogs that differ in exactly one classification: email."""
    base = {
        "schema_version": 1,
        "tables": {
            "users": {
                "scope": "tenant",
                "tenant_column": "tenant_id",
                "soft_delete_column": "deleted_at",
                "columns": {
                    "id": {},
                    "tenant_id": {},
                    "email": {},
                    "deleted_at": {},
                },
            }
        },
    }
    tightened = {
        "schema_version": 1,
        "tables": {
            "users": {
                "scope": "tenant",
                "tenant_column": "tenant_id",
                "soft_delete_column": "deleted_at",
                "columns": {
                    "id": {},
                    "tenant_id": {},
                    "email": "pii",
                    "deleted_at": {},
                },
            }
        },
    }
    return load_catalog_from_dict(base), load_catalog_from_dict(tightened), sql


def _tampered_pending(verdict, **overrides):
    """Rebuild a minted pending action with exactly one field changed."""
    pending = verdict.pending_action
    assert pending is not None
    fields = {
        "sql": pending.sql,
        "reasons": pending.reasons,
        "risk_level": pending.risk_level,
        "approval_token": pending.approval_token,
        "expires_at": pending.expires_at,
    }
    fields.update(overrides)
    return PendingAction(**fields)


def _refusal(verdict):
    assert verdict.status is VerdictStatus.REJECT, verdict.violations
    assert not verdict.executable
    return verdict.violations[0]


# --------------------------------------------------------------------------- #
# Token forgery and key games
# --------------------------------------------------------------------------- #
def test_forged_mac_is_a_critical_refusal(catalog):
    minted = mint(catalog, GUARDED_SQL)
    token = minted.pending_action.approval_token
    last = token[-1]
    forged = token[:-1] + ("A" if last != "A" else "B")
    verdict = resume(catalog, minted, pending=_tampered_pending(minted, approval_token=forged))
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert violation.risk is RiskLevel.CRITICAL
    assert "signature" in violation.message
    assert verdict.trace.approver is not None  # the attempt itself is audited


@pytest.mark.parametrize(
    "token",
    ["v1", "v1.abc", "a.b.c.d", "v2.YWJjZA.YWJjZA", "v1.!!!.YWJjZA"],
)
def test_malformed_tokens_never_reach_any_decision(catalog, token):
    # NB: an EMPTY token cannot even be presented - the PendingAction contract
    # rejects it at construction (NonEmptyStr): the type system is the first
    # fail-closed gate. Every other malformed shape reaches the open() parser
    # and folds into the same typed refusal.
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(catalog, minted, pending=_tampered_pending(minted, approval_token=token))
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert violation.risk is RiskLevel.CRITICAL


def test_wrong_key_at_resume_is_a_critical_refusal(catalog):
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(catalog, minted, secret=b"another-long-key-0123456789abcd")
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert violation.risk is RiskLevel.CRITICAL
    assert "key" in violation.hint or "key" in violation.message


def test_valid_mac_over_garbage_payload_is_still_refused(catalog):
    # white-box: MAC verification must run BEFORE payload parsing, and a
    # parse failure must fold into a refusal, never into a crash.
    minted = mint(catalog, GUARDED_SQL)
    payload = b"not-json"
    mac = ApprovalKey(APPROVAL_SECRET)._mac(payload)
    token = (
        "v1."
        + urlsafe_b64encode(payload).decode("ascii")
        + "."
        + urlsafe_b64encode(mac).decode("ascii")
    )
    verdict = resume(catalog, minted, pending=_tampered_pending(minted, approval_token=token))
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"


@pytest.mark.parametrize(
    "epoch",
    ["1734.9", "1_795129201", "+1795129201", " 1795129201", "١٧٩٥١٢٩٢٠١"],
)
def test_noncanonical_epoch_with_a_valid_mac_is_a_forged_token_refusal(catalog, epoch):
    # white-box (increment-9 red team): the MAC is the key's own, only the
    # payload's epoch field is malformed. Before the hardening, int() raised
    # inside open() and the flow answered an INTERNAL_ERROR-shaped guard bug;
    # a malformed field must read as a FORGED token instead.
    minted = mint(catalog, GUARDED_SQL)
    original = minted.pending_action.approval_token
    assert original is not None
    fields = json.loads(b64decode(original.split(".")[1], altchars=b"-_", validate=True))
    fields[5] = epoch
    raw = json.dumps(fields, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    token = (
        "v1."
        + urlsafe_b64encode(raw).decode("ascii")
        + "."
        + urlsafe_b64encode(ApprovalKey(APPROVAL_SECRET)._mac(raw)).decode("ascii")
    )
    verdict = resume(catalog, minted, pending=_tampered_pending(minted, approval_token=token))
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert violation.risk is RiskLevel.CRITICAL


# --------------------------------------------------------------------------- #
# Record tampering at every bound seam
# --------------------------------------------------------------------------- #
def test_one_byte_sql_drift_is_refused(catalog):
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(catalog, minted, sql=GUARDED_SQL + " ")
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert "SQL submitted for execution differs" in violation.message


def test_tampered_pending_sql_is_refused(catalog):
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(catalog, minted, pending=_tampered_pending(minted, sql="SELECT 1"))
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert "pending SQL does not match" in violation.message


def test_transplanted_token_from_another_request_is_refused(catalog):
    # a REAL token minted for another query does not unlock this one
    a = mint(catalog, GUARDED_SQL, request_id="req-a")
    b = mint(
        catalog,
        "SELECT id FROM orders WHERE deleted_at IS NULL LIMIT 100",
        request_id="req-b",
    )
    verdict = resume(
        catalog, b, pending=_tampered_pending(b, approval_token=a.pending_action.approval_token)
    )
    assert _refusal(verdict).code.value == "APPROVAL_INVALID"


def test_tampered_risk_level_is_refused(catalog):
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(
        catalog, minted, pending=_tampered_pending(minted, risk_level=RiskLevel.CRITICAL)
    )
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert "risk level" in violation.message


def test_tampered_expiry_is_refused(catalog):
    minted = mint(catalog, GUARDED_SQL)
    later = minted.pending_action.expires_at + timedelta(seconds=7200)
    verdict = resume(catalog, minted, pending=_tampered_pending(minted, expires_at=later))
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert "expiry" in violation.message


def test_wrong_original_request_id_is_refused(catalog):
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(catalog, minted, original_request_id="req-someone-else")
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert "request id" in violation.message


def test_dialect_switch_at_resume_is_refused(catalog):
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(catalog, minted, dialect="duckdb")
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert "dialect" in violation.message


# --------------------------------------------------------------------------- #
# Actor identity games
# --------------------------------------------------------------------------- #
def test_actor_id_drift_is_refused(catalog):
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(
        catalog, minted,
        actor_kwargs={"tenant_id": "t1", "role": "analyst",
                      "actor_id": "agent-8", "bypass_tenant": True},
    )
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert "actor" in violation.message


def test_tenant_type_confusion_is_refused(catalog):
    # tenant 1 (int) and tenant "1" (str) are DIFFERENT tenants to the token
    minted = mint(
        catalog, GUARDED_SQL,
        actor_kwargs={"tenant_id": 1, "role": "analyst",
                      "actor_id": "agent-7", "bypass_tenant": True},
    )
    verdict = resume(
        catalog, minted,
        actor_kwargs={"tenant_id": "1", "role": "analyst",
                      "actor_id": "agent-7", "bypass_tenant": True},
    )
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert "actor" in violation.message


def test_named_actor_cannot_resume_an_anonymous_approval(catalog):
    minted = mint(
        catalog, GUARDED_SQL,
        actor_kwargs={"tenant_id": "t1", "role": "analyst", "bypass_tenant": True},
    )
    verdict = resume(catalog, minted)  # default resume actor is "agent-7"
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"


def test_future_dated_decision_is_refused(catalog):
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(
        catalog, minted,
        decided_at=minted.pending_action.expires_at + timedelta(seconds=3600),
    )
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert "future" in violation.message


# --------------------------------------------------------------------------- #
# Denial precedence: nothing outranks a human "no"
# --------------------------------------------------------------------------- #
def test_denial_wins_over_actor_drift(catalog):
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(
        catalog, minted,
        decision=ApprovalDecision.DENIED,
        actor_kwargs={"tenant_id": "t9", "role": "analyst",
                      "actor_id": "agent-9", "bypass_tenant": True},
    )
    assert verdict.violations[0].code.value == "APPROVAL_DENIED"


# --------------------------------------------------------------------------- #
# World drift: the approval binds a situation, not just bytes
# --------------------------------------------------------------------------- #
def test_catalog_tightening_rejects_verbatim(catalog):
    loose, tightened, sql = _rebound(
        "SELECT email FROM users WHERE deleted_at IS NULL LIMIT 100"
    )
    minted = mint(loose, sql)
    assert minted.status is VerdictStatus.APPROVAL_REQUIRED
    verdict = resume(tightened, minted)
    violation = _refusal(verdict)
    assert violation.code.value == "PII_DENIED"  # the world, not the flow
    assert verdict.trace.approver is not None


def test_dropped_table_rejects_with_the_parser_code(catalog):
    minted = mint(catalog, GUARDED_SQL)
    emptied = load_catalog_from_dict(
        {
            "schema_version": 1,
            "tables": {"countries": {"scope": "global", "columns": {"code": {}}}},
        }
    )
    verdict = resume(emptied, minted)
    violation = _refusal(verdict)
    assert violation.code.value == "UNKNOWN_TABLE"
    assert verdict.trace.approver is not None


def test_revoked_bypass_makes_the_approval_stale(catalog):
    # the actor no longer runs with bypass: the approved bytes would now
    # need a tenant filter -> the approved situation no longer exists
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(
        catalog, minted,
        actor_kwargs={"tenant_id": "t1", "role": "analyst",
                      "actor_id": "agent-7", "bypass_tenant": False},
    )
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_STALE"
    assert "rewrite" in violation.message


def test_policy_flip_makes_the_approval_stale(catalog):
    minted = mint(catalog, GUARDED_SQL)
    verdict = resume(catalog, minted, policy=GuardPolicy(approval_on_bypass_tenant=False))
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_STALE"
    assert "reasons" in violation.message


def test_ambiguity_disclosed_to_the_approver_never_resumes(pair_catalog):
    # an ambiguous column rides into the pending action's REASONS (approval
    # outranks clarify); a human approving a question does not resolve it -
    # the guard refuses to execute bytes whose reading is unknown.
    minted = mint(pair_catalog, "SELECT k FROM t1 JOIN t2 ON t1.k = t2.k")
    assert minted.status is VerdictStatus.APPROVAL_REQUIRED
    assert any("unresolved ambiguity" in r for r in minted.pending_action.reasons)
    verdict = resume(pair_catalog, minted)
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_STALE"
    assert "clarification" in violation.message


def test_every_refusal_carries_the_approver_identity(catalog):
    # the promise of the increment: every resume verdict - approval, denial
    # or refusal - names who decided, and on which original request.
    minted = mint(catalog, GUARDED_SQL)
    for verdict in (
        resume(catalog, minted),  # ALLOW
        resume(catalog, minted, decision=ApprovalDecision.DENIED),
        resume(catalog, minted, original_request_id="req-nope"),
    ):
        assert verdict.trace.approver is not None
        assert verdict.trace.approved_request_id is not None


# --------------------------------------------------------------------------- #
# Increment 14: one-time-use - the adversary replays an approval it owns
# --------------------------------------------------------------------------- #
# The adversary sees the APPROVAL_REQUIRED verdict (token included), gets
# it approved once, then tries to execute the SAME approval twice: a
# plain replay, a replay after the world changed, a replay past a
# denial, a replay that burns nothing first. With the switch armed every
# second execution attempt lands on a typed REJECT; the missing-registry
# misconfiguration can never silently pass; and the operator-side switch
# games (armed only after mint, disarmed only at resume) are pinned as
# the documented behaviour, not discovered by the adversary.
OTU = GuardPolicy(approval_one_time_use=True)


def test_armed_switch_without_a_registry_refuses_fail_closed(catalog):
    minted = mint(catalog, GUARDED_SQL, policy=OTU)
    verdict = resume(catalog, minted, policy=OTU)  # no registry supplied
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert "no registry" in violation.message
    # the misconfiguration refusal consumed nothing: the very same
    # approval, registry now supplied, executes
    ok = resume(catalog, minted, policy=OTU, registry=InMemoryApprovalRegistry())
    assert ok.status is VerdictStatus.ALLOW


def test_plain_replay_is_refused_and_stays_refused(catalog):
    minted = mint(catalog, GUARDED_SQL, policy=OTU)
    registry = InMemoryApprovalRegistry()
    assert resume(catalog, minted, policy=OTU, registry=registry).status is VerdictStatus.ALLOW
    for _ in range(3):  # the refusal is idempotent, never anything softer
        violation = _refusal(resume(catalog, minted, policy=OTU, registry=registry))
        assert violation.code.value == "APPROVAL_REPLAY"


def test_forged_token_is_refused_before_anything_is_consumed(catalog):
    minted = mint(catalog, GUARDED_SQL, policy=OTU)
    registry = InMemoryApprovalRegistry()
    # well-formed base64url parts, wrong MAC: the signature gate refuses
    forged = _tampered_pending(
        minted, approval_token="v1.cGxheWxvYWQ=.bWFj"  # b"playload" + b"mac"
    )
    verdict = resume(
        catalog, minted, policy=OTU, registry=registry, pending=forged
    )
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert "signature" in violation.message
    # the signature gate refused BEFORE the claim: the real token was
    # never consumed and still executes
    ok = resume(catalog, minted, policy=OTU, registry=registry)
    assert ok.status is VerdictStatus.ALLOW


def test_denial_never_consumes_and_replays_stay_denials(catalog):
    minted = mint(catalog, GUARDED_SQL, policy=OTU)
    registry = InMemoryApprovalRegistry()
    for _ in range(2):  # a denial is timeless, idempotent, never consuming
        violation = _refusal(
            resume(
                catalog,
                minted,
                policy=OTU,
                registry=registry,
                decision=ApprovalDecision.DENIED,
            )
        )
        assert violation.code.value == "APPROVAL_DENIED"
    # the denials burned nothing: an APPROVED decision inside the TTL
    # still executes - exactly once
    assert resume(catalog, minted, policy=OTU, registry=registry).status is VerdictStatus.ALLOW
    violation = _refusal(resume(catalog, minted, policy=OTU, registry=registry))
    assert violation.code.value == "APPROVAL_REPLAY"


def test_actor_drift_names_the_actor_before_the_replay(catalog):
    minted = mint(catalog, GUARDED_SQL, policy=OTU)
    registry = InMemoryApprovalRegistry()
    assert resume(catalog, minted, policy=OTU, registry=registry).status is VerdictStatus.ALLOW
    # a replay by a DIFFERENT actor is still an actor drift first: the
    # fixed order names the true grievance (step 6 precedes step 8)
    verdict = resume(
        catalog,
        minted,
        policy=OTU,
        registry=registry,
        actor_kwargs={"tenant_id": "t1", "role": "analyst", "actor_id": "agent-9"},
    )
    violation = _refusal(verdict)
    assert violation.code.value == "APPROVAL_INVALID"
    assert "executing actor differs" in violation.message


def test_catalog_tightening_outranks_the_replay_grievance(catalog):
    # a query that READS the column the tightened catalog classifies PII
    sql = "SELECT id, email FROM users WHERE deleted_at IS NULL LIMIT 100"
    base, tightened, sql = _rebound(sql)
    minted = mint(base, sql, policy=OTU)
    registry = InMemoryApprovalRegistry()
    assert resume(base, minted, policy=OTU, registry=registry).status is VerdictStatus.ALLOW
    # the world changed since the first execution: the rule re-run
    # (step 7) refuses BEFORE the replay check (step 8) ever runs
    verdict = resume(tightened, minted, policy=OTU, registry=registry)
    violation = _refusal(verdict)
    assert violation.code.value == "PII_DENIED"


def test_armed_only_at_resume_still_consumes_fail_safe(catalog):
    # mint under the default policy, resume under the armed one: the
    # switch takes effect immediately on approvals in flight
    minted = mint(catalog, GUARDED_SQL)
    registry = InMemoryApprovalRegistry()
    first = resume(catalog, minted, policy=OTU, registry=registry)
    assert first.status is VerdictStatus.ALLOW
    violation = _refusal(resume(catalog, minted, policy=OTU, registry=registry))
    assert violation.code.value == "APPROVAL_REPLAY"


def test_disarmed_only_at_resume_documents_the_operator_relaxation(catalog):
    # Operator-side switch game, PINNED as documented behaviour: the
    # switch is a mechanism of the approval flow (like the TTL and the
    # key), NOT an escalation trigger whose drift stales approvals. A
    # mint under the armed policy resumed under a disarmed one does not
    # consume - an audited operator decision, the same trust boundary as
    # handing the host's key to the executor.
    minted = mint(catalog, GUARDED_SQL, policy=OTU)
    registry = InMemoryApprovalRegistry()
    first = resume(catalog, minted, registry=registry)  # default policy at resume
    assert first.status is VerdictStatus.ALLOW
    assert not any("single-use approval consumed" in n for n in first.trace.notes)
    assert resume(catalog, minted, registry=registry).status is VerdictStatus.ALLOW


def test_registry_crash_folds_into_a_critical_internal_error(catalog):
    class ExplodingRegistry:
        def claim(self, token_fingerprint: str, expires_epoch: int, now_epoch: int) -> bool:
            raise RuntimeError("host storage is down")

    minted = mint(catalog, GUARDED_SQL, policy=OTU)
    verdict = resume(catalog, minted, policy=OTU, registry=ExplodingRegistry())
    violation = _refusal(verdict)
    assert violation.code.value == "INTERNAL_ERROR"
    assert violation.risk is RiskLevel.CRITICAL
    assert "RuntimeError" in violation.message
