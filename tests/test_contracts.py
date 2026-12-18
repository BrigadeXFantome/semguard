import pytest
from pydantic import ValidationError

from semguard import (
    ActorContext,
    AuditTrace,
    Clarification,
    ClarificationOption,
    GuardPolicy,
    PendingAction,
    ProposedQuery,
    RewriteChange,
    RewriteKind,
    RiskLevel,
    RuleViolation,
    Sensitivity,
    Verdict,
    VerdictStatus,
    ViolationCode,
    max_risk,
)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def actor(**overrides) -> ActorContext:
    return ActorContext(**{"tenant_id": "acme", "role": "analyst", **overrides})


def trace(**overrides) -> AuditTrace:
    base = {
        "request_id": "req-1",
        "dialect": "postgres",
        "original_sql": "SELECT 1",
        "risk_level": RiskLevel.LOW,
        "latency_ms": 0.4,
    }
    return AuditTrace(**{**base, **overrides})


def violation(**overrides) -> RuleViolation:
    base = {
        "code": ViolationCode.TENANT_MISMATCH,
        "rule_id": "tenant.mismatch",
        "message": "Filter targets another tenant.",
        "hint": "Use the tenant of the current actor or omit the filter.",
    }
    return RuleViolation(**{**base, **overrides})


def change(**overrides) -> RewriteChange:
    base = {
        "kind": RewriteKind.ADD_LIMIT,
        "rule_id": "limit.default",
        "description": "Added default LIMIT.",
        "scope": "root",
        "after": "LIMIT 100",
    }
    return RewriteChange(**{**base, **overrides})


def pending(**overrides) -> PendingAction:
    base = {
        "sql": "SELECT id FROM orders LIMIT 100",
        "reasons": ("bypass_tenant is active",),
        "risk_level": RiskLevel.HIGH,
    }
    return PendingAction(**{**base, **overrides})


def clarification() -> Clarification:
    return Clarification(
        question="Which date defines 'revenue'?",
        options=(
            ClarificationOption(key="order", label="Order date"),
            ClarificationOption(key="payment", label="Payment date"),
        ),
    )


# --------------------------------------------------------------------------- #
# Vocabulary
# --------------------------------------------------------------------------- #
def test_verdict_status_is_ready_for_future_versions():
    assert {s.value for s in VerdictStatus} == {
        "ALLOW",
        "REWRITE",
        "CLARIFY",
        "APPROVAL_REQUIRED",
        "REJECT",
    }


def test_violation_codes_are_distinct_and_typed():
    for code in (
        "PARSE_ERROR",
        "TENANT_MISMATCH",
        "PII_DENIED",
        "FORBIDDEN_JOIN",
        "FORBIDDEN_FUNCTION",
        "INTERNAL_ERROR",
        "AMBIGUOUS_COLUMN",
        "DUPLICATE_CTE",
        "DUPLICATE_ALIAS",
    ):
        assert ViolationCode(code).value == code


def test_max_risk_picks_highest_and_defaults_to_low():
    assert max_risk([RiskLevel.LOW, RiskLevel.CRITICAL, RiskLevel.MEDIUM]) is RiskLevel.CRITICAL
    assert max_risk([]) is RiskLevel.LOW


# --------------------------------------------------------------------------- #
# ActorContext / ProposedQuery
# --------------------------------------------------------------------------- #
def test_actor_defaults_are_least_privilege():
    a = actor()
    assert (a.pii_allowed, a.restricted_allowed, a.bypass_tenant) == (False, False, False)


@pytest.mark.parametrize("bad", ["", "   ", True, None, 1.5])
def test_actor_rejects_unusable_tenant_id(bad):
    with pytest.raises(ValidationError):
        actor(tenant_id=bad)


def test_actor_accepts_integer_tenant_id_without_coercion():
    assert actor(tenant_id=42).tenant_id == 42


def test_actor_rejects_unknown_fields():
    with pytest.raises(ValidationError):
        actor(is_admin=True)


def test_role_grants_nothing_by_itself():
    admin = actor(role="admin")
    assert admin.may_read(Sensitivity.PII) is False
    assert admin.may_read(Sensitivity.RESTRICTED) is False


@pytest.mark.parametrize(
    ("flags", "sensitivity", "expected"),
    [
        ({}, Sensitivity.PUBLIC, True),
        ({}, Sensitivity.INTERNAL, True),
        ({}, Sensitivity.PII, False),
        ({}, Sensitivity.RESTRICTED, False),
        ({"pii_allowed": True}, Sensitivity.PII, True),
        ({"pii_allowed": True}, Sensitivity.RESTRICTED, False),
        ({"restricted_allowed": True}, Sensitivity.RESTRICTED, True),
        ({"restricted_allowed": True}, Sensitivity.PII, False),
    ],
)
def test_may_read(flags, sensitivity, expected):
    assert actor(**flags).may_read(sensitivity) is expected


def test_proposed_query_defaults_to_postgres():
    assert ProposedQuery(sql="SELECT 1", actor=actor()).dialect == "postgres"


@pytest.mark.parametrize("sql", ["", "   \n\t", "x" * 100_001])
def test_proposed_query_rejects_blank_or_oversized_sql(sql):
    with pytest.raises(ValidationError):
        ProposedQuery(sql=sql, actor=actor())


def test_unknown_dialect_is_rejected_not_silently_defaulted():
    with pytest.raises(ValidationError):
        ProposedQuery(sql="SELECT 1", actor=actor(), dialect="oracle")


def test_models_are_frozen():
    a = actor()
    with pytest.raises(ValidationError):
        a.pii_allowed = True


# --------------------------------------------------------------------------- #
# Verdict invariants
# --------------------------------------------------------------------------- #
def test_allow_is_valid_and_executable():
    v = Verdict(status=VerdictStatus.ALLOW, sql="SELECT 1", trace=trace())
    assert v.executable is True


def test_rewrite_is_valid_with_sql_and_change():
    v = Verdict(
        status=VerdictStatus.REWRITE,
        sql="SELECT 1 LIMIT 100",
        changes=(change(),),
        trace=trace(final_sql="SELECT 1 LIMIT 100"),
    )
    assert v.executable is True


def test_reject_is_valid_and_never_executable():
    v = Verdict(status=VerdictStatus.REJECT, violations=(violation(),), trace=trace())
    assert v.executable is False
    assert v.sql is None


def test_clarify_is_valid_and_never_executable():
    v = Verdict(status=VerdictStatus.CLARIFY, clarification=clarification(), trace=trace())
    assert v.executable is False


def test_approval_required_is_valid_and_never_executable():
    v = Verdict(status=VerdictStatus.APPROVAL_REQUIRED, pending_action=pending(), trace=trace())
    assert v.executable is False
    assert v.sql is None


def test_approval_required_may_document_its_guard_changes():
    # the approver reviews the pending SQL plus the rewrites already applied
    v = Verdict(
        status=VerdictStatus.APPROVAL_REQUIRED,
        pending_action=pending(),
        changes=(change(),),
        trace=trace(final_sql=pending().sql),
    )
    assert v.pending_action.sql == v.trace.final_sql


@pytest.mark.parametrize(
    "kwargs",
    [
        # ALLOW
        {"status": VerdictStatus.ALLOW},  # no sql
        {"status": VerdictStatus.ALLOW, "sql": "SELECT 1", "violations": (violation(),)},
        {"status": VerdictStatus.ALLOW, "sql": "SELECT 1", "changes": (change(),)},
        {"status": VerdictStatus.ALLOW, "sql": "SELECT 1", "pending_action": pending()},
        # REWRITE
        {"status": VerdictStatus.REWRITE, "sql": "SELECT 1"},  # no change recorded
        {"status": VerdictStatus.REWRITE, "changes": (change(),)},  # no sql
        {
            "status": VerdictStatus.REWRITE,
            "sql": "SELECT 1",
            "changes": (change(),),
            "pending_action": pending(),
        },
        # REJECT
        {"status": VerdictStatus.REJECT},  # no violation
        {"status": VerdictStatus.REJECT, "violations": (violation(),), "sql": "SELECT 1"},
        {"status": VerdictStatus.REJECT, "violations": (violation(),), "pending_action": pending()},
        # CLARIFY: never executable, never carrying violations or a pending action
        {"status": VerdictStatus.CLARIFY},  # no clarification
        {"status": VerdictStatus.CLARIFY, "clarification": clarification(), "sql": "SELECT 1"},
        {
            "status": VerdictStatus.CLARIFY,
            "clarification": clarification(),
            "violations": (violation(),),
        },
        # APPROVAL_REQUIRED: pending SQL is NOT verdict.sql, and a human
        # only ever approves a query with no outstanding violation
        {"status": VerdictStatus.APPROVAL_REQUIRED},
        {"status": VerdictStatus.APPROVAL_REQUIRED, "sql": "DELETE FROM orders"},
        {
            "status": VerdictStatus.APPROVAL_REQUIRED,
            "pending_action": pending(),
            "violations": (violation(),),
        },
        {
            "status": VerdictStatus.APPROVAL_REQUIRED,
            "pending_action": pending(),
            "clarification": clarification(),
        },
    ],
)
def test_inconsistent_verdicts_are_rejected(kwargs):
    with pytest.raises(ValidationError):
        Verdict(trace=trace(), **kwargs)


def test_verdict_requires_a_trace_even_for_reject():
    with pytest.raises(ValidationError):
        Verdict(status=VerdictStatus.REJECT, violations=(violation(),))


def test_clarification_needs_two_distinct_options():
    one = (ClarificationOption(key="a", label="A"),)
    with pytest.raises(ValidationError):
        Clarification(question="Which?", options=one)
    dup = (ClarificationOption(key="a", label="A"), ClarificationOption(key="a", label="B"))
    with pytest.raises(ValidationError):
        Clarification(question="Which?", options=dup)


def test_trace_latency_cannot_be_negative():
    with pytest.raises(ValidationError):
        trace(latency_ms=-1)


def test_violation_requires_actionable_hint():
    with pytest.raises(ValidationError):
        violation(hint="  ")


def test_verdict_json_roundtrip():
    v = Verdict(
        status=VerdictStatus.REWRITE,
        sql="SELECT 1 LIMIT 100",
        changes=(change(),),
        trace=trace(final_sql="SELECT 1 LIMIT 100", rules_triggered=("limit.default",)),
    )
    assert Verdict.model_validate_json(v.model_dump_json()) == v


def test_pending_action_requires_at_least_one_reason():
    with pytest.raises(ValidationError):
        PendingAction(sql="SELECT 1", reasons=(), risk_level=RiskLevel.HIGH)
    with pytest.raises(ValidationError):
        PendingAction(sql="SELECT 1", reasons=("",), risk_level=RiskLevel.HIGH)


def test_pending_action_rejects_blank_sql():
    with pytest.raises(ValidationError):
        PendingAction(sql="  ", reasons=("why",), risk_level=RiskLevel.HIGH)


def test_guard_policy_defaults_are_fail_safe():
    policy = GuardPolicy()
    assert policy.approval_on_bypass_tenant is True
    with pytest.raises(ValidationError):
        GuardPolicy(approval_on_bypass_tenant=False, unexpected=True)
    with pytest.raises(ValidationError):
        GuardPolicy().approval_on_bypass_tenant = False


def test_guard_policy_escalation_triggers_default_off():
    # V0.1 behaviour, byte for byte: a default policy arms no new trigger
    policy = GuardPolicy()
    assert policy.approval_roles == frozenset()
    assert policy.approval_cost_over is None
    assert policy.approval_on_star_select is False


def test_guard_policy_roles_are_exact_and_duplicate_free():
    with pytest.raises(ValidationError, match="list of role labels"):
        GuardPolicy(approval_roles="analyst")  # no bare-string shorthand
    with pytest.raises(ValidationError, match="non-empty strings"):
        GuardPolicy(approval_roles=["analyst", "  "])
    with pytest.raises(ValidationError, match="duplicate approval role 'analyst'"):
        GuardPolicy(approval_roles=["analyst", "analyst"])
    with pytest.raises(ValidationError, match="whitespace padding"):
        GuardPolicy(approval_roles=[" analyst"])  # actor labels are stripped: never matches
    # case variants are DISTINCT labels - matching never folds case
    policy = GuardPolicy(approval_roles=["Admin", "admin"])
    assert policy.approval_roles == frozenset({"Admin", "admin"})


def test_guard_policy_ceiling_is_non_negative():
    with pytest.raises(ValidationError):
        GuardPolicy(approval_cost_over=-1)
    assert GuardPolicy(approval_cost_over=0).approval_cost_over == 0
