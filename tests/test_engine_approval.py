"""APPROVAL_REQUIRED: the bypass_tenant sign-off path.

The approval signal is derived from TYPED facts only (the actor's
``bypass_tenant`` flag plus the tenant-scoped tables the query reads) -
never by pattern-matching the rule layer's notes. ``pending_action.sql``
is always the guard-VERIFIED final SQL: the approver never reviews raw
agent output, and no executor can confuse it with an approved verdict.
"""

from conftest import run

from semguard.contracts import GuardPolicy, RiskLevel, VerdictStatus

NO_APPROVAL = GuardPolicy(approval_on_bypass_tenant=False)


def test_bypass_on_tenant_read_requires_approval(catalog):
    verdict = run(catalog, "SELECT id FROM users", bypass_tenant=True)
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED
    assert not verdict.executable
    assert verdict.sql is None  # an approval-pending verdict is never executable
    assert verdict.violations == ()
    assert verdict.clarification is None
    assert verdict.pending_action is not None
    assert "bypass_tenant is active" in verdict.pending_action.reasons[0]
    assert "users" in verdict.pending_action.reasons[0]
    assert verdict.pending_action.risk_level is RiskLevel.HIGH


def test_pending_sql_is_the_verified_final_sql(catalog):
    # the tenant filter is NOT added (bypass skips tenant checks) but the
    # soft-delete and LIMIT rewrites are applied AND verified before the
    # human is asked anything
    verdict = run(catalog, "SELECT id FROM users", bypass_tenant=True)
    assert verdict.pending_action is not None
    assert verdict.pending_action.sql == (
        "SELECT id FROM users WHERE users.deleted_at IS NULL LIMIT 100"
    )
    assert verdict.pending_action.sql == verdict.trace.final_sql
    # the approver also sees the guard changes applied to the pending SQL
    assert [c.kind for c in verdict.changes] == ["ADD_SOFT_DELETE_FILTER", "ADD_LIMIT"]


def test_bypass_with_rule_violation_is_a_reject_not_an_approval(catalog):
    # precedence: REJECT > APPROVAL_REQUIRED; and the soft-delete tamper
    # fires even under bypass (orthogonal convention)
    verdict = run(
        catalog, "SELECT id FROM users WHERE deleted_at IS NOT NULL LIMIT 10", bypass_tenant=True
    )
    assert verdict.status is VerdictStatus.REJECT
    assert verdict.pending_action is None
    assert verdict.sql is None


def test_bypass_reading_only_global_tables_needs_no_approval(catalog):
    verdict = run(catalog, "SELECT code FROM countries LIMIT 10", bypass_tenant=True)
    assert verdict.status is VerdictStatus.ALLOW
    assert verdict.pending_action is None
    assert verdict.trace.risk_level is RiskLevel.LOW  # nothing was bypassed


def test_approval_reasons_list_all_tenant_tables_sorted(catalog):
    verdict = run(
        catalog,
        "SELECT u.id FROM users u JOIN orders o ON o.user_id = u.id LIMIT 10",
        bypass_tenant=True,
    )
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED
    reason = verdict.pending_action.reasons[0]  # type: ignore[union-attr]
    assert "orders, users" in reason  # sorted, deterministic


def test_policy_off_lets_bypass_execute_but_flags_it_high(catalog):
    sql = "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 10"
    verdict = run(catalog, sql, policy=NO_APPROVAL, bypass_tenant=True)
    assert verdict.status is VerdictStatus.ALLOW
    assert verdict.sql == sql
    assert verdict.trace.risk_level is RiskLevel.HIGH  # documented: every bypass is HIGH
    assert any("bypass_tenant" in note for note in verdict.trace.notes)
    assert "R-TENANT-001" in verdict.trace.rules_triggered  # attributed from the note


def test_policy_off_bypass_still_rewrites_when_needed(catalog):
    verdict = run(catalog, "SELECT id FROM users", policy=NO_APPROVAL, bypass_tenant=True)
    assert verdict.status is VerdictStatus.REWRITE  # soft-delete + limit still applied
    assert verdict.trace.risk_level is RiskLevel.HIGH  # max(bypass HIGH, intents LOW)
    assert "users.deleted_at IS NULL" in verdict.sql
    assert verdict.pending_action is None


def test_policy_is_frozen_and_strict():
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        GuardPolicy(approval_on_bypass_tenant=False, forged="yes")
