"""Red-team suite for the engine: bug injection into its own pipeline.

The question under attack: if one of the guard's OWN components is broken
(a rewriter that drops its filter, a rule pass that never converges, a
component that crashes), can anything unsafe reach a consumer? Every
injection here must end in a typed REJECT - never an ALLOW, never a
REWRITE, never a leaked exception, and never an approval request built on
unverified SQL.
"""

import pytest
from conftest import run

import semguard.engine.pipeline as pipeline
from semguard.contracts import (
    RiskLevel,
    RuleViolation,
    VerdictStatus,
    ViolationCode,
)
from semguard.rewriter import RewriteError, RewriteResult
from semguard.rules import RuleReport
from semguard.rules.models import AddLimit


def _internal(verdict) -> bool:
    return (
        verdict.status is VerdictStatus.REJECT
        and verdict.violations[0].code is ViolationCode.INTERNAL_ERROR
    )


def test_rewriter_that_drops_its_filter_is_blocked(catalog, monkeypatch):
    """A rewriter that claims success but returns the input untouched:
    the verification loop re-runs the rules, sees the missing guards and
    blocks the query (fail-closed against the guard's own bugs)."""

    def silent_noop(parsed, intents):
        return RewriteResult(sql=parsed.sql, applied=())

    monkeypatch.setattr(pipeline, "rewrite", silent_noop)
    verdict = run(catalog, "SELECT id FROM users")
    assert _internal(verdict)
    v = verdict.violations[0]
    assert v.risk is RiskLevel.CRITICAL
    assert "verification" in v.message
    assert verdict.sql is None
    assert verdict.pending_action is None


def test_rewriter_failure_is_an_internal_reject(catalog, monkeypatch):
    def boom(parsed, intents):
        raise RewriteError("cannot anchor the conjunct", "report this", "root")

    monkeypatch.setattr(pipeline, "rewrite", boom)
    verdict = run(catalog, "SELECT id FROM users")
    assert _internal(verdict)
    v = verdict.violations[0]
    assert v.risk is RiskLevel.HIGH
    assert "cannot anchor the conjunct" in v.message
    assert v.hint == "report this"
    assert v.location == "root"  # the rewriter's location survives into the audit
    assert verdict.sql is None


def test_non_convergent_rewrite_is_blocked(catalog, monkeypatch):
    """The rewritten SQL must need ZERO further rewrites. A second pass
    that still emits intents means the guard would loop - block it."""

    real = pipeline.evaluate_rules
    calls = {"n": 0}

    def one_more_each_time(parsed, actor):
        calls["n"] += 1
        report = real(parsed, actor)
        if calls["n"] >= 2:
            extra = AddLimit(
                rule_id="R-POISON",
                description="poisoned intent",
                risk=RiskLevel.LOW,
                value=7,
            )
            report = RuleReport(report.violations, (*report.intents, extra), report.notes)
        return report

    monkeypatch.setattr(pipeline, "evaluate_rules", one_more_each_time)
    verdict = run(catalog, "SELECT id FROM users")
    assert _internal(verdict)
    assert "still needs a rewrite" in verdict.violations[0].message
    assert verdict.violations[0].risk is RiskLevel.CRITICAL
    assert verdict.sql is None


def test_verification_seeing_new_violations_is_blocked(catalog, monkeypatch):
    real = pipeline.evaluate_rules
    calls = {"n": 0}

    def second_pass_violates(parsed, actor):
        calls["n"] += 1
        report = real(parsed, actor)
        if calls["n"] >= 2:
            poisoned = RuleViolation(
                code=ViolationCode.TENANT_MISMATCH,
                rule_id="R-POISON",
                message="the guard's own output is unsafe",
                hint="report this",
            )
            report = RuleReport((poisoned,), report.intents, report.notes)
        return report

    monkeypatch.setattr(pipeline, "evaluate_rules", second_pass_violates)
    verdict = run(catalog, "SELECT id FROM users")
    assert _internal(verdict)
    assert "guard's own output is unsafe" in verdict.violations[0].message
    assert verdict.sql is None


def test_unexpected_crash_is_a_typed_reject(catalog, monkeypatch):
    def kaboom(sql, dialect, cat):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(pipeline, "parse_query", kaboom)
    verdict = run(catalog, "SELECT id FROM users")
    assert _internal(verdict)
    v = verdict.violations[0]
    assert v.risk is RiskLevel.CRITICAL
    assert "RuntimeError: kaboom" in v.message
    assert "report it" in v.hint
    assert verdict.sql is None
    assert not verdict.executable


def test_crash_does_not_shadow_request_id(catalog, monkeypatch):
    def kaboom(sql, dialect, cat):
        raise RuntimeError("boom")

    monkeypatch.setattr(pipeline, "parse_query", kaboom)
    verdict = run(catalog, "SELECT id FROM users", request_id="req-77")
    assert verdict.trace.request_id == "req-77"


def test_unrewritable_path_never_executes_the_original(catalog, monkeypatch):
    """Even mid-failure, the ORIGINAL (unrewritten, unsafe) SQL must not
    leak into verdict.sql, the trace's final_sql or a pending action."""

    def boom(parsed, intents):
        raise RewriteError("no", "no", None)

    monkeypatch.setattr(pipeline, "rewrite", boom)
    verdict = run(catalog, "SELECT id FROM users")
    assert verdict.sql is None
    assert verdict.trace.final_sql is None
    assert verdict.pending_action is None


def test_approval_never_carries_unverified_sql(catalog, monkeypatch):
    """The approval path runs the verification loop too: an approval
    request may only exist for SQL the guard verified."""

    def silent_noop(parsed, intents):
        return RewriteResult(sql=parsed.sql, applied=())

    monkeypatch.setattr(pipeline, "rewrite", silent_noop)
    verdict = run(catalog, "SELECT id FROM users", bypass_tenant=True)
    # bypass alone would be APPROVAL_REQUIRED, but the verification of the
    # (dropped) rewrite fails first: REJECT wins.
    assert _internal(verdict)
    assert verdict.pending_action is None


@pytest.mark.parametrize(
    "sql", ["SELECT id FROM users", "SELECT 1; SELECT 2", "DELETE FROM orders"]
)
def test_no_injection_path_ever_executes(catalog, monkeypatch, sql):
    """Whatever component is poisoned, the verdict is never executable."""

    def boom(*args: object) -> object:
        raise RuntimeError("x")

    monkeypatch.setattr(pipeline, "parse_query", boom)
    verdict = run(catalog, sql)
    assert verdict.status is VerdictStatus.REJECT
    assert not verdict.executable
