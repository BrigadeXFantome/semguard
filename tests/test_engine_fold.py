"""Exhaustive precedence matrix for ``fold_decision``.

V0.1's pipeline only emits REJECT / APPROVAL_REQUIRED / REWRITE / ALLOW,
but the fold is the ONE place precedence lives - these tests freeze the
full order now, so V0.2's ambiguity detectors (CLARIFY) plug into a
folding rule that is already proven.
"""

from semguard.contracts import (
    Clarification,
    ClarificationOption,
    RewriteChange,
    RewriteKind,
    RuleViolation,
    VerdictStatus,
    ViolationCode,
)
from semguard.engine.fold import DecisionSignals, fold_decision


def violation() -> RuleViolation:
    return RuleViolation(
        code=ViolationCode.TENANT_MISMATCH,
        rule_id="R-TENANT-001",
        message="m",
        hint="h",
    )


def change() -> RewriteChange:
    return RewriteChange(
        kind=RewriteKind.ADD_LIMIT,
        rule_id="R-LIMIT-001",
        description="d",
        scope="root",
        after="LIMIT 100",
    )


def question() -> Clarification:
    return Clarification(
        question="Which tenant?",
        options=(
            ClarificationOption(key="a", label="A"),
            ClarificationOption(key="b", label="B"),
        ),
    )


def fold(**kwargs: object) -> VerdictStatus:
    return fold_decision(DecisionSignals(**kwargs))  # type: ignore[arg-type]


def test_no_signals_allows():
    assert fold() is VerdictStatus.ALLOW


def test_changes_only_rewrites():
    assert fold(changes=(change(),)) is VerdictStatus.REWRITE


def test_clarification_only_clarifies():
    assert fold(clarification=question()) is VerdictStatus.CLARIFY


def test_approval_only_requires_approval():
    assert fold(approval_reasons=("needs a human",)) is VerdictStatus.APPROVAL_REQUIRED


def test_violations_only_rejects():
    assert fold(violations=(violation(),)) is VerdictStatus.REJECT


def test_violation_wins_over_everything():
    assert (
        fold(
            violations=(violation(),),
            approval_reasons=("needs a human",),
            clarification=question(),
            changes=(change(),),
        )
        is VerdictStatus.REJECT
    )


def test_approval_wins_over_clarify_and_rewrite():
    assert (
        fold(
            approval_reasons=("needs a human",),
            clarification=question(),
            changes=(change(),),
        )
        is VerdictStatus.APPROVAL_REQUIRED
    )


def test_clarify_wins_over_rewrite():
    assert fold(clarification=question(), changes=(change(),)) is VerdictStatus.CLARIFY


def test_empty_approval_reasons_do_not_trigger_approval():
    assert fold(approval_reasons=(), changes=(change(),)) is VerdictStatus.REWRITE


def test_defaults_are_all_empty_signals():
    signals = DecisionSignals()
    assert signals.violations == ()
    assert signals.approval_reasons == ()
    assert signals.clarification is None
    assert signals.changes == ()
