"""Engine-level synonym cases: the verdict, the public changes, the fold.

Pins the full public shape: RENAME_TABLE rides among the verdict's changes
with its exact before/after fragments; the fold keeps its precedence (a
question or a refusal outranks the fix); the APPROVAL path only ever
offers the already-canonical SQL; and the resume path re-analyses that
canonical SQL cleanly.
"""

import pytest
from conftest import APPROVAL_ACTOR, run

from semguard.contracts import VerdictStatus, ViolationCode


def codes(verdict):
    return [v.code for v in verdict.violations]


# ------------------------------------------------------------------ #
# REWRITE: the public contract of a canonicalised query
# ------------------------------------------------------------------ #
def test_rewrite_verdict_carries_the_rename_change(synonym_catalog):
    verdict = run(
        synonym_catalog,
        "SELECT factures.id FROM factures "
        "WHERE factures.tenant_id = 't1' AND factures.deleted_at IS NULL LIMIT 10",
    )
    assert verdict.status is VerdictStatus.REWRITE
    assert verdict.executable
    assert "R-SYN-001" in verdict.trace.rules_triggered
    rename = [c for c in verdict.changes if c.kind.value == "RENAME_TABLE"]
    assert [(c.before, c.after, c.scope) for c in rename] == [
        ("factures", "orders", "root")
    ]
    assert verdict.sql == (
        "SELECT orders.id FROM orders "
        "WHERE orders.tenant_id = 't1' AND orders.deleted_at IS NULL LIMIT 10"
    )


def test_canonical_submission_of_the_same_query_is_allowed(synonym_catalog):
    """Convergence: the rewritten SQL re-enters the guard as an ALLOW."""
    rewritten = "SELECT orders.id FROM orders WHERE orders.tenant_id = 't1' " \
                "AND orders.deleted_at IS NULL LIMIT 10"
    verdict = run(synonym_catalog, rewritten)
    assert verdict.status is VerdictStatus.ALLOW
    assert verdict.sql == rewritten


def test_approval_pending_sql_is_already_canonical(synonym_catalog):
    verdict = run(
        synonym_catalog,
        "SELECT id FROM factures",
        **APPROVAL_ACTOR,  # bypass_tenant: approval path
    )
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED
    assert not verdict.executable
    assert verdict.pending_action is not None
    assert "FROM orders" in verdict.pending_action.sql
    assert "factures" not in verdict.pending_action.sql
    assert "orders.tenant_id = 't1'" not in verdict.pending_action.sql, (
        "bypass does not add tenant filters"
    )
    assert "orders" in verdict.pending_action.reasons[0]


# ------------------------------------------------------------------ #
# REJECT: every collision and capture shape
# ------------------------------------------------------------------ #
def test_taken_key_is_rejected_with_the_synonym_code(synonym_catalog):
    verdict = run(synonym_catalog, "SELECT id FROM factures, orders")
    assert verdict.status is VerdictStatus.REJECT
    assert ViolationCode.SYNONYM_COLLISION in codes(verdict)
    assert not verdict.executable


def test_unaliased_twin_is_rejected(synonym_catalog):
    verdict = run(synonym_catalog, "SELECT id FROM factures, bills")
    assert verdict.status is VerdictStatus.REJECT
    assert ViolationCode.SYNONYM_COLLISION in codes(verdict)


def test_visible_cte_capture_is_rejected(synonym_catalog):
    verdict = run(
        synonym_catalog,
        "WITH orders AS (SELECT 1) SELECT factures.id FROM factures",
    )
    assert verdict.status is VerdictStatus.REJECT
    (violation,) = [v for v in verdict.violations if v.code is
                    ViolationCode.SYNONYM_COLLISION]
    assert "CTE" in violation.message and "'orders'" in violation.message
    assert violation.risk.value == "MEDIUM"


def test_correlated_capture_is_rejected_not_rewritten(synonym_catalog):
    """The engine never runs a rename that would rebind a reference."""
    verdict = run(
        synonym_catalog,
        "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL AND factures.id IN "
        "(SELECT orders.id FROM orders WHERE orders.user_id = factures.user_id "
        "AND orders.tenant_id = 't1' AND orders.deleted_at IS NULL)",
    )
    assert verdict.status is VerdictStatus.REJECT
    assert ViolationCode.SYNONYM_COLLISION in codes(verdict)
    assert verdict.sql is None


def test_unknown_table_still_rejects_as_before(synonym_catalog):
    verdict = run(synonym_catalog, "SELECT id FROM receipts")
    assert verdict.status is VerdictStatus.REJECT
    assert codes(verdict) == [ViolationCode.UNKNOWN_TABLE]


# ------------------------------------------------------------------ #
# Fold precedence: the question outranks the fix
# ------------------------------------------------------------------ #
def test_clarify_outranks_the_rename(synonym_catalog):
    """An ambiguous synonym query is a question; nothing gets rewritten."""
    verdict = run(
        synonym_catalog,
        "SELECT id FROM factures f JOIN users u ON f.user_id = u.id",
    )
    assert verdict.status is VerdictStatus.CLARIFY
    assert verdict.sql is None
    assert verdict.clarification is not None
    assert [o.key for o in verdict.clarification.options] == ["f.id", "u.id"]


def test_collision_masks_a_pending_clarification(synonym_catalog):
    """Violations (fail-closed) outrank questions in the trace notes."""
    verdict = run(synonym_catalog, "SELECT id FROM factures, bills")
    assert verdict.status is VerdictStatus.REJECT
    assert ViolationCode.SYNONYM_COLLISION in codes(verdict)
    assert any("masked by a harder verdict" in note for note in verdict.trace.notes)


# ------------------------------------------------------------------ #
# Resume path: approved bytes are canonical bytes
# ------------------------------------------------------------------ #
def test_approved_canonical_sql_resumes_cleanly(synonym_catalog):
    from conftest import mint, resume

    minted = mint(synonym_catalog, "SELECT id FROM factures")
    assert minted.status is VerdictStatus.APPROVAL_REQUIRED
    resumed = resume(synonym_catalog, minted)
    assert resumed.status is VerdictStatus.ALLOW
    assert resumed.sql == minted.pending_action.sql
    assert "FROM orders" in (resumed.sql or "")


def test_resume_with_the_synonym_sql_again_is_a_new_approval(synonym_catalog):
    """Submitting the *unrewritten* synonym SQL again is a different action."""
    from conftest import ApprovalDecision, mint, resume

    minted = mint(synonym_catalog, "SELECT id FROM factures")
    tampered = resume(
        synonym_catalog,
        minted,
        decision=ApprovalDecision.APPROVED,
        sql="SELECT id FROM factures",
    )
    assert tampered.status is VerdictStatus.REJECT
    assert tampered.executable is False


if __name__ == "__main__":
    pytest.main()
