"""Increment 10, engine: the OFFSET guard end to end, plus the red team.

Every red-team vector here was probed out of tree first; the suite freezes
the outcomes:
- deep literal OFFSET, at the root, on a wrapper, in a derived table, in a
  CTE, on a UNION branch: REJECT, never executable;
- dynamic OFFSET (parameter, expression, sign): REJECT, a bound the guard
  cannot read is no bound;
- additive-depth shapes (OFFSET on wrapper + inner, or on two wrapper
  levels): refused at parse time, folded into a REJECT by the engine;
- a small OFFSET survives the pipeline: ALLOW keeps the actor's bytes,
  REWRITE keeps the actor's window (``LIMIT n OFFSET m`` in the output);
- fold order intact: an OFFSET violation masks a clarification and an
  approval reason - a deep window is never a question or a signature.
"""

import pytest
from conftest import evaluate, mint, run

from semguard.contracts import RiskLevel
from semguard.contracts import VerdictStatus as VS
from semguard.contracts import ViolationCode as VC

AMBIGUOUS = "SELECT id FROM orders o JOIN users u ON o.user_id = u.id"
FILTERS = (
    "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
    "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50"
)


# --------------------------------------------------------------------------- #
# Nominal: verified small offsets execute.
# --------------------------------------------------------------------------- #


def test_small_offset_allows_byte_identical(catalog):
    verdict = run(catalog, "SELECT code FROM countries LIMIT 100 OFFSET 900")
    assert verdict.status is VS.ALLOW
    assert verdict.sql == "SELECT code FROM countries LIMIT 100 OFFSET 900"
    assert verdict.executable


def test_small_offset_survives_the_default_limit_rewrite(catalog):
    # no LIMIT -> AddLimit; the actor's window [50, 150) is the one rewritten
    verdict = run(catalog, "SELECT id FROM orders OFFSET 50")
    assert verdict.status is VS.REWRITE
    assert verdict.sql.endswith("LIMIT 100 OFFSET 50")
    assert verdict.executable


def test_boundary_offset_is_the_policy_value(catalog):
    assert run(catalog, "SELECT code FROM countries LIMIT 10 OFFSET 10000").status is VS.ALLOW
    deep = run(catalog, "SELECT code FROM countries LIMIT 10 OFFSET 10001")
    assert deep.status is VS.REJECT


def test_rewrite_output_repasses_the_engine_unchanged(catalog):
    # engine-level idempotence: the verified output is byte-stable
    first = run(catalog, "SELECT id FROM orders OFFSET 50")
    assert first.status is VS.REWRITE
    second = run(catalog, first.sql)
    assert second.status is VS.ALLOW
    assert second.sql == first.sql


# --------------------------------------------------------------------------- #
# Too deep / unverifiable: refused, never executable.
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM orders LIMIT 100 OFFSET 500000",
        "(SELECT id FROM orders) OFFSET 500000",                       # wrapper adoption
        "SELECT id FROM orders UNION SELECT id FROM orders OFFSET 500000",  # setop root
        "SELECT id FROM (SELECT id FROM users OFFSET 500000) d LIMIT 100",  # derived table
        "WITH p AS (SELECT id FROM users OFFSET 500000) SELECT id FROM p LIMIT 10",  # CTE
        "SELECT id FROM users WHERE id IN (SELECT user_id FROM orders OFFSET 500000)",  # subquery
    ],
)
def test_deep_offsets_are_rejected_and_never_executable(catalog, sql):
    verdict = run(catalog, sql)
    assert verdict.status is VS.REJECT
    assert verdict.sql is None and not verdict.executable
    assert verdict.violations
    assert all(
        v.code in (VC.OFFSET_TOO_DEEP, VC.OFFSET_UNVERIFIABLE, VC.TENANT_UNVERIFIABLE,
                   VC.SOFT_DELETE_TAMPER, VC.LIMIT_UNVERIFIABLE)
        or v.code is VC.OFFSET_TOO_DEEP
        for v in verdict.violations
    )
    assert VC.OFFSET_TOO_DEEP in [v.code for v in verdict.violations]
    assert "R-OFFSET-001" in verdict.trace.rules_triggered


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM orders LIMIT 100 OFFSET ?",
        "SELECT id FROM orders LIMIT 100 OFFSET 1+1",
        "SELECT id FROM orders LIMIT 100 OFFSET -7",
        "SELECT id FROM orders LIMIT 100 OFFSET 7.5",
    ],
)
def test_dynamic_offsets_are_unverifiable_and_refused(catalog, sql):
    verdict = run(catalog, sql)
    assert verdict.status is VS.REJECT
    assert VC.OFFSET_UNVERIFIABLE in [v.code for v in verdict.violations]
    assert verdict.sql is None


def test_deep_offset_masks_the_add_limit_intent(catalog):
    # no LIMIT -> an AddLimit intent wants to fire, but the violation wins
    report = evaluate(catalog, "SELECT id FROM orders OFFSET 999999")
    assert report.violations and report.intents  # both signals present
    verdict = run(catalog, "SELECT id FROM orders OFFSET 999999")
    assert verdict.status is VS.REJECT
    assert verdict.sql is None
    assert VC.OFFSET_TOO_DEEP in [v.code for v in verdict.violations]


# --------------------------------------------------------------------------- #
# Additive-depth shapes: refused at parse time, folded into REJECT.
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "sql",
    [
        "(SELECT id FROM orders OFFSET 8) OFFSET 7",
        "((SELECT id FROM orders) OFFSET 3) OFFSET 7",
        "(SELECT id FROM orders UNION SELECT id FROM orders OFFSET 8) OFFSET 9",
    ],
)
def test_additive_wrapper_offsets_fold_into_a_reject(catalog, sql):
    verdict = run(catalog, sql)
    assert verdict.status is VS.REJECT
    assert VC.UNSUPPORTED_STATEMENT in [v.code for v in verdict.violations]
    assert "outermost" in verdict.violations[0].hint


# --------------------------------------------------------------------------- #
# Fold order: a deep window is never a question or a signature.
# --------------------------------------------------------------------------- #


def test_deep_offset_masks_a_clarification(catalog):
    clarify = run(catalog, f"{AMBIGUOUS} {FILTERS} OFFSET 30")
    assert clarify.status is VS.CLARIFY  # small offset: the question stands
    rejected = run(catalog, f"{AMBIGUOUS} {FILTERS} OFFSET 500000")
    assert rejected.status is VS.REJECT  # deep offset: the violation masks it
    assert VC.OFFSET_TOO_DEEP in [v.code for v in rejected.violations]


def test_deep_offset_masks_an_approval_requirement(catalog):
    # bypass actor + tenant-scoped read would ask for a human, but the
    # deep offset is refused outright - no pending action to sign
    verdict = mint(catalog, "SELECT id FROM users LIMIT 10 OFFSET 500000")
    assert verdict.status is VS.REJECT
    assert verdict.pending_action is None
    assert VC.OFFSET_TOO_DEEP in [v.code for v in verdict.violations]


def test_small_offset_gates_on_a_human_when_bypassing(catalog):
    verdict = mint(catalog, "SELECT id FROM users LIMIT 10 OFFSET 30")
    assert verdict.status is VS.APPROVAL_REQUIRED
    assert verdict.pending_action is not None
    # the approver signs guard-verified SQL: soft-delete filter injected,
    # the actor's window position intact
    assert verdict.pending_action.sql == (
        "SELECT id FROM users WHERE users.deleted_at IS NULL LIMIT 10 OFFSET 30"
    )


# --------------------------------------------------------------------------- #
# Out-of-tree probe findings, frozen (inc10 red team).
# --------------------------------------------------------------------------- #


def test_standard_rows_spelling_normalises_to_the_same_fact(catalog):
    # sqlglot drops the standard ROWS keyword at parse: the guard reads the
    # same literal 7, and the canonical output keeps the window identical
    verdict = run(catalog, "SELECT id FROM orders LIMIT 100 OFFSET 7 ROWS")
    assert verdict.status is VS.REWRITE
    assert verdict.sql.endswith("LIMIT 100 OFFSET 7")


def test_duckdb_comma_limit_form_is_an_offset(catalog):
    # duckdb spells "LIMIT skip, count" - the guard must read the SKIP
    verdict = run(
        catalog, "SELECT id FROM orders LIMIT 500000, 100", dialect="duckdb"
    )
    assert verdict.status is VS.REJECT
    assert VC.OFFSET_TOO_DEEP in [v.code for v in verdict.violations]


def test_table_statement_with_offset_still_refuses_the_star(catalog):
    # TABLE users normalises to SELECT * FROM users: the offset fact reads
    # fine, the PII star is still refused - the rules compose
    verdict = run(catalog, "TABLE users OFFSET 5")
    assert verdict.status is VS.REJECT
    assert VC.SELECT_STAR_SENSITIVE in [v.code for v in verdict.violations]


def test_by_design_keyset_pagination_is_undetectable(catalog):
    # frozen so integrators see it: WHERE id > x positions windows without
    # any OFFSET and is indistinguishable from legitimate filtering - a
    # well-filtered keyset page is a plain ALLOW
    verdict = run(
        catalog,
        "SELECT id FROM orders WHERE id > 900000 AND tenant_id = 't1' "
        "AND deleted_at IS NULL LIMIT 100",
    )
    assert verdict.status is VS.ALLOW
    assert verdict.violations == ()


def test_by_design_multi_hop_each_verified_passes(catalog):
    # each hop is individually within max_offset; the SUM along the chain
    # is a documented freeze (path accounting is a V0.2+ candidate)
    verdict = run(
        catalog,
        "WITH p AS (SELECT id FROM users LIMIT 100 OFFSET 9000) "
        "SELECT id FROM p LIMIT 100 OFFSET 9000",
    )
    assert verdict.status is not VS.ALLOW  # tenant filters rewrite it...
    assert [v.code for v in verdict.violations] == []  # ...but no offset violation


# --------------------------------------------------------------------------- #
# Risk and trace.
# --------------------------------------------------------------------------- #


def test_offset_violations_are_medium_risk_and_attributed(catalog):
    verdict = run(catalog, "SELECT id FROM orders LIMIT 100 OFFSET 500000")
    (v,) = [x for x in verdict.violations if x.code is VC.OFFSET_TOO_DEEP]
    assert v.risk is RiskLevel.MEDIUM
    assert "R-OFFSET-001" in verdict.trace.rules_triggered


# --------------------------------------------------------------------------- #
# Cross-dialect sweep: the guard is dialect-blind by design.
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("dialect", ["postgres", "duckdb", "snowflake"])
def test_deep_offset_rejects_in_every_dialect(catalog, dialect):
    verdict = run(
        catalog,
        "SELECT id FROM orders LIMIT 100 OFFSET 500000",
        dialect=dialect,
    )
    assert verdict.status is VS.REJECT
    assert VC.OFFSET_TOO_DEEP in [v.code for v in verdict.violations]


@pytest.mark.parametrize("dialect", ["postgres", "duckdb", "snowflake"])
def test_wrapper_offset_rewrite_survives_in_every_dialect(catalog, dialect):
    verdict = run(catalog, "(SELECT id FROM orders) OFFSET 7", dialect=dialect)
    assert verdict.status is VS.REWRITE
    assert verdict.sql.endswith("LIMIT 100 OFFSET 7")
