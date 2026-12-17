"""Increment 7, engine: CLARIFY verdicts end to end, plus the red team.

Frozen expectations (fail-closed, every one of them):
- a CLARIFY verdict never carries SQL, changes or a pending action: the
  query is suspended until every reference is qualified;
- REJECT masks a clarification (worst-case lineage), APPROVAL outranks it
  (frozen fold order) but always discloses it in the pending reasons;
- the rewriter can never sneak an ambiguity in: its own verification loop
  treats a gained ambiguity as a CRITICAL guard bug;
- an ambiguous ON predicate can never smuggle an undeclared join: the
  equality is excluded from the connectivity graph until qualified, and
  the qualified reading goes through the full declaration check.
"""

import pytest
from conftest import evaluate, run

from semguard.catalog import load_catalog_from_dict
from semguard.contracts import (
    RiskLevel,
    ViolationCode,
)
from semguard.contracts import VerdictStatus as VS
from semguard.engine import pipeline
from semguard.rules.models import (
    ClarifyFinding,
    ClarifyOption,
    RuleReport,
)

JOIN = "SELECT id FROM orders o JOIN users u ON o.user_id = u.id"
FILTERS = (
    "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
    "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50"
)


# --------------------------------------------------------------------------- #
# Nominal: the ambiguity suspends the query with a real question
# --------------------------------------------------------------------------- #
def test_ambiguous_column_suspends_the_query_with_options(catalog):
    v = run(catalog, f"{JOIN} {FILTERS}")
    assert v.status is VS.CLARIFY
    assert v.sql is None
    assert v.executable is False
    assert v.violations == () and v.changes == () and v.pending_action is None
    assert v.clarification is not None
    assert "'id'" in v.clarification.question
    assert [o.key for o in v.clarification.options] == ["o.id", "u.id"]
    assert "reads orders.id" in v.clarification.options[0].description
    assert "R-AMB-001" in v.trace.rules_triggered
    assert v.trace.risk_level is RiskLevel.MEDIUM
    assert v.trace.final_sql is None


def test_clarify_outranks_rewrite(catalog):
    # No tenant filters: the tenant rule wants to rewrite, but rewriting an
    # ambiguous query would bake the wrong reading into SQL - the question
    # wins, and the suppressed intents stay attributed in the trace.
    v = run(catalog, JOIN)
    assert v.status is VS.CLARIFY
    assert v.changes == ()
    assert {"R-AMB-001", "R-TENANT-001"} <= set(v.trace.rules_triggered)


def test_clarify_is_deterministic(catalog):
    first = run(catalog, f"{JOIN} {FILTERS}")
    second = run(catalog, f"{JOIN} {FILTERS}")
    assert first.clarification == second.clarification
    assert first.trace.rules_triggered == second.trace.rules_triggered


def test_one_question_per_submission_and_a_counting_note(catalog):
    sql = f"SELECT id, tenant_id FROM orders o JOIN users u ON o.user_id = u.id {FILTERS}"
    v = run(catalog, sql)
    assert v.status is VS.CLARIFY
    assert v.clarification is not None
    assert "'id'" in v.clarification.question  # the first, deterministically
    assert any("1 further ambiguous construct" in note for note in v.trace.notes)


def test_resubmission_after_qualification_resolves(catalog):
    # The turn-based loop converges: qualify every reference and the same
    # query shape reaches the executable path (here REWRITE for the LIMIT,
    # or ALLOW once the guard's own LIMIT is accepted).
    v = run(
        catalog,
        "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert v.status in (VS.ALLOW, VS.REWRITE)
    assert v.executable is True


def test_duckdb_dialect_clarifies_identically(catalog):
    v = run(catalog, f"{JOIN} {FILTERS}", dialect="duckdb")
    assert v.status is VS.CLARIFY
    assert [o.key for o in v.clarification.options] == ["o.id", "u.id"]


# --------------------------------------------------------------------------- #
# Fail-closed precedence: harder verdicts outrank the question
# --------------------------------------------------------------------------- #
def _pii_ambiguous_catalog():
    return load_catalog_from_dict(
        {
            "schema_version": 1,
            "tables": {
                "orders": {
                    "scope": "tenant",
                    "tenant_column": "tenant_id",
                    "columns": {"id": {}, "tenant_id": {}, "contact": {}},
                },
                "users": {
                    "scope": "tenant",
                    "tenant_column": "tenant_id",
                    "columns": {"id": {}, "tenant_id": {}, "contact": "pii"},
                },
            },
            "joins": [{"left": "orders.id", "right": "users.id"}],
        }
    )


def test_denied_candidate_masks_clarify_with_reject():
    v = run(
        _pii_ambiguous_catalog(),
        "SELECT contact FROM orders o JOIN users u ON o.id = u.id "
        "WHERE o.tenant_id = 't1' AND u.tenant_id = 't1' LIMIT 50",
    )
    assert v.status is VS.REJECT
    assert v.clarification is None
    assert v.violations[0].code == ViolationCode.PII_DENIED
    # the trace still records that ambiguities were present and suppressed
    assert any("masked by a harder verdict" in note for note in v.trace.notes)


def test_approval_outranks_clarify_but_discloses_it(catalog):
    v = run(
        catalog,
        "SELECT id FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE o.deleted_at IS NULL AND u.deleted_at IS NULL LIMIT 50",
        bypass_tenant=True,
    )
    assert v.status is VS.APPROVAL_REQUIRED
    assert v.clarification is None  # contract: approval carries no clarification
    assert v.pending_action is not None
    assert any("unresolved ambiguity:" in r for r in v.pending_action.reasons)


def test_quoted_reference_stays_rejected_not_clarified(catalog):
    # case-sensitive identifiers never match the lowercase catalog: the
    # fail-closed REJECT stands - the guard never invents options
    v = run(catalog, 'SELECT "ID" FROM orders o JOIN users u ON o.user_id = u.id LIMIT 50')
    assert v.status is VS.REJECT
    assert v.violations[0].code == ViolationCode.UNKNOWN_COLUMN


# --------------------------------------------------------------------------- #
# Cartesian clarification (R-CART-001) through the engine
# --------------------------------------------------------------------------- #
def test_cartesian_with_declared_join_is_clarified(catalog):
    v = run(
        catalog,
        "SELECT o.id FROM orders o, users u "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert v.status is VS.CLARIFY
    assert v.clarification is not None
    assert "which declared join did you mean?" in v.clarification.question
    assert [o.key for o in v.clarification.options] == [
        "join:orders.user_id=users.id",
        "none",
    ]
    assert "R-CART-001" in v.trace.rules_triggered


def test_cartesian_without_catalog_answer_stays_rejected(catalog):
    v = run(
        catalog,
        "SELECT o1.id FROM orders o1, orders o2 "
        "WHERE o1.tenant_id = 't1' AND o1.deleted_at IS NULL "
        "AND o2.tenant_id = 't1' AND o2.deleted_at IS NULL LIMIT 50",
    )
    assert v.status is VS.REJECT
    assert v.violations[0].code == ViolationCode.CARTESIAN_JOIN
    assert v.clarification is None


# --------------------------------------------------------------------------- #
# Red team: the ambiguity must never open a bypass
# --------------------------------------------------------------------------- #
def test_ambiguity_cannot_smuggle_an_undeclared_join(catalog):
    # Turn 1: a bare `id` in the ON clause is ambiguous (orders.id and
    # payments.id both provide it) - the equality proves nothing, so the
    # join cannot count as a connector and the query is suspended.
    turn1 = run(catalog, "SELECT o.id FROM orders o JOIN payments p ON id = p.order_id")
    assert turn1.status is VS.CLARIFY
    assert turn1.executable is False

    # Turn 2: the agent "disambiguates" to the reading they actually wanted -
    # an UNDECLARED blend. Fully qualified, it goes through the normal
    # checks and is rejected. Nothing ever executed in between.
    turn2 = run(catalog, "SELECT o.id FROM orders o JOIN payments p ON o.user_id = p.order_id")
    assert turn2.status is VS.REJECT
    assert turn2.violations[0].code == ViolationCode.FORBIDDEN_JOIN

    # Turn 2b: the declared reading, once qualified, takes the normal path.
    turn2b = run(catalog, "SELECT o.id FROM orders o JOIN payments p ON p.order_id = o.id")
    assert turn2b.status is VS.REWRITE
    assert turn2b.executable is True


def test_ambiguous_tenant_predicate_cannot_forgive_a_scope(catalog):
    # `tenant_id = 't1'` with tenant_id ambiguous (orders AND users): the
    # fact filters BOTH candidates (worst-case lineage), but the reference
    # is still unresolved - the query is suspended, never rewritten.
    v = run(
        catalog,
        "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE tenant_id = 't1' LIMIT 50",
    )
    assert v.status is VS.CLARIFY
    assert v.changes == ()
    assert v.sql is None


def test_rewriter_introducing_an_ambiguity_is_a_critical_bug(monkeypatch, catalog):
    # Defense in depth: the rewriter only injects source-qualified
    # conjuncts, so it must never make a reference ambiguous. Simulate the
    # impossible: the verification pass reports a gained clarification, and
    # the engine must fold the loudest REJECT it has.
    real_evaluate = pipeline.evaluate_rules

    def rigged(parsed, actor):
        report = real_evaluate(parsed, actor)
        if rigged.calls == 0:  # pragma: no branch - first call is the decision pass
            rigged.calls += 1
            return report
        # second pass = the guard's own verification: inject an ambiguity
        return RuleReport(
            violations=report.violations,
            intents=report.intents,
            notes=report.notes,
            clarifications=(
                ClarifyFinding(
                    rule_id="R-AMB-001",
                    question="scope 'root': the reference 'x' is ambiguous",
                    options=(
                        ClarifyOption(key="a", label="A", description="reads a"),
                        ClarifyOption(key="b", label="B", description="reads b"),
                    ),
                    risk=RiskLevel.MEDIUM,
                ),
            ),
        )

    rigged.calls = 0
    monkeypatch.setattr(pipeline, "evaluate_rules", rigged)
    v = run(catalog, "SELECT o.id FROM orders o LIMIT 10")  # rewrites the tenant filter
    assert v.status is VS.REJECT
    assert v.violations[0].code == ViolationCode.INTERNAL_ERROR
    assert "introduced an ambiguity" in v.violations[0].message
    assert v.trace.risk_level is RiskLevel.CRITICAL


def test_engine_never_runs_the_rewriter_on_a_clarified_query(catalog):
    # A clarified query would gain nothing from rewriting (CLARIFY > REWRITE
    # and the verdict carries no SQL) - make sure the intents the rules
    # produced are NOT applied behind the clarification's back.
    report = evaluate(catalog, JOIN)
    assert report.intents, "the fixture must want a rewrite for this probe"
    assert report.clarifications
    v = run(catalog, JOIN)
    assert v.status is VS.CLARIFY and v.changes == ()
    assert "tenant_id = 't1'" not in (v.sql or "")


def test_a_carried_ambiguity_survives_the_approval_rewrite(pair_catalog):
    # Approval outranks clarification, so an APPROVAL-required query may
    # carry a DISCLOSED ambiguity AND still need a rewrite (here: the LIMIT
    # guard). The verification loop must not mistake the carried ambiguity
    # for one the rewrite introduced - only a GAINED ambiguity is a guard
    # bug (previous probe); a carried one is the approver's disclosed risk.
    v = run(
        pair_catalog,
        "SELECT k FROM t1 JOIN t2 ON t1.k = t2.k",
        bypass_tenant=True,
        actor_id="agent-7",
    )
    assert v.status is VS.APPROVAL_REQUIRED
    assert v.pending_action is not None
    assert any("unresolved ambiguity" in r for r in v.pending_action.reasons)
    assert v.pending_action.sql.endswith("LIMIT 100")  # the rewrite WAS applied
    assert v.trace.final_sql == v.pending_action.sql  # and verified


if __name__ == "__main__":
    pytest.main()
