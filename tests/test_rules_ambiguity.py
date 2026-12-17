"""Increment 7, rule layer: ambiguity facts -> clarification findings.

The parser records every unresolved reference as an ``AmbiguousColumn``
fact (resolution continues with the worst-case lineage); rule R-AMB-001
converts each fact into a ``ClarifyFinding`` with catalog-verified options.
These tests freeze both halves - the facts and the findings - including
the regressions moved from ``test_parser_rejects.py``.
"""

import pytest
from conftest import evaluate

from semguard.catalog import SemanticCatalog, load_catalog_from_dict
from semguard.contracts import RiskLevel, ViolationCode
from semguard.parser import AmbiguityCandidate, AmbiguousColumn, parse_query
from semguard.parser.errors import ParseFailure
from semguard.rules import ambiguity
from semguard.rules.models import RuleReport

D = "postgres"

JOIN = "SELECT id FROM orders o JOIN users u ON o.user_id = u.id"
FILTERS = (
    "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
    "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50"
)


def facts(catalog: SemanticCatalog, sql: str) -> list[AmbiguousColumn]:
    parsed = parse_query(sql, D, catalog)
    return [fact for scope in parsed.iter_scopes() for fact in scope.ambiguities]


# --------------------------------------------------------------------------- #
# Parser facts: the four recording sites
# --------------------------------------------------------------------------- #
def test_ambiguous_column_across_sources_records_fact(catalog):
    (fact,) = facts(catalog, f"{JOIN} {FILTERS}")
    assert fact.scope_path == "root"
    assert fact.clause == "select"
    assert fact.written == "id"
    assert [c.key for c in fact.candidates] == ["o.id", "u.id"]
    assert fact.candidates[0].catalog_columns[0].table == "orders"
    assert fact.candidates[1].catalog_columns[0].table == "users"


def test_ambiguous_column_lineage_is_worst_case(catalog):
    parsed = parse_query(f"{JOIN} {FILTERS}", D, catalog)
    (use,) = [u for u in parsed.root.columns if u.written == "id"]
    assert use.source_key is None
    assert {cc.table for cc in use.catalog_columns} == {"orders", "users"}


def test_ambiguous_correlated_outer_reference_records_fact(catalog):
    # `tenant_id` exists on orders AND users (outer scope) but not on
    # countries (the subquery's only source): the correlated climb is
    # ambiguous, recorded in the SUBQUERY's scope.
    sql = (
        "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE EXISTS (SELECT 1 FROM countries WHERE name = tenant_id)"
    )
    (fact,) = facts(catalog, sql)
    assert fact.scope_path != "root"
    assert fact.written == "tenant_id"
    assert [c.key for c in fact.candidates] == ["o.tenant_id", "u.tenant_id"]


def test_ambiguous_output_alias_records_fact(catalog):
    sql = (
        "SELECT o.id AS x, u.id AS x FROM orders o "
        f"JOIN users u ON o.user_id = u.id {FILTERS} ORDER BY x"
    )
    (fact,) = facts(catalog, sql)
    assert fact.clause == "order"
    assert [c.key for c in fact.candidates] == ["select_item_1", "select_item_2"]
    assert fact.candidates[0].catalog_columns[0].table == "orders"
    assert fact.candidates[1].catalog_columns[0].table == "users"


def test_cte_producing_column_twice_records_fact(catalog):
    sql = (
        "WITH c AS (SELECT o.id AS k, u.id AS k FROM orders o "
        "JOIN users u ON o.user_id = u.id) "
        "SELECT c.k FROM c LIMIT 50"
    )
    (fact,) = facts(catalog, sql)
    assert [c.key for c in fact.candidates] == ["c.item_1", "c.item_2"]
    assert fact.candidates[0].catalog_columns[0].table == "orders"
    assert fact.candidates[1].catalog_columns[0].table == "users"


def test_same_reference_repeated_is_one_fact(catalog):
    sql = f"SELECT id, id FROM orders o JOIN users u ON o.user_id = u.id {FILTERS}"
    all_facts = facts(catalog, sql)
    assert len(all_facts) == 1


# --------------------------------------------------------------------------- #
# Non-ambiguity must stay non-ambiguity (no fabricated questions)
# --------------------------------------------------------------------------- #
def test_using_merged_column_is_not_ambiguous(pair_catalog):
    assert facts(pair_catalog, "SELECT k FROM t1 JOIN t2 USING (k)") == []


def test_innermost_scope_wins_without_ambiguity(catalog):
    sql = (
        "SELECT o.id FROM orders o WHERE EXISTS "
        "(SELECT 1 FROM payments p WHERE p.id = id)"
    )
    assert facts(catalog, sql) == []


def test_unique_reference_is_not_ambiguous(catalog):
    sql = f"SELECT o.user_id FROM orders o JOIN users u ON o.user_id = u.id {FILTERS}"
    assert facts(catalog, sql) == []


def test_quoted_mixed_case_stays_unknown_not_ambiguous(catalog):
    # Case-sensitive identifiers never match the lowercase catalog: the
    # fail-closed UNKNOWN_COLUMN stands - the guard must not invent options.
    with pytest.raises(ParseFailure) as exc:
        parse_query('SELECT "ID" FROM orders o JOIN users u ON o.user_id = u.id', D, catalog)
    assert exc.value.code == ViolationCode.UNKNOWN_COLUMN


def test_unquoted_uppercase_normalises_to_ambiguous(catalog):
    (fact,) = facts(catalog, "SELECT ID FROM orders o JOIN users u ON o.user_id = u.id")
    assert [c.key for c in fact.candidates] == ["o.id", "u.id"]


# --------------------------------------------------------------------------- #
# Rule findings: verified options, deterministic questions
# --------------------------------------------------------------------------- #
def test_rule_emits_finding_with_catalog_verified_options(catalog):
    report = evaluate(catalog, f"{JOIN} {FILTERS}")
    assert report.violations == ()
    (finding,) = report.clarifications
    assert finding.rule_id == "R-AMB-001"
    assert finding.risk is RiskLevel.MEDIUM
    assert "'id'" in finding.question
    assert "select" in finding.question
    assert [o.key for o in finding.options] == ["o.id", "u.id"]
    assert "reads orders.id" in finding.options[0].description
    assert "reads users.id" in finding.options[1].description
    # every offered reading names a column that really exists in the catalog:
    # options are verified facts, never guesses
    assert catalog.column("orders", "id") is not None
    assert catalog.column("users", "id") is not None
    for option in finding.options:
        assert option.key and option.label and option.description


def test_finding_is_deterministic(catalog):
    first = evaluate(catalog, f"{JOIN} {FILTERS}").clarifications
    second = evaluate(catalog, f"{JOIN} {FILTERS}").clarifications
    assert first == second


def test_finding_with_unaskable_options_is_a_guard_bug():
    # A single-candidate fact cannot be asked compliantly (>= 2 options):
    # the rule raises and the engine's blanket handler folds a CRITICAL
    # INTERNAL_ERROR REJECT - fail-closed even on its own bugs.
    fact = AmbiguousColumn(
        scope_path="root",
        clause="select",
        written="id",
        candidates=(
            AmbiguityCandidate(key="o.id", detail="table 'orders'", catalog_columns=()),
        ),
        node=None,
    )
    with pytest.raises(ValueError, match="cannot be asked"):
        ambiguity._finding("root", fact)


# --------------------------------------------------------------------------- #
# Worst-case lineage: a denied candidate folds a violation alongside
# --------------------------------------------------------------------------- #
def _pii_ambiguous_catalog() -> SemanticCatalog:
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


def test_denied_candidate_yields_violation_alongside_finding():
    catalog = _pii_ambiguous_catalog()
    sql = (
        "SELECT contact FROM orders o JOIN users u ON o.id = u.id "
        "WHERE o.tenant_id = 't1' AND u.tenant_id = 't1' LIMIT 50"
    )
    report = evaluate(catalog, sql)
    assert {v.code for v in report.violations} == {ViolationCode.PII_DENIED}
    assert [f.rule_id for f in report.clarifications] == ["R-AMB-001"]
    # the PII candidate IS one of the offered readings (worst-case lineage)
    (finding,) = report.clarifications
    assert "reads users.contact" in finding.options[1].description


def test_allowed_pii_actor_still_gets_the_question():
    catalog = _pii_ambiguous_catalog()
    sql = (
        "SELECT contact FROM orders o JOIN users u ON o.id = u.id "
        "WHERE o.tenant_id = 't1' AND u.tenant_id = 't1' LIMIT 50"
    )
    report = evaluate(catalog, sql, pii_allowed=True)
    assert report.violations == ()
    assert [f.rule_id for f in report.clarifications] == ["R-AMB-001"]


def test_rule_report_keeps_positional_construction_compatible():
    # RuleReport gains the clarifications slot with a default: existing
    # positional constructions (violations, intents, notes) keep working.
    report = RuleReport((), (), ())
    assert report.clarifications == ()
    assert report.rejected is False


def test_rule_report_ordering_is_deterministic():
    report = evaluate(
        _pii_ambiguous_catalog(),
        "SELECT contact FROM orders o JOIN users u ON o.id = u.id LIMIT 50",
    )
    (finding,) = report.clarifications
    again = evaluate(
        _pii_ambiguous_catalog(),
        "SELECT contact FROM orders o JOIN users u ON o.id = u.id LIMIT 50",
    )
    assert report.clarifications == again.clarifications
    assert finding.question == again.clarifications[0].question


if __name__ == "__main__":
    pytest.main()
