"""R-TENANT-001: per-read, per-scope literal tenant isolation."""

import pytest
from conftest import evaluate

from semguard.contracts import ViolationCode as Code
from semguard.rules import AddTenantFilter


def codes(report):
    return {v.code for v in report.violations}


def tenant_intents(report):
    return [i for i in report.intents if isinstance(i, AddTenantFilter)]


def test_clean_query_has_no_tenant_findings(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL LIMIT 50",
    )
    assert not codes(report)
    assert tenant_intents(report) == []


def test_missing_filter_yields_rewrite_intent(catalog):
    report = evaluate(catalog, "SELECT o.id FROM orders o LIMIT 50")
    (intent,) = tenant_intents(report)
    assert intent.scope_path == "root"
    assert intent.source_key == "o"
    assert intent.column == "tenant_id"
    assert intent.value == "t1"


def test_wrong_tenant_literal_is_rejected_critical(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't2' AND o.deleted_at IS NULL LIMIT 50",
    )
    assert codes(report) == {Code.TENANT_MISMATCH}
    assert report.violations[0].risk.value == "CRITICAL"


def test_case_trick_on_tenant_literal_is_a_mismatch(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.tenant_id = 'T1' AND o.deleted_at IS NULL LIMIT 50",
    )
    assert codes(report) == {Code.TENANT_MISMATCH}


def test_parameter_filter_is_unverifiable(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.tenant_id = $1 AND o.deleted_at IS NULL LIMIT 50",
    )
    assert codes(report) == {Code.TENANT_UNVERIFIABLE}
    assert not tenant_intents(report)


def test_or_nested_filter_is_unverifiable(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' OR o.status = 'paid' LIMIT 50",
    )
    assert codes(report) == {Code.TENANT_UNVERIFIABLE}


def test_in_filter_is_unverifiable(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.tenant_id IN ('t1') AND o.deleted_at IS NULL LIMIT 50",
    )
    assert codes(report) == {Code.TENANT_UNVERIFIABLE}


def test_redundant_param_alongside_literal_is_unverifiable(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' AND o.tenant_id = $1 "
        "AND o.deleted_at IS NULL LIMIT 50",
    )
    assert codes(report) == {Code.TENANT_UNVERIFIABLE}


def test_inner_join_filters_in_on_are_valid(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id "
        "AND o.tenant_id = 't1' AND u.tenant_id = 't1' "
        "AND o.deleted_at IS NULL AND u.deleted_at IS NULL LIMIT 50",
    )
    assert not codes(report)
    assert tenant_intents(report) == []


def test_left_join_right_side_filter_in_on_is_valid(catalog):
    report = evaluate(
        catalog,
        "SELECT u.id FROM users u LEFT JOIN orders o ON o.user_id = u.id "
        "AND o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "WHERE u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert not codes(report)
    assert tenant_intents(report) == []


def test_left_join_left_side_filter_in_on_is_not_valid(catalog):
    # u's filter sits in the ON of a LEFT join, where it cannot filter u's rows.
    report = evaluate(
        catalog,
        "SELECT u.id FROM users u LEFT JOIN orders o ON o.user_id = u.id "
        "AND u.tenant_id = 't1' AND o.tenant_id = 't1' LIMIT 50",
    )
    assert not codes(report)  # absent, not unverifiable: the fix is additive
    sources = {i.source_key for i in tenant_intents(report)}
    assert sources == {"u"}  # o is covered by its valid ON position


def test_right_join_kept_side_filter_in_on_is_not_valid(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o RIGHT JOIN users u ON o.user_id = u.id "
        "AND o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert not codes(report)
    sources = {i.source_key for i in tenant_intents(report)}
    assert sources == {"u"}  # u is the kept side of the RIGHT join


def test_full_join_on_filters_never_count(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o FULL JOIN users u ON o.user_id = u.id "
        "AND o.tenant_id = 't1' AND u.tenant_id = 't1' LIMIT 50",
    )
    assert not codes(report)
    sources = {i.source_key for i in tenant_intents(report)}
    assert sources == {"o", "u"}


def test_where_filters_are_valid_for_any_join_kind(catalog):
    report = evaluate(
        catalog,
        "SELECT u.id FROM users u LEFT JOIN orders o ON o.user_id = u.id "
        "WHERE u.tenant_id = 't1' AND o.tenant_id = 't1' "
        "AND u.deleted_at IS NULL AND o.deleted_at IS NULL LIMIT 50",
    )
    assert not codes(report)
    assert tenant_intents(report) == []


def test_cte_scope_needs_its_own_filter(catalog):
    report = evaluate(
        catalog,
        "WITH mine AS (SELECT id FROM orders) SELECT m.id FROM mine m LIMIT 50",
    )
    intents = tenant_intents(report)
    assert {i.scope_path for i in intents} == {"root/cte:mine"}
    assert intents[0].source_key == "orders"


def test_self_join_needs_one_filter_per_alias(catalog):
    report = evaluate(
        catalog,
        "SELECT o1.id FROM orders o1 JOIN orders o2 ON o1.user_id = o2.user_id LIMIT 50",
    )
    sources = {i.source_key for i in tenant_intents(report)}
    assert sources == {"o1", "o2"}


def test_using_merged_filter_covers_both_providers(pair_catalog):
    # t1.tenant_id = t2.tenant_id is undeclared here (only k = k is), so the
    # join rule fires; the tenant rule, however, sees the merged WHERE filter
    # cover BOTH sources.
    report = evaluate(
        pair_catalog,
        "SELECT t1.k FROM t1 JOIN t2 USING (tenant_id) WHERE tenant_id = 't1' LIMIT 50",
    )
    tenant_related = codes(report) & {Code.TENANT_MISMATCH, Code.TENANT_UNVERIFIABLE}
    assert tenant_related == set()
    assert tenant_intents(report) == []


def test_correlated_tenant_equality_is_unverifiable(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL AND EXISTS ("
        "SELECT 1 FROM users u WHERE u.id = o.user_id AND u.tenant_id = o.tenant_id"
        ") LIMIT 50",
    )
    assert Code.TENANT_UNVERIFIABLE in codes(report)


def test_bypass_tenant_skips_checks_but_notes_it(catalog):
    report = evaluate(catalog, "SELECT o.id FROM orders o LIMIT 50", bypass_tenant=True)
    assert not codes(report)
    assert tenant_intents(report) == []
    assert report.notes and "orders" in report.notes[0]


def test_global_tables_are_not_tenant_checked(catalog):
    report = evaluate(catalog, "SELECT c.code FROM countries c LIMIT 50")
    assert not codes(report)
    assert tenant_intents(report) == []


def test_having_tenant_predicate_is_invisible_so_intent(catalog):
    report = evaluate(
        catalog,
        "SELECT count(*) FROM orders o GROUP BY o.tenant_id HAVING o.tenant_id = 't9' LIMIT 50",
    )
    assert not codes(report)
    assert {i.source_key for i in tenant_intents(report)} == {"o"}


def test_integer_tenant_matches_integer_literal(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.tenant_id = 1 AND o.deleted_at IS NULL LIMIT 50",
        tenant_id=1,
    )
    assert not codes(report)
    assert tenant_intents(report) == []


def test_case_wrapped_tenant_filter_counts_as_absent(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE CASE WHEN o.tenant_id = 't1' THEN 1 "
        "ELSE 0 END = 1 AND o.deleted_at IS NULL LIMIT 50",
    )
    assert not codes(report)
    assert {i.source_key for i in tenant_intents(report)} == {"o"}


def test_reports_are_deterministic(catalog):
    sql = (
        "SELECT o.id, u.id FROM orders o, users u "
        "WHERE o.tenant_id = $1 AND u.tenant_id = 'x' LIMIT 50"
    )
    first = evaluate(catalog, sql)
    second = evaluate(catalog, sql)
    assert first == second
    first_data = (first.violations, first.intents, first.notes)
    second_data = (second.violations, second.intents, second.notes)
    assert first_data == second_data


def test_wrong_column_filter_does_not_isolate(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.user_id = 't1' AND o.deleted_at IS NULL LIMIT 50",
    )
    assert not codes(report)
    assert {i.column for i in tenant_intents(report)} == {"tenant_id"}


if __name__ == "__main__":
    pytest.main()
