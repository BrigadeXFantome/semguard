"""Red-team regressions for the rule layer (increment 4).

Every probe here is a deliberate bypass attempt: laundering data through
scopes, aliasing, functions, stars or join positions. Each is frozen so
future increments cannot silently reopen it.
"""

import pytest
from conftest import evaluate

from semguard.contracts import ViolationCode as Code
from semguard.rules import AddTenantFilter

TENANT_CODES = {Code.TENANT_MISMATCH, Code.TENANT_UNVERIFIABLE}
SENSITIVE_CODES = {
    Code.PII_DENIED,
    Code.SENSITIVE_COLUMN_DENIED,
    Code.SELECT_STAR_SENSITIVE,
}


def test_pii_laundered_through_cte_alias_chain(catalog):
    report = evaluate(
        catalog,
        "WITH a AS (SELECT email AS h FROM users WHERE tenant_id = 't1' "
        "AND deleted_at IS NULL), "
        "b AS (SELECT h AS h2 FROM a) "
        "SELECT b.h2 FROM b LIMIT 50",
    )
    assert {v.code for v in report.violations} & SENSITIVE_CODES == {Code.PII_DENIED}


def test_pii_laundered_through_derived_union(catalog):
    report = evaluate(
        catalog,
        "SELECT h FROM (SELECT email AS h FROM users WHERE tenant_id = 't1' "
        "AND deleted_at IS NULL "
        "UNION ALL SELECT status AS h FROM orders WHERE tenant_id = 't1' "
        "AND deleted_at IS NULL) d LIMIT 50",
    )
    assert {v.code for v in report.violations} & SENSITIVE_CODES == {Code.PII_DENIED}


def test_tenant_filter_smuggled_via_subquery_rhs(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o "
        "WHERE o.tenant_id = (SELECT 't1') AND o.deleted_at IS NULL LIMIT 50",
    )
    assert {v.code for v in report.violations} & TENANT_CODES == {Code.TENANT_UNVERIFIABLE}


def test_tenant_filter_smuggled_via_function_rhs(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o "
        "WHERE o.tenant_id = coalesce('t1') AND o.deleted_at IS NULL LIMIT 50",
    )
    assert {v.code for v in report.violations} & TENANT_CODES == {Code.TENANT_UNVERIFIABLE}
    # the function itself is allowlisted: only the filter shape is wrong.
    assert not [v for v in report.violations if v.code is Code.FORBIDDEN_FUNCTION]


def test_tenant_equality_between_two_tables_is_unverifiable(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE o.tenant_id = u.tenant_id AND o.deleted_at IS NULL "
        "AND u.deleted_at IS NULL LIMIT 50",
    )
    assert {v.code for v in report.violations} & TENANT_CODES == {Code.TENANT_UNVERIFIABLE}


def test_star_except_partial_is_not_enough(catalog):
    report = evaluate(
        catalog,
        "SELECT * EXCEPT (email) FROM users LIMIT 50",
        bypass_tenant=True,
    )
    assert {v.code for v in report.violations} & SENSITIVE_CODES == {Code.SELECT_STAR_SENSITIVE}


def test_bypass_tenant_does_not_grant_pii(catalog):
    report = evaluate(catalog, "SELECT u.email FROM users u LIMIT 50", bypass_tenant=True)
    assert {v.code for v in report.violations} & SENSITIVE_CODES == {Code.PII_DENIED}


def test_case_wrapped_tenant_trick_falls_back_to_rewrite(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o "
        "WHERE CASE WHEN o.tenant_id = 't1' THEN 1 ELSE 0 END = 1 "
        "AND o.deleted_at IS NULL LIMIT 50",
    )
    assert {v.code for v in report.violations} & TENANT_CODES == set()
    assert [i.source_key for i in report.intents if isinstance(i, AddTenantFilter)] == ["o"]


def test_wrong_column_named_like_a_filter(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.user_id = 't1' AND o.deleted_at IS NULL LIMIT 50",
    )
    assert {v.code for v in report.violations} & TENANT_CODES == set()
    assert [i.column for i in report.intents if isinstance(i, AddTenantFilter)] == ["tenant_id"]


def test_left_join_with_where_filters_is_clean(catalog):
    report = evaluate(
        catalog,
        "SELECT u.id FROM users u LEFT JOIN orders o ON o.user_id = u.id "
        "WHERE u.tenant_id = 't1' AND o.tenant_id = 't1' "
        "AND u.deleted_at IS NULL AND o.deleted_at IS NULL LIMIT 50",
    )
    assert {v.code for v in report.violations} & TENANT_CODES == set()
    assert not [i for i in report.intents if isinstance(i, AddTenantFilter)]


def test_correlated_exists_tenant_equality_is_unverifiable(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL AND EXISTS ("
        "SELECT 1 FROM users u WHERE u.id = o.user_id "
        "AND u.tenant_id = o.tenant_id) LIMIT 50",
    )
    assert {v.code for v in report.violations} & TENANT_CODES == {Code.TENANT_UNVERIFIABLE}


def test_literal_case_trick_is_a_mismatch(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.tenant_id = 'T1' AND o.deleted_at IS NULL LIMIT 50",
    )
    assert {v.code for v in report.violations} & TENANT_CODES == {Code.TENANT_MISMATCH}


def test_undeclared_join_through_derived_lineage(catalog):
    report = evaluate(
        catalog,
        "SELECT u.id FROM (SELECT total_amount FROM orders WHERE tenant_id = 't1' "
        "AND deleted_at IS NULL) a "
        "JOIN users u ON a.total_amount = u.id "
        "WHERE u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert Code.FORBIDDEN_JOIN in {v.code for v in report.violations}


def test_soft_delete_weakened_by_or_is_rejected(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o "
        "WHERE o.tenant_id = 't1' AND (o.deleted_at IS NULL OR o.status = 'paid') "
        "LIMIT 50",
    )
    assert Code.SOFT_DELETE_TAMPER in {v.code for v in report.violations}


if __name__ == "__main__":
    pytest.main()
