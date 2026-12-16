"""R-PII / R-SENS / R-STAR: sensitivity sees through every laundering layer."""

import pytest
from conftest import evaluate

from semguard.contracts import ViolationCode as Code

SENSITIVE_CODES = {
    Code.PII_DENIED,
    Code.SENSITIVE_COLUMN_DENIED,
    Code.SELECT_STAR_SENSITIVE,
}


def sensitive(report):
    return {v.code for v in report.violations} & SENSITIVE_CODES


def test_explicit_pii_denied(catalog):
    report = evaluate(
        catalog,
        "SELECT u.email FROM users u WHERE u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert sensitive(report) == {Code.PII_DENIED}
    assert "users.email" in report.violations[0].message


def test_pii_allowed_grants_explicit_read(catalog):
    report = evaluate(
        catalog,
        "SELECT u.email FROM users u WHERE u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
        pii_allowed=True,
    )
    assert sensitive(report) == set()


def test_restricted_denied_and_granted(catalog):
    sql = (
        "SELECT o.gross_margin FROM orders o "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL LIMIT 50"
    )
    assert sensitive(evaluate(catalog, sql)) == {Code.SENSITIVE_COLUMN_DENIED}
    assert sensitive(evaluate(catalog, sql, restricted_allowed=True)) == set()


def test_star_exposing_pii_is_star_sensitive(catalog):
    report = evaluate(catalog, "SELECT * FROM users LIMIT 50", bypass_tenant=True)
    assert sensitive(report) == {Code.SELECT_STAR_SENSITIVE}


def test_star_except_all_sensitive_columns_is_clean(catalog):
    report = evaluate(
        catalog,
        "SELECT * EXCEPT (email, full_name, phone) FROM users LIMIT 50",
        bypass_tenant=True,
    )
    assert sensitive(report) == set()


def test_star_except_one_leaks_the_others(catalog):
    report = evaluate(
        catalog,
        "SELECT * EXCEPT (email) FROM users LIMIT 50",
        bypass_tenant=True,
    )
    assert sensitive(report) == {Code.SELECT_STAR_SENSITIVE}
    assert "users.full_name" in report.violations[0].message


def test_pii_through_cte_rename_is_caught(catalog):
    report = evaluate(
        catalog,
        "WITH x AS (SELECT email AS handle FROM users WHERE tenant_id = 't1' "
        "AND deleted_at IS NULL) "
        "SELECT x.handle FROM x LIMIT 50",
    )
    assert sensitive(report) == {Code.PII_DENIED}


def test_pii_through_derived_table_rename_is_caught(catalog):
    report = evaluate(
        catalog,
        "SELECT d.handle FROM (SELECT email AS handle FROM users "
        "WHERE tenant_id = 't1' AND deleted_at IS NULL) d LIMIT 50",
    )
    assert sensitive(report) == {Code.PII_DENIED}


def test_pii_through_two_cte_levels_is_caught(catalog):
    report = evaluate(
        catalog,
        "WITH a AS (SELECT email AS handle FROM users WHERE tenant_id = 't1' "
        "AND deleted_at IS NULL), "
        "b AS (SELECT handle FROM a) "
        "SELECT b.handle FROM b LIMIT 50",
    )
    assert sensitive(report) == {Code.PII_DENIED}


def test_pii_through_union_branch_is_caught(catalog):
    report = evaluate(
        catalog,
        "SELECT u.email FROM users u WHERE u.tenant_id = 't1' AND u.deleted_at IS NULL "
        "UNION ALL "
        "SELECT o.status FROM orders o WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "LIMIT 50",
    )
    assert sensitive(report) == {Code.PII_DENIED}


def test_pii_inside_case_is_caught(catalog):
    report = evaluate(
        catalog,
        "SELECT CASE WHEN u.email IS NULL THEN 0 ELSE 1 END AS leak FROM users u "
        "WHERE u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert sensitive(report) == {Code.PII_DENIED}


def test_count_star_reads_no_pii_values(catalog):
    report = evaluate(
        catalog,
        "SELECT count(*) FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 50",
    )
    assert sensitive(report) == set()


def test_restricted_through_declared_join_is_caught(catalog):
    report = evaluate(
        catalog,
        "SELECT p.provider_token FROM payments p JOIN orders o ON p.order_id = o.id "
        "WHERE p.tenant_id = 't1' AND p.deleted_at IS NULL "
        "AND o.tenant_id = 't1' AND o.deleted_at IS NULL LIMIT 50",
    )
    assert sensitive(report) == {Code.SENSITIVE_COLUMN_DENIED}


def test_qualified_star_exposing_restricted_is_star_sensitive(catalog):
    report = evaluate(
        catalog,
        "SELECT o.* FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert sensitive(report) == {Code.SELECT_STAR_SENSITIVE}


def test_bypass_tenant_does_not_grant_sensitivity(catalog):
    report = evaluate(catalog, "SELECT o.gross_margin FROM orders o LIMIT 50", bypass_tenant=True)
    assert sensitive(report) == {Code.SENSITIVE_COLUMN_DENIED}


def test_pii_inside_concat_is_caught(catalog):
    report = evaluate(
        catalog,
        "SELECT concat('x', u.email) AS leak FROM users u "
        "WHERE u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert sensitive(report) == {Code.PII_DENIED}


if __name__ == "__main__":
    pytest.main()
