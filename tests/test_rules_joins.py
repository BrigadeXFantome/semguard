"""R-JOIN-001 / R-CART-001: declared joins, connected sources."""

import pytest
from conftest import evaluate

from semguard.contracts import ViolationCode as Code

JOIN_CODES = {Code.FORBIDDEN_JOIN, Code.CARTESIAN_JOIN}


def join_codes(report):
    return {v.code for v in report.violations} & JOIN_CODES


def test_declared_join_is_clean(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert join_codes(report) == set()


def test_reversed_direction_is_still_declared(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o JOIN users u ON u.id = o.user_id "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert join_codes(report) == set()


def test_undeclared_join_is_rejected(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o JOIN payments p ON o.user_id = p.order_id "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND p.tenant_id = 't1' AND p.deleted_at IS NULL LIMIT 50",
    )
    assert join_codes(report) == {Code.FORBIDDEN_JOIN}
    assert "orders.user_id = payments.order_id" in report.violations[0].message


def test_self_join_needs_no_declaration(catalog):
    report = evaluate(
        catalog,
        "SELECT o1.id FROM orders o1 JOIN orders o2 ON o1.user_id = o2.user_id "
        "WHERE o1.tenant_id = 't1' AND o1.deleted_at IS NULL "
        "AND o2.tenant_id = 't1' AND o2.deleted_at IS NULL LIMIT 50",
    )
    assert join_codes(report) == set()


def test_declared_join_via_comma_join_and_where(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o, users u WHERE o.user_id = u.id "
        "AND o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert join_codes(report) == set()


def test_comma_join_without_predicate_is_clarified_when_declared(catalog):
    # orders x users: the catalog declares orders.user_id = users.id, so the
    # cartesian product is a QUESTION (which join did you mean?), not a bare
    # REJECT - the query is suspended either way.
    report = evaluate(
        catalog,
        "SELECT o.id, u.id FROM orders o, users u "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert join_codes(report) == set()
    assert [f.rule_id for f in report.clarifications] == ["R-CART-001"]
    finding = report.clarifications[0]
    assert [o.key for o in finding.options] == [
        "join:orders.user_id=users.id",
        "none",
    ]


def test_theta_join_is_clarified_when_a_declared_join_exists(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o JOIN users u ON o.user_id > u.id "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert join_codes(report) == set()
    assert [f.rule_id for f in report.clarifications] == ["R-CART-001"]


def test_declared_using_join_is_clean(pair_catalog):
    report = evaluate(
        pair_catalog,
        "SELECT t1.k FROM t1 JOIN t2 USING (k) "
        "WHERE t1.tenant_id = 't1' AND t2.tenant_id = 't1' LIMIT 50",
    )
    assert join_codes(report) == set()


def test_undeclared_using_join_is_rejected(pair_catalog):
    report = evaluate(
        pair_catalog,
        "SELECT t1.k FROM t1 JOIN t2 USING (tenant_id) WHERE tenant_id = 't1' LIMIT 50",
    )
    assert join_codes(report) == {Code.FORBIDDEN_JOIN}


def test_join_laundered_through_cte_lineage(catalog):
    declared = (
        "WITH mine AS (SELECT user_id FROM orders WHERE tenant_id = 't1' "
        "AND deleted_at IS NULL) "
        "SELECT u.id FROM mine m JOIN users u ON m.user_id = u.id "
        "WHERE u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50"
    )
    undeclared = declared.replace("m.user_id = u.id", "m.total_amount = u.id").replace(
        "SELECT user_id FROM orders", "SELECT total_amount FROM orders"
    )
    assert join_codes(evaluate(catalog, declared)) == set()
    assert join_codes(evaluate(catalog, undeclared)) == {Code.FORBIDDEN_JOIN}


def test_or_nested_equality_is_forbidden_and_clarified(catalog):
    # The OR-nested equality connects nothing (top_level=False), so the
    # source pair is disconnected - but the undeclared blend inside the OR
    # is still a violation, and violations outrank clarifications.
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id OR o.id = u.id LIMIT 50",
    )
    assert join_codes(report) == {Code.FORBIDDEN_JOIN}
    assert [f.rule_id for f in report.clarifications] == ["R-CART-001"]


def test_three_source_chain_is_connected(catalog):
    report = evaluate(
        catalog,
        "SELECT u.id FROM orders o "
        "JOIN users u ON o.user_id = u.id "
        "JOIN countries c ON u.country_code = c.code "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert join_codes(report) == set()


def test_disconnected_comma_source_is_clarified_when_declared(catalog):
    # countries x (users, orders): users.country_code = countries.code is
    # declared, so the guard asks how `c` should connect instead of
    # rejecting the row explosion blind.
    report = evaluate(
        catalog,
        "SELECT u.id, c.code FROM users u "
        "JOIN orders o ON o.user_id = u.id, countries c "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert join_codes(report) == set()
    assert [f.rule_id for f in report.clarifications] == ["R-CART-001"]
    finding = report.clarifications[0]
    assert [o.key for o in finding.options] == [
        "join:countries.code=users.country_code",
        "none",
    ]


def test_disconnected_cte_source_stays_cartesian(catalog):
    # A CTE source has no catalog table to map: no verified options are
    # possible, so the cartesian product keeps its fail-closed REJECT.
    report = evaluate(
        catalog,
        "WITH mine AS (SELECT id FROM orders WHERE tenant_id = 't1' "
        "AND deleted_at IS NULL) "
        "SELECT m.id FROM mine m, users u "
        "WHERE u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert join_codes(report) == {Code.CARTESIAN_JOIN}
    assert "source(s) u" in report.violations[0].message


def test_self_join_cartesian_stays_rejected(catalog):
    # Joins are declared between two DIFFERENT tables (the catalog rejects a
    # self-comparing join), so a disconnected self-pair has no declared
    # answer: REJECT, no clarification.
    report = evaluate(
        catalog,
        "SELECT o1.id FROM orders o1, orders o2 "
        "WHERE o1.tenant_id = 't1' AND o1.deleted_at IS NULL "
        "AND o2.tenant_id = 't1' AND o2.deleted_at IS NULL LIMIT 50",
    )
    assert join_codes(report) == {Code.CARTESIAN_JOIN}


def test_correlated_subquery_is_not_cartesian_with_outer(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL AND EXISTS ("
        "SELECT 1 FROM users u WHERE u.id = o.user_id AND u.tenant_id = 't1' "
        "AND u.deleted_at IS NULL) LIMIT 50",
    )
    assert join_codes(report) == set()


def test_declaration_is_checked_even_when_nested(catalog):
    # equality hidden in an OR is not a valid connector, but blending an
    # undeclared pair is still forbidden; the disconnection becomes a
    # clarification only if the catalog can answer it.
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o JOIN payments p ON p.order_id = o.id "
        "OR o.user_id = p.order_id LIMIT 50",
    )
    assert join_codes(report) == {Code.FORBIDDEN_JOIN}
    assert [f.rule_id for f in report.clarifications] == ["R-CART-001"]


if __name__ == "__main__":
    pytest.main()
