"""R-SOFTDEL-001: the soft-delete convention is enforced, not bypassed."""

import pytest
from conftest import evaluate

from semguard.contracts import ViolationCode as Code
from semguard.rules import AddSoftDeleteFilter


def codes(report):
    return {v.code for v in report.violations}


def softdel_intents(report):
    return [i for i in report.intents if isinstance(i, AddSoftDeleteFilter)]


def test_is_null_filter_is_valid(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL LIMIT 50",
    )
    assert not codes(report)
    assert softdel_intents(report) == []


def test_missing_is_null_yields_intent(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' LIMIT 50",
    )
    (intent,) = softdel_intents(report)
    assert intent.scope_path == "root"
    assert intent.source_key == "o"
    assert intent.column == "deleted_at"


def test_is_not_null_is_tampering(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' AND o.deleted_at IS NOT NULL LIMIT 50",
    )
    assert codes(report) == {Code.SOFT_DELETE_TAMPER}


def test_or_nested_is_null_is_tampering(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o "
        "WHERE o.tenant_id = 't1' AND (o.deleted_at IS NULL OR o.status = 'paid') "
        "LIMIT 50",
    )
    assert codes(report) == {Code.SOFT_DELETE_TAMPER}


def test_equality_on_deleted_at_is_tampering(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o "
        "WHERE o.tenant_id = 't1' AND o.deleted_at = '2024-01-01' LIMIT 50",
    )
    assert codes(report) == {Code.SOFT_DELETE_TAMPER}


def test_is_null_in_inner_join_on_is_valid(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id "
        "AND o.deleted_at IS NULL AND u.deleted_at IS NULL "
        "AND o.tenant_id = 't1' AND u.tenant_id = 't1' LIMIT 50",
    )
    assert not codes(report)
    assert softdel_intents(report) == []


def test_is_null_on_left_join_right_side_is_valid(catalog):
    report = evaluate(
        catalog,
        "SELECT u.id FROM users u LEFT JOIN orders o ON o.user_id = u.id "
        "AND o.deleted_at IS NULL "
        "WHERE u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
    )
    assert not codes(report)
    assert softdel_intents(report) == []


def test_tables_without_convention_are_skipped(catalog, pair_catalog):
    report = evaluate(
        pair_catalog,
        "SELECT t1.k FROM t1 JOIN t2 USING (k) "
        "WHERE t1.tenant_id = 't1' AND t2.tenant_id = 't1' LIMIT 50",
    )
    assert softdel_intents(report) == []
    report = evaluate(catalog, "SELECT c.code FROM countries c LIMIT 50")
    assert softdel_intents(report) == []


def test_unreferenced_cte_still_gets_the_intent(catalog):
    report = evaluate(
        catalog,
        "WITH stale AS (SELECT id FROM orders) SELECT c.code FROM countries c LIMIT 50",
    )
    assert {i.scope_path for i in softdel_intents(report)} == {"root/cte:stale"}


if __name__ == "__main__":
    pytest.main()
