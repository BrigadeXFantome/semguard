"""R-FUNC-001: default-deny function allowlist."""

import pytest
from conftest import evaluate

from semguard.contracts import ViolationCode as Code


def func_codes(report):
    return {v.code for v in report.violations if v.code is Code.FORBIDDEN_FUNCTION}


def test_allowlisted_batch_is_clean(catalog):
    report = evaluate(
        catalog,
        "SELECT count(*) AS n, lower(o.status) AS s, coalesce(o.total_amount, 0) AS t, "
        "cast(o.id AS text) AS c, extract(year FROM o.created_at) AS y, "
        "row_number() OVER (ORDER BY o.id) AS rn "
        "FROM orders o "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND o.status LIKE 'p%' LIMIT 50",
    )
    assert func_codes(report) == set()


def test_pipes_are_operators_not_functions(catalog):
    report = evaluate(
        catalog,
        "SELECT o.status || o.status AS twice FROM orders o "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL LIMIT 50",
    )
    assert func_codes(report) == set()


def test_pg_sleep_is_rejected(catalog):
    report = evaluate(
        catalog,
        "SELECT pg_sleep(1) LIMIT 50",
    )
    assert func_codes(report) == {Code.FORBIDDEN_FUNCTION}
    assert "pg_sleep" in report.violations[0].message


def test_stateful_and_introspection_functions_are_rejected(catalog):
    for call in (
        "nextval('s')",
        "setval('s', 1)",
        "current_setting('x')",
        "dblink('a', 'b')",
        "version()",
        "my_udf(o.id)",
    ):
        report = evaluate(
            catalog,
            f"SELECT {call} FROM orders o "
            "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL LIMIT 50",
        )
        assert func_codes(report) == {Code.FORBIDDEN_FUNCTION}, call


def test_forbidden_function_in_subquery_is_attributed_to_child(catalog):
    report = evaluate(
        catalog,
        "SELECT o.id FROM orders o "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL AND "
        "(SELECT nextval('s')) IS NOT NULL LIMIT 50",
    )
    assert func_codes(report) == {Code.FORBIDDEN_FUNCTION}
    assert report.violations[0].location == "root/sq:1"


def test_ifnull_and_substr_map_to_allowlisted_names(catalog):
    report = evaluate(
        catalog,
        "SELECT ifnull(o.status, 'x') AS s, substr(o.status, 1) AS t FROM orders o "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL LIMIT 50",
    )
    assert func_codes(report) == set()


if __name__ == "__main__":
    pytest.main()
