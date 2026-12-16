"""R-LIMIT-001: outermost result guards (add, cap, verify)."""

import pytest
from conftest import evaluate

from semguard.contracts import ViolationCode as Code
from semguard.rules import AddLimit, CapLimit


def limit_intents(report):
    return {
        type(i).__name__: i.value for i in report.intents if isinstance(i, (AddLimit, CapLimit))
    }


BASE = "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL"


def test_missing_limit_yields_add_limit(catalog):
    report = evaluate(catalog, BASE)
    assert limit_intents(report) == {"AddLimit": 100}


def test_small_literal_limit_is_fine(catalog):
    report = evaluate(catalog, BASE + " LIMIT 50")
    assert limit_intents(report) == {}
    assert not [v for v in report.violations if v.code is Code.LIMIT_UNVERIFIABLE]


def test_limit_at_max_is_fine(catalog):
    report = evaluate(catalog, BASE + " LIMIT 1000")
    assert limit_intents(report) == {}


def test_oversized_limit_is_capped(catalog):
    report = evaluate(catalog, BASE + " LIMIT 5000")
    assert limit_intents(report) == {"CapLimit": 1000}


def test_dynamic_limit_is_rejected(catalog):
    report = evaluate(catalog, BASE + " LIMIT $1")
    assert {v.code for v in report.violations} == {Code.LIMIT_UNVERIFIABLE}
    assert limit_intents(report) == {}


def test_inner_limits_do_not_satisfy_the_root_guard(catalog):
    report = evaluate(
        catalog,
        "WITH mine AS (SELECT id FROM orders WHERE tenant_id = 't1' "
        "AND deleted_at IS NULL LIMIT 10) "
        "SELECT m.id FROM mine m",
    )
    assert limit_intents(report) == {"AddLimit": 100}


if __name__ == "__main__":
    pytest.main()
