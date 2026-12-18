"""R-OFFSET-001 unit tests: every scope's OFFSET is a readable bound.

Design frozen here:
- literal within ``max_offset`` (0 included, boundary included) -> nothing;
- literal beyond -> OFFSET_TOO_DEEP (never capped: capping would move
  the window instead of narrowing it);
- dynamic (parameter, expression, sign, float, string) -> OFFSET_UNVERIFIABLE;
- checked on EVERY scope, not only the root: an inner OFFSET positions
  the client's window just like an outermost one.
"""

import pytest

from semguard.catalog import SemanticCatalog, load_catalog_from_dict
from semguard.contracts import RiskLevel, ViolationCode
from tests.conftest import evaluate

# --------------------------------------------------------------------------- #
# Nominal: verified bounds raise nothing.
# --------------------------------------------------------------------------- #


def test_no_offset_no_finding(catalog):
    report = evaluate(catalog, "SELECT code FROM countries LIMIT 100")
    assert not [v for v in report.violations if v.rule_id == "R-OFFSET-001"]


@pytest.mark.parametrize("sql", [
    "SELECT code FROM countries LIMIT 100 OFFSET 900",
    "SELECT code FROM countries LIMIT 100 OFFSET 0",        # identity
    "SELECT code FROM countries LIMIT 100 OFFSET 10000",     # boundary == policy
    "SELECT code FROM countries OFFSET 20",                  # no LIMIT is fine too
])
def test_literal_within_policy_raises_nothing(catalog, sql):
    report = evaluate(catalog, sql)
    assert not [v for v in report.violations if v.rule_id == "R-OFFSET-001"]


def test_actor_is_irrelevant_to_the_offset_bound(catalog):
    # the bound is a catalog policy, not an actor privilege
    a = evaluate(catalog, "SELECT code FROM countries LIMIT 100 OFFSET 500000")
    b = evaluate(
        catalog, "SELECT code FROM countries LIMIT 100 OFFSET 500000", bypass_tenant=True
    )
    codes_a = {v.code for v in a.violations}
    codes_b = {v.code for v in b.violations}
    assert ViolationCode.OFFSET_TOO_DEEP in codes_a
    assert codes_a == codes_b


# --------------------------------------------------------------------------- #
# Too deep: refused, never capped, with the policy spelled out.
# --------------------------------------------------------------------------- #


def test_too_deep_is_rejected_with_the_bound_in_hint(catalog):
    report = evaluate(catalog, "SELECT code FROM countries LIMIT 100 OFFSET 10001")
    (v,) = [x for x in report.violations if x.rule_id == "R-OFFSET-001"]
    assert v.code is ViolationCode.OFFSET_TOO_DEEP
    assert v.risk is RiskLevel.MEDIUM
    assert v.location == "root"
    assert "10001" in v.message and "10000" in v.message
    assert "10000" in v.hint and "drop" in v.hint


def test_zero_max_offset_still_allows_the_identity(valid_catalog_dict):
    catalog = load_catalog_from_dict(
        {**valid_catalog_dict, "limits": {"default_limit": 10, "max_offset": 0}}
    )
    ok = evaluate(catalog, "SELECT id FROM orders LIMIT 10 OFFSET 0")
    assert not ok.violations
    deep = evaluate(catalog, "SELECT id FROM orders LIMIT 10 OFFSET 1")
    (v,) = deep.violations
    assert v.code is ViolationCode.OFFSET_TOO_DEEP


def test_custom_max_offset_is_honoured(valid_catalog_dict):
    catalog: SemanticCatalog = load_catalog_from_dict(
        {**valid_catalog_dict, "limits": {"default_limit": 10, "max_offset": 5}}
    )
    assert evaluate(catalog, "SELECT id FROM orders LIMIT 10 OFFSET 5").violations == ()
    (v,) = evaluate(catalog, "SELECT id FROM orders LIMIT 10 OFFSET 6").violations
    assert v.code is ViolationCode.OFFSET_TOO_DEEP and v.location == "root"


# --------------------------------------------------------------------------- #
# Unverifiable: a bound the guard cannot read is no bound.
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT code FROM countries LIMIT 100 OFFSET ?",
        "SELECT code FROM countries LIMIT 100 OFFSET :skip",
        "SELECT code FROM countries LIMIT 100 OFFSET 1+1",
        "SELECT code FROM countries LIMIT 100 OFFSET -7",
        "SELECT code FROM countries LIMIT 100 OFFSET 7.5",
        "SELECT code FROM countries LIMIT 100 OFFSET '7'",
    ],
)
def test_dynamic_offset_is_unverifiable(catalog, sql):
    report = evaluate(catalog, sql)
    (v,) = [x for x in report.violations if x.rule_id == "R-OFFSET-001"]
    assert v.code is ViolationCode.OFFSET_UNVERIFIABLE
    assert v.risk is RiskLevel.MEDIUM
    assert v.location == "root"
    assert "literal" in v.hint


def test_huge_literal_is_still_literal_not_an_error(catalog):
    report = evaluate(
        catalog, "SELECT code FROM countries LIMIT 100 OFFSET 99999999999999999999"
    )
    (v,) = [x for x in report.violations if x.rule_id == "R-OFFSET-001"]
    assert v.code is ViolationCode.OFFSET_TOO_DEEP  # fail-closed by policy, not by overflow


# --------------------------------------------------------------------------- #
# Every scope is checked: an inner OFFSET positions the client's window.
# --------------------------------------------------------------------------- #


def test_derived_table_offset_is_checked_at_its_scope(catalog):
    report = evaluate(
        catalog, "SELECT id FROM (SELECT id FROM users OFFSET 500000) d LIMIT 100"
    )
    (v,) = [x for x in report.violations if x.rule_id == "R-OFFSET-001"]
    assert v.code is ViolationCode.OFFSET_TOO_DEEP
    assert v.location == "root/dt:1"


def test_cte_body_offset_is_checked(catalog):
    report = evaluate(
        catalog, "WITH page AS (SELECT id FROM users OFFSET 300000) SELECT id FROM page LIMIT 10"
    )
    (v,) = [x for x in report.violations if x.rule_id == "R-OFFSET-001"]
    assert v.code is ViolationCode.OFFSET_TOO_DEEP
    assert v.location == "root/cte:page"


def test_setop_branch_offset_is_checked(catalog):
    # a PARENTHESISED branch keeps its own OFFSET; the unparenthesised
    # trailing one belongs to the union itself (root - next test)
    report = evaluate(
        catalog,
        "SELECT code FROM countries UNION ALL (SELECT code FROM countries OFFSET 700000)",
    )
    (v,) = [x for x in report.violations if x.rule_id == "R-OFFSET-001"]
    assert v.code is ViolationCode.OFFSET_TOO_DEEP
    assert v.location == "root/branch:2"


def test_trailing_setop_offset_belongs_to_the_root(catalog):
    # SQL semantics: a set operation's trailing OFFSET applies to the
    # whole union, so the fact lands on the root scope
    report = evaluate(
        catalog,
        "SELECT code FROM countries UNION ALL SELECT code FROM countries LIMIT 10 OFFSET 700000",
    )
    (v,) = [x for x in report.violations if x.rule_id == "R-OFFSET-001"]
    assert v.code is ViolationCode.OFFSET_TOO_DEEP
    assert v.location == "root"


def test_wrapper_adopted_offset_is_checked_at_root(catalog):
    report = evaluate(catalog, "(SELECT code FROM countries) OFFSET 400000")
    (v,) = [x for x in report.violations if x.rule_id == "R-OFFSET-001"]
    assert v.code is ViolationCode.OFFSET_TOO_DEEP
    assert v.location == "root"


def test_multiple_scopes_report_in_sorted_order(catalog):
    # deterministic report: violations sort by code, rule, location
    report = evaluate(
        catalog,
        "SELECT id FROM (SELECT id FROM users OFFSET 300000) d "
        "UNION ALL SELECT id FROM (SELECT id FROM users OFFSET 200000) e LIMIT 10",
    )
    deep = [v for v in report.violations if v.rule_id == "R-OFFSET-001"]
    assert len(deep) == 2
    assert [v.location for v in deep] == sorted(v.location for v in deep)


def test_small_inner_offsets_are_legit(catalog):
    # window positioning inside derived tables is normal pagination
    report = evaluate(
        catalog, "SELECT id FROM (SELECT id FROM users ORDER BY id LIMIT 50 OFFSET 50) d LIMIT 100"
    )
    assert [v for v in report.violations if v.rule_id == "R-OFFSET-001"] == []
