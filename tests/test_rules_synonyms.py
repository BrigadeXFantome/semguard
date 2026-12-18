"""R-SYN-001: a declared synonym is a mapping, so it becomes an intent.

Nominal cases pin the emitted ``RenameTable`` intents (scope, source key,
requested and canonical names); the fail-closed cases pin every collision
and capture shape the rule refuses (REJECT SYNONYM_COLLISION downstream):
nothing the canonical name could rebind is ever allowed through as an
intent.
"""

import pytest
from conftest import evaluate

from semguard.contracts import ViolationCode as Code
from semguard.parser import parse_query
from semguard.parser.errors import ParseFailure
from semguard.rules import AddTenantFilter, RenameTable


def synonyms(report):
    return [i for i in report.intents if isinstance(i, RenameTable)]


def collisions(report):
    return [v for v in report.violations if v.code is Code.SYNONYM_COLLISION]


GUARDED = "WHERE factures.tenant_id = 't1' AND factures.deleted_at IS NULL"


# ------------------------------------------------------------------ #
# Intents: the mapping is deterministic and never a question
# ------------------------------------------------------------------ #
def test_canonical_name_emits_nothing(synonym_catalog):
    report = evaluate(
        synonym_catalog,
        "SELECT orders.id FROM orders "
        "WHERE orders.tenant_id = 't1' AND orders.deleted_at IS NULL",
    )
    assert synonyms(report) == []
    assert collisions(report) == []


def test_bare_synonym_yields_one_rename_intent(synonym_catalog):
    report = evaluate(synonym_catalog, f"SELECT factures.id FROM factures {GUARDED}")
    (intent,) = synonyms(report)
    assert (intent.scope_path, intent.source_key) == ("root", "factures")
    assert (intent.requested, intent.canonical) == ("factures", "orders")
    assert intent.risk.value == "LOW"


def test_aliased_synonym_keeps_the_alias_as_key(synonym_catalog):
    report = evaluate(
        synonym_catalog,
        "SELECT f.id FROM factures f "
        "WHERE f.tenant_id = 't1' AND f.deleted_at IS NULL",
    )
    (intent,) = synonyms(report)
    assert (intent.scope_path, intent.source_key) == ("root", "f")
    assert (intent.requested, intent.canonical) == ("factures", "orders")


def test_other_rules_analyse_the_canonical_table(synonym_catalog):
    """The tenant rule targets the synonym source through its written key."""
    report = evaluate(synonym_catalog, "SELECT factures.id FROM factures")
    tenant = [i for i in report.intents if isinstance(i, AddTenantFilter)]
    assert [(i.scope_path, i.source_key, i.column) for i in tenant] == [
        ("root", "factures", "tenant_id")
    ]
    assert synonyms(report), "the rename intent rides along"


def test_second_synonym_maps_to_the_same_table(synonym_catalog):
    report = evaluate(
        synonym_catalog,
        "SELECT bills.id FROM bills WHERE bills.tenant_id = 't1' "
        "AND bills.deleted_at IS NULL",
    )
    (intent,) = synonyms(report)
    assert (intent.requested, intent.canonical) == ("bills", "orders")


def test_synonym_inside_cte_body_is_a_scope_of_its_own(synonym_catalog):
    report = evaluate(
        synonym_catalog,
        "WITH r AS (SELECT id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL) SELECT * FROM r",
    )
    (intent,) = synonyms(report)
    assert intent.scope_path == "root/cte:r"
    assert (intent.requested, intent.canonical) == ("factures", "orders")


def test_synonym_in_a_union_branch_targets_that_branch(synonym_catalog):
    report = evaluate(
        synonym_catalog,
        "SELECT factures.id FROM factures "
        "WHERE factures.tenant_id = 't1' AND factures.deleted_at IS NULL "
        "UNION ALL SELECT orders.id FROM orders WHERE orders.tenant_id = 't1' "
        "AND orders.deleted_at IS NULL",
    )
    (intent,) = synonyms(report)
    assert intent.scope_path == "root/branch:1"
    assert (intent.requested, intent.canonical) == ("factures", "orders")


def test_quoted_lowercase_synonym_matches_like_tables_do(synonym_catalog):
    report = evaluate(
        synonym_catalog,
        'SELECT id FROM "factures" '
        'WHERE "factures".tenant_id = \'t1\' AND "factures".deleted_at IS NULL',
    )
    (intent,) = synonyms(report)
    assert (intent.requested, intent.canonical) == ("factures", "orders")


def test_quoted_mixed_case_stays_unknown(synonym_catalog):
    with pytest.raises(ParseFailure) as raised:
        parse_query('SELECT id FROM "Factures"', "postgres", synonym_catalog)
    assert raised.value.code is Code.UNKNOWN_TABLE


def test_undeclared_name_stays_unknown(synonym_catalog):
    with pytest.raises(ParseFailure) as raised:
        parse_query("SELECT id from receipts", "postgres", synonym_catalog)
    assert raised.value.code is Code.UNKNOWN_TABLE


def test_cte_shadowing_the_synonym_is_never_renamed(synonym_catalog):
    """A same-named CTE binds first: nothing to rename, nothing to capture."""
    report = evaluate(
        synonym_catalog,
        "WITH factures AS (SELECT users.id FROM users WHERE users.tenant_id = 't1') "
        "SELECT factures.id FROM factures",
    )
    assert synonyms(report) == []
    assert collisions(report) == []


def test_same_report_for_identical_submissions(synonym_catalog):
    sql = f"SELECT factures.id FROM factures {GUARDED}"
    first = evaluate(synonym_catalog, sql)
    second = evaluate(synonym_catalog, sql)
    assert synonyms(first) == synonyms(second)


# ------------------------------------------------------------------ #
# Fail-closed: the canonical name must be free to take
# ------------------------------------------------------------------ #
def test_taken_key_is_refused(synonym_catalog):
    report = evaluate(synonym_catalog, "SELECT id FROM factures, orders")
    assert collisions(report), "the canonical key 'orders' is already taken"
    assert not [
        i for i in synonyms(report) if i.requested == "factures"
    ], "the colliding source must not be renamed"


def test_alias_holding_the_canonical_key_is_refused(synonym_catalog):
    report = evaluate(
        synonym_catalog,
        "SELECT factures.id FROM factures JOIN users orders "
        "ON factures.user_id = orders.id",
    )
    assert collisions(report)
    assert not synonyms(report)


def test_unaliased_twin_same_physical_table_is_refused(synonym_catalog):
    report = evaluate(synonym_catalog, "SELECT id FROM factures, bills")
    assert len(collisions(report)) == 2, "both sources collide with each other"
    assert synonyms(report) == []


def test_aliased_pair_of_synonyms_is_rewritable(synonym_catalog):
    report = evaluate(
        synonym_catalog,
        "SELECT f.id FROM factures f JOIN bills b ON f.user_id = b.user_id "
        "WHERE f.tenant_id = 't1' AND b.tenant_id = 't1' "
        "AND f.deleted_at IS NULL AND b.deleted_at IS NULL",
    )
    assert collisions(report) == []
    assert sorted(i.source_key for i in synonyms(report)) == ["b", "f"]


def test_visible_cte_named_like_the_canonical_is_refused(synonym_catalog):
    report = evaluate(
        synonym_catalog,
        "WITH orders AS (SELECT 1) SELECT factures.id FROM factures",
    )
    (violation,) = collisions(report)
    assert "CTE" in violation.message and "'orders'" in violation.message
    assert synonyms(report) == []


def test_sibling_scope_cte_is_not_a_capture(synonym_catalog):
    """A CTE declared inside a subquery is invisible where the rename runs."""
    report = evaluate(
        synonym_catalog,
        "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL "
        "AND factures.id IN (WITH orders AS (SELECT 1 AS one) "
        "SELECT one FROM orders)",
    )
    assert collisions(report) == []
    (intent,) = synonyms(report)
    assert (intent.requested, intent.canonical) == ("factures", "orders")


def test_intermediate_scope_capture_is_refused(synonym_catalog):
    """A canonical-keyed source of an INTERMEDIATE scope rebinds the rename:
    the correlated qualification would resolve to it before reaching root."""
    report = evaluate(
        synonym_catalog,
        "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL AND factures.id IN "
        "(SELECT orders.x FROM (SELECT orders.id AS x FROM orders) orders "
        "WHERE orders.x = factures.id)",
    )
    assert collisions(report)
    assert synonyms(report) == []


def test_deeper_derived_table_is_not_on_the_resolution_path(synonym_catalog):
    """A derived table INSIDE the subquery is a child scope, not an ancestor:
    nothing on the correlated path offers 'orders', so the rename is safe."""
    report = evaluate(
        synonym_catalog,
        "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL AND factures.id IN "
        "(SELECT x FROM (SELECT orders.id AS x FROM orders) d "
        "WHERE x = factures.id)",
    )
    assert collisions(report) == []
    (intent,) = synonyms(report)
    assert (intent.requested, intent.canonical) == ("factures", "orders")


def test_correlated_capture_is_refused(synonym_catalog):
    report = evaluate(
        synonym_catalog,
        "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL AND factures.id IN "
        "(SELECT orders.id FROM orders WHERE orders.user_id = factures.user_id "
        "AND orders.tenant_id = 't1' AND orders.deleted_at IS NULL)",
    )
    (violation,) = collisions(report)
    assert "correlated reference" in violation.message
    assert "'factures.user_id'" in violation.message
    assert synonyms(report) == []


def test_correlated_reference_past_an_alias_stays_fine(synonym_catalog):
    """A local source aliased away cannot capture the renamed qualification."""
    report = evaluate(
        synonym_catalog,
        "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL AND factures.id IN "
        "(SELECT u.id FROM users u JOIN orders o ON o.user_id = u.id "
        "WHERE o.tenant_id = 't1' AND u.tenant_id = 't1' "
        "AND o.id = factures.id)",
    )
    assert collisions(report) == []
    (intent,) = synonyms(report)
    assert (intent.requested, intent.canonical) == ("factures", "orders")


if __name__ == "__main__":
    pytest.main()
