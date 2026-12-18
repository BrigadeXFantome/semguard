"""Rewriter synonym cases: canonical SQL pinned, fail-closed against forged.

Every nominal test runs the full verification loop (``rewrite_and_verify``):
the rewritten SQL re-parses, re-rules empty, is idempotent, reads the same
tables and projects the same lineage, and generation is a fixed point. The
forged-intent tests exercise the rewriter's own default-deny directly.
"""

import pytest
from conftest import ACTOR_DEFAULTS, rewrite_and_verify

from semguard.contracts import ActorContext
from semguard.parser import parse_query
from semguard.rewriter import RewriteError, rewrite
from semguard.rules import RenameTable, evaluate_rules


def first_rename(result):
    renames = [c for c in result.applied if isinstance(c.intent, RenameTable)]
    assert renames, "expected a RenameTable change"
    return renames[0]


def rule_intents(synonym_catalog, sql):
    parsed = parse_query(sql, "postgres", synonym_catalog)
    report = evaluate_rules(parsed, ActorContext(**ACTOR_DEFAULTS))
    assert report.violations == ()
    assert report.clarifications == ()
    return parsed, report.intents


# ------------------------------------------------------------------ #
# Canonical SQL (pinned)
# ------------------------------------------------------------------ #
def test_bare_reference_and_qualifiers_are_renamed(synonym_catalog):
    result = rewrite_and_verify(
        synonym_catalog,
        "SELECT factures.id FROM factures "
        "WHERE factures.tenant_id = 't1' AND factures.deleted_at IS NULL LIMIT 10",
    )
    assert (
        result.sql == "SELECT orders.id FROM orders "
        "WHERE orders.tenant_id = 't1' AND orders.deleted_at IS NULL LIMIT 10"
    )
    change = first_rename(result)
    assert (change.before, change.after) == ("factures", "orders")
    assert result.applied[0].intent.rule_id == "R-SYN-001"


def test_alias_is_kept_and_qualifications_by_alias_stay(synonym_catalog):
    result = rewrite_and_verify(
        synonym_catalog,
        "SELECT f.id FROM factures f "
        "WHERE f.tenant_id = 't1' AND f.deleted_at IS NULL LIMIT 10",
    )
    assert (
        result.sql == "SELECT f.id FROM orders AS f "
        "WHERE f.tenant_id = 't1' AND f.deleted_at IS NULL LIMIT 10"
    )
    change = first_rename(result)
    assert (change.before, change.after) == ("factures AS f", "orders AS f")


def test_alias_named_like_the_canonical_round_trips(synonym_catalog):
    """`FROM factures orders` renames to `FROM orders AS orders`: odd but exact."""
    result = rewrite_and_verify(
        synonym_catalog,
        "SELECT orders.id FROM factures orders "
        "WHERE orders.tenant_id = 't1' AND orders.deleted_at IS NULL LIMIT 10",
    )
    assert (
        result.sql == "SELECT orders.id FROM orders AS orders "
        "WHERE orders.tenant_id = 't1' AND orders.deleted_at IS NULL LIMIT 10"
    )


def test_qualifiers_rename_in_every_direct_clause(synonym_catalog):
    result = rewrite_and_verify(
        synonym_catalog,
        "SELECT factures.status, count(*) FROM factures "
        "WHERE factures.tenant_id = 't1' AND factures.deleted_at IS NULL "
        "GROUP BY factures.status ORDER BY factures.status LIMIT 10",
    )
    assert result.sql == (
        "SELECT orders.status, COUNT(*) FROM orders "
        "WHERE orders.tenant_id = 't1' AND orders.deleted_at IS NULL "
        "GROUP BY orders.status ORDER BY orders.status LIMIT 10"
    )


def test_qualified_star_and_count_star_are_renamed(synonym_catalog):
    result = rewrite_and_verify(
        synonym_catalog,
        "SELECT factures.*, count(factures.*) FROM factures "
        "WHERE factures.tenant_id = 't1' AND factures.deleted_at IS NULL LIMIT 5",
    )
    assert (
        result.sql == "SELECT orders.*, COUNT(orders.*) FROM orders "
        "WHERE orders.tenant_id = 't1' AND orders.deleted_at IS NULL LIMIT 5"
    )


def test_correlated_qualification_is_renamed_in_the_inner_scope(synonym_catalog):
    result = rewrite_and_verify(
        synonym_catalog,
        "SELECT factures.id FROM factures "
        "WHERE factures.tenant_id = 't1' AND factures.deleted_at IS NULL "
        "AND factures.user_id IN "
        "(SELECT u.id FROM users u WHERE u.tenant_id = 't1' "
        "AND u.id = factures.user_id) LIMIT 10",
    )
    assert result.sql == (
        "SELECT orders.id FROM orders "
        "WHERE orders.tenant_id = 't1' AND orders.deleted_at IS NULL "
        "AND orders.user_id IN "
        "(SELECT u.id FROM users AS u WHERE u.tenant_id = 't1' "
        "AND u.id = orders.user_id) LIMIT 10"
    )


def test_rename_inside_a_cte_body(synonym_catalog):
    result = rewrite_and_verify(
        synonym_catalog,
        "WITH r AS (SELECT id FROM factures) SELECT * FROM r",
    )
    assert result.sql == (
        "WITH r AS (SELECT id FROM orders WHERE orders.tenant_id = 't1' "
        "AND orders.deleted_at IS NULL) SELECT * FROM r LIMIT 100"
    )


def test_rename_in_a_union_branch_only(synonym_catalog):
    result = rewrite_and_verify(
        synonym_catalog,
        "SELECT id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL "
        "UNION ALL SELECT id FROM orders WHERE orders.tenant_id = 't1' "
        "AND orders.deleted_at IS NULL LIMIT 10",
    )
    assert result.sql == (
        "SELECT id FROM orders WHERE orders.tenant_id = 't1' "
        "AND orders.deleted_at IS NULL "
        "UNION ALL SELECT id FROM orders WHERE orders.tenant_id = 't1' "
        "AND orders.deleted_at IS NULL LIMIT 10"
    )


def test_two_synonym_sources_both_rename(synonym_catalog):
    result = rewrite_and_verify(
        synonym_catalog,
        "SELECT f.id FROM factures f JOIN bills b ON f.user_id = b.user_id "
        "WHERE f.tenant_id = 't1' AND b.tenant_id = 't1' "
        "AND f.deleted_at IS NULL AND b.deleted_at IS NULL",
    )
    assert result.sql == (
        "SELECT f.id FROM orders AS f JOIN orders AS b ON f.user_id = b.user_id "
        "WHERE f.tenant_id = 't1' AND b.tenant_id = 't1' "
        "AND f.deleted_at IS NULL AND b.deleted_at IS NULL LIMIT 100"
    )


def test_injected_conjuncts_are_canonical_from_the_start(synonym_catalog):
    """Renames run BEFORE injections: the tenant filter qualifies with the
    canonical name, or the verification loop would not parse it back."""
    result = rewrite_and_verify(synonym_catalog, "SELECT id FROM factures")
    assert (
        result.sql == "SELECT id FROM orders "
        "WHERE orders.tenant_id = 't1' AND orders.deleted_at IS NULL LIMIT 100"
    )
    kinds = [type(c.intent).__name__ for c in result.applied]
    assert kinds.index("RenameTable") == 0, "the rename must run first"


def test_quoted_synonym_renames_to_the_unquoted_canonical(synonym_catalog):
    result = rewrite_and_verify(
        synonym_catalog,
        'SELECT id FROM "factures" WHERE "factures".tenant_id = \'t1\' '
        'AND "factures".deleted_at IS NULL LIMIT 10',
    )
    assert (
        result.sql == "SELECT id FROM orders "
        "WHERE orders.tenant_id = 't1' AND orders.deleted_at IS NULL LIMIT 10"
    )


# ------------------------------------------------------------------ #
# Default-deny: forged or stale intents (fail-closed)
# ------------------------------------------------------------------ #
def rename_intent(**overrides):
    base = {
        "rule_id": "R-SYN-001",
        "description": "forged",
        "risk": "LOW",
        "scope_path": "root",
        "source_key": "factures",
        "requested": "factures",
        "canonical": "orders",
    }
    base.update(overrides)
    return RenameTable(**base)


def test_forged_unknown_scope(synonym_catalog):
    parsed = parse_query(
        "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL",
        "postgres",
        synonym_catalog,
    )
    with pytest.raises(RewriteError, match="does not exist"):
        rewrite(parsed, [rename_intent(scope_path="root/cte:nope")])


def test_forged_unknown_source(synonym_catalog):
    parsed = parse_query(
        "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL",
        "postgres",
        synonym_catalog,
    )
    with pytest.raises(RewriteError, match="not a catalog table"):
        rewrite(parsed, [rename_intent(source_key="ghost")])


def test_forged_cte_target_is_refused(synonym_catalog):
    parsed = parse_query(
        "WITH r AS (SELECT 1 AS one) SELECT factures.id FROM factures, r",
        "postgres",
        synonym_catalog,
    )
    with pytest.raises(RewriteError, match="not a catalog table"):
        rewrite(parsed, [rename_intent(source_key="r")])


def test_stale_canonical_gap_is_refused(synonym_catalog):
    """The re-parse must show the exact gap the intent describes."""
    parsed = parse_query(
        "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL",
        "postgres",
        synonym_catalog,
    )
    with pytest.raises(RewriteError, match="re-parsed query resolves"):
        rewrite(parsed, [rename_intent(canonical="users")])


def test_stale_requested_gap_is_refused(synonym_catalog):
    parsed = parse_query(
        "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL",
        "postgres",
        synonym_catalog,
    )
    with pytest.raises(RewriteError, match="re-parsed query resolves"):
        rewrite(parsed, [rename_intent(requested="bills")])


def test_rename_of_a_canonical_source_is_refused(synonym_catalog):
    """No gap to close: the intent must not invent one."""
    parsed = parse_query(
        "SELECT orders.id FROM orders WHERE orders.tenant_id = 't1' "
        "AND orders.deleted_at IS NULL",
        "postgres",
        synonym_catalog,
    )
    with pytest.raises(RewriteError, match="renames nothing"):
        rewrite(parsed, [rename_intent(source_key="orders", requested="orders")])


if __name__ == "__main__":
    pytest.main()
