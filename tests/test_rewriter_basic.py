"""Rewriter nominal cases: the generated SQL is pinned exactly.

Every test runs the full verification loop (see ``rewrite_and_verify``):
re-parse + rules on the output, idempotence, unchanged tables and
projections, generation fixed-point. Pinned strings therefore prove the
canonical shape, not just "it looks right".
"""

from conftest import rewrite_and_verify


def test_no_intents_returns_input_verbatim(catalog):
    from conftest import ACTOR_DEFAULTS

    from semguard.contracts import ActorContext
    from semguard.parser import parse_query
    from semguard.rewriter import rewrite
    from semguard.rules import evaluate_rules

    sql = "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 10"
    parsed = parse_query(sql, "postgres", catalog)
    report = evaluate_rules(parsed, ActorContext(**ACTOR_DEFAULTS))
    assert report.violations == ()
    assert report.intents == ()

    result = rewrite(parsed, report.intents)
    assert result.sql == sql
    assert result.applied == ()


def test_tenant_softdelete_limit_added(catalog):
    result = rewrite_and_verify(catalog, "SELECT id FROM users")
    assert (
        result.sql == "SELECT id FROM users WHERE users.tenant_id = 't1' "
        "AND users.deleted_at IS NULL LIMIT 100"
    )


def test_alias_qualifies_the_injected_conjuncts(catalog):
    result = rewrite_and_verify(catalog, "SELECT u.id FROM users u")
    assert (
        result.sql == "SELECT u.id FROM users AS u WHERE u.tenant_id = 't1' "
        "AND u.deleted_at IS NULL LIMIT 100"
    )


def test_two_sources_get_their_own_filters_in_canonical_order(catalog):
    result = rewrite_and_verify(
        catalog, "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id"
    )
    assert (
        result.sql == "SELECT o.id FROM orders AS o JOIN users AS u ON o.user_id = u.id "
        "WHERE o.tenant_id = 't1' AND u.tenant_id = 't1' "
        "AND o.deleted_at IS NULL AND u.deleted_at IS NULL LIMIT 100"
    )


def test_filter_lands_inside_the_cte_body(catalog):
    result = rewrite_and_verify(catalog, "WITH r AS (SELECT id FROM orders) SELECT * FROM r")
    assert (
        result.sql == "WITH r AS (SELECT id FROM orders WHERE orders.tenant_id = 't1' "
        "AND orders.deleted_at IS NULL) SELECT * FROM r LIMIT 100"
    )


def test_filter_lands_inside_a_derived_table(catalog):
    result = rewrite_and_verify(catalog, "SELECT * FROM (SELECT id FROM orders) x")
    assert (
        result.sql == "SELECT * FROM (SELECT id FROM orders WHERE orders.tenant_id = 't1' "
        "AND orders.deleted_at IS NULL) AS x LIMIT 100"
    )


def test_filter_lands_inside_a_correlated_exists(catalog):
    result = rewrite_and_verify(
        catalog,
        "SELECT u.id FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)",
    )
    assert (
        result.sql == "SELECT u.id FROM users AS u WHERE EXISTS(SELECT 1 FROM orders AS o "
        "WHERE o.user_id = u.id AND o.tenant_id = 't1' AND o.deleted_at IS NULL) "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 100"
    )


def test_each_union_branch_is_filtered_and_limit_sits_on_the_union(catalog):
    result = rewrite_and_verify(catalog, "SELECT id FROM users UNION SELECT id FROM orders")
    assert (
        result.sql == "SELECT id FROM users WHERE users.tenant_id = 't1' "
        "AND users.deleted_at IS NULL UNION SELECT id FROM orders "
        "WHERE orders.tenant_id = 't1' AND orders.deleted_at IS NULL LIMIT 100"
    )


def test_global_table_gets_only_the_limit(catalog):
    result = rewrite_and_verify(catalog, "SELECT code FROM countries")
    assert result.sql == "SELECT code FROM countries LIMIT 100"


def test_existing_unqualified_filters_are_kept_and_limit_added(catalog):
    result = rewrite_and_verify(
        catalog, "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL"
    )
    assert result.sql == (
        "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 100"
    )


def test_oversized_limit_is_capped_and_offset_survives(catalog):
    result = rewrite_and_verify(
        catalog,
        "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 5000 OFFSET 20",
    )
    assert result.sql == (
        "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 1000 OFFSET 20"
    )


def test_group_by_having_query_is_filtered_in_the_where(catalog):
    result = rewrite_and_verify(
        catalog, "SELECT status, count(*) FROM orders GROUP BY status HAVING count(*) > 5"
    )
    assert (
        result.sql == "SELECT status, COUNT(*) FROM orders WHERE orders.tenant_id = 't1' "
        "AND orders.deleted_at IS NULL GROUP BY status HAVING COUNT(*) > 5 LIMIT 100"
    )


def test_recursive_cte_anchor_is_filtered(catalog):
    result = rewrite_and_verify(
        catalog,
        "WITH RECURSIVE r(id) AS (SELECT id FROM users UNION ALL "
        "SELECT id + 1 FROM r WHERE id < 100) SELECT id FROM r",
    )
    assert result.sql.startswith(
        "WITH RECURSIVE r(id) AS (SELECT id FROM users WHERE users.tenant_id = 't1' "
        "AND users.deleted_at IS NULL UNION ALL SELECT id + 1 FROM r WHERE id < 100)"
    )


def test_inner_limit_is_preserved_and_outer_added(catalog):
    result = rewrite_and_verify(catalog, "SELECT * FROM (SELECT id FROM orders LIMIT 5) x")
    assert (
        result.sql == "SELECT * FROM (SELECT id FROM orders WHERE orders.tenant_id = 't1' "
        "AND orders.deleted_at IS NULL LIMIT 5) AS x LIMIT 100"
    )


def test_applied_intents_are_returned_in_canonical_order(catalog):
    from semguard.rules.models import AddLimit, AddSoftDeleteFilter, AddTenantFilter

    result = rewrite_and_verify(catalog, "SELECT id FROM users")
    kinds = [type(c.intent) for c in result.applied]
    # tenant (isolation weight) before soft-delete, limit last
    assert kinds == [AddTenantFilter, AddSoftDeleteFilter, AddLimit]
