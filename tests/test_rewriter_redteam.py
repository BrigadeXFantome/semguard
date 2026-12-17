"""Red-team suite for the rewriter.

The parser and rule layers already cover their own bypasses; this suite
attacks the REWRITE step itself. Every case runs the full verification
loop (re-parse + rules on the output: no violations, no intents), which
is the strongest available oracle: if the injection can be weakened, the
rules see it on the re-parse and the loop fails.
"""

import pytest
from conftest import rewrite_and_verify

from semguard.contracts import ActorContext
from semguard.parser import parse_query
from semguard.rules import evaluate_rules

# --------------------------------------------------------------------------- #
# The bug class that motivated the and_() chain rebuild: OR must be
# parenthesized, or the injected filter would only apply to one disjunct
# (a fail-open: deleted rows from the other disjunct would slip through).
# --------------------------------------------------------------------------- #


def test_or_where_is_parenthesized_not_short_circuited(catalog):
    result = rewrite_and_verify(
        catalog, "SELECT id FROM users WHERE country_code = 'FR' OR country_code = 'DE'"
    )
    assert (
        result.sql == "SELECT id FROM users WHERE (country_code = 'FR' OR country_code = 'DE') "
        "AND users.tenant_id = 't1' AND users.deleted_at IS NULL LIMIT 100"
    )
    # Semantic proof on the re-parsed tree: the tenant filter is a
    # TOP-LEVEL conjunct, while the OR predicates are nested below the
    # Paren - they can never short-circuit the injected filter.
    p2 = parse_query(result.sql, "postgres", catalog)
    facts = p2.root.predicates
    tenant = next(f for f in facts if f.column == "tenant_id")
    assert tenant.top_level and tenant.op == "eq"
    ors = [f for f in facts if f.column == "country_code"]
    assert ors and not any(f.top_level for f in ors)


def test_nested_and_or_where_keeps_exact_semantics(catalog):
    result = rewrite_and_verify(
        catalog,
        "SELECT id FROM users WHERE (country_code = 'FR' AND id > 3) OR id = 7",
    )
    assert result.sql == (
        "SELECT id FROM users WHERE ((country_code = 'FR' AND id > 3) OR id = 7) "
        "AND users.tenant_id = 't1' AND users.deleted_at IS NULL LIMIT 100"
    )


def test_not_where_is_not_short_circuited(catalog):
    result = rewrite_and_verify(catalog, "SELECT id FROM users WHERE NOT (country_code = 'FR')")
    assert result.sql == (
        "SELECT id FROM users WHERE NOT (country_code = 'FR') "
        "AND users.tenant_id = 't1' AND users.deleted_at IS NULL LIMIT 100"
    )


# --------------------------------------------------------------------------- #
# Literal injection: tenant values that would splice SQL if we ever built
# the predicate by string concatenation.
# --------------------------------------------------------------------------- #


def test_tenant_value_with_quotes_is_escaped_and_round_trips(catalog):
    result = rewrite_and_verify(catalog, "SELECT id FROM users", tenant_id="t'1")
    assert "users.tenant_id = 't''1'" in result.sql  # PostgreSQL escaping
    # and the guard's own re-parse reads the SAME value back
    p2 = parse_query(result.sql, "postgres", catalog)
    report = evaluate_rules(p2, ActorContext(tenant_id="t'1", role="analyst"))
    assert report.violations == () and report.intents == ()


def test_integer_tenant_id_becomes_a_coercible_string_literal(catalog):
    result = rewrite_and_verify(catalog, "SELECT id FROM users", tenant_id=7)
    # quoted literal: compares fine against int columns on all three
    # engines, whereas an int literal would fail on a varchar column
    assert "users.tenant_id = '7'" in result.sql


def test_tenant_value_with_backslash_round_trips(catalog):
    # Snowflake escapes backslashes; PostgreSQL does not - the loop must
    # pass for the dialect the query is written in.
    rewrite_and_verify(catalog, "SELECT id FROM users", dialect="snowflake", tenant_id="a\\b")


# --------------------------------------------------------------------------- #
# Identifier tricks: quoting and case must round-trip exactly.
# --------------------------------------------------------------------------- #


def test_mixed_case_quoted_alias_round_trips(catalog):
    result = rewrite_and_verify(catalog, 'SELECT "Users".id FROM users AS "Users"')
    assert '"Users".tenant_id = ' in result.sql
    assert '"Users".deleted_at IS NULL' in result.sql


def test_quoted_lowercase_table_round_trips(catalog):
    result = rewrite_and_verify(catalog, 'SELECT id FROM "users"')
    assert '"users".tenant_id = ' in result.sql


def test_self_join_gets_both_sides_filtered(catalog):
    result = rewrite_and_verify(
        catalog, "SELECT u1.id FROM users u1 JOIN users u2 ON u1.id = u2.id"
    )
    assert "u1.tenant_id = 't1'" in result.sql
    assert "u2.tenant_id = 't1'" in result.sql


# --------------------------------------------------------------------------- #
# Placement tricks: the filter must land in the scope that READS the
# table, however deep or laterally disguised.
# --------------------------------------------------------------------------- #


def test_cte_inside_derived_inside_subquery_all_filtered(catalog):
    sql = (
        "SELECT * FROM ("
        "WITH r AS (SELECT id FROM orders) SELECT * FROM r WHERE r.id IN ("
        "SELECT id FROM users"
        ")) x"
    )
    result = rewrite_and_verify(catalog, sql)
    # the CTE body reads orders, the IN-subquery reads users:
    # both scopes get their own conjuncts, the outer wrapper only a LIMIT
    assert "orders WHERE orders.tenant_id = 't1'" in result.sql
    assert "users WHERE users.tenant_id = 't1'" in result.sql


def test_root_injection_does_not_detach_subquery_scopes(catalog):
    """The bug class found by this increment: rebuilding the outer WHERE
    must not copy the subquery-bearing predicates, or the inner scope's
    node detaches and its filters vanish from the output (fail-open)."""
    sql = "SELECT u.id FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)"
    result = rewrite_and_verify(catalog, sql)
    assert "o.user_id = u.id AND o.tenant_id = 't1' AND o.deleted_at IS NULL" in result.sql
    # same trap via an IN-subquery in WHERE
    sql_in = "SELECT o.id FROM orders o WHERE o.user_id IN (SELECT id FROM users)"
    result_in = rewrite_and_verify(catalog, sql_in)
    assert "o.tenant_id = 't1' AND o.deleted_at IS NULL" in result_in.sql
    assert "IN (SELECT id FROM users WHERE users.tenant_id = 't1' " in result_in.sql


def test_recursive_cte_anchor_filtered_working_table_untouched(catalog):
    result = rewrite_and_verify(
        catalog,
        "WITH RECURSIVE r(id) AS (SELECT id FROM users UNION ALL "
        "SELECT id + 1 FROM r WHERE id < 100) SELECT id FROM r",
    )
    assert "FROM users WHERE users.tenant_id = 't1'" in result.sql
    # the recursive branch reads only the working table: untouched
    assert "FROM r WHERE id < 100" in result.sql


def test_scalar_subquery_and_outer_scope_both_filtered(catalog):
    result = rewrite_and_verify(
        catalog,
        "SELECT u.id, (SELECT count(*) FROM orders o WHERE o.user_id = u.id) FROM users u",
    )
    assert "o.user_id = u.id AND o.tenant_id = 't1' AND o.deleted_at IS NULL" in result.sql
    assert result.sql.endswith("AND u.deleted_at IS NULL LIMIT 100")


def test_using_join_still_gets_qualified_side_filters(pair_catalog):
    # JOIN USING hides the join columns from the unqualified namespace;
    # the rewriter injects SIDE-QUALIFIED references, which resolve on
    # all three target engines and in the guard's own re-parse.
    result = rewrite_and_verify(pair_catalog, "SELECT * FROM t1 JOIN t2 USING (k)")
    assert "t1.tenant_id = 't1'" in result.sql
    assert "t2.tenant_id = 't1'" in result.sql


# --------------------------------------------------------------------------- #
# LIMIT guards.
# --------------------------------------------------------------------------- #


def test_parenthesised_wrapper_limit_is_canonicalised_and_capped(catalog):
    result = rewrite_and_verify(catalog, "(SELECT id FROM users) LIMIT 5000")
    # the redundant wrapper is dropped, the cap re-attached to the SELECT
    assert (
        result.sql == "SELECT id FROM users WHERE users.tenant_id = 't1' "
        "AND users.deleted_at IS NULL LIMIT 1000"
    )


def test_inner_limit_binds_only_its_branch(catalog):
    result = rewrite_and_verify(catalog, "SELECT * FROM (SELECT id FROM orders LIMIT 5) x")
    assert "LIMIT 5" in result.sql  # inner bound preserved
    assert result.sql.endswith("LIMIT 100")  # outer default added


def test_union_limit_sits_on_the_union_not_a_branch(catalog):
    result = rewrite_and_verify(
        catalog,
        "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL "
        "UNION SELECT id FROM orders WHERE tenant_id = 't1' AND deleted_at IS NULL "
        "LIMIT 2000",
    )
    assert result.sql.endswith("LIMIT 1000")


# --------------------------------------------------------------------------- #
# Cross-dialect sweep of the adversarial shapes.
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("dialect", ["postgres", "duckdb", "snowflake"])
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM users WHERE country_code = 'FR' OR country_code = 'DE'",
        'SELECT "Users".id FROM users AS "Users"',
        "SELECT id FROM users UNION SELECT id FROM orders",
        "WITH RECURSIVE r(id) AS (SELECT id FROM users UNION ALL "
        "SELECT id + 1 FROM r WHERE id < 100) SELECT id FROM r",
    ],
    ids=["or-where", "quoted-alias", "union", "recursive"],
)
def test_adversarial_shapes_verify_on_every_dialect(catalog, dialect, sql):
    rewrite_and_verify(catalog, sql, dialect=dialect)
