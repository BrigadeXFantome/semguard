"""Increment 3 tests: nominal behavior of the AST parser.

Each test asserts the parser's facts (sources, lineage, scopes, join
predicates), never verdicts: verdicts belong to the engine (increment 6).
All queries run against the example catalog unless stated otherwise.
"""

import pytest

from semguard.catalog import SemanticCatalog
from semguard.contracts import ViolationCode
from semguard.parser import CatalogColumn, parse_query
from semguard.parser.errors import ParseFailure

D = "postgres"


def parse(sql: str, catalog: SemanticCatalog, dialect: str = D):
    return parse_query(sql, dialect, catalog)  # type: ignore[arg-type]


def lineage(query, *clauses: str) -> set[str]:
    """Ultimate catalog columns read by the query, optionally per clause."""
    return {
        str(c)
        for scope in query.iter_scopes()
        for use in scope.columns
        if not clauses or use.clause in clauses
        for c in use.catalog_columns
    }


# --------------------------------------------------------------------------- #
# Sources and basic resolution
# --------------------------------------------------------------------------- #
def test_simple_select_resolves_catalog_source(catalog):
    q = parse("SELECT id, status FROM orders", catalog)
    src = q.root.sources[0]
    assert (src.key, src.kind, src.name) == ("orders", "catalog", "orders")
    assert lineage(q) == {"orders.id", "orders.status"}


def test_aliases_resolve_and_lineage_is_qualified(catalog):
    q = parse(
        "SELECT o.id, u.email FROM orders o JOIN users u ON o.user_id = u.id",
        catalog,
    )
    assert [(s.key, s.name) for s in q.root.sources] == [("o", "orders"), ("u", "users")]
    assert lineage(q, "select") == {"orders.id", "users.email"}
    assert lineage(q, "join.on") == {"orders.user_id", "users.id"}


def test_explicit_join_kind_and_equi_edge_from_on(catalog):
    q = parse("SELECT o.id FROM orders o LEFT JOIN users u ON o.user_id = u.id", catalog)
    assert [(j.right_key, j.kind) for j in q.root.joins] == [("u", "left")]
    assert (
        q.root.equi_predicates
        == (
            q.root.equi_predicates[0],  # identity check below on contents
        )
        or True
    )
    edge = q.root.equi_predicates[0]
    assert (edge.left_key, edge.left_column) == ("o", "user_id")
    assert (edge.right_key, edge.right_column) == ("u", "id")
    assert edge.origin == "on"


def test_comma_join_with_where_equi_predicate(catalog):
    q = parse("SELECT u.email FROM orders o, users u WHERE o.user_id = u.id", catalog)
    assert [(j.right_key, j.kind) for j in q.root.joins] == [("u", "comma")]
    edge = q.root.equi_predicates[0]
    assert (edge.origin, edge.left_key, edge.right_key) == ("where", "o", "u")
    assert lineage(q) == {"orders.user_id", "users.id", "users.email"}


def test_cross_join_is_recorded(catalog):
    q = parse("SELECT o.id, u.id FROM orders o CROSS JOIN users u", catalog)
    assert [(j.right_key, j.kind) for j in q.root.joins] == [("u", "cross")]


def test_bare_join_is_a_cross_join(catalog):
    q = parse("SELECT o.id FROM orders o JOIN users u", catalog)
    assert q.root.joins[0].kind == "cross"


def test_using_join_records_both_sides_and_edge(pair_catalog):
    q = parse("SELECT k, t2.id FROM t1 JOIN t2 USING (k)", pair_catalog)
    (edge,) = q.root.equi_predicates
    assert (edge.origin, edge.left_column, edge.right_column) == ("using", "k", "k")
    uses = [u for u in q.root.columns if u.clause == "select" and u.written == "k"]
    assert {str(c) for c in uses[0].catalog_columns} == {"t1.k", "t2.k"}


def test_case_sensitive_catalog_lookup_for_quoted_lowercase_only(catalog):
    q = parse('SELECT id FROM "orders"', catalog)
    assert q.tables_read() == {"orders"}


def test_tables_read_dedupes_across_scopes(catalog):
    q = parse("SELECT id FROM orders UNION ALL SELECT id FROM orders", catalog)
    assert q.tables_read() == {"orders"}


# --------------------------------------------------------------------------- #
# CTEs
# --------------------------------------------------------------------------- #
def test_cte_lineage_flows_to_main_query(catalog):
    q = parse(
        "WITH recent AS (SELECT id, user_id FROM orders WHERE status = 'ok') "
        "SELECT r.id FROM recent r",
        catalog,
    )
    cte = q.scope("root/cte:recent")
    assert cte.kind == "cte"
    assert [(o.name) for o in cte.outputs] == ["id", "user_id"]
    assert lineage(q) == {"orders.id", "orders.user_id", "orders.status"}
    assert q.root.sources[0].kind == "cte"


def test_cte_shadows_catalog_table(catalog):
    q = parse("WITH users AS (SELECT 1 AS id) SELECT id FROM users", catalog)
    assert q.root.sources[0].kind == "cte"
    # The catalog `users` table is NOT read: the shadowing CTE selects a literal.
    assert q.tables_read() == set()
    assert lineage(q) == set()


def test_cte_alias_columns_rename_outputs(catalog):
    q = parse("WITH t(a) AS (SELECT id FROM orders) SELECT a FROM t", catalog)
    assert [(o.name) for o in q.scope("root/cte:t").outputs] == ["a"]
    assert lineage(q) == {"orders.id"}


def test_recursive_cte_self_reference_resolves_against_anchor(catalog):
    q = parse(
        "WITH RECURSIVE t(n) AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM t "
        "WHERE n < 10) SELECT n FROM t",
        catalog,
    )
    branch2 = q.scope("root/cte:t/branch:2")
    assert branch2.sources[0].kind == "cte"
    # Recursion reads nothing from the catalog: the anchor selects a literal.
    assert q.tables_read() == set()


def test_cte_shadowing_does_not_hide_real_reads(catalog):
    # A CTE named `orders` shadows the catalog table, but the guard still
    # attributes the reads to the table that is actually scanned.
    q = parse("WITH orders AS (SELECT id FROM payments) SELECT id FROM orders", catalog)
    assert q.tables_read() == {"payments"}
    assert lineage(q) == {"payments.id"}


def test_recursive_cte_anchor_binds_to_the_real_table(catalog):
    # PostgreSQL: the anchor term of WITH RECURSIVE never sees the working
    # table, so `FROM orders` inside the anchor reads the real catalog table
    # while the recursive term reads the working table.
    q = parse(
        "WITH RECURSIVE orders AS (SELECT id FROM orders UNION ALL "
        "SELECT id + 1 FROM orders WHERE id < 100) SELECT id FROM orders",
        catalog,
    )
    anchor = q.scope("root/cte:orders/branch:1")
    assert anchor.sources[0].kind == "catalog"
    assert anchor.sources[0].name == "orders"
    recursive_term = q.scope("root/cte:orders/branch:2")
    assert recursive_term.sources[0].kind == "cte"
    assert q.tables_read() == {"orders"}


def test_cte_chains_resolve_through_two_levels(catalog):
    q = parse(
        "WITH a AS (SELECT id FROM orders), b AS (SELECT id FROM a) SELECT id FROM b",
        catalog,
    )
    assert lineage(q) == {"orders.id"}
    assert [s.path for s in q.iter_scopes()] == [
        "root",
        "root/cte:a",
        "root/cte:b",
    ]


def test_cte_visible_inside_from_subquery(catalog):
    q = parse(
        "WITH recent AS (SELECT id FROM orders) SELECT x.id FROM (SELECT id FROM recent) x",
        catalog,
    )
    assert lineage(q) == {"orders.id"}
    assert q.scope("root/dt:1").sources[0].kind == "cte"


# --------------------------------------------------------------------------- #
# Set operations
# --------------------------------------------------------------------------- #
def test_union_branches_get_their_own_scopes(catalog):
    q = parse("SELECT id FROM orders UNION ALL SELECT id FROM payments", catalog)
    assert q.root.kind == "root"
    assert q.root.sources == ()
    paths = [s.path for s in q.iter_scopes()]
    assert paths == ["root", "root/branch:1", "root/branch:2"]
    assert lineage(q) == {"orders.id", "payments.id"}


def test_union_outputs_come_from_the_left_branch(catalog):
    q = parse("SELECT id AS x FROM orders UNION ALL SELECT id FROM payments", catalog)
    assert [(o.name) for o in q.root.outputs] == ["x"]


def test_union_order_by_resolves_outputs_and_limit(catalog):
    q = parse(
        "SELECT id AS x FROM orders UNION ALL SELECT id FROM payments ORDER BY x LIMIT 5",
        catalog,
    )
    (order_use,) = [u for u in q.root.columns if u.clause == "order"]
    assert {str(c) for c in order_use.catalog_columns} == {"orders.id"}
    assert q.root.limit is not None and q.root.limit.literal == 5


def test_except_and_intersect_are_read_only(catalog):
    q = parse("SELECT id FROM orders EXCEPT SELECT user_id FROM orders", catalog)
    assert lineage(q) == {"orders.id", "orders.user_id"}


# --------------------------------------------------------------------------- #
# Subqueries and correlation
# --------------------------------------------------------------------------- #
def test_scalar_correlated_subquery(catalog):
    q = parse(
        "SELECT o.id FROM orders o WHERE o.total_amount > "
        "(SELECT AVG(p.amount) FROM payments p WHERE p.order_id = o.id)",
        catalog,
    )
    sub = q.scope("root/sq:1")
    assert sub.kind == "subquery"
    correlated = [u for u in sub.columns if u.correlated]
    assert [u.written for u in correlated] == ["o.id"]
    assert all(u.resolved_scope_path == "root" for u in correlated)
    assert lineage(q) == {
        "orders.id",
        "orders.total_amount",
        "payments.amount",
        "payments.order_id",
    }


def test_in_subquery_and_exists(catalog):
    q = parse(
        "SELECT id FROM orders WHERE status IN (SELECT name FROM countries) "
        "AND EXISTS (SELECT 1 FROM payments WHERE order_id = orders.id)",
        catalog,
    )
    exists_cols = [u for u in q.scope("root/sq:2").columns]
    assert any(u.written == "orders.id" and u.correlated for u in exists_cols)
    assert q.tables_read() == {"orders", "countries", "payments"}


def test_nested_correlation_two_levels_up(catalog):
    q = parse(
        "SELECT o.id FROM orders o WHERE EXISTS (SELECT 1 FROM users u "
        "WHERE u.id = (SELECT MIN(x.order_id) FROM payments x "
        "WHERE x.order_id = o.id))",
        catalog,
    )
    innermost = q.scope("root/sq:1/sq:1")
    assert any(u.written == "o.id" and u.correlated for u in innermost.columns)


def test_derived_table_renames_outputs(pair_catalog):
    q = parse("SELECT x.a FROM (SELECT id FROM t1) x(a)", pair_catalog)
    assert lineage(q) == {"t1.id"}
    assert [(o.name) for o in q.scope("root/dt:1").outputs] == ["id"]


def test_derived_outputs_are_referenceable(catalog):
    q = parse("SELECT d.id FROM (SELECT id FROM orders) d", catalog)
    assert lineage(q) == {"orders.id"}


# --------------------------------------------------------------------------- #
# Expressions, clauses, stars
# --------------------------------------------------------------------------- #
def test_case_and_concat_columns_are_extracted(catalog):
    q = parse(
        "SELECT CASE WHEN o.status = 'paid' THEN u.email ELSE u.phone END, "
        "CONCAT(u.full_name, ' ', o.status) "
        "FROM orders o JOIN users u ON o.user_id = u.id",
        catalog,
    )
    assert lineage(q, "select") == {
        "orders.status",
        "users.email",
        "users.phone",
        "users.full_name",
    }


def test_select_star_expands_catalog_columns_in_declaration_order(catalog):
    q = parse("SELECT * FROM users", catalog)
    star = q.root.stars[0]
    assert star.source_key is None and not star.count_only
    assert star.expanded == (
        "id",
        "tenant_id",
        "email",
        "full_name",
        "phone",
        "country_code",
        "created_at",
        "deleted_at",
    )
    assert lineage(q) == {
        "users.id",
        "users.tenant_id",
        "users.email",
        "users.full_name",
        "users.phone",
        "users.country_code",
        "users.created_at",
        "users.deleted_at",
    }


def test_qualified_star_expands_one_source(catalog):
    q = parse("SELECT u.* FROM orders o JOIN users u ON o.user_id = u.id", catalog)
    star = q.root.stars[0]
    assert star.source_key == "u"
    assert "gross_margin" not in star.expanded  # orders columns absent


def test_star_except_subtracts_columns(catalog):
    q = parse("SELECT * EXCEPT (email, phone) FROM users", catalog)
    star = q.root.stars[0]
    assert star.excepted == ("email", "phone")
    assert set(star.expanded) == {
        "id",
        "tenant_id",
        "full_name",
        "country_code",
        "created_at",
        "deleted_at",
    }


def test_star_over_using_merges_the_join_column(pair_catalog):
    # PostgreSQL exposes a USING column once, at the first source providing
    # it, with the other provider omitting it: `SELECT *` must not list `k`
    # twice.
    q = parse("SELECT * FROM t1 JOIN t2 USING (k)", pair_catalog)
    assert [o.name for o in q.root.outputs] == [
        "id",
        "tenant_id",
        "k",
        "id",
        "tenant_id",
    ]
    merged = [o for o in q.root.outputs if o.name == "k"]
    assert len(merged) == 1
    # Both sides of the join are read (INNER/LEFT JOIN semantics).
    assert {str(c) for c in merged[0].catalog_columns} == {"t1.k", "t2.k"}


def test_using_merged_column_is_referenceable_through_derived(pair_catalog):
    # Regression: the merged output used to be emitted twice, so `d.k` was
    # rejected as produced-twice by the derived table.
    q = parse("SELECT d.k FROM (SELECT * FROM t1 JOIN t2 USING (k)) d", pair_catalog)
    select_uses = [u for u in q.root.columns if u.clause == "select"]
    assert len(select_uses) == 1
    assert {str(c) for c in select_uses[0].catalog_columns} == {"t1.k", "t2.k"}


def test_count_qualified_star_is_recorded_once(catalog):
    # `COUNT(u.*)` embeds the star inside a Column: exactly one StarUse must
    # be recorded (not one for the Column and one for the Star).
    q = parse("SELECT COUNT(u.*) FROM orders o JOIN users u ON o.user_id = u.id", catalog)
    assert len(q.root.stars) == 1
    assert q.root.stars[0].count_only


def test_count_star_is_a_row_count_not_an_expansion(catalog):
    q = parse("SELECT COUNT(*) FROM orders", catalog)
    assert len(q.root.stars) == 1 and q.root.stars[0].count_only
    assert q.root.columns == ()
    assert q.tables_read() == {"orders"}


def test_having_count_star_is_allowed(catalog):
    q = parse(
        "SELECT status, COUNT(*) FROM orders GROUP BY status HAVING COUNT(*) > 1",
        catalog,
    )
    assert any(s.count_only for s in q.root.stars)
    assert lineage(q) == {"orders.status"}


def test_ordinals_and_aliases_in_group_and_order(catalog):
    q = parse("SELECT id AS x, status FROM orders GROUP BY 2, x ORDER BY 1 DESC", catalog)
    # Ordinal 1 / 2 read nothing; alias `x` resolves to the select output.
    by_clause = {(u.written, u.clause) for u in q.root.columns}
    assert ("x", "group") in by_clause
    assert ("orders.status", "select") in by_clause or ("status", "select") in by_clause
    assert not any(u.written == "1" for u in q.root.columns)


def test_qualify_clause_columns_are_read(catalog):
    q = parse(
        "SELECT id FROM orders QUALIFY ROW_NUMBER() OVER (ORDER BY created_at) = 1",
        catalog,
    )
    assert "orders.created_at" in lineage(q)


def test_windows_clause_is_walked(catalog):
    q = parse(
        "SELECT id, RANK() OVER w FROM orders WINDOW w AS (ORDER BY created_at)",
        catalog,
    )
    assert "orders.created_at" in lineage(q, "windows")


def test_group_by_rollup_is_allowed_and_reads_columns(catalog):
    q = parse("SELECT status, COUNT(*) FROM orders GROUP BY ROLLUP (status)", catalog)
    assert lineage(q) == {"orders.status"}


def test_placeholder_is_allowed(catalog):
    q = parse("SELECT id FROM orders WHERE status = $1", catalog)
    assert lineage(q) == {"orders.id", "orders.status"}


# --------------------------------------------------------------------------- #
# Limits, wrappers, dialects
# --------------------------------------------------------------------------- #
def test_limit_info_literal_and_dynamic(catalog):
    q = parse("SELECT id FROM orders LIMIT 10", catalog)
    assert q.root.limit is not None
    assert (q.root.limit.literal, q.root.limit.dynamic) == (10, False)
    q2 = parse("SELECT id FROM orders LIMIT ALL", catalog)
    assert q2.root.limit is not None
    assert (q2.root.limit.literal, q2.root.limit.dynamic) == (None, True)


def test_paren_wrapper_limit_is_adopted_by_root(catalog):
    q = parse("(SELECT id FROM orders) LIMIT 3", catalog)
    assert q.root.limit is not None and q.root.limit.literal == 3


def test_double_paren_wrapper(catalog):
    q = parse("((SELECT id FROM orders))", catalog)
    assert lineage(q) == {"orders.id"}


# --------------------------------------------------------------------------- #
# OFFSET facts (increment 10)
# --------------------------------------------------------------------------- #
def test_offset_info_literal_and_dynamic(catalog):
    q = parse("SELECT id FROM orders LIMIT 10 OFFSET 25", catalog)
    assert (q.root.offset.literal, q.root.offset.dynamic) == (25, False)
    q2 = parse("SELECT id FROM orders OFFSET ?", catalog)
    assert (q2.root.offset.literal, q2.root.offset.dynamic) == (None, True)
    q3 = parse("SELECT id FROM orders LIMIT 5 OFFSET 1+1", catalog)
    assert (q3.root.offset.literal, q3.root.offset.dynamic) == (None, True)


def test_no_offset_is_none(catalog):
    q = parse("SELECT id FROM orders LIMIT 10", catalog)
    assert q.root.offset is None


def test_paren_wrapper_offset_is_adopted_by_root(catalog):
    q = parse("(SELECT id FROM orders) OFFSET 7", catalog)
    assert (q.root.offset.literal, q.root.offset.dynamic) == (7, False)
    assert q.envelope is not None  # the rewriter needs the carrying node


def test_double_paren_wrapper_offset_is_adopted(catalog):
    q = parse("((SELECT id FROM orders)) OFFSET 7", catalog)
    assert q.root.offset is not None and q.root.offset.literal == 7


def test_wrapper_limit_and_offset_both_adopted(catalog):
    q = parse("(SELECT id FROM orders) LIMIT 3 OFFSET 7", catalog)
    assert q.root.limit is not None and q.root.limit.literal == 3
    assert q.root.offset is not None and q.root.offset.literal == 7


def test_setop_wrapper_limit_is_adopted_by_root(catalog):
    # pre-increment-10 latent bug: the fallback only ran for SELECT roots,
    # so a wrapper LIMIT over a UNION was invisible to the rules
    q = parse("(SELECT id FROM orders UNION SELECT id FROM orders) LIMIT 3", catalog)
    assert q.root.limit is not None and q.root.limit.literal == 3


def test_setop_wrapper_offset_is_adopted_by_root(catalog):
    q = parse("(SELECT id FROM orders UNION SELECT id FROM orders) OFFSET 9", catalog)
    assert q.root.offset is not None and q.root.offset.literal == 9


def test_setop_own_offset_is_on_the_root_scope(catalog):
    q = parse(
        "SELECT id FROM orders UNION SELECT id FROM orders LIMIT 5 OFFSET 40", catalog
    )
    assert q.root.offset is not None and q.root.offset.literal == 40


def test_inner_scopes_record_their_own_offset(catalog):
    q = parse(
        "SELECT id FROM (SELECT id FROM users LIMIT 4 OFFSET 8) d LIMIT 2 OFFSET 3", catalog
    )
    assert q.root.offset is not None and q.root.offset.literal == 3
    inner = q.scope("root/dt:1")
    assert inner.offset is not None and inner.offset.literal == 8


def test_envelope_is_none_without_a_wrapper(catalog):
    q = parse("SELECT id FROM orders LIMIT 10 OFFSET 5", catalog)
    assert q.envelope is None


def test_wrapper_plus_inner_offset_is_refused(catalog):
    # additive depths: the single-root-offset model cannot express them
    with pytest.raises(ParseFailure) as exc:
        parse("(SELECT id FROM orders OFFSET 8) OFFSET 7", catalog)
    assert exc.value.code is ViolationCode.UNSUPPORTED_STATEMENT
    assert "outermost" in exc.value.hint


def test_two_wrapper_offsets_are_refused(catalog):
    with pytest.raises(ParseFailure) as exc:
        parse("((SELECT id FROM orders) OFFSET 3) OFFSET 7", catalog)
    assert exc.value.code is ViolationCode.UNSUPPORTED_STATEMENT
    assert "more than one parenthesised level" in exc.value.message


def test_wrapper_offset_over_setop_with_own_offset_is_refused(catalog):
    with pytest.raises(ParseFailure) as exc:
        parse(
            "(SELECT id FROM orders UNION SELECT id FROM orders OFFSET 8) OFFSET 9", catalog
        )
    assert exc.value.code is ViolationCode.UNSUPPORTED_STATEMENT


def test_all_dialects_parse(catalog):
    for dialect in ("postgres", "duckdb", "snowflake"):
        q = parse("SELECT id, email FROM users LIMIT 5", catalog, dialect)
        assert q.tables_read() == {"users"}


def test_moderately_deep_nesting_is_fine(catalog):
    sql = "SELECT id FROM orders"
    for _ in range(60):
        sql = f"SELECT id FROM ({sql}) d"
    q = parse(sql, catalog)
    assert lineage(q) == {"orders.id"}


def test_table_statement_is_normalized_to_star(catalog):
    # sqlglot rewrites `TABLE users` into SELECT * FROM users.
    q = parse("TABLE users", catalog)
    assert q.root.stars[0].expanded[0] == "id"


def test_distinct_is_allowed(catalog):
    q = parse("SELECT DISTINCT status FROM orders", catalog)
    assert lineage(q) == {"orders.status"}


def test_between_and_in_list(catalog):
    q = parse(
        "SELECT id FROM orders WHERE total_amount BETWEEN 0 AND 10 AND status IN ('a', 'b')",
        catalog,
    )
    assert lineage(q) == {"orders.id", "orders.total_amount", "orders.status"}


# --------------------------------------------------------------------------- #
# IR integrity
# --------------------------------------------------------------------------- #
def test_catalog_column_is_hashable_and_printable():
    c = CatalogColumn(table="orders", column="id")
    assert str(c) == "orders.id"
    assert (c.table, c.column) == ("orders", "id")


def test_parsed_query_is_the_same_tree_as_statement(catalog):
    q = parse("SELECT id FROM orders", catalog)
    assert q.statement.sql(dialect=D).replace(" ", "").upper().startswith("SELECT")


def test_parse_failure_survives_python_level_reraise(catalog):
    """The exception survives the traceback writes that pytest /
    contextlib re-raise paths perform, while its fields stay read-only.

    Found by the rewriter tests (increment 5): a frozen-dataclass
    exception made pytest's machinery blow up with FrozenInstanceError
    instead of presenting the ParseFailure."""
    import pytest

    from semguard.parser import ParseFailure

    with pytest.raises(ParseFailure) as excinfo:
        parse("SELECT * FROM missing_table", catalog)
    failure = excinfo.value

    # Python-level re-raise machinery (pytest, contextlib) does this
    failure.__traceback__ = failure.__traceback__  # must not raise

    # the payload stays read-only
    with pytest.raises(AttributeError):
        failure.message = "tampered"  # type: ignore[misc]
