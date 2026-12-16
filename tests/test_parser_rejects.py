"""Increment 3 red-team tests: every bypass attempt is blocked (fail-closed).

The parser must reject: unknown/qualified/quoted-case tables, ambiguous
columns, duplicate sources/CTEs, non-SELECT statements, DML smuggled as
SELECT, self-referencing or forward-referencing CTEs, and every unsupported
construct - with a distinct, actionable ViolationCode.
"""

import pytest

from semguard.catalog import SemanticCatalog
from semguard.contracts import ViolationCode
from semguard.parser import parse_query
from semguard.parser.errors import ParseFailure

D = "postgres"


def rejects(
    sql: str,
    code: ViolationCode,
    catalog: SemanticCatalog,
    fragment: str | None = None,
    dialect: str = D,
):
    with pytest.raises(ParseFailure) as exc_info:
        parse_query(sql, dialect, catalog)  # type: ignore[arg-type]
    failure = exc_info.value
    assert failure.code == code, f"{failure.code.value}: {failure.message}"
    assert failure.hint, "rejections must be actionable"
    if fragment:
        assert fragment in failure.message, failure.message


# --------------------------------------------------------------------------- #
# Unknown / hostile tables
# --------------------------------------------------------------------------- #
def test_unknown_table(catalog):
    rejects("SELECT * FROM ghosts", ViolationCode.UNKNOWN_TABLE, catalog)


def test_schema_qualified_table(catalog):
    rejects("SELECT * FROM public.users", ViolationCode.UNKNOWN_TABLE, catalog)


def test_three_part_table(catalog):
    rejects("SELECT * FROM db.public.users", ViolationCode.UNKNOWN_TABLE, catalog)


def test_quoted_mixed_case_table_never_matches(catalog):
    # Catalog identifiers are lowercase; "Users" is case-sensitive and cannot
    # match (fail-closed by construction).
    rejects('SELECT * FROM "Users"', ViolationCode.UNKNOWN_TABLE, catalog)


def test_unknown_table_inside_unreferenced_cte_is_still_rejected(catalog):
    # PostgreSQL would ignore an unused CTE; the guard is stricter: any
    # undeclared table anywhere fails closed.
    rejects(
        "WITH unused AS (SELECT * FROM ghosts) SELECT 1",
        ViolationCode.UNKNOWN_TABLE,
        catalog,
    )


# --------------------------------------------------------------------------- #
# Columns
# --------------------------------------------------------------------------- #
def test_unknown_column(catalog):
    rejects("SELECT nope FROM orders", ViolationCode.UNKNOWN_COLUMN, catalog)


def test_unknown_qualified_column(catalog):
    rejects("SELECT o.nope FROM orders o", ViolationCode.UNKNOWN_COLUMN, catalog)


def test_unknown_alias(catalog):
    rejects("SELECT x.id FROM orders o", ViolationCode.UNKNOWN_COLUMN, catalog)


def test_ambiguous_column_across_sources(catalog):
    rejects(
        "SELECT id FROM orders o JOIN users u ON o.user_id = u.id",
        ViolationCode.AMBIGUOUS_COLUMN,
        catalog,
        fragment="several sources",
    )


def test_ambiguous_column_across_outer_sources(catalog):
    # `tenant_id` exists on orders AND users (outer scope) but not on
    # countries (subquery source): the correlated lookup is ambiguous.
    rejects(
        "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE EXISTS (SELECT 1 FROM countries WHERE name = tenant_id)",
        ViolationCode.AMBIGUOUS_COLUMN,
        catalog,
    )


def test_ambiguous_output_alias_in_order_by(catalog):
    rejects(
        "SELECT o.id AS x, u.id AS x FROM orders o JOIN users u ON o.user_id = u.id ORDER BY x",
        ViolationCode.AMBIGUOUS_COLUMN,
        catalog,
    )


def test_column_not_produced_by_cte(catalog):
    rejects(
        "WITH t AS (SELECT id FROM orders) SELECT t.email FROM t",
        ViolationCode.UNKNOWN_COLUMN,
        catalog,
        "not produced by",
    )


def test_quoted_mixed_case_column_never_matches(catalog):
    rejects('SELECT "Email" FROM users', ViolationCode.UNKNOWN_COLUMN, catalog)


def test_multi_part_column_reference(catalog):
    rejects("SELECT o.a.b FROM orders o", ViolationCode.UNSUPPORTED_STATEMENT, catalog)


# --------------------------------------------------------------------------- #
# Duplicate sources and CTEs
# --------------------------------------------------------------------------- #
def test_duplicate_alias(catalog):
    rejects(
        "SELECT * FROM users u JOIN orders u ON 1=1",
        ViolationCode.DUPLICATE_ALIAS,
        catalog,
    )


def test_duplicate_bare_table_in_from(catalog):
    rejects("SELECT * FROM orders, orders", ViolationCode.DUPLICATE_ALIAS, catalog)


def test_duplicate_cte(catalog):
    rejects(
        "WITH a AS (SELECT 1), a AS (SELECT 2) SELECT * FROM a",
        ViolationCode.DUPLICATE_CTE,
        catalog,
    )


def test_cte_case_variant_duplicate(catalog):
    rejects(
        'WITH a AS (SELECT 1), "a" AS (SELECT 2) SELECT * FROM a',
        ViolationCode.DUPLICATE_CTE,
        catalog,
    )


# --------------------------------------------------------------------------- #
# CTE self/forward references
# --------------------------------------------------------------------------- #
def test_cte_self_reference_without_recursive(catalog):
    rejects(
        "WITH t AS (SELECT 1 UNION ALL SELECT * FROM t) SELECT * FROM t",
        ViolationCode.UNKNOWN_TABLE,
        catalog,
        "RECURSIVE",
    )


def test_cte_referenced_before_definition(catalog):
    rejects(
        "WITH b AS (SELECT * FROM a), a AS (SELECT 1) SELECT * FROM b",
        ViolationCode.UNKNOWN_TABLE,
        catalog,
        "before its definition",
    )


def test_recursive_anchor_self_reference_needs_a_real_table(catalog):
    # The anchor of WITH RECURSIVE never sees the working table, so its
    # `FROM t` must bind to a catalog table: none is declared -> fail closed.
    rejects(
        "WITH RECURSIVE t AS (SELECT id FROM t UNION ALL SELECT id + 1 FROM t) SELECT id FROM t",
        ViolationCode.UNKNOWN_TABLE,
        catalog,
    )


def test_cte_output_alias_count_mismatch(catalog):
    rejects(
        "WITH t(a, b) AS (SELECT id FROM orders) SELECT a FROM t",
        ViolationCode.UNKNOWN_COLUMN,
        catalog,
    )


def test_derived_alias_count_mismatch(catalog):
    rejects(
        "SELECT x.a FROM (SELECT id FROM orders) x(a, b)",
        ViolationCode.UNKNOWN_COLUMN,
        catalog,
    )


# --------------------------------------------------------------------------- #
# Statements
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE orders SET status = 'x'",
        "DELETE FROM orders",
        "INSERT INTO orders VALUES (1)",
        "CREATE TABLE t (id int)",
        "DROP TABLE orders",
        "GRANT SELECT ON orders TO bob",
        "TRUNCATE orders",
        "ALTER TABLE orders ADD COLUMN x int",
    ],
)
def test_non_select_statements_are_rejected(sql, catalog):
    rejects(sql, ViolationCode.UNSUPPORTED_STATEMENT, catalog)


def test_multiple_statements(catalog):
    rejects("SELECT 1; SELECT 2", ViolationCode.MULTIPLE_STATEMENTS, catalog)


def test_multiple_statements_with_trailing_comment(catalog):
    rejects("SELECT 1; SELECT 2 -- tail", ViolationCode.MULTIPLE_STATEMENTS, catalog)


@pytest.mark.parametrize("sql", ["", "   ", ";", "-- nothing", "garbage ###"])
def test_blank_and_garbage(sql, catalog):
    rejects(sql, ViolationCode.PARSE_ERROR, catalog)


def test_select_into_is_rejected(catalog):
    rejects(
        "SELECT id INTO new_table FROM orders",
        ViolationCode.UNSUPPORTED_STATEMENT,
        catalog,
    )


def test_for_update_is_rejected(catalog):
    rejects(
        "SELECT id FROM orders FOR UPDATE",
        ViolationCode.UNSUPPORTED_STATEMENT,
        catalog,
        "locks",
    )


def test_oversized_query_is_rejected_before_parsing(catalog):
    rejects("x" * 100_001, ViolationCode.PARSE_ERROR, catalog)


# --------------------------------------------------------------------------- #
# Unsupported constructs (fail-closed, actionable)
# --------------------------------------------------------------------------- #
def test_natural_join(catalog):
    rejects(
        "SELECT * FROM users NATURAL JOIN orders",
        ViolationCode.UNSUPPORTED_STATEMENT,
        catalog,
    )


def test_lateral(catalog):
    rejects(
        "SELECT * FROM orders o, LATERAL (SELECT o.id) l",
        ViolationCode.UNSUPPORTED_STATEMENT,
        catalog,
    )


def test_values_source(catalog):
    rejects(
        "SELECT * FROM (VALUES (1), (2)) t(x)",
        ViolationCode.UNSUPPORTED_STATEMENT,
        catalog,
    )


def test_unnest_source(catalog):
    rejects(
        "SELECT * FROM UNNEST([1, 2]) AS t(x)",
        ViolationCode.UNSUPPORTED_STATEMENT,
        catalog,
        dialect="duckdb",
    )


def test_pivot(catalog):
    rejects(
        "SELECT * FROM orders PIVOT (SUM(total_amount) FOR status IN ('paid'))",
        ViolationCode.UNSUPPORTED_STATEMENT,
        catalog,
    )


def test_star_replace(catalog):
    rejects(
        "SELECT * REPLACE (email AS e) FROM users",
        ViolationCode.UNSUPPORTED_STATEMENT,
        catalog,
        "REPLACE",
    )


def test_star_except_unknown_column(catalog):
    # PostgreSQL rejects an EXCEPT entry that no source provides; the guard
    # is at least as strict.
    rejects(
        "SELECT * EXCEPT (ghost) FROM countries",
        ViolationCode.UNKNOWN_COLUMN,
        catalog,
        "ghost",
    )


def test_star_without_from(catalog):
    rejects("SELECT *", ViolationCode.PARSE_ERROR, catalog, "FROM")


def test_table_alias_with_column_list(catalog):
    rejects(
        "SELECT * FROM orders o(id, status)",
        ViolationCode.UNSUPPORTED_STATEMENT,
        catalog,
    )


def test_cte_materialized_feature(catalog):
    # sqlglot's postgres grammar cannot parse WITH MATERIALIZED: still
    # fail-closed, as a PARSE_ERROR with the offending position.
    rejects(
        "WITH MATERIALIZED t AS (SELECT id FROM orders) SELECT * FROM t",
        ViolationCode.PARSE_ERROR,
        catalog,
    )


def test_union_by_name(catalog):
    rejects(
        "SELECT id FROM orders UNION BY NAME SELECT user_id FROM orders",
        ViolationCode.UNSUPPORTED_STATEMENT,
        catalog,
        "by_name",
    )


def test_tablesample(catalog):
    rejects(
        "SELECT * FROM orders TABLESAMPLE (10)",
        ViolationCode.UNSUPPORTED_STATEMENT,
        catalog,
    )


def test_nesting_too_deep(catalog):
    sql = "SELECT * FROM orders"
    for _ in range(400):
        sql = f"SELECT * FROM ({sql}) d"
    rejects(sql, ViolationCode.PARSE_ERROR, catalog)


def test_cte_correlation_is_not_allowed(catalog):
    # A CTE body cannot correlate with the outer query (PostgreSQL rule):
    # `o` is not visible inside the CTE.
    rejects(
        "WITH t AS (SELECT id FROM orders o2 WHERE o2.id = o.id) SELECT * FROM orders o, t",
        ViolationCode.UNKNOWN_COLUMN,
        catalog,
    )


def test_derived_table_cannot_correlate(catalog):
    # Without LATERAL, a derived table cannot see outer aliases.
    rejects(
        "SELECT o.id FROM orders o, (SELECT id FROM payments WHERE order_id = o.id) d",
        ViolationCode.UNKNOWN_COLUMN,
        catalog,
    )


def test_where_cannot_reference_a_select_alias(catalog):
    # PostgreSQL semantics: WHERE never sees select aliases. `x` is not a
    # column of orders, so the reference must fail closed.
    rejects(
        "SELECT id AS x FROM orders WHERE x = 1",
        ViolationCode.UNKNOWN_COLUMN,
        catalog,
    )


def test_having_alias_fallback_records_the_real_read(catalog):
    # DuckDB-style HAVING alias: the fallback resolves to the aliased
    # column's lineage, so the read is still attributed (no bypass).
    q = parse_query("SELECT COUNT(email) AS c FROM users HAVING c > 1", "postgres", catalog)
    uses = [u for u in q.root.columns if u.clause == "having"]
    assert {str(c) for u in uses for c in u.catalog_columns} == {"users.email"}


def test_cte_shadowing_cannot_hide_a_sneaky_alias(catalog):
    # Alias wins over CTE for the same key inside one scope: still fine, but
    # a second identical alias must fail even when a CTE shares the name.
    rejects(
        "WITH t AS (SELECT 1) SELECT * FROM orders t, users t",
        ViolationCode.DUPLICATE_ALIAS,
        catalog,
    )
