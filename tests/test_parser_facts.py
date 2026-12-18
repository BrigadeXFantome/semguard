"""Facts produced by the parser for the rule layer (increment 4):

predicates (WHERE / JOIN ON), function uses, star lineage per position,
equi-join lineage. These tests pin the shapes the rules rely on.
"""

import pytest

from semguard.parser import CatalogColumn, parse_query


@pytest.fixture
def parsed(catalog):
    def _parse(sql: str):
        return parse_query(sql, "postgres", catalog)

    return _parse


def test_where_literal_eq_fact(parsed):
    q = parsed("SELECT o.id FROM orders o WHERE o.tenant_id = 't1'")
    (fact,) = q.root.predicates
    assert fact.clause == "where"
    assert fact.op == "eq"
    assert fact.rhs_kind == "literal"
    assert fact.rhs_value == "t1"
    assert fact.top_level is True
    assert fact.negated is False
    assert fact.source_key == "o"
    assert fact.column == "tenant_id"
    assert fact.lineage == (CatalogColumn("orders", "tenant_id"),)
    assert set(fact.lineage) == {CatalogColumn("orders", "tenant_id")}
    assert fact.join_index is None


def test_reversed_comparison_collects_one_fact(parsed):
    q = parsed("SELECT o.id FROM orders o WHERE 't1' = o.tenant_id")
    (fact,) = q.root.predicates
    assert fact.source_key == "o"
    assert fact.rhs_kind == "literal"
    assert fact.rhs_value == "t1"


def test_and_conjuncts_are_top_level(parsed):
    q = parsed("SELECT o.id FROM orders o WHERE o.tenant_id = 't1' AND o.status = 'paid'")
    assert len(q.root.predicates) == 2
    assert all(f.top_level for f in q.root.predicates)


def test_or_nested_fact_is_not_top_level(parsed):
    q = parsed("SELECT o.id FROM orders o WHERE o.tenant_id = 't1' OR o.status = 'paid'")
    assert len(q.root.predicates) == 2
    assert all(not f.top_level for f in q.root.predicates)


def test_not_wrapper_marks_fact_negated(parsed):
    q = parsed("SELECT o.id FROM orders o WHERE NOT (o.tenant_id = 't1')")
    (fact,) = q.root.predicates
    assert fact.negated is True
    assert fact.top_level is True


def test_is_null_and_is_not_null(parsed):
    q = parsed("SELECT o.id FROM orders o WHERE o.deleted_at IS NULL")
    (fact,) = q.root.predicates
    assert fact.op == "is_null"
    assert fact.negated is False
    assert fact.rhs_kind == "null"

    q = parsed("SELECT o.id FROM orders o WHERE o.deleted_at IS NOT NULL")
    (fact,) = q.root.predicates
    assert fact.op == "is_null"
    assert fact.negated is True


def test_in_list_and_in_subquery(parsed):
    q = parsed("SELECT o.id FROM orders o WHERE o.status IN ('paid', 'new')")
    (fact,) = q.root.predicates
    assert fact.op == "in"
    assert fact.rhs_kind == "list"

    q = parsed("SELECT o.id FROM orders o WHERE o.status IN (SELECT u.id FROM users u)")
    (fact,) = q.root.predicates
    assert fact.op == "in"
    assert fact.rhs_kind == "subquery"


def test_param_fact(parsed):
    q = parsed("SELECT o.id FROM orders o WHERE o.tenant_id = $1")
    (fact,) = q.root.predicates
    assert fact.rhs_kind == "param"


def test_column_vs_column_records_both_sides(parsed):
    q = parsed(
        "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE o.tenant_id = 't1' AND u.tenant_id = 't1'"
    )
    join_facts = [f for f in q.root.predicates if f.clause == "join.on"]
    assert len(join_facts) == 2  # one fact per side of o.user_id = u.id
    assert {f.source_key for f in join_facts} == {"o", "u"}
    assert all(f.rhs_kind == "column" for f in join_facts)


def test_join_on_facts_carry_index_and_kind(parsed):
    q = parsed(
        "SELECT u.id FROM users u LEFT JOIN orders o ON o.user_id = u.id "
        "AND o.tenant_id = 't1' WHERE u.tenant_id = 't1'"
    )
    facts = [f for f in q.root.predicates if f.clause == "join.on" and f.column == "tenant_id"]
    assert len(facts) == 1
    assert facts[0].join_index == 0
    assert q.root.joins[0].kind == "left"
    assert q.root.joins[0].right_key == "o"


def test_between_is_invisible_to_the_rules(parsed):
    q = parsed(
        "SELECT o.id FROM orders o WHERE o.total_amount BETWEEN 1 AND 10 AND o.tenant_id = 't1'"
    )
    assert [f.column for f in q.root.predicates] == ["tenant_id"]


def test_functions_collected_with_canonical_names(parsed):
    q = parsed(
        "SELECT count(*), lower(o.status), coalesce(o.total_amount, 0), "
        "cast(o.id AS text) FROM orders o WHERE o.tenant_id = 't1'"
    )
    names = {f.name for f in q.root.functions}
    assert {"count", "lower", "coalesce", "cast"} <= names


def test_anonymous_function_keeps_written_name(parsed):
    q = parsed("SELECT pg_sleep(1)")
    (func,) = q.root.functions
    assert func.name == "pg_sleep"


def test_and_or_are_not_collected_as_functions(parsed):
    q = parsed(
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' AND o.status = 'paid' "
        "OR o.status = 'new'"
    )
    assert q.root.functions == ()


def test_functions_inside_subquery_belong_to_the_child_scope(parsed):
    q = parsed(
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' AND (SELECT nextval('s')) IS NOT NULL"
    )
    assert [f.name for f in q.root.functions] == []
    (child,) = [s for s in q.iter_scopes() if s.kind == "subquery"]
    assert [f.name for f in child.functions] == ["nextval"]


def test_date_trunc_maps_to_timestamp_trunc(parsed):
    q = parsed("SELECT date_trunc('day', o.created_at) FROM orders o")
    names = {f.name for f in q.root.functions}
    assert "timestamp_trunc" in names


def test_star_lineage_is_parallel_to_expansion(parsed):
    q = parsed("SELECT * FROM orders")
    (star,) = q.root.stars
    assert star.expanded == tuple(q.catalog.tables["orders"].columns)
    assert len(star.expanded_lineage) == len(star.expanded)
    assert star.expanded_lineage[0] == (CatalogColumn("orders", "id"),)
    assert all(len(lineage) == 1 for lineage in star.expanded_lineage)


def test_star_except_removes_lineage_too(parsed):
    q = parsed("SELECT * EXCEPT (email, full_name, phone) FROM users")
    (star,) = q.root.stars
    assert "email" not in star.expanded
    leaked = {cc for lineage in star.expanded_lineage for cc in lineage}
    assert all(cc.column not in {"email", "full_name", "phone"} for cc in leaked)


def test_count_star_reads_no_columns(parsed):
    q = parsed("SELECT count(*) FROM orders o")
    (star,) = q.root.stars
    assert star.count_only is True
    assert star.expanded == ()
    assert star.expanded_lineage == ()


def test_equi_lineage_follows_cte_chains(parsed):
    q = parsed(
        "WITH mine AS (SELECT user_id FROM orders) "
        "SELECT u.id FROM mine m JOIN users u ON m.user_id = u.id"
    )
    (edge,) = q.root.equi_predicates
    assert edge.left_catalog == (CatalogColumn("orders", "user_id"),)
    assert edge.right_catalog == (CatalogColumn("users", "id"),)
    assert edge.origin == "on"
    assert edge.top_level is True
    assert edge.left_scope_path == "root"
    assert edge.right_scope_path == "root"


def test_equi_edge_from_where_is_top_level(parsed):
    q = parsed("SELECT o.id FROM orders o, users u WHERE o.user_id = u.id AND o.status = 'paid'")
    edges = [e for e in q.root.equi_predicates if e.origin == "where"]
    assert len(edges) == 1
    assert edges[0].top_level is True


def test_equi_edge_or_nested_is_not_top_level(parsed):
    q = parsed("SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id OR o.id = u.id")
    assert len(q.root.equi_predicates) == 2
    assert all(not e.top_level for e in q.root.equi_predicates)


def test_correlated_equi_side_points_at_outer_scope(parsed):
    q = parsed(
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' AND EXISTS ("
        "SELECT 1 FROM users u WHERE u.id = o.user_id)"
    )
    sub = q.scope("root/sq:1")
    (edge,) = sub.equi_predicates
    assert edge.left_key == "u"
    assert edge.right_key == "o"
    assert edge.left_scope_path == "root/sq:1"
    assert edge.right_scope_path == "root"


# --------------------------------------------------------------------------- #
# Synonym resolution facts (increment 11)
# --------------------------------------------------------------------------- #
@pytest.fixture
def syn_parsed(synonym_catalog):
    def _parse(sql: str):
        return parse_query(sql, "postgres", synonym_catalog)

    return _parse


def test_synonym_source_records_the_written_and_canonical_names(syn_parsed):
    q = syn_parsed("SELECT factures.id FROM factures WHERE factures.tenant_id = 't1'")
    (source,) = q.root.sources
    assert source.kind == "catalog"
    assert source.name == "orders"
    assert source.requested_name == "factures"
    assert source.key == "factures", "an unaliased source is keyed by its written name"


def test_aliased_synonym_source_keeps_the_alias_as_key(syn_parsed):
    q = syn_parsed("SELECT f.id FROM factures f WHERE f.tenant_id = 't1'")
    (source,) = q.root.sources
    assert source.key == "f"
    assert source.requested_name == "factures"


def test_canonical_source_has_no_requested_gap(syn_parsed):
    q = syn_parsed("SELECT orders.id FROM orders WHERE orders.tenant_id = 't1'")
    (source,) = q.root.sources
    assert source.name == "orders"
    assert source.requested_name is None


def test_cte_source_is_never_a_synonym_fact(syn_parsed):
    q = syn_parsed(
        "WITH r AS (SELECT 1 AS one) SELECT factures.id FROM factures, r "
        "WHERE factures.tenant_id = 't1' AND factures.deleted_at IS NULL"
    )
    by_key = {s.key: s for s in q.root.sources}
    assert by_key["r"].kind == "cte"
    assert by_key["r"].requested_name is None
    assert by_key["factures"].requested_name == "factures"


def test_tables_read_reports_canonical_names_only(syn_parsed):
    q = syn_parsed(
        "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL"
    )
    assert q.tables_read() == {"orders"}


def test_synonym_column_lineage_points_at_the_canonical_table(syn_parsed):
    q = syn_parsed(
        "SELECT factures.status FROM factures WHERE factures.tenant_id = 't1' "
        "AND factures.deleted_at IS NULL"
    )
    (use,) = [u for u in q.root.columns if u.written == "factures.status"]
    assert use.catalog_columns == (CatalogColumn("orders", "status"),)
