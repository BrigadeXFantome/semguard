"""Increment 12 tests: the CTE-first binding contract, frozen end to end.

The increment-11 note feared the parser bound an ALIASED FROM reference to
the catalog table instead of the visible CTE. The investigation found the
binding correct in every form (28 probe shapes, reproduced on both sqlglot
30.40 and 30.41) - the gap was a misdiagnosis, not a bug. What the debt
actually demanded was this suite, plus the divergence net now wired into
``_make_source``: semguard computes its own path-based CTE visibility and
cross-checks the SQL front-end's binding on every FROM source, refusing
fail-closed whenever the two disagree, in either direction.

These tests freeze the PostgreSQL semantics the guard must never regress
on, whatever sqlglot does next (the dependency pin spans many versions):
- C1 a CTE visible from the referencing scope wins over a same-named
  catalog table AND a declared synonym, aliased reference or not;
- C2 a CTE declared inside a subquery is invisible outside it, and the
  innermost of two same-named visible CTEs wins;
- C3 a WITH RECURSIVE anchor never sees its own working table (it binds the
  real catalog table), while the recursive branch reads the working table;
- C4 the refusal family stays fail-closed: schema-qualified references,
  self-references without RECURSIVE, forward references, quoted-case
  aliases;
- net: the visibility/anchor helpers decide by themselves (white-box), and
  the engine red-team proves a PII column renamed through a shadowing CTE
  is still caught through lineage, tenant filters are injected into the
  CTE body, never the outer scope, and a CTE shadowing a synonym never
  triggers a rename.
"""

import pytest
from conftest import evaluate, rewrite_and_verify, run

from semguard.catalog import SemanticCatalog
from semguard.contracts import VerdictStatus
from semguard.parser import parse_query
from semguard.parser.analyzer import _anchor_branch_of, _MScope, _visible_cte_declarant
from semguard.parser.errors import ParseFailure

D = "postgres"
CTE = "WITH orders AS (SELECT u.id, u.tenant_id, u.email FROM users u)"


def parse(sql: str, catalog: SemanticCatalog):
    return parse_query(sql, D, catalog)  # type: ignore[arg-type]


def lineage_only_users(query) -> bool:
    return all(c.table == "users" for c in query.catalog_columns())


# --------------------------------------------------------------------------- #
# C1: a visible CTE shadows the catalog table, whatever the reference form
# --------------------------------------------------------------------------- #
C1_FORMS = [
    ("bare", f"{CTE} SELECT id FROM orders", "root", "orders", "root/cte:orders"),
    ("aliased", f"{CTE} SELECT o.id FROM orders o", "root", "o", "root/cte:orders"),
    ("aliased AS", f"{CTE} SELECT o.id FROM orders AS o", "root", "o", "root/cte:orders"),
    ("aliased quoted", f'{CTE} SELECT o.id FROM orders "o"', "root", "o", "root/cte:orders"),
    (
        "aliased quoted exact case",
        f'{CTE} SELECT "O".id FROM orders "O"',
        "root",
        "O",
        "root/cte:orders",
    ),
    (
        "aliased quoted AS",
        f'{CTE} SELECT o.id FROM orders AS "o"',
        "root",
        "o",
        "root/cte:orders",
    ),
    (
        "alias equals cte name",
        f"{CTE} SELECT id FROM orders orders",
        "root",
        "orders",
        "root/cte:orders",
    ),
    ("unqualified star", f"{CTE} SELECT * FROM orders o", "root", "o", "root/cte:orders"),
    ("qualified star", f"{CTE} SELECT o.* FROM orders o", "root", "o", "root/cte:orders"),
    (
        "qualified star AS",
        f"{CTE} SELECT o.* FROM orders AS o",
        "root",
        "o",
        "root/cte:orders",
    ),
    (
        "inside a JOIN",
        f"{CTE} SELECT o.id FROM users u2 JOIN orders o ON u2.id = o.id",
        "root",
        "o",
        "root/cte:orders",
    ),
    (
        "inside a JOIN AS",
        f"{CTE} SELECT o.id FROM users u2 JOIN orders AS o ON u2.id = o.id",
        "root",
        "o",
        "root/cte:orders",
    ),
    (
        "comma join",
        f"{CTE} SELECT o.id, u2.id FROM orders o, users u2",
        "root",
        "o",
        "root/cte:orders",
    ),
    (
        "inside a subquery",
        f"{CTE} SELECT x.id FROM (SELECT o.id FROM orders o) x",
        "root/dt:1",
        "o",
        "root/cte:orders",
    ),
    (
        "cte declared inside a subquery",
        "SELECT x.id FROM (WITH orders AS"
        " (SELECT u.id, u.tenant_id, u.email FROM users u)"
        " SELECT o.id FROM orders o) x",
        "root/dt:1",
        "o",
        "root/dt:1/cte:orders",
    ),
    (
        "from a second cte",
        "WITH orders AS (SELECT u.id, u.tenant_id, u.email FROM users u),"
        " rec AS (SELECT o.id FROM orders o) SELECT r.id FROM rec r",
        "root/cte:rec",
        "o",
        "root/cte:orders",
    ),
    (
        "from a second cte AS",
        "WITH orders AS (SELECT u.id, u.tenant_id, u.email FROM users u),"
        " rec AS (SELECT o.id FROM orders AS o) SELECT r.id FROM rec r",
        "root/cte:rec",
        "o",
        "root/cte:orders",
    ),
    (
        "union branch",
        f"{CTE} SELECT o.id FROM orders o UNION ALL SELECT u.id FROM users u",
        "root/branch:1",
        "o",
        "root/cte:orders",
    ),
    (
        "parenthesised envelope",
        f"({CTE} SELECT o.id FROM orders o)",
        "root",
        "o",
        "root/cte:orders",
    ),
]


@pytest.mark.parametrize(
    "sql,scope_path,key,cte_path",
    [(form[1], form[2], form[3], form[4]) for form in C1_FORMS],
    ids=[form[0] for form in C1_FORMS],
)
def test_c1_visible_cte_wins_over_the_catalog_table(catalog, sql, scope_path, key, cte_path):
    q = parse(sql, catalog)
    src = next(s for s in q.scope(scope_path).sources if s.key == key)
    assert (src.kind, src.scope_path, src.name, src.requested_name) == (
        "cte",
        cte_path,
        "orders",
        None,
    )
    assert "orders" not in q.tables_read()
    assert lineage_only_users(q)


def test_c1_correlated_subquery_reads_the_outer_cte(catalog):
    q = parse(
        f"{CTE} SELECT (SELECT count(*) FROM orders o2 WHERE o2.id = o.id)"
        " FROM orders o",
        catalog,
    )
    outer = next(s for s in q.root.sources if s.key == "o")
    inner = next(s for s in q.scope("root/sq:1").sources if s.key == "o2")
    assert outer.kind == inner.kind == "cte"
    assert outer.scope_path == inner.scope_path == "root/cte:orders"
    assert q.tables_read() == {"users"}


def test_c1_exists_subquery_reads_the_cte(catalog):
    q = parse(
        f"{CTE} SELECT o.id FROM orders o"
        " WHERE EXISTS (SELECT 1 FROM orders o3 WHERE o3.id = o.id)",
        catalog,
    )
    assert all(s.kind == "cte" for s in q.scope("root/sq:1").sources)
    assert q.tables_read() == {"users"}


# --------------------------------------------------------------------------- #
# C2: sibling scopes do not export their CTEs; innermost declaration wins
# --------------------------------------------------------------------------- #
def test_c2_sibling_cte_is_invisible_from_the_outside(catalog):
    sql = (
        "SELECT x.id, o.status FROM"
        " (WITH orders AS (SELECT u.id, u.tenant_id, u.email FROM users u)"
        "  SELECT id FROM orders) x,"
        " orders o"
    )
    q = parse(sql, catalog)
    outer = next(s for s in q.root.sources if s.key == "o")
    assert (outer.kind, outer.name) == ("catalog", "orders")
    assert outer.catalog_table is catalog.tables["orders"]
    inner = next(s for s in q.scope("root/dt:1").sources if s.key == "orders")
    assert (inner.kind, inner.scope_path) == ("cte", "root/dt:1/cte:orders")
    assert q.tables_read() == {"users", "orders"}


def test_c2_innermost_cte_declaration_wins(catalog):
    sql = (
        "WITH orders AS (SELECT u.id, u.tenant_id FROM users u),"
        " rec AS (WITH orders AS (SELECT u.id, u.email FROM users u)"
        "  SELECT o.id FROM orders o) SELECT r.id FROM rec r"
    )
    q = parse(sql, catalog)
    inner_ref = next(s for s in q.scope("root/cte:rec").sources if s.key == "o")
    assert inner_ref.scope_path == "root/cte:rec/cte:orders"
    assert q.scope("root/cte:rec/cte:orders").sources[0].name == "users"
    assert q.tables_read() == {"users"}


# --------------------------------------------------------------------------- #
# C3: WITH RECURSIVE anchor semantics
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "anchor_sql,anchor_key",
    [
        ("SELECT o.id, o.tenant_id, o.status FROM orders o", "o"),
        ("SELECT id, tenant_id, status FROM orders", "orders"),
    ],
    ids=["aliased", "bare"],
)
def test_c3_anchor_binds_the_real_table_recursive_branch_the_working_table(
    catalog, anchor_sql, anchor_key
):
    sql = (
        f"WITH RECURSIVE orders AS ({anchor_sql}"
        " UNION ALL SELECT o2.id, o2.tenant_id, o2.status FROM orders o2)"
        " SELECT id FROM orders"
    )
    q = parse(sql, catalog)
    anchor = next(s for s in q.scope("root/cte:orders/branch:1").sources if s.key == anchor_key)
    assert (anchor.kind, anchor.name) == ("catalog", "orders")
    working = next(s for s in q.scope("root/cte:orders/branch:2").sources if s.key == "o2")
    assert working.kind == "cte"
    assert "orders" in q.tables_read()  # the anchor reads the real table


# --------------------------------------------------------------------------- #
# C4: the refusal family stays fail-closed
# --------------------------------------------------------------------------- #
def test_c4_cte_shadows_a_declared_synonym(synonym_catalog):
    q = parse(
        "WITH factures AS (SELECT u.id, u.tenant_id FROM users u)"
        " SELECT f.id FROM factures f",
        synonym_catalog,
    )
    src = q.root.sources[0]
    assert (src.kind, src.name, src.requested_name) == ("cte", "factures", None)
    report = evaluate(synonym_catalog, q.sql)
    assert all(i.rule_id != "R-SYN-001" for i in report.intents)
    assert "orders" not in q.tables_read()


def test_c4_schema_qualified_reference_is_refused(catalog):
    with pytest.raises(ParseFailure) as err:
        parse(f"{CTE} SELECT o.id FROM public.orders o", catalog)
    assert "schema-qualified" in str(err.value)


def test_c4_self_reference_without_recursive_is_refused(catalog):
    with pytest.raises(ParseFailure) as err:
        parse("WITH orders AS (SELECT o.id FROM orders o) SELECT id FROM orders", catalog)
    assert "RECURSIVE" in str(err.value)


def test_c4_forward_reference_is_refused(catalog):
    with pytest.raises(ParseFailure) as err:
        parse(
            "WITH a AS (SELECT id FROM b), b AS (SELECT id FROM orders)"
            " SELECT id FROM a",
            catalog,
        )
    assert "before its definition" in str(err.value)


def test_c4_quoted_alias_requires_the_exact_case(catalog):
    with pytest.raises(ParseFailure) as err:
        parse(f'{CTE} SELECT o.id FROM orders "O"', catalog)
    assert "no source named 'o'" in str(err.value)


def test_c4_lowercase_quoted_reference_reads_the_cte(catalog):
    q = parse(f'{CTE} SELECT o.id FROM "orders" o', catalog)
    src = q.root.sources[0]
    assert (src.kind, src.scope_path) == ("cte", "root/cte:orders")


# --------------------------------------------------------------------------- #
# The divergence net (white-box): visibility and anchor helpers
# --------------------------------------------------------------------------- #
def _tree(path: str, kind: str, parent: _MScope | None = None, cte_name: str | None = None):
    node = _MScope(None, path, kind)  # type: ignore[arg-type]
    node.parent = parent
    node.cte_name = cte_name
    if parent is not None:
        parent.children.append(node)
    return node


def test_visibility_finds_the_declarant_from_every_visible_scope():
    root = _tree("root", "root")
    cte = _tree("root/cte:orders", "cte", root, cte_name="orders")
    dt = _tree("root/dt:1", "derived", root)
    sq = _tree("root/dt:1/sq:1", "subquery", dt)
    assert _visible_cte_declarant(root, "orders") == "root"
    assert _visible_cte_declarant(dt, "orders") == "root"
    assert _visible_cte_declarant(sq, "orders") == "root"
    assert _visible_cte_declarant(cte, "orders") == "root"
    assert _visible_cte_declarant(root, "rec") is None


def test_visibility_is_local_to_the_declaring_subtree():
    root = _tree("root", "root")
    dt = _tree("root/dt:1", "derived", root)
    inner = _tree("root/dt:1/cte:orders", "cte", dt, cte_name="orders")
    sq = _tree("root/dt:1/sq:1", "subquery", dt)
    assert _visible_cte_declarant(root, "orders") is None
    assert _visible_cte_declarant(dt, "orders") == "root/dt:1"
    assert _visible_cte_declarant(sq, "orders") == "root/dt:1"
    assert _visible_cte_declarant(inner, "orders") == "root/dt:1"


def test_visibility_innermost_same_named_declaration_wins():
    root = _tree("root", "root")
    _tree("root/cte:orders", "cte", root, cte_name="orders")
    rec = _tree("root/cte:rec", "cte", root, cte_name="rec")
    branch = _tree("root/cte:rec/branch:1", "setop_branch", rec)
    _tree("root/cte:rec/cte:orders", "cte", rec, cte_name="orders")
    assert _visible_cte_declarant(branch, "orders") == "root/cte:rec"
    assert _visible_cte_declarant(root, "orders") == "root"


def test_visibility_respects_quoted_case_semantics():
    root = _tree("root", "root")
    _tree("root/cte:Orders", "cte", root, cte_name="Orders")
    assert _visible_cte_declarant(root, "orders") is None
    assert _visible_cte_declarant(root, "Orders") == "root"


def test_anchor_branch_detection():
    root = _tree("root", "root")
    cte = _tree("root/cte:orders", "cte", root, cte_name="orders")
    anchor = _tree("root/cte:orders/branch:1", "setop_branch", cte)
    step = _tree("root/cte:orders/branch:2", "setop_branch", cte)
    plain = _tree("root/dt:1", "derived", root)
    assert _anchor_branch_of(anchor) is cte
    assert _anchor_branch_of(step) is None
    assert _anchor_branch_of(cte) is None
    assert _anchor_branch_of(plain) is None


# --------------------------------------------------------------------------- #
# Engine red-team: the shadows must never smuggle a read past a rule
# --------------------------------------------------------------------------- #
def test_pii_renamed_through_a_shadowing_cte_is_still_caught(catalog):
    sql = (
        "WITH orders AS (SELECT u.id, u.tenant_id, u.email AS status FROM users u)"
        " SELECT o.status FROM orders o"
    )
    report = evaluate(catalog, sql)
    pii = [v for v in report.violations if v.rule_id == "R-PII-001"]
    assert pii and "users.email" in pii[0].message
    verdict = run(catalog, sql)
    assert verdict.status == VerdictStatus.REJECT


def test_tenant_filter_is_injected_into_the_cte_body_not_the_outer_scope(catalog):
    sql = "WITH orders AS (SELECT u.id, u.tenant_id FROM users u) SELECT o.id FROM orders o"
    w = rewrite_and_verify(catalog, sql)
    assert "u.tenant_id = 't1'" in w.sql
    assert w.sql.index("WHERE") < w.sql.index("SELECT o.id")  # inside the CTE body
    assert w.sql.endswith("LIMIT 100")


def test_tenant_filtered_cte_needs_no_outer_tenant_rewrite(catalog):
    sql = (
        "WITH orders AS (SELECT u.id, u.tenant_id FROM users u"
        " WHERE u.tenant_id = 't1') SELECT o.id FROM orders o"
    )
    report = evaluate(catalog, sql)
    assert all(i.rule_id != "R-TENANT-001" for i in report.intents)
