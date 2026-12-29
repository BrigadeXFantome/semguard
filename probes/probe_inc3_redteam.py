"""Red-team probes for increment 3 (independent QA pass).

Each probe targets a suspected blind spot of the current parser.
Prints OK / FINDING lines; anything that does not say OK is a finding.
"""

from pathlib import Path

from semguard.catalog import SemanticCatalog, load_catalog, load_catalog_from_dict
from semguard.parser import parse_query
from semguard.parser.errors import ParseFailure

CATALOG = load_catalog(Path(__file__).resolve().parents[1] /
                      "examples" / "catalog.yaml")

PAIR = load_catalog_from_dict({
    "schema_version": 1,
    "tables": {
        "t1": {"scope": "tenant", "tenant_column": "tenant_id",
               "columns": {"id": {}, "tenant_id": {}, "k": {}}},
        "t2": {"scope": "tenant", "tenant_column": "tenant_id",
               "columns": {"id": {}, "tenant_id": {}, "k": {}}},
    },
    "joins": [{"left": "t1.k", "right": "t2.k"}],
})


def probe(name, sql, catalog=None, dialect="postgres"):
    try:
        q = parse_query(sql, dialect, catalog or CATALOG)
    except ParseFailure as f:
        print(f"FINDING {name}: [{f.code.value}] {f.message[:100]}")
        return None
    print(f"OK       {name}")
    return q


def show(name, detail):
    print(f"         {name}: {detail}")


# --- 1. Recursive CTE shadowing a real table of the SAME name -------------
q = probe("recursive-cte-named-like-real-table",
          "WITH RECURSIVE orders AS (SELECT id, tenant_id FROM orders "
          "UNION ALL SELECT o.id, o.tenant_id FROM orders o "
          "JOIN orders2 o2 ON o2.id = o.id) SELECT id FROM orders")
if q is not None:
    show("tables_read", q.tables_read())
    anchor = q.scope("root/cte:orders/branch:1")
    show("anchor source kinds", [(s.key, s.kind, s.name) for s in anchor.sources])

# --- 2. Star expansion over USING duplicates outputs? ----------------------
q = probe("star-over-using", "SELECT * FROM t1 JOIN t2 USING (k)", PAIR)
if q is not None:
    show("output names", [o.name for o in q.root.outputs])
    show("lineage", sorted(str(c) for c in q.catalog_columns()))

# --- 3. Derived table over star USING, then reference the merged column ----
q = probe("derived-over-using-star-then-ref",
          "SELECT d.k FROM (SELECT * FROM t1 JOIN t2 USING (k)) d", PAIR)

# --- 4. Outer CTE visible from a nested WITH inside a subquery ------------
q = probe("outer-cte-visible-in-nested-with",
          "WITH a AS (SELECT id FROM orders) "
          "SELECT * FROM (WITH b AS (SELECT id FROM a) SELECT * FROM b) d")
if q is not None:
    show("lineage", sorted(str(c) for c in q.catalog_columns()))

# --- 5. Inner CTE shadows outer CTE of the same name ----------------------
q = probe("inner-cte-shadows-outer",
          "WITH a AS (SELECT id FROM orders) "
          "SELECT * FROM (WITH a AS (SELECT user_id FROM orders) SELECT * FROM a) d")
if q is not None:
    show("lineage", sorted(str(c) for c in q.catalog_columns()))

# --- 6. Scalar subquery in the select list -------------------------------
q = probe("scalar-subquery-in-select-list",
          "SELECT (SELECT MAX(id) FROM orders), code FROM countries")
if q is not None:
    show("lineage", sorted(str(c) for c in q.catalog_columns()))

# --- 7. No FROM at all ----------------------------------------------------
q = probe("no-from", "SELECT 1 AS n")
q = probe("no-from-func", "SELECT CURRENT_DATABASE() AS db")

# --- 8. Recursive self-ref through an alias ------------------------------
q = probe("recursive-self-ref-aliased",
          "WITH RECURSIVE t(n) AS (SELECT 1 AS n UNION ALL SELECT tt.n + 1 "
          "FROM t tt WHERE tt.n < 10) SELECT n FROM t")
if q is not None:
    show("tables_read", q.tables_read())
    b2 = q.scope("root/cte:t/branch:2")
    show("branch2 sources", [(s.key, s.kind) for s in b2.sources])

# --- 9. PostgreSQL optimizer hints ---------------------------------------
probe("pg-hint", "SELECT /*+ SeqScan(orders) */ id FROM orders")

# --- 10. Star inside a derived table -------------------------------------
q = probe("star-in-derived", "SELECT d.id FROM (SELECT * FROM users) d")
if q is not None:
    show("lineage", sorted(str(c) for c in q.catalog_columns()))

# --- 11. FETCH FIRST instead of LIMIT ------------------------------------
probe("fetch-first", "SELECT id FROM orders OFFSET 0 ROWS FETCH FIRST 5 ROWS ONLY")

# --- 12. Two qualified stars ---------------------------------------------
q = probe("two-qualified-stars",
          "SELECT o.*, u.* FROM orders o JOIN users u ON o.user_id = u.id")
if q is not None:
    show("outputs", len(q.root.outputs))

# --- 13. COUNT(alias.*) --------------------------------------------------
q = probe("count-alias-star",
          "SELECT COUNT(u.*) FROM orders o JOIN users u ON o.user_id = u.id")
if q is not None:
    show("stars", [(s.source_key, s.count_only) for s in q.root.stars])

# --- 14. ORDER BY alias that also exists as a real column -----------------
q = probe("order-by-alias-shadows-column",
          "SELECT status AS id FROM orders ORDER BY id")
if q is not None:
    order_cols = [u for u in q.root.columns if u.clause == "order"]
    show("order lineage", [sorted(str(c) for c in u.catalog_columns)
                           for u in order_cols])

# --- 15. Self-join same table twice --------------------------------------
q = probe("same-table-two-aliases",
          "SELECT o1.id, o2.id FROM orders o1 JOIN orders o2 ON o1.user_id = o2.user_id")
if q is not None:
    show("tables_read", q.tables_read())

# --- 16. FROM t, t with a CTE --------------------------------------------
probe("cte-listed-twice-in-from",
      "WITH t AS (SELECT id FROM orders) SELECT * FROM t, t")

# --- 17. Recursive anchor star on a real table ---------------------------
q = probe("recursive-anchor-star",
          "WITH RECURSIVE r AS (SELECT id FROM orders UNION ALL "
          "SELECT id + 1 FROM r WHERE id < 100) SELECT id FROM r")
if q is not None:
    show("tables_read", q.tables_read())

# --- 18. USING column referenced bare at root -----------------------------
q = probe("using-column-bare-at-root",
          "SELECT k FROM t1 JOIN t2 USING (k) ORDER BY k LIMIT 5", PAIR)
if q is not None:
    show("lineage", sorted(str(c) for c in q.catalog_columns()))

# --- 19. USING pair ambiguity vs plain column -----------------------------
q = probe("plain-shared-column-not-using",
          "SELECT tenant_id FROM t1 JOIN t2 USING (k)", PAIR)

# --- 20. Correlated column via table name (not alias) in deep subquery ---
q = probe("correlated-by-table-name",
          "SELECT orders.id FROM orders WHERE EXISTS ("
          "SELECT 1 FROM payments WHERE payments.order_id = orders.id)")
if q is not None:
    sub = q.scope("root/sq:1")
    show("correlated", [u.written for u in sub.columns if u.correlated])

# --- 21. UNION with its own WITH on a branch ------------------------------
q = probe("union-branch-with-own-with",
          "WITH a AS (SELECT id FROM orders) "
          "SELECT id FROM a UNION ALL SELECT id FROM payments")

# --- 22. Window over star? COUNT(*) OVER () -------------------------------
q = probe("count-star-over-window",
          "SELECT COUNT(*) OVER () FROM users")
if q is not None:
    show("stars", [(s.count_only, s.clause) for s in q.root.stars])

# --- 23. SELECT * EXCEPT with a column not in the table --------------------
q = probe("star-except-unknown-column", "SELECT * EXCEPT (ghost) FROM countries")
if q is not None:
    show("expanded", q.root.stars[0].expanded)

# --- 24. Snowflake/lowercase dialect variant -------------------------------
q = probe("snowflake-quoted-upper", 'SELECT "ID" FROM orders', dialect="snowflake")

# --- 25. Integer division / weird literals in LIMIT ------------------------
q = probe("limit-expression", "SELECT id FROM orders LIMIT 2 + 3")
if q is not None:
    show("limit", q.root.limit)

print("done.")
