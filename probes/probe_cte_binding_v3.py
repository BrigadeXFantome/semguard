"""Sonde inc12 (v3, consolidée) : contrat de binding CTE-first du parser.

Toutes les formes de référence CTE, attentes PostgreSQL exactes :
  C1  toute forme (aliasée ou non) d'une référence à un CTE visible lie le CTE ;
  C2  une CTE déclarée dans une sous-requête n'est PAS visible au-dehors ;
  C3  l'ancre d'un WITH RECURSIVE lie la vraie table (aliasée ou non),
      la branche récursive lie la table de travail ;
  C4  une CTE ombre table ET synonyme déclarés ; les refs qualifiées
      (schema.table) sont refusées ; autoref non récursive et forward-ref
      refusées ; alias quoted => casse exacte.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tests.conftest import EXAMPLE_CATALOG
from semguard.catalog import load_catalog
from semguard.parser import parse_query

cat = load_catalog(EXAMPLE_CATALOG)

CTE = "orders AS (SELECT u.id, u.tenant_id, u.email FROM users u)"
FAILURES = []


def _sources(pq):
    return [
        (node.path, s.key, s.kind, s.name, s.scope_path)
        for node in pq.iter_scopes()
        for s in node.sources
    ]


def _report(label, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + label + (f"\n        {detail}" if not ok else ""))
    if not ok:
        FAILURES.append(label)


def expect_cte(label, sql):
    try:
        pq = parse_query(sql, "postgres", cat)
    except Exception as e:  # noqa: BLE001
        _report(label, False, f"{type(e).__name__}: {e}")
        return
    stray = {str(c) for c in pq.catalog_columns() if c.table != "users"}
    bad = [
        s for s in _sources(pq)
        if s[2] == "catalog" and s[3] == "orders"
        or ("orders" in pq.tables_read())
    ]
    problems = []
    if "orders" in pq.tables_read():
        problems.append(f"table orders lue: {pq.tables_read()}")
    if stray:
        problems.append(f"lignée parasite: {sorted(stray)}")
    _report(label, not problems, "; ".join(problems) or f"{_sources(pq)}")


def expect_visible_cte_binding(label, sql, scope_path, key, cte_path):
    """La source ``key`` de la portée ``scope_path`` doit être le CTE à ``cte_path``."""
    try:
        pq = parse_query(sql, "postgres", cat)
    except Exception as e:  # noqa: BLE001
        _report(label, False, f"{type(e).__name__}: {e}")
        return
    node = pq.scope(scope_path)
    src = next((s for s in node.sources if s.key == key), None)
    ok = (
        src is not None
        and src.kind == "cte"
        and src.scope_path == cte_path
    )
    _report(label, ok, f"source: {src}")


def expect_root_table_binding(label, sql):
    """La source 'o' de la portée racine doit être la TABLE orders."""
    try:
        pq = parse_query(sql, "postgres", cat)
    except Exception as e:  # noqa: BLE001
        _report(label, False, f"{type(e).__name__}: {e}")
        return
    src = next((s for s in pq.root.sources if s.key == "o"), None)
    ok = (
        src is not None
        and src.kind == "catalog"
        and src.name == "orders"
        and src.catalog_table is cat.tables["orders"]
        and "orders" in pq.tables_read()
    )
    _report(label, ok, f"source: {src} / tables: {pq.tables_read()}")


def expect_anchor(label, sql, anchor_key):
    """Ancre (branch:1) -> vraie table ; branche récursive (branch:2) -> CTE."""
    try:
        pq = parse_query(sql, "postgres", cat)
    except Exception as e:  # noqa: BLE001
        _report(label, False, f"{type(e).__name__}: {e}")
        return
    anchor = pq.scope("root/cte:orders/branch:1")
    rec = pq.scope("root/cte:orders/branch:2")
    a_src = next((s for s in anchor.sources if s.key == anchor_key), None)
    r_src = next((s for s in rec.sources if s.key == "o2"), None)
    ok = (
        a_src is not None and a_src.kind == "catalog" and a_src.name == "orders"
        and r_src is not None and r_src.kind == "cte"
    )
    _report(label, ok, f"ancre: {a_src} / récursive: {r_src}")


def expect_fail(label, sql, fragment):
    try:
        pq = parse_query(sql, "postgres", cat)
    except Exception as e:  # noqa: BLE001
        _report(label, fragment in str(e), f"mauvais motif: {e}")
        return
    _report(label, False, f"aucune erreur: {_sources(pq)}")


# ------------------------------------------------------------------ C1
for label, sql in [
    ("non aliasée", f"WITH {CTE} SELECT id FROM orders"),
    ("aliasée", f"WITH {CTE} SELECT o.id FROM orders o"),
    ("aliasée AS", f"WITH {CTE} SELECT o.id FROM orders AS o"),
    ("aliasée quoted", f'WITH {CTE} SELECT o.id FROM orders "o"'),
    ("aliasée quoted casse exacte", f'WITH {CTE} SELECT "O".id FROM orders "O"'),
    ("alias = nom CTE", f"WITH {CTE} SELECT id FROM orders orders"),
    ("étoile non qualifiée", f"WITH {CTE} SELECT * FROM orders o"),
    ("étoile qualifiée", f"WITH {CTE} SELECT o.* FROM orders o"),
    ("dans un JOIN", f"WITH {CTE} SELECT o.id FROM users u2 JOIN orders o ON u2.id = o.id"),
    ("JOIN aliasée AS", f"WITH {CTE} SELECT o.id FROM users u2 JOIN orders AS o ON u2.id = o.id"),
    ("dans une sous-requête", f"WITH {CTE} SELECT x.id FROM (SELECT o.id FROM orders o) x"),
    ("CTE dans une sous-requête, ref interne",
     "SELECT x.id FROM (WITH orders AS (SELECT u.id, u.tenant_id, u.email FROM users u)"
     " SELECT o.id FROM orders o) x"),
    ("depuis une seconde CTE", f"WITH {CTE}, rec AS (SELECT o.id FROM orders o) SELECT r.id FROM rec r"),
    ("depuis une seconde CTE, AS", f"WITH {CTE}, rec AS (SELECT o.id FROM orders AS o) SELECT r.id FROM rec r"),
    ("UNION branche aliasée", f"WITH {CTE} SELECT o.id FROM orders o UNION ALL SELECT u.id FROM users u"),
    ("corrélée lisant le CTE externe",
     f"WITH {CTE} SELECT (SELECT count(*) FROM orders o2 WHERE o2.id = o.id) FROM orders o"),
    ("enveloppe parenthésée", f"(WITH {CTE} SELECT o.id FROM orders o)"),
]:
    expect_cte(f"C1 {label}", sql)

# binding précis de deux formes représentatives
expect_visible_cte_binding("C1 aliasée : source o = cte:orders",
    f"WITH {CTE} SELECT o.id FROM orders o", "root", "o", "root/cte:orders")
expect_visible_cte_binding("C1 dans une sous-requête : source o = cte:orders",
    f"WITH {CTE} SELECT x.id FROM (SELECT o.id FROM orders o) x", "root/dt:1", "o", "root/cte:orders")

# ------------------------------------------------------------------ C2
expect_root_table_binding(
    "C2 CTE fraternelle : ref externe o = TABLE orders",
    "SELECT x.id, o.status FROM"
    " (WITH orders AS (SELECT u.id, u.tenant_id, u.email FROM users u)"
    "  SELECT id FROM orders) x,"
    " orders o",
)
expect_visible_cte_binding(
    "C2 CTE fraternelle : ref interne = cte locale",
    "SELECT x.id, o.status FROM"
    " (WITH orders AS (SELECT u.id, u.tenant_id, u.email FROM users u)"
    "  SELECT id FROM orders) x,"
    " orders o",
    "root/dt:1", "orders", "root/dt:1/cte:orders",
)

# ------------------------------------------------------------------ C3
expect_anchor("C3 ancre aliasée -> vraie table",
    "WITH RECURSIVE orders AS (SELECT o.id, o.tenant_id, o.status FROM orders o"
    " UNION ALL SELECT o2.id, o2.tenant_id, o2.status FROM orders o2)"
    " SELECT id FROM orders", "o")
expect_anchor("C3 ancre non aliasée -> vraie table",
    "WITH RECURSIVE orders AS (SELECT id, tenant_id, status FROM orders"
    " UNION ALL SELECT o2.id, o2.tenant_id, o2.status FROM orders o2)"
    " SELECT id FROM orders", "orders")

# ------------------------------------------------------------------ C4
# CTE ombre un synonyme déclaré : le CTE gagne, jamais de renommage
SYN_SQL = ("WITH factures AS (SELECT u.id, u.tenant_id, u.email FROM users u)"
           " SELECT f.id FROM factures f")
try:
    pq = parse_query(SYN_SQL, "postgres", cat)
    src = next(s for s in pq.root.sources if s.key == "f")
    ok = (src.kind == "cte" and src.name == "factures"
          and src.requested_name is None and "orders" not in pq.tables_read())
    _report("C4 CTE ombre le synonyme déclaré", ok, f"source: {src}")
except Exception as e:  # noqa: BLE001
    _report("C4 CTE ombre le synonyme déclaré", False, str(e))

expect_fail("C4 ref qualifiée refusée", f"WITH {CTE} SELECT o.id FROM public.orders o", "UNKNOWN_TABLE")
expect_fail("C4 autoref non récursive refusée",
    "WITH orders AS (SELECT o.id FROM orders o) SELECT id FROM orders", "RECURSIVE")
expect_fail("C4 forward-ref refusée",
    "WITH a AS (SELECT id FROM b), b AS (SELECT id FROM orders) SELECT id FROM a", "before its definition")
expect_fail("C4 alias quoted, ref casse basse refusée (PostgreSQL)",
    f'WITH {CTE} SELECT o.id FROM orders "O"', "no source named 'o'")

print(f"\n{len(FAILURES)} échec(s)" + (f": {FAILURES}" if FAILURES else " — contrat C1-C4 intégralement tenu"))
