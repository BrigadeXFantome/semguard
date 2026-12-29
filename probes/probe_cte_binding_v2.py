"""Sonde inc12 (v2) : binding CTE-first exhaustif + directions dangereuses.

Corrections vs v1 :
- alias quoted casse mixte : la référence DOIT être écrite "O".id (PostgreSQL) ;
- ancre récursive aliasée : colonnes réelles de la table orders, et la
  source de l'ancre doit être kind='catalog' (la vraie table), invariant inverse ;
- nouvelles sondes : visibilité fraternelle (CTE d'une sous-requête ne doit
  PAS être vue de l'extérieur -> binding TABLE), CTE nommée comme un synonyme
  déclaré (le CTE gagne), sous-requête corrélée lisant le CTE externe,
  enveloppe parenthésée, référence qualifiée (db.orders).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tests.conftest import EXAMPLE_CATALOG
from semguard.catalog import load_catalog
from semguard.parser import parse_query

cat = load_catalog(EXAMPLE_CATALOG)

CTE = "orders AS (SELECT u.id, u.tenant_id, u.email FROM users u)"
USERS_COLS = {"users.id", "users.tenant_id", "users.email"}


def sources_of(pq):
    out = []
    for node in pq.iter_scopes():
        for s in node.sources:
            out.append(
                f"[{node.path}] {s.key!r} kind={s.kind} name={s.name!r} "
                f"scope_path={s.scope_path!r}"
            )
    return out


def expect_fail(label, sql, fragment=""):
    try:
        pq = parse_query(sql, "postgres", cat)
    except Exception as e:  # noqa: BLE001
        if fragment and fragment not in str(e):
            print(f"FAIL  {label}\n        mauvais motif: {e}")
            return False
        print(f"PASS  {label} (refus: {str(e)[:90]}...)")
        return True
    print(f"FAIL  {label}\n        aucune erreur, sources: {sources_of(pq)}")
    return False


def expect_cte(label, sql, extra_ok=frozenset()):
    """Le binding doit être CTE-first : users lu, orders jamais (sauf extra)."""
    try:
        pq = parse_query(sql, "postgres", cat)
    except Exception as e:  # noqa: BLE001
        print(f"FAIL  {label}\n        {type(e).__name__}: {e}")
        return False
    stray = {str(c) for c in pq.catalog_columns() if c.table != "users"} - extra_ok
    tables = pq.tables_read()
    bad = [l for l in sources_of(pq) if "kind=catalog name='orders'" in l and "cte:orders" not in l]
    if "orders" in tables:
        print(f"FAIL  {label}\n        la table orders est lue: {tables}")
        return False
    if bad:
        print(f"FAIL  {label}\n        source liée à la table orders: {bad}")
        return False
    if stray:
        print(f"FAIL  {label}\n        lignée parasite: {sorted(stray)}")
        return False
    print(f"PASS  {label}")
    return True


def expect_table(label, sql, must_read):
    """Le binding doit être la TABLE orders (CTE NON visible)."""
    try:
        pq = parse_query(sql, "postgres", cat)
    except Exception as e:  # noqa: BLE001
        print(f"FAIL  {label}\n        {type(e).__name__}: {e}")
        return False
    if must_read not in pq.tables_read():
        print(f"FAIL  {label}\n        tables lues: {pq.tables_read()}")
        return False
    bad = [l for l in sources_of(pq) if "kind=cte" in l and "name='orders'" in l]
    if bad:
        print(f"FAIL  {label}\n        lié au CTE à tort: {bad}")
        return False
    print(f"PASS  {label}")
    return True


def expect_anchor_table(label, sql):
    """L'ancre récursive aliasée doit lire la VRAIE table orders."""
    try:
        pq = parse_query(sql, "postgres", cat)
    except Exception as e:  # noqa: BLE001
        print(f"FAIL  {label}\n        {type(e).__name__}: {e}")
        return False
    anchor = [l for l in sources_of(pq) if "branch:1" in l]
    ok = all("kind=catalog name='orders'" in l for l in anchor) and anchor
    if not ok:
        print(f"FAIL  {label}\n        sources ancre: {anchor}")
        return False
    print(f"PASS  {label}")
    return True


RESULTS = []

# --- famille CTE-first (v1 corrigée) ---
RESULTS.append(("alias quoted casse mixte, ref exacte",
    expect_cte("alias quoted casse mixte, ref exacte",
               f'WITH {CTE} SELECT "O".id FROM orders "O"')))

RESULTS.append(("recursive: ancre aliasée -> vraie table",
    expect_anchor_table("recursive: ancre aliasée -> vraie table",
        "WITH RECURSIVE orders AS (SELECT o.id, o.tenant_id, o.status FROM orders o"
        " UNION ALL SELECT o2.id, o2.tenant_id, o2.status FROM orders o2)"
        " SELECT id FROM orders")))

# --- visibilité fraternelle : CTE d'une sous-requête invisible dehors ---
RESULTS.append(("CTE fraternelle invisible de l'extérieur",
    expect_table("CTE fraternelle invisible de l'extérieur",
        "SELECT x.id, o.status FROM"
        " (WITH orders AS (SELECT u.id, u.tenant_id, u.email FROM users u)"
        "  SELECT id FROM orders) x,"
        " orders o",
        must_read="orders")))

# --- CTE nommée comme un SYNONYME déclaré : le CTE gagne, pas de renommage ---
SYN = ("WITH factures AS (SELECT u.id, u.tenant_id, u.email FROM users u)"
       " SELECT f.id FROM factures f")
try:
    pq = parse_query(SYN, "postgres", cat)
    src = sources_of(pq)
    ok = any("kind=cte name='factures'" in l for l in src) and "orders" not in pq.tables_read()
    print(("PASS  " if ok else "FAIL  ") + "CTE ombre le synonyme déclaré (factures)")
    if not ok:
        print(f"        {src} / tables: {pq.tables_read()}")
    RESULTS.append(("CTE ombre le synonyme déclaré", ok))
except Exception as e:  # noqa: BLE001
    print(f"FAIL  CTE ombre le synonyme déclaré\n        {e}")
    RESULTS.append(("CTE ombre le synonyme déclaré", False))

# --- sous-requête corrélée lisant le CTE externe ---
RESULTS.append(("corrélée: le CTE externe est visible dedans",
    expect_cte("corrélée: le CTE externe est visible dedans",
        f"WITH {CTE} SELECT (SELECT count(*) FROM orders o2 WHERE o2.id = o.id)"
        " FROM orders o")))

# --- enveloppe parenthésée ---
RESULTS.append(("enveloppe parenthésée + CTE aliasée",
    expect_cte("enveloppe parenthésée + CTE aliasée",
               f"({CTE.replace('SELECT', 'SELECT', 1)} SELECT o.id FROM orders o)")))

# --- référence qualifiée db.orders avec CTE orders visible ---
RESULTS.append(("ref qualifiée public.orders (CTE visible)",
    expect_fail("ref qualifiée public.orders (CTE visible)",
                f"WITH {CTE} SELECT o.id FROM public.orders o",
                fragment="UNKNOWN_TABLE")))

print(f"\n{sum(1 for _, r in RESULTS if r)}/{len(RESULTS)} sondes conformes")
