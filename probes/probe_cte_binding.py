"""Sonde inc12 : le parser lie-t-il TOUJOURS une référence CTE aliasée au CTE ?

Batterie red-team des formes de référence. Invariant par forme (CTE `orders`
visible qui ombre la table catalogue `orders`, corps lisant `users`) :
  I1. la source ciblée est kind='cte' liée à root/cte:orders (jamais la table) ;
  I2. la table catalogue 'orders' n'est PAS dans tables_read() ;
  I3. la lignée ne contient que des colonnes de users (aucune de orders).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tests.conftest import EXAMPLE_CATALOG
from semguard.catalog import load_catalog
from semguard.parser import parse_query

cat = load_catalog(EXAMPLE_CATALOG)

CTE = "orders AS (SELECT u.id, u.tenant_id, u.email FROM users u)"

# (label, sql, chemin de la portée où vérifier la source, None = toutes les portées)
CASES = [
    ("non aliasée", f"WITH {CTE} SELECT id FROM orders", None),
    ("aliasée", f"WITH {CTE} SELECT o.id FROM orders o", None),
    ("aliasée AS", f"WITH {CTE} SELECT o.id FROM orders AS o", None),
    ("aliasée quoted", f'WITH {CTE} SELECT o.id FROM orders "o"', None),
    ("aliasée AS quoted", f'WITH {CTE} SELECT o.id FROM orders AS "o"', None),
    ("aliasée casse mixte", f'WITH {CTE} SELECT o.id FROM orders "O"', None),
    ("alias = nom CTE", f"WITH {CTE} SELECT id FROM orders orders", None),
    ("étoile non qualifiée", f"WITH {CTE} SELECT * FROM orders o", None),
    ("étoile qualifiée", f"WITH {CTE} SELECT o.* FROM orders o", None),
    ("étoile, aliasée AS", f"WITH {CTE} SELECT o.* FROM orders AS o", None),
    ("dans un JOIN", f"WITH {CTE} SELECT o.id FROM users u2 JOIN orders o ON u2.id = o.id", None),
    ("JOIN, aliasée AS", f"WITH {CTE} SELECT o.id FROM users u2 JOIN orders AS o ON u2.id = o.id", None),
    (
        "dans une sous-requête",
        f"WITH {CTE} SELECT x.id FROM (SELECT o.id FROM orders o) x",
        None,
    ),
    (
        "CTE déclarée dans une sous-requête",
        "SELECT x.id FROM (WITH orders AS (SELECT u.id, u.tenant_id, u.email FROM users u)"
        " SELECT o.id FROM orders o) x",
        None,
    ),
    (
        "référence depuis une seconde CTE",
        f"WITH {CTE}, rec AS (SELECT o.id FROM orders o) SELECT r.id FROM rec r",
        None,
    ),
    (
        "référence depuis une seconde CTE, AS",
        f"WITH {CTE}, rec AS (SELECT o.id FROM orders AS o) SELECT r.id FROM rec r",
        None,
    ),
    (
        "recursive: branche récursive aliasée",
        "WITH RECURSIVE orders AS (SELECT u.id, u.tenant_id, u.email FROM users u"
        " UNION ALL SELECT o.id, o.tenant_id, o.email FROM orders o) SELECT id FROM orders",
        None,
    ),
    (
        "recursive: ancre référence table réelle via alias",
        "WITH RECURSIVE orders AS (SELECT o.id, o.tenant_id, o.email FROM orders o"
        " UNION ALL SELECT o2.id, o2.tenant_id, o2.email FROM orders o2) SELECT id FROM orders",
        None,
    ),
    (
        "UNION: branche aliasée",
        f"WITH {CTE} SELECT o.id FROM orders o UNION ALL SELECT u.id FROM users u",
        None,
    ),
]


def check(label: str, sql: str) -> bool:
    try:
        pq = parse_query(sql, "postgres", cat)
    except Exception as e:  # noqa: BLE001 - la sonde veut VOIR l'échec
        print(f"FAIL  {label}\n        ParseFailure: {e}")
        return False
    problems = []
    # I1 : aucune portée ne doit porter une source catalogue 'orders' qui cacherait le CTE
    for node in pq.iter_scopes():
        for s in node.sources:
            if s.kind == "catalog" and s.name == "orders" and node.path != "root/cte:orders":
                # la CTE elle-même lit users ; toute autre source 'orders' catalogue = fail
                if node.path != "root/branch:1" or True:
                    problems.append(
                        f"I1: portée {node.path} source {s.key!r} liée à la TABLE orders"
                    )
    # I2 : la table orders ne doit pas être lue
    if "orders" in pq.tables_read():
        problems.append("I2: la table catalogue orders est lue")
    # I3 : lignée = colonnes users uniquement
    stray = {str(c) for c in pq.catalog_columns() if c.table != "users"}
    if stray:
        problems.append(f"I3: lignée parasite: {sorted(stray)}")
    if problems:
        print(f"FAIL  {label}")
        for p in problems:
            print(f"        {p}")
        return False
    print(f"PASS  {label}")
    return True


def main() -> None:
    results = [(label, check(label, sql)) for label, sql, _ in CASES]
    ok = sum(1 for _, r in results if r)
    print(f"\n{ok}/{len(results)} formes correctement liées au CTE")


if __name__ == "__main__":
    main()
