from pathlib import Path
"""Sondage inc10-3 : faits parser OFFSET après édition."""
from semguard.catalog import load_catalog
from semguard.parser import parse_query
from semguard.parser.errors import ParseFailure

cat = load_catalog("examples/catalog.yaml")

def probe(sql):
    try:
        q = parse_query(sql, "postgres", cat)
        root = q.root
        print(f"OK    {sql!r}")
        print(f"        root.limit={root.limit} root.offset={root.offset} envelope={'oui' if q.envelope is not None else 'non'}")
    except ParseFailure as e:
        print(f"FAIL  {sql!r} -> {e.code.value}: {e.message}")

probe("SELECT id FROM orders LIMIT 100 OFFSET 900")          # littéral ok
probe("SELECT id FROM orders OFFSET 20")                      # sans LIMIT
probe("(SELECT id FROM orders) OFFSET 7")                     # adoption wrapper
probe("(SELECT id FROM orders) LIMIT 3 OFFSET 7")             # wrapper limit+offset
probe("((SELECT id FROM orders)) OFFSET 7")                   # double paren
probe("(SELECT id FROM orders OFFSET 8) OFFSET 7")             # CONFLIT attendu
probe("((SELECT id FROM orders) OFFSET 3) OFFSET 7")          # CONFLIT attendu
probe("(SELECT id FROM orders UNION SELECT id FROM orders) OFFSET 9")  # setop wrapper
probe("(SELECT id FROM orders UNION SELECT id FROM orders) LIMIT 3")   # setop wrapper LIMIT (bug corrigé)
probe("SELECT id FROM orders UNION SELECT id FROM orders LIMIT 5 OFFSET 40")  # setop direct
probe("SELECT id FROM (SELECT id FROM users LIMIT 4 OFFSET 8) t LIMIT 2 OFFSET 3")  # interne
probe("WITH c AS (SELECT id FROM users LIMIT 6 OFFSET 12) SELECT id FROM c OFFSET 5")  # CTE
probe("SELECT id FROM orders LIMIT 5 OFFSET ?")               # dynamique
probe("SELECT id FROM orders OFFSET 7.5")                     # flottant
probe("SELECT id FROM orders OFFSET -7")                       # négatif
