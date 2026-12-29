from pathlib import Path
"""Sondage inc10-4 : chemins de portées pour tables dérivées et branches setop."""
from semguard.catalog import load_catalog
from semguard.parser import parse_query

cat = load_catalog("examples/catalog.yaml")

for sql in [
    "SELECT id FROM (SELECT id FROM users OFFSET 500000) d LIMIT 100",
    "WITH page AS (SELECT id FROM users OFFSET 300000) SELECT id FROM page LIMIT 10",
    "SELECT code FROM countries UNION ALL (SELECT code FROM countries OFFSET 700000)",
    "SELECT code FROM countries UNION ALL SELECT code FROM countries LIMIT 10 OFFSET 700000",
    "SELECT id FROM users WHERE EXISTS (SELECT 1 FROM orders OFFSET 900000)",
]:
    q = parse_query(sql, "postgres", cat)
    print(f"SQL: {sql!r}")
    for s in q.iter_scopes():
        print(f"    path={s.path!r} kind={s.kind!r} offset={s.offset} limit={s.limit}")
