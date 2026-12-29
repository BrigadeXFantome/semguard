from pathlib import Path
"""Sondage inc10 : formes AST de OFFSET dans les 3 dialectes supportés."""
import sqlglot
from sqlglot import exp, parse_one

print("=== sqlglot", sqlglot.__version__, "===")

CASES = [
    "SELECT id FROM users ORDER BY id LIMIT 10 OFFSET 500000",
    "SELECT id FROM users LIMIT 10 OFFSET 500000",
    "SELECT id FROM users OFFSET 20",               # OFFSET sans LIMIT
    "SELECT id FROM users ORDER BY id OFFSET 3",    # OFFSET + ORDER sans LIMIT
    "SELECT id FROM users LIMIT ? OFFSET ?",        # dynamique
    "SELECT id FROM users LIMIT 5 OFFSET 1+1",      # expression
    "SELECT id FROM users LIMIT 5 OFFSET -7",       # négatif
    "(SELECT id FROM users ORDER BY id LIMIT 3 OFFSET 9)",  # wrapper parenthésé
    "SELECT id FROM users UNION SELECT id FROM orders LIMIT 5 OFFSET 40",  # setop + offset
    "SELECT id FROM (SELECT id FROM users LIMIT 4 OFFSET 8) t LIMIT 2 OFFSET 3",  # offset interne + externe
    "WITH c AS (SELECT id FROM users LIMIT 6 OFFSET 12) SELECT id FROM c OFFSET 5",  # CTE interne + racine
]

for sql in CASES:
    for d in ("postgres", "duckdb", "snowflake"):
        try:
            node = parse_one(sql, dialect=d)
        except Exception as e:
            print(f"[{d}] PARSE FAIL: {sql!r} -> {e}")
            continue
        sel = node
        # unwrap parenthèses
        while isinstance(sel, exp.Paren):
            sel = sel.this
        lim = sel.args.get("limit")
        off = sel.args.get("offset")
        print(f"[{d}] {sql!r}")
        print(f"        type={type(sel).__name__} limit={type(lim).__name__ if lim else None} offset={type(off).__name__ if off else None}")
        if off is not None:
            print(f"        offset repr={off.sql(dialect=d)!r}")
            print(f"        offset args keys={list(off.args.keys())}")
            val = off.args.get("expression")
            print(f"        offset expr type={type(val).__name__} val={val.sql(dialect=d)!r}")
            if isinstance(val, exp.Literal):
                print(f"        is_int={val.is_int} is_string={val.args.get('is_string')}")
    print("-" * 70)
