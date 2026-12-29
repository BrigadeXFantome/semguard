from pathlib import Path
"""Sondage inc10-2 : où vivent LIMIT/OFFSET dans les formes wrapper."""
from sqlglot import exp, parse_one

CASES = [
    "(SELECT id FROM orders) LIMIT 3 OFFSET 7",          # offset sur le Subquery ?
    "(SELECT id FROM orders) OFFSET 7",                  # offset sans limit sur wrapper
    "((SELECT id FROM orders)) OFFSET 7",                 # double paren
    "(SELECT id FROM orders UNION SELECT id FROM orders) OFFSET 9",  # setop entre parens
    "(SELECT id FROM orders LIMIT 4 OFFSET 8)",           # tout à l'intérieur
    "SELECT id FROM ((SELECT id FROM orders OFFSET 6)) t",  # derived double-paren
]

for sql in CASES:
    node = parse_one(sql, dialect="postgres")
    print(f"SQL: {sql!r}")
    def dump(n, ind, seen=0):
        lim = n.args.get("limit")
        off = n.args.get("offset")
        mark = f"  limit={lim.sql() if lim else None}  offset={off.sql() if off else None}"
        print(f"{' '*ind}{type(n).__name__}{mark}")
        if seen > 4:
            return
        for key in ("this", "expression"):
            child = n.args.get(key)
            if isinstance(child, exp.Expression) and not isinstance(child, exp.Literal):
                dump(child, ind + 2, seen + 1)
    dump(node, 2)
    print("-" * 60)
