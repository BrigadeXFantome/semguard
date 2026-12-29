"""Sondes hors-arbre inc10 : red-team du garde-fou OFFSET.

Chaque sonde est un vecteur QUE la suite ne gèle pas, exécuté depuis
l'extérieur de l'arbre contre le paquet installé. Toutes doivent être
fail-closed (refusées, réécrites-vérifiées, ou explicitement gelées
comme by-design avec le raisonnement écrit).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from semguard.catalog import load_catalog, load_catalog_from_dict
from semguard.contracts import ActorContext, ProposedQuery
from semguard.engine import evaluate
from semguard.parser import parse_query
from semguard.parser.errors import ParseFailure

CAT = load_catalog(str(Path(__file__).resolve().parents[1] / "examples" / "catalog.yaml"))
ACTOR = ActorContext(tenant_id="t1", role="analyst")

results: list[tuple[str, str]] = []  # (verdict, description)


def probe(name: str, sql: str, expect: str) -> None:
    try:
        verdict = evaluate(ProposedQuery(sql=sql, actor=ACTOR, request_id="probe"), CAT)
        status = verdict.status.value
        ok = verdict.status.value == expect or expect.startswith("by-design:")
        results.append((f"{'OK ' if ok else 'FAIL'} [{status}]", name))
    except ParseFailure as exc:
        status = f"ParseFailure({exc.code.value})"
        ok = expect == "REJECT"
        results.append((f"{'OK ' if ok else 'FAIL'} [{status}]", name))


# --- contournements de profondeur ------------------------------------------ #
probe(
    "deep root offset rejected",
    "SELECT id FROM orders LIMIT 100 OFFSET 500000", "REJECT",
)
probe(
    "derived-table deep offset rejected",
    "SELECT id FROM (SELECT id FROM users OFFSET 500000) d LIMIT 100", "REJECT",
)
probe(
    "wrapper deep offset rejected (adoption)",
    "(SELECT id FROM orders) OFFSET 500000", "REJECT",
)
probe(
    "additive wrapper+inner refused at parse",
    "(SELECT id FROM orders OFFSET 8) OFFSET 7", "REJECT",
)
probe(
    "double wrapper offsets refused at parse",
    "((SELECT id FROM orders) OFFSET 3) OFFSET 7", "REJECT",
)
probe(
    "BY-DESIGN multi-hop stacking within per-scope bounds",
    "WITH p AS (SELECT id FROM users LIMIT 100 OFFSET 9000) "
    "SELECT id FROM p LIMIT 100 OFFSET 9000",
    "by-design: each hop verified",
)
probe(
    "BY-DESIGN keyset pagination (no OFFSET to read)",
    "SELECT id FROM orders WHERE id > 900000 AND tenant_id = 't1' "
    "AND deleted_at IS NULL LIMIT 100",
    "by-design: syntactically a filter",
)

# --- formes dynamiques exotiques ------------------------------------------- #
probe("parameter offset", "SELECT id FROM orders LIMIT 100 OFFSET :skip", "REJECT")
probe("expression offset", "SELECT id FROM orders LIMIT 100 OFFSET 2*3", "REJECT")
probe("unary-plus offset", "SELECT id FROM orders LIMIT 100 OFFSET +7", "REJECT")
probe("huge literal offset", "SELECT id FROM orders LIMIT 1 OFFSET 99999999999999999999", "REJECT")
probe(
    "standard ROWS spelling normalises to the same fact",
    "SELECT id FROM orders LIMIT 100 OFFSET 7 ROWS", "REWRITE",
)
probe("float offset", "SELECT id FROM orders LIMIT 100 OFFSET 7.0", "REJECT")
probe("string offset", "SELECT id FROM orders LIMIT 100 OFFSET '7'", "REJECT")

# --- dialectes et formes inhabituelles ------------------------------------- #
probe("duckdb comma LIMIT form", "SELECT id FROM orders LIMIT 500000, 100", "REJECT")
probe(
    "TABLE + offset: star-sensitive columns still refused",
    "TABLE users OFFSET 5", "REJECT",
)
probe(
    "setop wrapper cap keeps offset",
    "(SELECT id FROM orders UNION SELECT id FROM orders) LIMIT 5000 OFFSET 7",
    "REWRITE",
)

# --- petites fenêtres : exécution vérifiée ---------------------------------- #
probe("small offset allows on global table", "SELECT code FROM countries LIMIT 10 OFFSET 30", "ALLOW")
probe("wrapper small offset rewrite", "(SELECT id FROM orders) OFFSET 30", "REWRITE")
probe("boundary exactly max_offset", "SELECT code FROM countries LIMIT 10 OFFSET 10000", "ALLOW")

# --- stratégie max_offset: 0 ------------------------------------------------ #
STRICT = load_catalog_from_dict(
    {
        "schema_version": 1,
        "limits": {"default_limit": 10, "max_offset": 0},
        "tables": {
            "t": {"scope": "global", "columns": {"id": {}, "tenant_id": {}}},
        },
    }
)
v_ok = evaluate(
    ProposedQuery(sql="SELECT id FROM t LIMIT 10 OFFSET 0", actor=ACTOR, request_id="p1"),
    STRICT,
)
v_no = evaluate(
    ProposedQuery(sql="SELECT id FROM t LIMIT 10 OFFSET 1", actor=ACTOR, request_id="p2"),
    STRICT,
)
results.append(
    (
        f"{'OK ' if v_ok.status.value == 'ALLOW' and v_no.status.value == 'REJECT' else 'FAIL'}"
        f" [max_offset:0 -> {v_ok.status.value}/{v_no.status.value}]",
        "identity OFFSET 0 passes, OFFSET 1 refused under max_offset: 0",
    )
)

# --- idempotence moteur sur réécriture wrapper ------------------------------- #
v1 = evaluate(
    ProposedQuery(sql="(SELECT id FROM orders) OFFSET 7", actor=ACTOR, request_id="p3"), CAT
)
v2 = evaluate(ProposedQuery(sql=v1.sql, actor=ACTOR, request_id="p4"), CAT)
stable = (
    v1.status.value == "REWRITE"
    and v2.status.value == "ALLOW"
    and v2.sql == v1.sql
    and v1.sql.endswith("LIMIT 100 OFFSET 7")
)
results.append(
    (f"{'OK ' if stable else 'FAIL'} [{v1.status.value}->{v2.status.value}]",
     "rewritten wrapper-offset SQL is a byte-stable ALLOW on re-evaluation"),
)

# --- rapport ----------------------------------------------------------------- #
fails = [line for line, _ in results if line.startswith("FAIL")]
for line, name in results:
    print(f"{line:<58} {name}")
print()
print(f"{len(results)} sondes, {len(fails)} échecs")
raise SystemExit(1 if fails else 0)
