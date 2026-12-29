"""Red-team incrément 13 — sondes adversariales des déclencheurs GuardPolicy.

Hors arborescence de tests : les sondes cherchent des fail-opens que la
suite nominale ne peut pas voir. Chaque sonde affiche PASS/FAIL et le
script sort non-zéro au premier fail-open.

1. Invariance du coût v1 à travers TOUTES les réécritures (synonyme,
   conjonctes tenant/suppression, LIMIT ajouté/cappé, transposition
   d'enveloppe OFFSET, récursion) — la symétrie mint/resume en dépend.
2. Contournement par découpage : une requête lourde interdite par plafond
   peut être scindée en requêtes bon marché — sémantique délibérément
   par-énoncé ; la sonde VÉRIFIE que chaque moitié est réellement sous
   le plafond (aucun fail-open : le plafond reste exact par requête).
3. Usurpation de rôle par variante de casse ou d'espaces.
4. Determinisme des raisons sur exécutions répétées.
5. Balayage de frontière : n'escalade QUE strictement au-dessus du plafond.
6. Dérive de politique au resume : chaque bascule de config rend
   l'approbation STALE (jamais silencieusement effective).
7. Aucun déclencheur armé ne détend un REJECT.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

from conftest import mint, resume, rewrite_and_verify  # noqa: E402
from semguard.catalog import load_catalog, load_catalog_from_dict  # noqa: E402
from semguard.contracts import GuardPolicy, VerdictStatus  # noqa: E402
from semguard.engine.triggers import estimate_cost  # noqa: E402
from semguard.parser import parse_query  # noqa: E402

REPO = str(Path(__file__).resolve().parents[1])
catalog = load_catalog(f"{REPO}/examples/catalog.yaml")
synonym_catalog = load_catalog_from_dict(
    {
        "schema_version": 1,
        "tables": {
            "orders": {
                "scope": "tenant",
                "tenant_column": "tenant_id",
                "soft_delete_column": "deleted_at",
                "synonyms": ["factures"],
                "columns": {
                    "id": {}, "tenant_id": {}, "deleted_at": {},
                    "user_id": {}, "status": {},
                },
            },
            "users": {
                "scope": "tenant",
                "tenant_column": "tenant_id",
                "columns": {"id": {}, "tenant_id": {}, "email": "pii"},
            },
        },
        "joins": [{"left": "orders.user_id", "right": "users.id"}],
    }
)

results: list[tuple[str, bool, str]] = []


def probe(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail else ""))


def cost(cat, sql):
    return estimate_cost(parse_query(sql, "postgres", cat))


# 1. Invariance du coût à travers toutes les réécritures
INVARIANCE = [
    ("SELECT o.id FROM factures o JOIN users u ON o.user_id = u.id", synonym_catalog),
    ("SELECT id FROM orders WHERE tenant_id = 't1' OFFSET 350", catalog),
    ("(SELECT id FROM orders WHERE tenant_id = 't1' OFFSET 350) LIMIT 5", catalog),
    ("SELECT id FROM orders WHERE tenant_id = 't1' LIMIT 5000", catalog),  # cap
    (
        "WITH RECURSIVE tree AS (SELECT id, user_id FROM orders WHERE tenant_id = 't1' "
        "UNION ALL SELECT o.id, o.user_id FROM tree t JOIN orders o ON o.user_id = t.user_id "
        "WHERE o.tenant_id = 't1') SELECT id FROM tree LIMIT 10",
        catalog,
    ),
    ("SELECT * FROM countries", catalog),  # étoile, aucune réécriture de colonne
]
drift = []
for sql, cat in INVARIANCE:
    before = cost(cat, sql)
    after = cost(cat, rewrite_and_verify(cat, sql).sql)
    if before != after:
        drift.append(f"{sql!r}: {before} -> {after}")
probe("invariance du coût v1 sous toutes les réécritures", not drift, "; ".join(drift))

# 2. Contournement par découpage : sémantique par-énoncé, vérifiée exacte
heavy = (
    "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id "
    "JOIN payments p ON p.order_id = o.id WHERE o.tenant_id = 't1' LIMIT 10"
)
heavy_cost = cost(catalog, heavy).total
half = "SELECT id FROM orders WHERE tenant_id = 't1' LIMIT 10"
half_cost = cost(catalog, half).total
over = GuardPolicy(approval_cost_over=heavy_cost - 1)
from conftest import run  # noqa: E402

v_heavy = run(catalog, heavy, policy=over)
v_half = run(catalog, half, policy=over)
probe(
    "découpage : la requête lourde est bloquée, la moitié est exactement sous le plafond",
    v_heavy.status is VerdictStatus.APPROVAL_REQUIRED
    and v_half.status is not VerdictStatus.APPROVAL_REQUIRED
    and half_cost <= over.approval_cost_over,
    f"coût lourd={heavy_cost}, moitié={half_cost}, plafond={over.approval_cost_over}",
)

# 3. Usurpation de rôle : casse EXACTE, espaces normalisés par le contrat
#    (ActorContext.role est un NonEmptyStr : "admin " entre comme "admin",
#    direction fail-safe — la sonde exige la casse stricte ET la
#    normalisation des espaces)
spoof_ok = True
for written in ("Admin", "ADMIN", "aDmIn"):
    v = run(catalog, "SELECT code FROM countries LIMIT 5",
            policy=GuardPolicy(approval_roles={"admin"}), role=written)
    if v.status is VerdictStatus.APPROVAL_REQUIRED:
        spoof_ok = False  # une variante de CASSE a déclenché : fail-open
for written in ("admin ", " admin"):
    v = run(catalog, "SELECT code FROM countries LIMIT 5",
            policy=GuardPolicy(approval_roles={"admin"}), role=written)
    if v.status is not VerdictStatus.APPROVAL_REQUIRED:
        spoof_ok = False  # les espaces ne sont PAS normalisés : hole de contournement
probe("rôles : casse stricte, espaces normalisés (fail-safe)", spoof_ok)

# 4. Determinisme des raisons
policy = GuardPolicy(approval_roles={"analyst"}, approval_cost_over=0,
                     approval_on_star_select=True)
tuples = {
    run(catalog, "SELECT * FROM countries LIMIT 5", policy=policy).pending_action.reasons
    for _ in range(10)
}
probe("les raisons sont identiques à chaque exécution", len(tuples) == 1)

# 5. Balayage de frontière : strictement au-dessus seulement
target = cost(catalog, "SELECT * FROM countries LIMIT 5").total
sweep_ok = True
for ceiling in range(0, target + 3):
    v = run(catalog, "SELECT * FROM countries LIMIT 5",
            policy=GuardPolicy(approval_cost_over=ceiling))
    escalated = v.status is VerdictStatus.APPROVAL_REQUIRED
    if escalated != (target > ceiling):
        sweep_ok = False
probe("frontière exacte sur tout l'intervalle de plafonds", sweep_ok, f"coût={target}")

# 6. Dérive de politique au resume : STALE, jamais silencieusement effectif
base = GuardPolicy(approval_roles={"analyst"})
minted = mint(catalog, "SELECT code FROM countries", policy=base)
stale_ok = minted.status is VerdictStatus.APPROVAL_REQUIRED
for drifted in (
    GuardPolicy(),  # rôle retiré
    GuardPolicy(approval_roles={"intern"}),  # rôle changé
    GuardPolicy(approval_roles={"analyst"}, approval_cost_over=0),  # déclencheur ajouté
):
    resumed = resume(catalog, minted, policy=drifted)
    if resumed.status is not VerdictStatus.REJECT or "APPROVAL_STALE" not in resumed.violations[0].code.value:
        stale_ok = False
resumed_same = resume(catalog, minted, policy=base)
stale_ok = stale_ok and resumed_same.status is VerdictStatus.ALLOW
probe("dérive de config -> STALE ; config inchangée -> ALLOW", stale_ok)

# 7. Aucun déclencheur armé ne détend un REJECT
armed = GuardPolicy(
    approval_roles={"analyst"}, approval_cost_over=0, approval_on_star_select=True
)
violating = run(catalog, "SELECT email FROM users WHERE tenant_id = 't1' LIMIT 5", policy=armed)
hijacked = run(
    catalog,
    "SELECT id FROM users WHERE deleted_at IS NOT NULL AND tenant_id = 't1' LIMIT 5",
    policy=armed,
)
probe(
    "un REJECT reste un REJECT, déclencheurs armés ou non",
    violating.status is VerdictStatus.REJECT and hijacked.status is VerdictStatus.REJECT,
)

print()
failed = [name for name, ok, _ in results if not ok]
print(f"{len(results) - len(failed)}/{len(results)} sondes PASS")
if failed:
    print("FAIL-OPEN DÉTECTÉ :", ", ".join(failed))
    sys.exit(1)
print("AUCUN FAIL-OPEN — incrément 13 scellé côté red-team.")
