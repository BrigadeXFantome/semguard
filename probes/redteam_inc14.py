"""Red-team incrément 14 — sondes adversariales de l'usage unique.

Hors arborescence de tests : les sondes cherchent des fail-opens que la
suite nominale ne peut pas voir. Chaque sonde affiche PASS/FAIL et le
script sort non-zéro au premier fail-open.

1. Rejeu simple à travers le moteur complet, re-vérifié hors suite.
2. État caché interdit : le garde ne garde RIEN en module - deux
   registres neufs rejouent le même jeton (la durabilité est un choix de
   déploiement de l'hôte, documenté dans semguard.registry ; un état
   caché côté garde serait un bug d'architecture).
3. Concurrence traversant le moteur complet : 8 reprises simultanées du
   même jeton -> exactement 1 ALLOW, 7 APPROVAL_REPLAY.
4. Entrelacements adversariaux : déni -> rejeu du déni -> approbation ->
   rejeu de l'approbation ; chaque verdict nomme le bon grief.
5. Empreinte = fonction pure des entrées de mint : deux mints identiques
   produisent le même jeton ; consommer l'un tue l'autre (fail-closed).
6. Jeton trafiqué (espace finale) : la structure refuse AVANT le claim,
   le registre reste intact.
7. Compatibilité byte du défaut : sans switch ni registre, un rejeu dans
   le TTL s'exécute toujours (comportement V0.2 inchangé).
8. La politique d'exemple (examples/policy.yaml) arme réellement le
   switch : sans registre -> refus fail-closed ; avec registre -> une
   seule exécution.
"""

import sys
from pathlib import Path
import threading
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

from conftest import mint, resume  # noqa: E402
from semguard.catalog import load_catalog  # noqa: E402
from semguard.contracts import ApprovalDecision, GuardPolicy, VerdictStatus  # noqa: E402
from semguard.policy import load_policy  # noqa: E402
from semguard.registry import InMemoryApprovalRegistry  # noqa: E402

REPO = str(Path(__file__).resolve().parents[1])
catalog = load_catalog(f"{REPO}/examples/catalog.yaml")
SQL = "SELECT id FROM users WHERE deleted_at IS NULL LIMIT 100"
OTU = GuardPolicy(approval_one_time_use=True)

results: list[tuple[str, bool, str]] = []


def probe(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


# 1. Rejeu simple à travers le moteur
minted = mint(catalog, SQL, policy=OTU)
registry = InMemoryApprovalRegistry()
first = resume(catalog, minted, policy=OTU, registry=registry)
replay = resume(catalog, minted, policy=OTU, registry=registry)
probe(
    "rejeu simple : première reprise ALLOW, seconde APPROVAL_REPLAY",
    first.status is VerdictStatus.ALLOW
    and replay.status is VerdictStatus.REJECT
    and replay.violations[0].code.value == "APPROVAL_REPLAY",
)

# 2. Le garde n'a aucun état caché (la durabilité vit chez l'hôte)
fresh_minted = mint(catalog, SQL, policy=OTU)
r1, r2 = InMemoryApprovalRegistry(), InMemoryApprovalRegistry()
a = resume(catalog, fresh_minted, policy=OTU, registry=r1)
b = resume(catalog, fresh_minted, policy=OTU, registry=r2)
probe(
    "deux registres neufs rejouent le jeton : aucun état caché côté garde",
    a.status is VerdictStatus.ALLOW and b.status is VerdictStatus.ALLOW,
    "documenté : un hôte durable implémente le protocole contre du stockage persistant",
)

# 3. Concurrence traversant le moteur complet
conc_minted = mint(catalog, SQL, policy=OTU)
conc_registry = InMemoryApprovalRegistry()
workers = 8
barrier = threading.Barrier(workers)


def worker(_: int) -> VerdictStatus:
    barrier.wait()
    return resume(catalog, conc_minted, policy=OTU, registry=conc_registry).status


with ThreadPoolExecutor(max_workers=workers) as pool:
    statuses = list(pool.map(worker, range(workers)))
probe(
    f"concurrence : exactement 1 ALLOW sur {workers} reprises simultanées",
    statuses.count(VerdictStatus.ALLOW) == 1
    and statuses.count(VerdictStatus.REJECT) == workers - 1,
    f"statuts observés : {sorted(s.value for s in statuses)}",
)

# 4. Entrelacements adversariaux
mix_minted = mint(catalog, SQL, policy=OTU)
mix_registry = InMemoryApprovalRegistry()
denied = resume(
    catalog, mix_minted, policy=OTU, registry=mix_registry,
    decision=ApprovalDecision.DENIED,
)
denied_again = resume(
    catalog, mix_minted, policy=OTU, registry=mix_registry,
    decision=ApprovalDecision.DENIED,
)
approved = resume(catalog, mix_minted, policy=OTU, registry=mix_registry)
approved_replay = resume(catalog, mix_minted, policy=OTU, registry=mix_registry)
probe(
    "entrelacement déni/rejeu/approbation : chaque verdict nomme son grief",
    denied.violations[0].code.value == "APPROVAL_DENIED"
    and denied_again.violations[0].code.value == "APPROVAL_DENIED"
    and approved.status is VerdictStatus.ALLOW
    and approved_replay.violations[0].code.value == "APPROVAL_REPLAY",
)

# 5. Empreinte = fonction pure des entrées de mint
mint_a = mint(catalog, SQL, policy=OTU)  # request_id implicite "req-1"
mint_b = mint(catalog, SQL, policy=OTU)  # mêmes entrées -> même jeton
pure_registry = InMemoryApprovalRegistry()
consume_a = resume(catalog, mint_a, policy=OTU, registry=pure_registry)
consume_b = resume(catalog, mint_b, policy=OTU, registry=pure_registry)
same_token = (
    mint_a.pending_action.approval_token == mint_b.pending_action.approval_token
)
probe(
    "deux mints identiques = un seul jeton : consommer l'un tue l'autre (fail-closed)",
    same_token
    and consume_a.status is VerdictStatus.ALLOW
    and consume_b.violations[0].code.value == "APPROVAL_REPLAY",
)

# 6. Jeton trafiqué : la structure refuse avant le claim
tampered_minted = mint(catalog, SQL, policy=OTU)
tampered_registry = InMemoryApprovalRegistry()
pending = tampered_minted.pending_action
assert pending is not None
tampered_pending = pending.model_copy(update={"approval_token": pending.approval_token + " "})
tampered = resume(
    catalog, tampered_minted, policy=OTU, registry=tampered_registry,
    pending=tampered_pending,
)
intact = resume(catalog, tampered_minted, policy=OTU, registry=tampered_registry)
probe(
    "jeton trafiqué (espace finale) : refus structurel, registre intact",
    tampered.violations[0].code.value == "APPROVAL_INVALID"
    and intact.status is VerdictStatus.ALLOW,
)

# 7. Compatibilité byte du défaut désarmé
off_minted = mint(catalog, SQL)
probe(
    "défaut désarmé : le rejeu dans le TTL s'exécute toujours (V0.2 inchangé)",
    resume(catalog, off_minted).status is VerdictStatus.ALLOW
    and resume(catalog, off_minted).status is VerdictStatus.ALLOW,
)

# 8. La politique d'exemple arme réellement le switch
example_policy = load_policy(f"{REPO}/examples/policy.yaml")
probe(
    "examples/policy.yaml arme approval_one_time_use",
    example_policy.approval_one_time_use is True,
)
example_minted = mint(catalog, SQL)
no_registry = resume(catalog, example_minted, policy=example_policy)
with_registry = InMemoryApprovalRegistry()
example_ok = resume(catalog, example_minted, policy=example_policy, registry=with_registry)
probe(
    "politique d'exemple sans registre : refus fail-closed, puis ALLOW avec registre",
    no_registry.violations[0].code.value == "APPROVAL_INVALID"
    and example_ok.status is VerdictStatus.ALLOW,
)

print()
failed = [name for name, ok, _ in results if not ok]
print(f"{len(results) - len(failed)}/{len(results)} sondes PASS")
if failed:
    print("FAIL-OPEN DÉTECTÉ :", ", ".join(failed))
    sys.exit(1)
print("AUCUN FAIL-OPEN — incrément 14 scellé côté red-team.")
