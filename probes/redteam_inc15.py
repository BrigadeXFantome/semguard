"""Red-team incrément 15 (clôture V0.2) — balayage transverse des fonctionnalités.

Chaque incrément 10-14 a son red-team dédié ; aucun n'a éprouvé les
INTERACTIONS. Ces sondes traversent le moteur complet avec le catalogue
d'exemple, la politique d'exemple (armée au maximum) et un registre à
usage unique : le monde tel qu'un hôte l'assemble réellement.

1.  REJECT domine l'armement complet : OFFSET profond sous triggers de
    rôle, coût et star armés — jamais exécutable, jamais relâché.
1b. Une règle domine son propre trigger : le star-select armé n'adoucit
    jamais le refus R-STAR-001 d'une star exposant une colonne restricted.
2.  CLARIFY plié sous APPROVAL_REQUIRED au mint (trigger de rôle) — et
    CLARIFY nu sans trigger : les deux moitiés du pli.
3.  Une requête ambiguë approuvée ne s'exécute JAMAIS : la reprise
    re-détecte la clarification et périmé l'approbation (7 x 8 x 13).
4.  Synonyme x usage unique au mint : seuls des octets canoniques
    signés sont proposés (la raison bypass arme la chaîne).
5.  La chaîne complète : reprise ALLOW consommée, rejeu APPROVAL_REPLAY.
6.  Resoumettre le SQL synonyme sous l'approbation : refus SANS brûler
    le jeton (11 x 14) — la bonne reprise qui suit s'exécute encore.
7.  Durcir la politique entre mint et reprise : APPROVAL_STALE sans
    brûler le jeton ; restaurée, l'approbation reprend.
8.  Après consommation, la même requête ré-escalade immédiatement :
    le garde ne garde aucun état par SQL.
9.  Invariance du coût à travers la réécriture : une requête à
    réécrire approuvée reprend en ALLOW (les raisons recalculées sur
    les octets réécrits correspondent octet/octet).
10. Recensement des verdicts + déterminisme : les 7 statuts observés
    dans UNE passe armée ; deux mints identiques = un jeton identique.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

from conftest import mint, resume  # noqa: E402
from semguard.catalog import load_catalog  # noqa: E402
from semguard.contracts import (  # noqa: E402
    GuardPolicy,
    PendingAction,
    Verdict,
    VerdictStatus,
    max_risk,
)
from semguard.policy import load_policy  # noqa: E402
from semguard.registry import InMemoryApprovalRegistry  # noqa: E402

REPO = str(Path(__file__).resolve().parents[1])
catalog = load_catalog(f"{REPO}/examples/catalog.yaml")
example_policy = load_policy(f"{REPO}/examples/policy.yaml")
ROLE_TRIGGER = GuardPolicy(approval_roles={"analyst"})
NEUTRAL = GuardPolicy()
results: list[tuple[str, bool, str]] = []


def probe(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


def pending_of(v: Verdict) -> PendingAction:
    assert v.pending_action is not None, "aucune action en attente"
    return v.pending_action


def code0(v: Verdict) -> str:
    return v.violations[0].code.value if v.violations else "-"


# 1. REJECT domine l'armement complet (rôle + coût + star + usage unique)
deep = mint(
    catalog, "SELECT id FROM orders OFFSET 20000", policy=example_policy,
    actor_kwargs={"bypass_tenant": False},
)
probe(
    "REJECT domine l'armement complet (OFFSET profond sous triggers armés)",
    deep.status is VerdictStatus.REJECT
    and deep.executable is False
    and code0(deep) == "OFFSET_TOO_DEEP",
    f"statut {deep.status.value}, code {code0(deep)}",
)

# 2. CLARIFY plié sous APPROVAL_REQUIRED au mint — et nu sans trigger
AMB = "SELECT id FROM orders o JOIN users u ON o.user_id = u.id"
ambiguous = mint(catalog, AMB, policy=ROLE_TRIGGER, actor_kwargs={"bypass_tenant": False})
plain_clarify = mint(catalog, AMB, policy=NEUTRAL, actor_kwargs={"bypass_tenant": False})
probe(
    "CLARIFY plié sous APPROVAL_REQUIRED (trigger de rôle) ; nu sans trigger",
    ambiguous.status is VerdictStatus.APPROVAL_REQUIRED
    and ambiguous.executable is False
    and ambiguous.pending_action is not None
    and plain_clarify.status is VerdictStatus.CLARIFY
    and plain_clarify.executable is False,
    f"armé {ambiguous.status.value} / neutre {plain_clarify.status.value}",
)

# 3. Une requête ambiguë approuvée ne s'exécute jamais
approved_ambiguous = resume(
    catalog, ambiguous, policy=ROLE_TRIGGER, actor_kwargs={"bypass_tenant": False},
)
probe(
    "l'approbation d'une requête ambiguë périmé au moment de la reprise",
    approved_ambiguous.status is VerdictStatus.REJECT
    and approved_ambiguous.executable is False
    and code0(approved_ambiguous) == "APPROVAL_STALE",
    f"code {code0(approved_ambiguous)} — la reprise re-détecte la clarification",
)

# 1b. Le trigger star armé ne relâche jamais R-STAR-001
star_reject = mint(catalog, "SELECT * FROM factures", policy=example_policy)
probe(
    "R-STAR-001 domine le trigger star armé : colonne restricted jamais exposée",
    star_reject.status is VerdictStatus.REJECT
    and star_reject.executable is False
    and code0(star_reject) == "SELECT_STAR_SENSITIVE",
    f"statut {star_reject.status.value}, code {code0(star_reject)}",
)

# 4. Synonyme x usage unique : seuls des octets canoniques sont signés
SYN = "SELECT id FROM factures"
syn_mint = mint(catalog, SYN, policy=example_policy)
syn_pending = pending_of(syn_mint)
probe(
    "synonyme x usage unique : le mint propose des octets canoniques",
    syn_mint.status is VerdictStatus.APPROVAL_REQUIRED
    and "FROM orders" in syn_pending.sql
    and "factures" not in syn_pending.sql
    and len(syn_pending.reasons) >= 1
    and syn_pending.approval_token is not None,
    f"statut {syn_mint.status.value}, raisons {len(syn_pending.reasons)}",
)

# 5. La chaîne complète : consommation unique puis rejeu refusé
chain_registry = InMemoryApprovalRegistry()
consumed = resume(catalog, syn_mint, policy=example_policy, registry=chain_registry)
replayed = resume(catalog, syn_mint, policy=example_policy, registry=chain_registry)
probe(
    "chaîne complète : ALLOW consommé une fois, rejeu APPROVAL_REPLAY",
    consumed.status is VerdictStatus.ALLOW
    and consumed.executable is True
    and "single-use approval consumed" in " ".join(consumed.trace.notes)
    and replayed.status is VerdictStatus.REJECT
    and code0(replayed) == "APPROVAL_REPLAY",
)

# 6. Resoumettre le SQL synonyme : refusé SANS brûler le jeton
resub_mint = mint(catalog, SYN, policy=example_policy)
resub_pending = pending_of(resub_mint)
resub_registry = InMemoryApprovalRegistry()
resubmitted = resume(
    catalog, resub_mint, policy=example_policy, registry=resub_registry, sql=SYN,
)
still_alive = resume(
    catalog, resub_mint, policy=example_policy, registry=resub_registry,
)
probe(
    "resoumission du SQL synonyme : refus, jeton intact, reprise correcte ALLOW",
    resubmitted.status is VerdictStatus.REJECT
    and resubmitted.executable is False
    and still_alive.status is VerdictStatus.ALLOW,
    f"resoumission {resubmitted.status.value} puis reprise {still_alive.status.value}",
)

# 7. Durcir la politique entre mint et reprise : péremption, jeton intact
tightened = GuardPolicy(
    approval_on_bypass_tenant=True,
    approval_roles={"analyst"},
    approval_cost_over=12,
    approval_on_star_select=True,
    approval_one_time_use=True,
)
drift_mint = mint(catalog, SYN, policy=example_policy)
drift_registry = InMemoryApprovalRegistry()
staled = resume(
    catalog, drift_mint, policy=tightened, registry=drift_registry,
)
repaired = resume(
    catalog, drift_mint, policy=example_policy, registry=drift_registry,
)
probe(
    "politique durcie : APPROVAL_STALE sans brûler le jeton ; restaurée -> ALLOW",
    staled.status is VerdictStatus.REJECT
    and code0(staled) == "APPROVAL_STALE"
    and repaired.status is VerdictStatus.ALLOW,
    f"périmée {code0(staled)} puis {repaired.status.value}",
)

# 8. Après consommation, la même requête ré-escalade (aucun état par SQL)
fresh_after = mint(
    catalog, "SELECT id FROM orders", policy=example_policy, request_id="req-fresh",
)
probe(
    "après consommation, la même requête ré-escalade immédiatement",
    fresh_after.status is VerdictStatus.APPROVAL_REQUIRED
    and fresh_after.pending_action is not None
    and fresh_after.executable is False,
)

# 9. Invariance du coût à travers la réécriture (approbation du chemin REWRITE)
REWR = "SELECT id FROM orders"
rew_mint = mint(catalog, REWR, policy=example_policy)  # acteur bypass par défaut
rew_pending = pending_of(rew_mint)
rew_resumed = resume(
    catalog, rew_mint, policy=example_policy, registry=InMemoryApprovalRegistry(),
)
plain_rewrite = mint(
    catalog, REWR, policy=NEUTRAL, actor_kwargs={"bypass_tenant": False},
)
probe(
    "réécriture x approbation : reasons invariants, reprise ALLOW ; REWRITE nu",
    "LIMIT" in rew_pending.sql
    and "deleted_at" in rew_pending.sql
    and "tenant_id" not in rew_pending.sql  # bypass : lecture non isolée approuvée
    and rew_resumed.status is VerdictStatus.ALLOW
    and plain_rewrite.status is VerdictStatus.REWRITE,
    f"pending = «{rew_pending.sql}», reprise {rew_resumed.status.value}",
)

# 10. Recensement des verdicts + déterminisme de la chaîne complète
statuses_seen = {
    deep.status, star_reject.status, ambiguous.status, plain_clarify.status,
    approved_ambiguous.status, syn_mint.status, consumed.status, replayed.status,
    resubmitted.status, fresh_after.status, plain_rewrite.status,
} - {VerdictStatus.ALLOW}
mint_a = mint(catalog, SYN, policy=example_policy, request_id="req-det")
mint_b = mint(catalog, SYN, policy=example_policy, request_id="req-det")  # mêmes entrées
det_a = mint(catalog, "SELECT id FROM orders OFFSET 20000", policy=example_policy,
             actor_kwargs={"bypass_tenant": False})
det_b = mint(catalog, "SELECT id FROM orders OFFSET 20000", policy=example_policy,
             actor_kwargs={"bypass_tenant": False})
same_token = pending_of(mint_a).approval_token == pending_of(mint_b).approval_token
same_reasons = pending_of(mint_a).reasons == pending_of(mint_b).reasons
same_reject = (
    det_a.status == det_b.status
    and [v.code for v in det_a.violations] == [v.code for v in det_b.violations]
    and det_a.trace.risk_level == det_b.trace.risk_level
    and max_risk(v.risk for v in det_a.violations) == max_risk(v.risk for v in det_b.violations)
)
expected = {
    VerdictStatus.REJECT,
    VerdictStatus.APPROVAL_REQUIRED,
    VerdictStatus.CLARIFY,
    VerdictStatus.REWRITE,
}
probe(
    "recensement : REJECT/CLARIFY/APPROVAL_REQUIRED/REWRITE tous observés, "
    "plus STALE/REPLAY côté codes",
    statuses_seen == expected
    and any(code0(v) == "APPROVAL_STALE" for v in (approved_ambiguous, staled))
    and any(code0(v) == "APPROVAL_REPLAY" for v in (replayed,)),
    f"statuts {sorted(s.value for s in statuses_seen)}",
)
probe(
    "déterminisme : mêmes entrées -> même jeton, mêmes raisons, même verdict",
    bool(same_token) and same_reasons and same_reject,
)

print()
failed = [name for name, ok, _ in results if not ok]
print(f"{len(results) - len(failed)}/{len(results)} sondes PASS")
if failed:
    print("FAIL-OPEN DÉTECTÉ :", ", ".join(failed))
    sys.exit(1)
print("AUCUN FAIL-OPEN — clôture V0.2 scellée côté red-team transverse.")
