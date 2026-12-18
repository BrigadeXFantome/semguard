"""GuardPolicy escalation triggers (increment 13): roles, cost model v1, stars.

Three families, one contract: a trigger can only ESCALATE a verdict to
APPROVAL_REQUIRED, its reasons are derived from typed facts through the
one shared function (``_approval_reasons``), and every fact is
rewrite-invariant so mint-time and resume-time derivations agree byte for
byte - the approval-resume drift check (increment 8) depends on it.

Sections:
- defaults are fail-safe (V0.1 behaviour byte-for-byte, back-compat);
- the cost model v1 (component counts, boundary, recursion, invariance
  under every rewriter pass);
- role triggers (exact match, case-sensitivity, independence);
- star triggers (root, CTE, sensitive-still-rejects);
- fold interactions (REJECT and CLARIFY outrank or combine deterministically);
- mint/resume symmetry and policy-drift staleness (red-team).
"""


from conftest import mint, resume, run

from semguard.contracts import GuardPolicy, VerdictStatus
from semguard.engine.triggers import (
    COST_MODEL,
    RECURSIVE_WEIGHT,
    CostEstimate,
    estimate_cost,
    policy_reasons,
)
from semguard.parser import parse_query


# --------------------------------------------------------------------------- #
# Defaults are fail-safe: a default policy behaves exactly like V0.1
# --------------------------------------------------------------------------- #
def test_default_policy_arms_no_trigger(catalog):
    # heavy, star-containing, analyst-role query - nothing escalates; the
    # explicit LIMIT keeps this a pure ALLOW, no rewrite in the way
    verdict = run(
        catalog,
        "SELECT * FROM countries LIMIT 5",
        policy=GuardPolicy(),
    )
    assert verdict.status is VerdictStatus.ALLOW
    assert verdict.pending_action is None


def test_guards_on_trigger_cannot_relax_a_reject(catalog):
    # a PII read is REJECTed; the armed triggers change nothing about it
    verdict = run(
        catalog,
        "SELECT email FROM users WHERE tenant_id = 't1' LIMIT 5",
        policy=GuardPolicy(
            approval_roles={"analyst"}, approval_cost_over=0, approval_on_star_select=True
        ),
    )
    assert verdict.status is VerdictStatus.REJECT  # pii_allowed defaults to False
    assert verdict.pending_action is None


# --------------------------------------------------------------------------- #
# Cost model v1: component counts, frozen and auditable
# --------------------------------------------------------------------------- #
def _cost(catalog, sql) -> CostEstimate:
    return estimate_cost(parse_query(sql, "postgres", catalog))


def test_cost_model_counts_sources_and_joins(catalog):
    estimate = _cost(
        catalog,
        "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE o.tenant_id = 't1' LIMIT 10",
    )
    assert estimate == CostEstimate(
        total=3, sources=2, joins=1, setops=0, offset_pages=0, recursive_ctes=0
    )


def test_cost_model_counts_set_operation_containers(catalog):
    estimate = _cost(
        catalog,
        "SELECT id FROM orders WHERE tenant_id = 't1' "
        "UNION ALL SELECT id FROM payments WHERE tenant_id = 't1'",
    )
    assert estimate == CostEstimate(
        total=3, sources=2, joins=0, setops=1, offset_pages=0, recursive_ctes=0
    )


def test_cost_model_counts_offset_pages(catalog):
    # default_limit is 100 in the example catalog: OFFSET 350 = 3 pages
    estimate = _cost(catalog, "SELECT id FROM orders WHERE tenant_id = 't1' OFFSET 350")
    assert estimate == CostEstimate(
        total=4, sources=1, joins=0, setops=0, offset_pages=3, recursive_ctes=0
    )


def test_cost_model_counts_a_wrapper_offset_like_a_root_one(catalog):
    assert _cost(
        catalog, "(SELECT id FROM orders WHERE tenant_id = 't1' OFFSET 350) LIMIT 5"
    ) == _cost(catalog, "SELECT id FROM orders WHERE tenant_id = 't1' OFFSET 350 LIMIT 5")


def test_cost_model_charges_recursions_at_the_frozen_weight(catalog):
    estimate = _cost(
        catalog,
        "WITH RECURSIVE seq AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM seq "
        "WHERE n < 5) SELECT sum(n) FROM seq",
    )
    assert estimate == CostEstimate(
        total=1 + RECURSIVE_WEIGHT, sources=0, joins=0, setops=1,
        offset_pages=0, recursive_ctes=1,
    )


def test_cost_model_does_not_confuse_plain_setop_ctes_with_recursions(catalog):
    estimate = _cost(
        catalog,
        "WITH u AS (SELECT id FROM orders WHERE tenant_id = 't1' UNION ALL "
        "SELECT id FROM payments WHERE tenant_id = 't1') SELECT id FROM u LIMIT 5",
    )
    assert estimate.recursive_ctes == 0
    assert estimate == CostEstimate(
        total=3, sources=2, joins=0, setops=1, offset_pages=0, recursive_ctes=0
    )


def test_cost_of_a_star_is_unchanged_by_limit_addition(catalog, synonym_catalog):
    # rewrite-invariance sweep: the estimate survives every rewriter pass
    # (rename, tenant + soft-delete conjuncts, LIMIT addition/cap, wrapper
    # OFFSET transplant) byte for byte.
    from conftest import rewrite_and_verify

    shapes = (
        ("SELECT o.id FROM factures o JOIN users u ON o.user_id = u.id", synonym_catalog),
        ("SELECT id FROM orders WHERE tenant_id = 't1' OFFSET 350", catalog),
        (
            "(SELECT id FROM orders WHERE tenant_id = 't1' OFFSET 350) LIMIT 5",
            catalog,
        ),
        (
            "WITH RECURSIVE tree AS (SELECT id, user_id FROM orders WHERE tenant_id = 't1' "
            "UNION ALL SELECT o.id, o.user_id FROM tree t JOIN orders o ON o.user_id = t.user_id "
            "WHERE o.tenant_id = 't1') SELECT id FROM tree LIMIT 10",
            catalog,
        ),
    )
    for sql, cat in shapes:
        before = _cost(cat, sql)
        rewritten = rewrite_and_verify(cat, sql)
        after = _cost(cat, rewritten.sql)
        assert before == after, f"cost drifted across the rewrite: {sql}"


# --------------------------------------------------------------------------- #
# Cost trigger: strictly above the ceiling, boundary pinned
# --------------------------------------------------------------------------- #
def test_cost_over_ceiling_requires_approval_with_auditable_breakdown(catalog):
    sql = "SELECT * FROM countries"  # cost 1
    verdict = run(catalog, sql, policy=GuardPolicy(approval_cost_over=0))
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED
    assert verdict.pending_action is not None
    (reason,) = verdict.pending_action.reasons
    assert reason == (
        "estimated cost 1 is over the policy ceiling 0 (cost model v1: "
        "1 catalog source(s), 0 join(s), 0 set operation(s), 0 OFFSET page(s), "
        "0 recursive CTE(s) at weight 10)"
    )
    assert COST_MODEL == "v1"  # the reason text freezes the model version


def test_cost_equal_to_the_ceiling_stays_executable(catalog):
    # STRICTLY above: a cost-1 query with ceiling 1 does not escalate
    verdict = run(
        catalog, "SELECT * FROM countries LIMIT 5", policy=GuardPolicy(approval_cost_over=1)
    )
    assert verdict.status is VerdictStatus.ALLOW


def test_ceiling_zero_still_allows_a_costless_query(catalog):
    verdict = run(catalog, "SELECT 1 LIMIT 1", policy=GuardPolicy(approval_cost_over=0))
    assert verdict.status is VerdictStatus.ALLOW
    assert verdict.pending_action is None


def test_a_lone_recursion_cannot_clear_an_ordinary_ceiling(catalog):
    # weight 10: a single working-table read reaches cost 11 with its setop -
    # a ceiling of 10 escalates it, exactly the documented design intent
    sql = (
        "WITH RECURSIVE seq AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM seq "
        "WHERE n < 5) SELECT sum(n) FROM seq"
    )
    verdict = run(catalog, sql, policy=GuardPolicy(approval_cost_over=10))
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED
    assert "1 recursive CTE(s) at weight 10" in verdict.pending_action.reasons[0]


# --------------------------------------------------------------------------- #
# Role trigger: exact match, case-sensitive, independent of the others
# --------------------------------------------------------------------------- #
def test_listed_role_requires_approval_for_every_query(catalog):
    verdict = run(
        catalog, "SELECT code FROM countries", policy=GuardPolicy(approval_roles={"analyst"})
    )
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED
    assert verdict.pending_action is not None
    assert verdict.pending_action.reasons == (
        "role 'analyst' is listed in the policy's approval roles",
    )


def test_unlisted_role_does_not_escalate(catalog):
    verdict = run(
        catalog, "SELECT code FROM countries", policy=GuardPolicy(approval_roles={"intern"})
    )
    assert verdict.status is VerdictStatus.REWRITE  # just the LIMIT addition
    assert verdict.pending_action is None


def test_role_matching_is_exact_and_case_sensitive(catalog):
    # 'Admin' != 'admin' - roles are audit labels, the policy never folds case
    verdict = run(
        catalog, "SELECT code FROM countries", policy=GuardPolicy(approval_roles={"Admin"})
    )
    assert verdict.status is not VerdictStatus.APPROVAL_REQUIRED


def test_role_trigger_is_independent_of_the_bypass_switch(catalog):
    verdict = run(
        catalog,
        "SELECT code FROM countries",
        policy=GuardPolicy(approval_on_bypass_tenant=False, approval_roles={"analyst"}),
    )
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED


def test_multiple_triggers_stack_in_the_frozen_order(catalog):
    verdict = run(
        catalog,
        "SELECT * FROM countries LIMIT 5",
        policy=GuardPolicy(
            approval_roles={"analyst"}, approval_cost_over=0, approval_on_star_select=True
        ),
    )
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED
    assert verdict.pending_action is not None
    reasons = verdict.pending_action.reasons
    assert len(reasons) == 3
    assert reasons[0].startswith("role 'analyst' is listed in the policy's approval roles")
    assert reasons[1].startswith("estimated cost 1 is over the policy ceiling 0")
    assert reasons[2].startswith("the query contains 1 star select(s)")


# --------------------------------------------------------------------------- #
# Star trigger: anywhere in the tree, but violations still outrank approval
# --------------------------------------------------------------------------- #
def test_star_select_requires_approval_when_armed(catalog):
    verdict = run(
        catalog, "SELECT * FROM countries", policy=GuardPolicy(approval_on_star_select=True)
    )
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED
    assert verdict.pending_action is not None
    assert verdict.pending_action.reasons == (
        "the query contains 1 star select(s) (unenumerated output columns)",
    )


def test_star_hidden_inside_a_cte_still_escalates(catalog):
    verdict = run(
        catalog,
        "WITH all_c AS (SELECT * FROM countries) SELECT code FROM all_c",
        policy=GuardPolicy(approval_on_star_select=True),
    )
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED
    assert verdict.pending_action is not None


def test_sensitive_star_still_rejects_rather_than_escalates(catalog):
    # users.email is PII: violations outrank approval, the star trigger
    # never turns a REJECT into a pending action
    verdict = run(
        catalog,
        "SELECT * FROM users WHERE tenant_id = 't1'",
        policy=GuardPolicy(approval_on_star_select=True, approval_roles={"analyst"}),
    )
    assert verdict.status is VerdictStatus.REJECT
    assert verdict.pending_action is None


def test_armed_star_policy_without_a_star_changes_nothing(catalog):
    verdict = run(
        catalog,
        "SELECT code FROM countries LIMIT 5",
        policy=GuardPolicy(approval_on_star_select=True),
    )
    assert verdict.status is VerdictStatus.ALLOW


# --------------------------------------------------------------------------- #
# Fold interactions: REJECT and CLARIFY keep their frozen precedence
# --------------------------------------------------------------------------- #
def test_approval_still_outranks_clarify_with_disclosure(catalog):
    # the canonical ambiguous join (unqualified `id`) plus an armed role
    # trigger: the frozen fold order puts APPROVAL above CLARIFY, and the
    # approver sees the unresolved question disclosed in the reasons -
    # never a silent one
    verdict = run(
        catalog,
        "SELECT id FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
        policy=GuardPolicy(approval_roles={"analyst"}),
    )
    assert verdict.status is VerdictStatus.APPROVAL_REQUIRED
    assert verdict.clarification is None  # one channel only: the reasons
    assert any(r.startswith("unresolved ambiguity:") for r in verdict.pending_action.reasons)
    assert any(r.startswith("role ") for r in verdict.pending_action.reasons)


def test_reason_order_is_stable_across_runs(catalog):
    policy = GuardPolicy(approval_roles={"analyst"}, approval_cost_over=0)
    seen = {
        run(catalog, "SELECT * FROM countries", policy=policy).pending_action.reasons
        for _ in range(5)
    }
    assert len(seen) == 1  # determinism: identical tuples every run


# --------------------------------------------------------------------------- #
# Mint/resume symmetry and policy drift (red-team, increment 8 + 13)
# --------------------------------------------------------------------------- #
def test_reasons_recompute_identically_after_rewrites(synonym_catalog):
    # mint-time reasons derive from the ORIGINAL parse (synonym `factures`,
    # no LIMIT); the pending SQL carries rename + soft-delete + LIMIT
    # rewrites. The resume path recomputes from the REWRITTEN SQL: the
    # triggers MUST agree byte for byte or the approval dies as stale.
    policy = GuardPolicy(approval_cost_over=1)
    minted = mint(
        synonym_catalog,
        "SELECT o.id FROM factures o JOIN users u ON o.user_id = u.id",
        policy=policy,
    )
    assert minted.status is VerdictStatus.APPROVAL_REQUIRED
    assert "factures" not in minted.pending_action.sql  # renamed at mint already
    resumed = resume(synonym_catalog, minted, policy=policy)
    assert resumed.status is VerdictStatus.ALLOW
    assert resumed.executable


def test_tightened_ceiling_stales_the_approval(catalog):
    policy = GuardPolicy(approval_cost_over=0)
    minted = mint(catalog, "SELECT code FROM countries", policy=policy)
    assert minted.status is VerdictStatus.APPROVAL_REQUIRED
    resumed = resume(
        catalog, minted, policy=GuardPolicy(approval_cost_over=5)
    )
    assert resumed.status is VerdictStatus.REJECT
    assert resumed.violations[0].code.value == "APPROVAL_STALE"


def test_role_removed_from_the_policy_stales_the_approval(catalog):
    policy = GuardPolicy(approval_roles={"analyst"})
    minted = mint(catalog, "SELECT code FROM countries", policy=policy)
    assert minted.status is VerdictStatus.APPROVAL_REQUIRED
    resumed = resume(catalog, minted, policy=GuardPolicy(approval_roles={"intern"}))
    assert resumed.status is VerdictStatus.REJECT
    assert resumed.violations[0].code.value == "APPROVAL_STALE"


def test_star_trigger_survives_the_mint_resume_round_trip(catalog):
    policy = GuardPolicy(approval_on_star_select=True)
    minted = mint(catalog, "SELECT * FROM countries", policy=policy)
    assert minted.status is VerdictStatus.APPROVAL_REQUIRED
    resumed = resume(catalog, minted, policy=policy)
    assert resumed.status is VerdictStatus.ALLOW


def test_policy_reasons_helper_is_pure_metadata(catalog):
    # the helper never invents facts the engine does not have: unarmed
    # triggers produce no reasons at all
    parsed = parse_query("SELECT code FROM countries", "postgres", catalog)
    from conftest import ACTOR_DEFAULTS

    from semguard.contracts import ActorContext

    assert policy_reasons(parsed, ActorContext(**ACTOR_DEFAULTS), GuardPolicy()) == ()
