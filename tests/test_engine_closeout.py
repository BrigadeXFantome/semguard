"""Increment 15 - close-out: the cross-feature contracts, frozen in-tree.

Every increment shipped with its own red-team, but the interactions
between features were only ever probed out of tree. Four of those
interactions are behavioural contracts the engine must keep FOREVER,
so the close-out freezes them in the suite like any other contract
(the out-of-tree sweep stays the adversarial probe set):

- C1: an ambiguity approved by a human still never executes - the
  resume re-detects the clarification and the approval goes stale
  (increment 7 x 8 x 13: the fold discloses the question at mint, the
  drift check kills the approval at resume);
- C2: an armed trigger never relaxes a rule refusal - R-STAR-001 and
  R-OFFSET-001 stay REJECT under a policy that would otherwise only
  escalate (a trigger can add scrutiny, never subtract it);
- C3: a refused resume never burns the one-time token - resubmitting
  the original synonym SQL under an approval minted on canonical bytes
  is refused, and the SAME approval still resumes once afterwards
  (increment 11 x 14: the claim is the last step, every refusal runs
  before it);
- C4: the guard keeps no per-SQL state - once an approval is consumed,
  the same query re-submitted as a new request re-escalates
  immediately.
"""

from conftest import mint, resume, run

from semguard.contracts import GuardPolicy, VerdictStatus
from semguard.registry import InMemoryApprovalRegistry

ROLE_OTU = GuardPolicy(approval_roles={"analyst"}, approval_one_time_use=True)
ARMED = GuardPolicy(approval_roles={"analyst"}, approval_on_star_select=True)
AMBIGUOUS_JOIN = (
    "SELECT id FROM orders o JOIN users u ON o.user_id = u.id "
    "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
    "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50"
)
NO_BYPASS = {"bypass_tenant": False}


def pending(verdict):
    assert verdict.pending_action is not None, "expected a pending action"
    return verdict.pending_action


def first_code(verdict) -> str:
    assert verdict.violations, "expected at least one violation"
    return verdict.violations[0].code.value


# --------------------------------------------------------------------------- #
# C1 - approved ambiguity still never executes
# --------------------------------------------------------------------------- #
def test_approved_ambiguous_query_goes_stale_at_resume(catalog):
    minted = mint(
        catalog, AMBIGUOUS_JOIN, policy=GuardPolicy(approval_roles={"analyst"}),
        actor_kwargs=NO_BYPASS,
    )
    assert minted.status is VerdictStatus.APPROVAL_REQUIRED  # the fold disclosed it
    resumed = resume(
        catalog, minted, policy=GuardPolicy(approval_roles={"analyst"}),
        actor_kwargs=NO_BYPASS,
    )
    assert resumed.status is VerdictStatus.REJECT
    assert resumed.executable is False
    assert first_code(resumed) == "APPROVAL_STALE"
    assert "clarification" in resumed.violations[0].message


# --------------------------------------------------------------------------- #
# C2 - an armed trigger never relaxes a rule refusal
# --------------------------------------------------------------------------- #
def test_star_trigger_does_not_soften_star_rule(catalog):
    verdict = run(catalog, "SELECT * FROM factures", policy=ARMED)
    assert verdict.status is VerdictStatus.REJECT
    assert verdict.executable is False
    assert first_code(verdict) == "SELECT_STAR_SENSITIVE"
    assert verdict.pending_action is None  # a refusal, never an escalation


def test_cost_and_star_triggers_do_not_soften_offset_rule(catalog):
    verdict = run(
        catalog,
        "SELECT id FROM orders OFFSET 20000",
        policy=GuardPolicy(approval_cost_over=12, approval_on_star_select=True),
    )
    assert verdict.status is VerdictStatus.REJECT
    assert first_code(verdict) == "OFFSET_TOO_DEEP"


# --------------------------------------------------------------------------- #
# C3 - a refused resume never burns the one-time token
# --------------------------------------------------------------------------- #
def test_synonym_resubmission_refused_then_same_approval_still_resumes(catalog):
    minted = mint(
        catalog, "SELECT id FROM factures", policy=ROLE_OTU, actor_kwargs=NO_BYPASS,
    )
    assert minted.status is VerdictStatus.APPROVAL_REQUIRED
    assert "FROM orders" in pending(minted).sql
    registry = InMemoryApprovalRegistry()
    resubmitted = resume(
        catalog, minted, policy=ROLE_OTU, registry=registry,
        sql="SELECT id FROM factures", actor_kwargs=NO_BYPASS,
    )
    assert resubmitted.status is VerdictStatus.REJECT
    assert resubmitted.executable is False
    survived = resume(
        catalog, minted, policy=ROLE_OTU, registry=registry, actor_kwargs=NO_BYPASS,
    )
    assert survived.status is VerdictStatus.ALLOW  # the refusal burned nothing


# --------------------------------------------------------------------------- #
# C4 - no per-SQL state: a consumed approval re-escalates the same query
# --------------------------------------------------------------------------- #
def test_consumed_approval_does_not_whitelist_future_requests(catalog):
    minted = mint(
        catalog, "SELECT id FROM factures", policy=ROLE_OTU, actor_kwargs=NO_BYPASS,
    )
    consumed = resume(
        catalog, minted, policy=ROLE_OTU,
        registry=InMemoryApprovalRegistry(), actor_kwargs=NO_BYPASS,
    )
    assert consumed.status is VerdictStatus.ALLOW
    again = mint(
        catalog, "SELECT id FROM orders", policy=ROLE_OTU, actor_kwargs=NO_BYPASS,
        request_id="req-new",
    )
    assert again.status is VerdictStatus.APPROVAL_REQUIRED
    assert again.executable is False
    assert again.pending_action is not None
