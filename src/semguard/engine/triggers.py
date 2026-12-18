"""Policy escalation triggers: the deterministic facts behind APPROVAL_REQUIRED.

Increment 13 turns ``GuardPolicy`` from a single switch into a declarative
trigger set (roles, estimated cost, star selects). Everything here is
derived from the RESOLVED IR - the scope nodes the parser already
produced - and every fact is frozen so that:

- the same query yields the same reasons on every evaluation
  (determinism);
- the reasons computed when a pending action is MINTED (from the original
  parse) recompute BYTE-IDENTICALLY when the approval is RESUMED (from the
  guard-verified, possibly rewritten SQL). The rewriter only ever injects
  WHERE conjuncts, adds or caps LIMITs, transplants a wrapper OFFSET and
  renames synonyms to canonical names - none of which can change a source
  count, a join count, a set-operation count, an OFFSET page count, a
  star count or a recursion count. The approval-resume drift check
  (increment 8) depends on exactly that invariance;
- a trigger can only ADD approval reasons, and approval reasons can only
  escalate a verdict to APPROVAL_REQUIRED - never relax one. Fail-safe.

The cost model is versioned (``COST_MODEL``): the formula is part of the
frozen contract, and any change to it must ship as a new model version so
mint-time and resume-time derivations inside one semguard version can
never disagree.

Known limits (deliberate): the estimate counts STRUCTURAL fan-out, never
data volume - a table's row count is unknowable from the AST by design
(no EXPLAIN, no database round-trip: the guard stays deterministic and
offline), and an aggregate cost gate can always be split into several
cheap requests (the trigger is per-statement; session-level rate limiting
is host infrastructure, not a semantic verdict). A WITH RECURSIVE carries
unbounded runtime iteration the AST cannot bound either; it is charged a
flat ``RECURSIVE_WEIGHT`` so ordinary ceilings cannot silently clear a
lone recursion. The write half of the statement-shape family (DML) cannot
exist on this read-only engine: writes are rejected fail-closed before
the policy layer ever runs.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlglot import exp

from semguard.contracts import ActorContext, GuardPolicy
from semguard.parser import ParsedQuery
from semguard.rules._common import catalog_sources

__all__ = [
    "COST_MODEL",
    "CostEstimate",
    "RECURSIVE_WEIGHT",
    "estimate_cost",
    "policy_reasons",
    "star_selects",
]

COST_MODEL = "v1"
RECURSIVE_WEIGHT = 10


@dataclass(frozen=True)
class CostEstimate:
    """Additive cost model v1.

    Every component is a non-negative integer derived from the scope
    tree, so the breakdown is auditable and the total reproducible. The
    approval reason carries all six numbers, and the approver never
    signs off a black-box escalation.
    """

    total: int
    sources: int
    joins: int
    setops: int
    offset_pages: int
    recursive_ctes: int


def estimate_cost(parsed: ParsedQuery) -> CostEstimate:
    """Estimate the structural cost of ``parsed`` (model v1, frozen).

    sources: one per catalog-table source OCCURRENCE, in every scope - a
    table read twice is two scans, and a CTE reference is not a catalog
    source (its reads are counted where the CTE body performs them).
    joins: one per join edge, in every scope.
    setops: one per set-operation CONTAINER scope (a UNION of N branches
    is one container; nested containers count each).
    offset_pages: for every scope's literal OFFSET, the pages of
    ``default_limit`` rows the database must produce and discard before
    the window starts. Dynamic OFFSETs never reach this point (the OFFSET
    rule rejects them fail-closed), and the literal is clamped at zero
    before the division.
    recursive_ctes: one per recursive working-table read (marked by the
    parser on the source: ``recursive_anchor_path``); each is charged
    ``RECURSIVE_WEIGHT`` in the total - the flat, documented minimum
    weight that keeps a default ceiling from clearing a recursion the
    AST cannot bound. The anchor branch's own same-named reference binds
    to the real table (PostgreSQL) and is counted as a plain source, not
    a recursion.
    """
    sources = sum(1 for _scope, _source, _table in catalog_sources(parsed))
    joins = sum(len(scope.joins) for scope in parsed.iter_scopes())
    setops = sum(
        1 for scope in parsed.iter_scopes() if isinstance(scope.node, exp.SetOperation)
    )
    offset_pages = 0
    default_limit = parsed.catalog.limits.default_limit
    for scope in parsed.iter_scopes():
        if scope.offset is not None and scope.offset.literal is not None:
            offset_pages += max(0, scope.offset.literal) // default_limit
    recursive_ctes = sum(
        1
        for scope in parsed.iter_scopes()
        for source in scope.sources
        if source.recursive_anchor_path is not None
    )
    total = sources + joins + setops + offset_pages + RECURSIVE_WEIGHT * recursive_ctes
    return CostEstimate(
        total=total,
        sources=sources,
        joins=joins,
        setops=setops,
        offset_pages=offset_pages,
        recursive_ctes=recursive_ctes,
    )


def star_selects(parsed: ParsedQuery) -> int:
    """Star selects anywhere in the tree (root, CTE or subquery)."""
    return sum(len(scope.stars) for scope in parsed.iter_scopes())


def policy_reasons(
    parsed: ParsedQuery, actor: ActorContext, policy: GuardPolicy
) -> tuple[str, ...]:
    """Deterministic approval reasons raised by the policy triggers.

    Fixed order (role, cost, star) so the tuple is reproducible; each
    reason is self-contained - it names the fact AND the config that
    fired. Byte-identical on the mint and resume paths for unchanged
    config and rewrites: the invariance contract of this module.
    """
    reasons: list[str] = []
    if policy.approval_roles and actor.role in policy.approval_roles:
        reasons.append(f"role {actor.role!r} is listed in the policy's approval roles")
    if policy.approval_cost_over is not None:
        estimate = estimate_cost(parsed)
        if estimate.total > policy.approval_cost_over:
            reasons.append(
                f"estimated cost {estimate.total} is over the policy ceiling "
                f"{policy.approval_cost_over} (cost model {COST_MODEL}: "
                f"{estimate.sources} catalog source(s), {estimate.joins} join(s), "
                f"{estimate.setops} set operation(s), {estimate.offset_pages} "
                f"OFFSET page(s), {estimate.recursive_ctes} recursive CTE(s) at "
                f"weight {RECURSIVE_WEIGHT})"
            )
    if policy.approval_on_star_select:
        stars = star_selects(parsed)
        if stars:
            reasons.append(
                f"the query contains {stars} star select(s) "
                "(unenumerated output columns)"
            )
    return tuple(reasons)
