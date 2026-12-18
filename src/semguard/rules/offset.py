"""R-OFFSET-001: every scope's OFFSET is a bound the guard can read.

An OFFSET does not bound a result - it positions it. ``LIMIT 100 OFFSET
500000`` reads a window half a million rows deep, and a derived table
(``FROM (SELECT ... OFFSET ...)``) positions the client's window exactly
like an outermost OFFSET does. So unlike the LIMIT rule (outermost scope
only - an inner LIMIT merely bounds a branch), this rule checks the fact
on EVERY scope: root, CTE bodies, derived tables, subqueries and set
branches, wrapper-adopted offsets included.

Verdict outcomes (the rule itself only emits violations - REJECT-only by
design):

- literal within ``limits.max_offset``        -> nothing to do (OFFSET 0
  is the identity and always passes);
- literal beyond the policy                   -> REJECT ``OFFSET_TOO_DEEP``:
  capping is NOT an option here. A cap would move the window and change
  which rows the actor receives, and semguard only ever rewrites
  restrictively - the deep-window intent is refused, with the policy
  bound spelled out;
- dynamic (parameter, expression, sign)      -> REJECT ``OFFSET_UNVERIFIABLE``
  - a bound the guard cannot read is no bound (fail-closed, same line as
  ``LIMIT_UNVERIFIABLE``).

Known, deliberate limits (see the README decisions log): OFFSETs on
several scopes compose additively, so a query may stack
``max_offset``-deep hops (each individually verified); and keyset
pagination (``WHERE id > x``) positions windows without any OFFSET and is
indistinguishable from legitimate filtering by a syntactic guard. Both
are documented freezes, not accidents.
"""

from semguard.contracts import ActorContext, RiskLevel, ViolationCode
from semguard.parser import ParsedQuery
from semguard.rules.models import Outcome, violation

RULE_ID = "R-OFFSET-001"


def check(parsed: ParsedQuery, actor: ActorContext) -> Outcome:
    out = Outcome()
    policy = parsed.catalog.limits.max_offset
    for scope in parsed.iter_scopes():
        offset = scope.offset
        if offset is None:
            continue
        if offset.dynamic:
            out.violations.append(
                violation(
                    ViolationCode.OFFSET_UNVERIFIABLE,
                    RULE_ID,
                    f"the OFFSET of scope {scope.path!r} is not a literal integer, "
                    "so semguard cannot verify the window position",
                    "send a literal integer OFFSET <= "
                    f"{policy} (or none at all), on this scope",
                    location=scope.path,
                    risk=RiskLevel.MEDIUM,
                )
            )
        elif offset.literal is not None and offset.literal > policy:
            out.violations.append(
                violation(
                    ViolationCode.OFFSET_TOO_DEEP,
                    RULE_ID,
                    f"the OFFSET of scope {scope.path!r} is {offset.literal}, deeper "
                    f"than the max_offset policy ({policy})",
                    f"send an OFFSET <= {policy} on this scope, or drop it",
                    location=scope.path,
                    risk=RiskLevel.MEDIUM,
                )
            )
    return out
