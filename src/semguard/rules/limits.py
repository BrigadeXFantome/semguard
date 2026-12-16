"""R-LIMIT-001: result guards on the outermost query.

The catalog's ``limits`` policy applies to the root scope's effective LIMIT
(the parser already adopts a parenthesised wrapper's LIMIT):

- no LIMIT      -> ``AddLimit`` intent (the rewriter adds the default);
- LIMIT n > max -> ``CapLimit`` intent (the rewriter caps it);
- LIMIT literal within the policy -> nothing to do;
- a dynamic LIMIT (parameter, expression) -> REJECT ``LIMIT_UNVERIFIABLE``:
  the guard cannot rewrite what it cannot read, and a resource guard that
  passes unverified is no guard (fail-closed).

Only the outermost query is guarded: inner LIMITs bound branches, not the
result the client receives.
"""

from semguard.contracts import ActorContext, RiskLevel, ViolationCode
from semguard.parser import ParsedQuery
from semguard.rules.models import AddLimit, CapLimit, Outcome, violation

RULE_ID = "R-LIMIT-001"


def check(parsed: ParsedQuery, actor: ActorContext) -> Outcome:
    out = Outcome()
    policy = parsed.catalog.limits
    limit = parsed.root.limit

    if limit is None:
        out.intents.append(
            AddLimit(
                rule_id=RULE_ID,
                description=f"add LIMIT {policy.default_limit} to the outermost query",
                risk=RiskLevel.LOW,
                value=policy.default_limit,
            )
        )
    elif limit.dynamic:
        out.violations.append(
            violation(
                ViolationCode.LIMIT_UNVERIFIABLE,
                RULE_ID,
                "the outermost LIMIT is not a literal integer, so semguard cannot "
                "verify it against the max_limit policy",
                f"send a literal LIMIT <= {policy.max_limit}, or no LIMIT at all "
                "(semguard adds the default)",
                location="root",
                risk=RiskLevel.MEDIUM,
            )
        )
    elif limit.literal is not None and limit.literal > policy.max_limit:
        out.intents.append(
            CapLimit(
                rule_id=RULE_ID,
                description=f"cap the outermost LIMIT at {policy.max_limit} "
                f"(asked {limit.literal})",
                risk=RiskLevel.LOW,
                value=policy.max_limit,
            )
        )
    return out
