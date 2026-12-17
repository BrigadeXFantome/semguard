"""LIMIT intents: add the policy default, or cap an oversized literal.

Only the outermost node matters (``ParsedQuery.statement``: the SELECT or
set operation). Inner LIMITs bound branches and are none of this module's
business. A parenthesised wrapper's LIMIT was adopted by the parser as the
root limit but is not attached to the unwrapped statement, so capping may
legitimately *attach* a fresh LIMIT - that is still strictly restrictive.
"""

from __future__ import annotations

from sqlglot import exp

from semguard.rewriter.errors import RewriteError
from semguard.rules.models import AddLimit, CapLimit

LimitIntent = AddLimit | CapLimit


def apply_limit(root: exp.Expression, intent: LimitIntent) -> None:
    """Attach or replace the outermost LIMIT on ``root`` (in place)."""
    if not isinstance(root, (exp.Select, exp.SetOperation)):
        raise RewriteError(
            f"the outermost node is a {type(root).__name__}, which carries no LIMIT clause",
            "this is a semguard bug; please report it",
            "root",
        )
    if intent.value < 1:
        raise RewriteError(
            f"limit intent asks for {intent.value}, which is not a positive row count",
            "limit intents must carry the catalog's policy value",
            "root",
        )

    existing = root.args.get("limit")
    if isinstance(existing, exp.Limit):
        if isinstance(intent, AddLimit):
            # A default-limit intent on a query that already bounds itself
            # would risk RELAXING it (e.g. LIMIT 10 -> LIMIT 100); the rules
            # never emit this, so treat it as a forged call.
            raise RewriteError(
                "add-default LIMIT intent but the query already has a LIMIT",
                "only an absent or oversized LIMIT is rewritten",
                "root",
            )
        # Replace only the count expression: a sibling OFFSET survives.
        existing.set("expression", exp.Literal.number(intent.value))
    else:
        # No LIMIT attached to the outermost node: add one. For CapLimit
        # this is the parenthesised-wrapper case (the adopted limit lived
        # on the dropped wrapper); for AddLimit the query simply had none.
        root.set("limit", exp.Limit(expression=exp.Literal.number(intent.value)))
