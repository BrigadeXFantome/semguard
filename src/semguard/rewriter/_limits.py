"""LIMIT intents: add the policy default, or cap an oversized literal.

Only the outermost node matters (``ParsedQuery.statement``: the SELECT or
set operation). Inner LIMITs bound branches and are none of this module's
business. A parenthesised wrapper's LIMIT was adopted by the parser as the
root limit but is not attached to the unwrapped statement, so capping may
legitimately *attach* a fresh LIMIT - that is still strictly restrictive.

Returns the exact ``(before, after)`` SQL fragments of the LIMIT clause
(printed by sqlglot from the mutated node, same dialect rules as the final
generation): ``before`` is None when the clause was added from nothing. An
OFFSET lives on the SELECT, not inside the Limit node, so the fragments
stay focused on the count and the offset survives untouched in the output.
"""

from __future__ import annotations

from sqlglot import exp

from semguard.rewriter.errors import RewriteError
from semguard.rules.models import AddLimit, CapLimit

LimitIntent = AddLimit | CapLimit


def apply_limit(root: exp.Expression, intent: LimitIntent, dialect: str) -> tuple[str | None, str]:
    """Attach or replace the outermost LIMIT on ``root`` (in place).

    Returns ``(before, after)``: the exact SQL text of the LIMIT clause
    before and after the change, for the audit trace.
    """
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
        before = existing.sql(dialect=dialect)
        existing.set("expression", exp.Literal.number(intent.value))
        return before, existing.sql(dialect=dialect)
    # No LIMIT attached to the outermost node: add one. For CapLimit
    # this is the parenthesised-wrapper case (the adopted limit lived
    # on the dropped wrapper); for AddLimit the query simply had none.
    node = exp.Limit(expression=exp.Literal.number(intent.value))
    root.set("limit", node)
    return None, node.sql(dialect=dialect)
