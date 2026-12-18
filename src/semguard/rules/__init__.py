"""Deterministic rule layer: parsed facts in, findings out.

``evaluate_rules(parsed, actor)`` runs every rule module in a fixed order
and returns a ``RuleReport``: violations (the engine folds them into a
REJECT), rewrite intents (the rewriter may apply them, verdict REWRITE),
clarification findings (verdict CLARIFY) and notes for the audit trace.
The layer never decides a verdict and never modifies SQL - that is the
engine's (increment 6) and rewriter's (increment 5) job. Output ordering
is fully deterministic for reproducible audits.
"""

from semguard.contracts import ActorContext, RuleViolation
from semguard.parser import ParsedQuery
from semguard.rules import (
    ambiguity,
    functions,
    joins,
    limits,
    offset,
    sensitivity,
    softdelete,
    synonyms,
    tenant,
)
from semguard.rules.models import (
    AddLimit,
    AddSoftDeleteFilter,
    AddTenantFilter,
    CapLimit,
    ClarifyFinding,
    Outcome,
    RenameTable,
    RewriteIntent,
    RuleReport,
    violation,  # re-exported for rule modules
)

__all__ = [
    "AddLimit",
    "AddSoftDeleteFilter",
    "AddTenantFilter",
    "CapLimit",
    "ClarifyFinding",
    "RenameTable",
    "RewriteIntent",
    "RuleReport",
    "evaluate_rules",
    "violation",
]

# Fixed order: isolation rules first (they produce the strongest verdicts'
# reasons), resource guards, then the ambiguity detectors last (the softest
# signal: a violation or an approval always outranks a question). Order
# never changes the outcome, only the stable sort of the report.
_CHECKERS = (
    tenant.check,
    softdelete.check,
    sensitivity.check,
    joins.check,
    functions.check,
    limits.check,
    offset.check,
    synonyms.check,
    ambiguity.check,
)


def evaluate_rules(parsed: ParsedQuery, actor: ActorContext) -> RuleReport:
    """Run every rule module and merge the findings deterministically."""
    violations: list[RuleViolation] = []
    intents: list[RewriteIntent] = []
    notes: list[str] = []
    clarifications: list[ClarifyFinding] = []
    for checker in _CHECKERS:
        outcome: Outcome = checker(parsed, actor)
        violations.extend(outcome.violations)
        intents.extend(outcome.intents)
        notes.extend(outcome.notes)
        clarifications.extend(outcome.clarifications)
    violations.sort(key=lambda v: (v.code.value, v.rule_id, v.location or "", v.message))
    intents.sort(key=_intent_sort_key)
    # R-AMB (column readings) sorts before R-CART (join questions): a query
    # whose references are unresolved cannot be discussed at the join level
    # yet, so the column question is asked first. The engine folds one
    # question per submission (turn-based) and notes the rest in the trace.
    clarifications.sort(key=lambda c: (c.rule_id, c.question))
    return RuleReport(
        violations=tuple(violations),
        intents=tuple(intents),
        notes=tuple(notes),
        clarifications=tuple(clarifications),
    )


def _intent_sort_key(intent: RewriteIntent) -> tuple[str, str, str]:
    if isinstance(intent, (AddTenantFilter, AddSoftDeleteFilter, RenameTable)):
        return (intent.rule_id, intent.scope_path, intent.source_key)
    return (intent.rule_id, "", "")
