"""Deterministic rule layer: parsed facts in, findings out.

``evaluate_rules(parsed, actor)`` runs every rule module in a fixed order
and returns a ``RuleReport``: violations (the engine folds them into a
REJECT), rewrite intents (the rewriter may apply them, verdict REWRITE) and
notes for the audit trace. The layer never decides a verdict and never
modifies SQL - that is the engine's (increment 6) and rewriter's (increment
5) job. Output ordering is fully deterministic for reproducible audits.
"""

from semguard.contracts import ActorContext, RuleViolation
from semguard.parser import ParsedQuery
from semguard.rules import functions, joins, limits, sensitivity, softdelete, tenant
from semguard.rules.models import (
    AddLimit,
    AddSoftDeleteFilter,
    AddTenantFilter,
    CapLimit,
    Outcome,
    RewriteIntent,
    RuleReport,
    violation,  # re-exported for rule modules
)

__all__ = [
    "AddLimit",
    "AddSoftDeleteFilter",
    "AddTenantFilter",
    "CapLimit",
    "RewriteIntent",
    "RuleReport",
    "evaluate_rules",
    "violation",
]

# Fixed order: isolation rules first (they produce the strongest verdicts'
# reasons), resource guards last. Order never changes the outcome, only the
# stable sort of the report.
_CHECKERS = (
    tenant.check,
    softdelete.check,
    sensitivity.check,
    joins.check,
    functions.check,
    limits.check,
)


def evaluate_rules(parsed: ParsedQuery, actor: ActorContext) -> RuleReport:
    """Run every rule module and merge the findings deterministically."""
    violations: list[RuleViolation] = []
    intents: list[RewriteIntent] = []
    notes: list[str] = []
    for checker in _CHECKERS:
        outcome: Outcome = checker(parsed, actor)
        violations.extend(outcome.violations)
        intents.extend(outcome.intents)
        notes.extend(outcome.notes)
    violations.sort(key=lambda v: (v.code.value, v.rule_id, v.location or "", v.message))
    intents.sort(key=_intent_sort_key)
    return RuleReport(tuple(violations), tuple(intents), tuple(notes))


def _intent_sort_key(intent: RewriteIntent) -> tuple[str, str, str]:
    if isinstance(intent, (AddTenantFilter, AddSoftDeleteFilter)):
        return (intent.rule_id, intent.scope_path, intent.source_key)
    return (intent.rule_id, "", "")
