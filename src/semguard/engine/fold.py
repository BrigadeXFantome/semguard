"""Signal folding: the single place verdict precedence is defined.

The pipeline collects typed signals (rule violations, approval reasons,
a clarification, applied changes) and this module reduces them to one
exclusive ``VerdictStatus``, in a fixed, test-exhausted order:

    REJECT > APPROVAL_REQUIRED > CLARIFY > REWRITE > ALLOW

Rationale for the order:
- a violation always wins: no rewrite, approval or question can repair a
  query the rules refused (fail-closed first);
- approval outranks clarification and rewriting: when a human must sign
  off, asking the agent a question first would only delay the sign-off;
- a clarification outranks a rewrite: rewriting an ambiguous query bakes
  the wrong reading of the request into SQL;
- only a signal-free query is returned as-is.

V0.1 pipeline signals: violations, approval reasons (bypass_tenant) and
changes. Since increment 7 the clarification slot is fed by the rule
layer's ambiguity detectors (R-AMB-001, R-CART-001); the precedence above
was frozen by unit tests one increment early, so the detectors dropped
into a decision order that never changed under them.
"""

from __future__ import annotations

from dataclasses import dataclass

from semguard.contracts import (
    Clarification,
    RewriteChange,
    RuleViolation,
    VerdictStatus,
)


@dataclass(frozen=True)
class DecisionSignals:
    """Typed inputs of the fold. Empty everything means ALLOW."""

    violations: tuple[RuleViolation, ...] = ()
    approval_reasons: tuple[str, ...] = ()
    clarification: Clarification | None = None
    changes: tuple[RewriteChange, ...] = ()


def fold_decision(signals: DecisionSignals) -> VerdictStatus:
    """Reduce the signals to one exclusive status (precedence above)."""
    if signals.violations:
        return VerdictStatus.REJECT
    if signals.approval_reasons:
        return VerdictStatus.APPROVAL_REQUIRED
    if signals.clarification is not None:
        return VerdictStatus.CLARIFY
    if signals.changes:
        return VerdictStatus.REWRITE
    return VerdictStatus.ALLOW
