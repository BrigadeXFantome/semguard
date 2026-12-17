"""semguard: pre-flight semantic guard for AI agents."""

from semguard.contracts import (
    ActorContext,
    AuditTrace,
    Clarification,
    ClarificationOption,
    GuardPolicy,
    PendingAction,
    ProposedQuery,
    RewriteChange,
    RewriteKind,
    RiskLevel,
    RuleViolation,
    Sensitivity,
    Verdict,
    VerdictStatus,
    ViolationCode,
    max_risk,
)
from semguard.engine import evaluate

__all__ = [
    "ActorContext",
    "AuditTrace",
    "Clarification",
    "ClarificationOption",
    "GuardPolicy",
    "PendingAction",
    "ProposedQuery",
    "RewriteChange",
    "RewriteKind",
    "RiskLevel",
    "RuleViolation",
    "Sensitivity",
    "Verdict",
    "VerdictStatus",
    "ViolationCode",
    "evaluate",
    "max_risk",
]

__version__ = "0.1.0.dev0"
