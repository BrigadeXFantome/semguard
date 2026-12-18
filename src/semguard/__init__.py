"""semguard: pre-flight semantic guard for AI agents."""

from semguard.approval import ApprovalAuthority, ApprovalKey
from semguard.contracts import (
    ActorContext,
    ApprovalDecision,
    ApprovalSubmission,
    ApproverContext,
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
from semguard.engine import evaluate, evaluate_approval

__all__ = [
    "ActorContext",
    "ApprovalAuthority",
    "ApprovalDecision",
    "ApprovalKey",
    "ApprovalSubmission",
    "ApproverContext",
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
    "evaluate_approval",
    "max_risk",
]

__version__ = "0.1.0"
