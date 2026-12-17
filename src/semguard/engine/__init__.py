"""Increment 6: the decision engine. Increment 8: the approval resume gate.

``evaluate(proposal, catalog, policy=None, *, authority=None)`` runs the full
pipeline - parse, rules, rewrite, verification loop - and folds the signals
into one exclusive ``Verdict`` with a complete audit trace. It never raises
and never returns a verdict whose ``sql`` the guard did not fully verify.
With an ``authority``, an APPROVAL_REQUIRED verdict additionally carries a
signed approval record (token + expiry) in its pending action.

``evaluate_approval(proposal, submission, catalog, policy=None, *,
authority=...)`` resolves a human decision on that record: the only path
through which an approved action becomes executable SQL.
"""

from semguard.approval import ApprovalAuthority, ApprovalKey
from semguard.contracts import (
    ApprovalSubmission,
    GuardPolicy,
    Verdict,
)
from semguard.engine.approval import evaluate_approval
from semguard.engine.pipeline import evaluate

__all__ = [
    "ApprovalAuthority",
    "ApprovalKey",
    "ApprovalSubmission",
    "GuardPolicy",
    "Verdict",
    "evaluate",
    "evaluate_approval",
]
