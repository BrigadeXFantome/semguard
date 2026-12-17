"""Increment 6: the decision engine.

``evaluate(proposal, catalog, policy=None)`` runs the full pipeline -
parse, rules, rewrite, verification loop - and folds the signals into one
exclusive ``Verdict`` with a complete audit trace. It never raises and
never returns a verdict whose ``sql`` the guard did not fully verify.
"""

from semguard.contracts import GuardPolicy, Verdict
from semguard.engine.pipeline import evaluate

__all__ = ["GuardPolicy", "Verdict", "evaluate"]
