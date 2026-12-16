"""R-FUNC-001: only allowlisted, read-only functions may run.

The parser collects every function call per scope with a canonical name;
the allowlist (see ``allowlist.py``) is the closed set that may execute.
Default deny covers known-dangerous calls (``dblink``, ``pg_sleep``,
``current_setting``), stateful ones (``nextval``, ``setval``) and unknown
ones (user-defined functions) alike: the guard never guesses intent from a
name it does not recognise.
"""

from semguard.contracts import ActorContext, RiskLevel, ViolationCode
from semguard.parser import ParsedQuery
from semguard.rules.allowlist import ALLOWED_FUNCTIONS
from semguard.rules.models import Outcome, violation

RULE_ID = "R-FUNC-001"


def check(parsed: ParsedQuery, actor: ActorContext) -> Outcome:
    out = Outcome()
    for scope in parsed.iter_scopes():
        forbidden = sorted({fu.name for fu in scope.functions if fu.name not in ALLOWED_FUNCTIONS})
        if forbidden:
            out.violations.append(
                violation(
                    ViolationCode.FORBIDDEN_FUNCTION,
                    RULE_ID,
                    f"scope {scope.path!r}: function(s) not on the allowlist: "
                    + ", ".join(forbidden),
                    "use allowlisted read-only functions only; ask the catalog owner "
                    "to review and allowlist a function you genuinely need",
                    location=scope.path,
                    risk=RiskLevel.HIGH,
                )
            )
    return out
