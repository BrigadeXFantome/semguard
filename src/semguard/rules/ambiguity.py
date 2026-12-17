"""R-AMB-001: unresolved references become questions, never silent guesses.

The parser (increment 7) records every reference it cannot resolve to a
single reading as an ``AmbiguousColumn`` fact and keeps analysing with the
worst-case lineage (every candidate analysed as if read). This rule
converts each fact into a ``ClarifyFinding`` whose options are the verified
candidate readings: a real FROM source (or select-list position) and,
through CTE chains, the ultimate catalog columns it would read.

The verdict outcome is CLARIFY: the query never executes as-is. Harder
signals outrank it - if any candidate column violates a rule (a PII column
the actor may not read, an undeclared blend), the engine folds the REJECT
first: the guard refuses what it cannot resolve, exactly like a database
engine would, but with the reason spelled out and a way forward.

An ambiguity inside an equi-join predicate cannot silently weaken the join
checks either: the parser excludes ambiguous-sided equalities from the
connectivity graph (they prove nothing), so the missing declaration or
connection is re-examined once the reference is qualified.
"""

from semguard.contracts import ActorContext, RiskLevel
from semguard.parser import AmbiguityCandidate, AmbiguousColumn, ParsedQuery
from semguard.rules.models import ClarifyFinding, ClarifyOption, Outcome

RULE_ID = "R-AMB-001"


def check(parsed: ParsedQuery, actor: ActorContext) -> Outcome:
    """Emit one finding per recorded ambiguity fact (facts, never verdicts)."""
    out = Outcome()
    for scope in parsed.iter_scopes():
        for fact in scope.ambiguities:
            out.clarifications.append(_finding(scope.path, fact))
    return out


def _finding(scope_path: str, fact: AmbiguousColumn) -> ClarifyFinding:
    """Build the question and its catalog-verified options for one fact."""
    options = tuple(_option(candidate) for candidate in fact.candidates)
    if len(options) < 2 or len({o.key for o in options}) != len(options):
        # A finding that cannot be asked compliantly is a guard bug: raise,
        # and the engine's blanket handler turns it into an INTERNAL_ERROR
        # REJECT (fail-closed) instead of letting the query through.
        raise ValueError(
            f"scope {scope_path!r}: ambiguity {fact.written!r} cannot be asked "
            f"({len(options)} option(s)); this is a semguard bug; please report it"
        )
    question = (
        f"scope {scope_path!r}: the reference {fact.written!r} in the {fact.clause} "
        f"clause is ambiguous - it matches {len(fact.candidates)} readings; which "
        "one did you mean? (the query is suspended until the reference is qualified)"
    )
    return ClarifyFinding(
        rule_id=RULE_ID,
        question=question,
        options=options,
        risk=RiskLevel.MEDIUM,
    )


def _option(candidate: AmbiguityCandidate) -> ClarifyOption:
    """One candidate reading, with the catalog columns it would read."""
    lineage = ", ".join(str(column) for column in candidate.catalog_columns)
    description = (
        f"reads {lineage}" if lineage else "reads no catalog column (computed value)"
    )
    return ClarifyOption(
        key=candidate.key,
        label=f"{candidate.key} ({candidate.detail})",
        description=description,
    )
