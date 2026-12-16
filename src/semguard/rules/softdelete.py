"""R-SOFTDEL-001: soft-deleted rows stay hidden unless explicitly requested.

For every scope reading a catalog table with a ``soft_delete_column``, a
top-level ``<source>.<col> IS NULL`` conjunct must enforce the convention
(WHERE always qualifies; ON conjuncts qualify in the positions that filter
that source's rows, like the tenant rule).

Fail-closed classification of anything else touching the soft-delete column:
- ``IS NOT NULL``, any other operator, a negation, or an OR-nested IS NULL ->
  REJECT ``SOFT_DELETE_TAMPER`` (the agent deliberately weakened the
  convention or asked for deleted rows);
- no predicate at all, or an IS NULL stuck at a non-filtering ON position ->
  ``AddSoftDeleteFilter`` intent (the rewriter adds the IS NULL conjunct).

The rule applies to every table declaring the convention, tenant or global.
"""

from semguard.contracts import ActorContext, RiskLevel, ViolationCode
from semguard.parser import ParsedQuery, PredicateFact, ScopeNode
from semguard.rules._common import catalog_sources, facts_targeting, on_position_filters
from semguard.rules.models import AddSoftDeleteFilter, Outcome, violation

RULE_ID = "R-SOFTDEL-001"


def check(parsed: ParsedQuery, actor: ActorContext) -> Outcome:
    out = Outcome()
    facts = [fact for scope in parsed.iter_scopes() for fact in scope.predicates]
    for scope, source, table in catalog_sources(parsed):
        if table.soft_delete_column is None:
            continue
        column = table.soft_delete_column
        matched = facts_targeting(facts, scope, source, column)
        tampered: list[str] = []
        valid = False
        for fact in matched:
            state = _classify(fact, scope)
            if state == "valid":
                valid = True
            elif state == "tamper":
                tampered.append(fact.written)
        if tampered:
            out.violations.append(
                violation(
                    ViolationCode.SOFT_DELETE_TAMPER,
                    RULE_ID,
                    f"scope {scope.path!r}: {source.key}.{column} is compared or weakened by "
                    f"{', '.join(sorted(set(tampered)))}; the soft-delete convention must be "
                    "enforced with a top-level IS NULL conjunct",
                    f"drop the offending predicate and filter {source.key}.{column} IS NULL",
                    location=scope.path,
                    risk=RiskLevel.MEDIUM,
                )
            )
        elif not valid:
            out.intents.append(
                AddSoftDeleteFilter(
                    rule_id=RULE_ID,
                    description=f"add {source.key}.{column} IS NULL "
                    f"to scope {scope.path!r} (reads {source.name})",
                    risk=RiskLevel.LOW,
                    scope_path=scope.path,
                    source_key=source.key,
                    column=column,
                )
            )
    return out


def _classify(fact: PredicateFact, scope: ScopeNode) -> str:
    """One of: valid / tamper / absent."""
    if fact.op == "is_null" and not fact.negated:
        if not fact.top_level:
            return "tamper"  # OR-nested: deleted rows can slip through
        if fact.clause == "where":
            return "valid"
        if fact.clause == "join.on" and fact.join_index is not None:
            if fact.join_index >= len(scope.joins):
                return "tamper"
            if on_position_filters(scope.joins[fact.join_index], fact.source_key):
                return "valid"
        return "absent"  # present but at a non-filtering position
    return "tamper"  # IS NOT NULL, or any other operator on the column
