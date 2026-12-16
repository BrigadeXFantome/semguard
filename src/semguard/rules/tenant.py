"""R-TENANT-001: tenant isolation is verified per read, per scope.

For every scope that directly reads a tenant-scoped catalog table, the
actor's tenant must be enforced there by a **verifiable** predicate: a
top-level conjunct ``<source>.<tenant_col> = <literal>`` matching the actor's
tenant. WHERE conjuncts always qualify (they filter the final rows); ON
conjuncts qualify only in the positions that filter that source's rows
(see ``_common.on_position_filters``).

Fail-closed classification of anything else touching the tenant column:
- a different literal  -> REJECT ``TENANT_MISMATCH`` (CRITICAL);
- OR-nested / negated / non-literal RHS / other operators / IN / wrong ON
  side -> REJECT ``TENANT_UNVERIFIABLE`` (the agent attempted something the
  guard cannot verify, so it must not pass);
- no predicate at all  -> ``AddTenantFilter`` intent (the rewriter adds the
  literal filter; verdict REWRITE).

Predicates in HAVING/QUALIFY are invisible to this rule (the parser only
collects WHERE/ON facts): they count as absent, and the intent fixes the
query. ``bypass_tenant`` skips every check and records a note for the audit
trace (the engine flags it HIGH).
"""

from semguard.contracts import ActorContext, RiskLevel, ViolationCode
from semguard.parser import ParsedQuery, PredicateFact, ScopeNode
from semguard.rules._common import (
    catalog_sources,
    facts_targeting,
    on_position_filters,
)
from semguard.rules.models import AddTenantFilter, Outcome, violation

RULE_ID = "R-TENANT-001"


def check(parsed: ParsedQuery, actor: ActorContext) -> Outcome:
    out = Outcome()
    if actor.bypass_tenant:
        tables = sorted(
            {
                source.name
                for _scope, source, table in catalog_sources(parsed)
                if table.scope == "tenant" and source.name is not None
            }
        )
        if tables:
            out.notes.append(
                f"{RULE_ID}: bypass_tenant is set; tenant isolation NOT verified for: "
                + ", ".join(tables)
            )
        return out

    facts = [fact for scope in parsed.iter_scopes() for fact in scope.predicates]
    tenant_value = str(actor.tenant_id)
    for scope, source, table in catalog_sources(parsed):
        if table.scope != "tenant" or table.tenant_column is None:
            continue
        column = table.tenant_column
        matched = facts_targeting(facts, scope, source, column)
        statuses = [_classify(fact, scope, tenant_value) for fact in matched]
        wrong = sorted(
            {f.written for f, s in zip(matched, statuses, strict=True) if s == "mismatch"}
        )
        opaque = sorted(
            {f.written for f, s in zip(matched, statuses, strict=True) if s == "unverifiable"}
        )

        if "mismatch" in statuses:
            out.violations.append(
                violation(
                    ViolationCode.TENANT_MISMATCH,
                    RULE_ID,
                    f"scope {scope.path!r}: {source.key!r} (table {source.name}) filters "
                    f"{column} to another tenant in {', '.join(wrong)}, "
                    f"but the actor tenant is {tenant_value!r}",
                    f"compare {column} to the actor's tenant value ({tenant_value!r})",
                    location=scope.path,
                    risk=RiskLevel.CRITICAL,
                )
            )
        elif "unverifiable" in statuses:
            out.violations.append(
                violation(
                    ViolationCode.TENANT_UNVERIFIABLE,
                    RULE_ID,
                    f"scope {scope.path!r}: the tenant filter on {source.key}.{column} is not "
                    f"a verifiable literal equality ({', '.join(opaque)}); OR-nested, "
                    "negated, parameterised, function or subquery filters cannot prove "
                    "isolation",
                    f"add a top-level WHERE conjunct {source.key}.{column} = "
                    f"{tenant_value!r} (literal)",
                    location=scope.path,
                    risk=RiskLevel.HIGH,
                )
            )
        elif "valid" not in statuses:
            out.intents.append(
                AddTenantFilter(
                    rule_id=RULE_ID,
                    description=f"add {source.key}.{column} = {tenant_value!r} "
                    f"to scope {scope.path!r} (reads {source.name})",
                    risk=RiskLevel.LOW,
                    scope_path=scope.path,
                    source_key=source.key,
                    column=column,
                    value=tenant_value,
                )
            )
    return out


def _classify(fact: PredicateFact, scope: ScopeNode, tenant_value: str) -> str:
    """One of: valid / mismatch / unverifiable / absent."""
    if fact.negated or not fact.top_level:
        return "unverifiable"
    if fact.op != "eq" or fact.rhs_kind != "literal":
        return "unverifiable"
    if fact.clause == "where":
        matches = fact.rhs_value == tenant_value
        return "valid" if matches else "mismatch"
    if fact.clause != "join.on" or fact.join_index is None:
        return "unverifiable"  # defensive: parser only emits where/join.on
    if fact.join_index >= len(scope.joins):
        return "unverifiable"
    if not on_position_filters(scope.joins[fact.join_index], fact.source_key):
        return "absent"  # present but at a non-filtering position: rewrite adds WHERE
    matches = fact.rhs_value == tenant_value
    return "valid" if matches else "mismatch"
