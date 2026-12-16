"""R-PII-001 / R-SENS-001 / R-STAR-001: sensitivity of everything actually read.

The parser resolves every column to its ultimate catalog lineage, so this
rule sees through CTE renames, derived tables, UNION branches and CASE
wrappers. For every column read:

- an explicitly named column the actor may not read -> REJECT ``PII_DENIED``
  (pii) or ``SENSITIVE_COLUMN_DENIED`` (restricted), aggregated in one
  violation per sensitivity;
- a star expansion that would expose such a column -> REJECT
  ``SELECT_STAR_SENSITIVE`` (distinct code: the agent-facing fix is to stop
  selecting ``*``, not to drop a column it deliberately asked for);
- ``COUNT(*)`` reads no column values, so it never triggers the rule (the
  underlying reads, if any, are recorded as uses in their own scopes).

The rule needs the actor's flags (``pii_allowed`` / ``restricted_allowed``)
only; ``bypass_tenant`` is irrelevant here - bypassing tenant isolation does
not grant sensitivity.
"""

from sqlglot import exp

from semguard.contracts import ActorContext, RiskLevel, Sensitivity, ViolationCode
from semguard.parser import CatalogColumn, ParsedQuery
from semguard.rules.models import Outcome, violation

RULE_ID_PII = "R-PII-001"
RULE_ID_SENS = "R-SENS-001"
RULE_ID_STAR = "R-STAR-001"


def check(parsed: ParsedQuery, actor: ActorContext) -> Outcome:
    out = Outcome()
    catalog = parsed.catalog

    def sensitivity_of(column: CatalogColumn) -> Sensitivity:
        definition = catalog.column(column.table, column.column)
        return definition.sensitivity if definition is not None else Sensitivity.INTERNAL

    def unreadable(lineage: tuple[CatalogColumn, ...]) -> list[CatalogColumn]:
        return sorted({cc for cc in lineage if not actor.may_read(sensitivity_of(cc))}, key=str)

    denied_pii: set[CatalogColumn] = set()
    denied_restricted: set[CatalogColumn] = set()
    for scope in parsed.iter_scopes():
        for use in scope.columns:
            if isinstance(use.node, exp.Star):
                continue  # star reads go through the dedicated rule below
            for cc in unreadable(use.catalog_columns):
                if sensitivity_of(cc) is Sensitivity.PII:
                    denied_pii.add(cc)
                else:
                    denied_restricted.add(cc)

        for star in scope.stars:
            if star.count_only:
                continue
            exposed: list[str] = []
            for name, lineage in zip(star.expanded, star.expanded_lineage, strict=True):
                bad = unreadable(lineage)
                if bad:
                    exposed.append(", ".join(f"{cc}" for cc in bad) + f" (as {name})")
            if exposed:
                out.violations.append(
                    violation(
                        ViolationCode.SELECT_STAR_SENSITIVE,
                        RULE_ID_STAR,
                        f"scope {scope.path!r}: a star expansion would expose column(s) the "
                        f"actor may not read: {'; '.join(sorted(exposed))}",
                        "select explicit columns, or exclude the sensitive ones with "
                        "* EXCEPT (...) naming all of them",
                        location=scope.path,
                        risk=RiskLevel.HIGH,
                    )
                )

    if denied_pii:
        out.violations.append(
            violation(
                ViolationCode.PII_DENIED,
                RULE_ID_PII,
                "the actor may not read PII column(s): "
                + ", ".join(str(cc) for cc in sorted(denied_pii, key=str)),
                "drop the columns from the query, or have the operator grant pii_allowed",
                risk=RiskLevel.HIGH,
            )
        )
    if denied_restricted:
        out.violations.append(
            violation(
                ViolationCode.SENSITIVE_COLUMN_DENIED,
                RULE_ID_SENS,
                "the actor may not read RESTRICTED column(s): "
                + ", ".join(str(cc) for cc in sorted(denied_restricted, key=str)),
                "drop the columns from the query, or have the operator grant restricted_allowed",
                risk=RiskLevel.HIGH,
            )
        )
    return out
