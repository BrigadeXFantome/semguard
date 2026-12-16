"""R-JOIN-001 / R-CART-001: joins are declared, and sources stay connected.

Two independent checks:

1. **Declared joins** (FORBIDDEN_JOIN, HIGH): every equality between two
   columns of two different catalog tables must be declared in the catalog
   (direction-insensitive), whatever the position - a join hidden in a WHERE
   or behind a CTE is still a data blend. Self-joins (same table twice) are
   always allowed: they cross no boundary the tenant rule does not already
   enforce per alias. An equality whose lineage cannot be resolved (opaque
   CTE output) is rejected fail-closed.

2. **Connectivity** (CARTESIAN_JOIN, MEDIUM): in every scope with two or
   more sources, the sources must form one connected graph through
   top-level equality predicates (ON, WHERE or USING). Comma joins without
   predicates, CROSS JOINs, theta joins (``>``, ``<``...) and OR-nested
   equalities leave sources disconnected -> rejected as row explosions.
   Correlated outer sources do not count: they are checked in their own
   scope.
"""

from semguard.contracts import ActorContext, RiskLevel, ViolationCode
from semguard.parser import CatalogColumn, ParsedQuery
from semguard.rules.models import Outcome, violation

RULE_ID_JOIN = "R-JOIN-001"
RULE_ID_CART = "R-CART-001"

_JOIN_ORIGINS = frozenset({"on", "where", "using"})


def check(parsed: ParsedQuery, actor: ActorContext) -> Outcome:
    out = Outcome()
    _check_declarations(parsed, out)
    _check_connectivity(parsed, out)
    return out


def _check_declarations(parsed: ParsedQuery, out: Outcome) -> None:
    catalog = parsed.catalog
    for scope in parsed.iter_scopes():
        for edge in scope.equi_predicates:
            if edge.origin not in _JOIN_ORIGINS:
                continue
            if not edge.left_catalog or not edge.right_catalog:
                out.violations.append(
                    violation(
                        ViolationCode.FORBIDDEN_JOIN,
                        RULE_ID_JOIN,
                        f"scope {scope.path!r}: the equality {edge.left_key}."
                        f"{edge.left_column} = {edge.right_key}.{edge.right_column} "
                        "cannot be resolved to catalog columns (opaque lineage)",
                        "join on plain table or CTE columns with resolvable lineage",
                        location=scope.path,
                        risk=RiskLevel.HIGH,
                    )
                )
                continue
            forbidden: list[tuple[CatalogColumn, CatalogColumn]] = []
            seen: set[tuple[CatalogColumn, CatalogColumn]] = set()
            for left in edge.left_catalog:
                for right in edge.right_catalog:
                    pair = (left, right)
                    if left.table == right.table or pair in seen:
                        continue  # self-join: always allowed
                    seen.add(pair)
                    if not catalog.is_join_allowed(
                        left.table, left.column, right.table, right.column
                    ):
                        forbidden.append(pair)
            if forbidden:
                written = ", ".join(
                    f"{left_cc} = {right_cc}" for left_cc, right_cc in sorted(forbidden, key=str)
                )
                out.violations.append(
                    violation(
                        ViolationCode.FORBIDDEN_JOIN,
                        RULE_ID_JOIN,
                        f"scope {scope.path!r}: undeclared column pair(s): {written}; "
                        "only joins declared in the catalog may blend tables",
                        "join on a declared pair, or ask the catalog owner to declare it",
                        location=scope.path,
                        risk=RiskLevel.HIGH,
                    )
                )


def _check_connectivity(parsed: ParsedQuery, out: Outcome) -> None:
    for scope in parsed.iter_scopes():
        keys = [source.key for source in scope.sources]
        if len(keys) < 2:
            continue
        adjacency: dict[str, set[str]] = {key: set() for key in keys}
        for edge in scope.equi_predicates:
            if edge.origin not in _JOIN_ORIGINS or not edge.top_level:
                continue
            if edge.left_scope_path != scope.path or edge.right_scope_path != scope.path:
                continue  # correlated side: belongs to the outer scope's check
            if edge.left_key in adjacency and edge.right_key in adjacency:
                adjacency[edge.left_key].add(edge.right_key)
                adjacency[edge.right_key].add(edge.left_key)
        reached = {keys[0]}
        queue = [keys[0]]
        while queue:
            for neighbour in adjacency[queue.pop()]:
                if neighbour not in reached:
                    reached.add(neighbour)
                    queue.append(neighbour)
        disconnected = [key for key in keys if key not in reached]
        if disconnected:
            out.violations.append(
                violation(
                    ViolationCode.CARTESIAN_JOIN,
                    RULE_ID_CART,
                    f"scope {scope.path!r}: source(s) {', '.join(sorted(disconnected))} are "
                    "not connected to the rest by any top-level equality predicate "
                    "(comma/CROSS join, theta join or OR-nested equality)",
                    "join every source on a declared key pair, or split the query",
                    location=scope.path,
                    risk=RiskLevel.MEDIUM,
                )
            )
