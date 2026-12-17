import copy
from pathlib import Path

import pytest

from semguard.catalog import SemanticCatalog, load_catalog, load_catalog_from_dict
from semguard.contracts import ActorContext, GuardPolicy, ProposedQuery, Verdict
from semguard.engine import evaluate as engine_evaluate
from semguard.parser import CatalogColumn, ParsedQuery, parse_query
from semguard.rewriter import RewriteResult, rewrite
from semguard.rules import RuleReport, evaluate_rules

EXAMPLE_CATALOG = Path(__file__).resolve().parents[1] / "examples" / "catalog.yaml"

ACTOR_DEFAULTS = {"tenant_id": "t1", "role": "analyst"}


def propose(
    sql: str,
    dialect: str = "postgres",
    request_id: str | None = None,
    **actor_kwargs: object,
) -> ProposedQuery:
    """Build a ``ProposedQuery`` with the default test actor."""
    kwargs = {**ACTOR_DEFAULTS, **actor_kwargs}
    return ProposedQuery(
        sql=sql,
        actor=ActorContext(**kwargs),
        dialect=dialect,
        request_id=request_id,
    )


def run(
    catalog: SemanticCatalog,
    sql: str,
    policy: GuardPolicy | None = None,
    **propose_kwargs: object,
) -> Verdict:
    """One-shot engine call: build the proposal and evaluate it."""
    return engine_evaluate(propose(sql, **propose_kwargs), catalog, policy)


def evaluate(catalog: SemanticCatalog, sql: str, **actor_kwargs) -> RuleReport:
    """Parse ``sql`` then run the rule layer; default actor tenant is 't1'."""
    kwargs = {**ACTOR_DEFAULTS, **actor_kwargs}
    parsed = parse_query(sql, "postgres", catalog)
    return evaluate_rules(parsed, ActorContext(**kwargs))


Projection = list[tuple[str | None, tuple[CatalogColumn, ...]]]


def _outputs_of(parsed: ParsedQuery) -> dict[str, Projection]:
    """Every scope's projections (name + lineage), keyed by scope path."""
    return {
        scope.path: [(o.name, o.catalog_columns) for o in scope.outputs]
        for scope in parsed.iter_scopes()
    }


def rewrite_and_verify(
    catalog: SemanticCatalog,
    sql: str,
    dialect: str = "postgres",
    expect_rewritten: bool = True,
    **actor_kwargs,
) -> RewriteResult:
    """Full rewriter loop, with every invariant asserted (the engine's
    increment-6 verification, applied one increment early):

    parse -> rules -> rewrite -> re-parse -> rules again, plus idempotence,
    unchanged tables, unchanged projections, and generation fixed-point.
    """
    kwargs = {**ACTOR_DEFAULTS, **actor_kwargs}
    actor = ActorContext(**kwargs)
    p1 = parse_query(sql, dialect, catalog)
    r1 = evaluate_rules(p1, actor)
    assert r1.violations == (), [f"{v.code}: {v.message}" for v in r1.violations]
    assert r1.clarifications == (), "ambiguous queries are clarified, never rewritten"
    if not expect_rewritten:
        assert r1.intents == (), "expected nothing to rewrite"
    w1 = rewrite(p1, r1.intents)
    if expect_rewritten:
        assert w1.applied, "expected at least one intent to apply"

    p2 = parse_query(w1.sql, dialect, catalog)
    r2 = evaluate_rules(p2, actor)
    assert r2.violations == (), [
        f"rewritten query violates rules: {v.message}" for v in r2.violations
    ]
    assert r2.intents == (), f"rewritten query still needs rewrites: {r2.intents}"
    assert r2.clarifications == (), "the rewrite introduced an ambiguity"

    w2 = rewrite(p2, r2.intents)
    assert w2.sql == w1.sql, "rewriting the rewritten SQL must be a no-op"
    assert p2.tables_read() == p1.tables_read(), "the rewrite changed what is read"
    assert _outputs_of(p2) == _outputs_of(p1), "the rewrite changed projections"

    gen1 = parse_query(w1.sql, dialect, catalog).statement.sql(dialect=dialect)
    gen2 = parse_query(gen1, dialect, catalog).statement.sql(dialect=dialect)
    assert gen1 == w1.sql and gen2 == w1.sql, "generation is not a fixed point"
    return w1


@pytest.fixture
def example_catalog_path() -> Path:
    return EXAMPLE_CATALOG


@pytest.fixture
def catalog() -> SemanticCatalog:
    """Loaded example catalog (users / orders / payments / countries)."""
    return load_catalog(EXAMPLE_CATALOG)


@pytest.fixture
def pair_catalog() -> SemanticCatalog:
    """Two tenant tables sharing the column `k`, joined on it (for USING)."""
    return load_catalog_from_dict(
        {
            "schema_version": 1,
            "tables": {
                "t1": {
                    "scope": "tenant",
                    "tenant_column": "tenant_id",
                    "columns": {"id": {}, "tenant_id": {}, "k": {}},
                },
                "t2": {
                    "scope": "tenant",
                    "tenant_column": "tenant_id",
                    "columns": {"id": {}, "tenant_id": {}, "k": {}},
                },
            },
            "joins": [{"left": "t1.k", "right": "t2.k"}],
        }
    )


@pytest.fixture
def valid_catalog_dict() -> dict:
    """Smallest valid catalog; tests mutate a deep copy to break one thing at a time."""
    return copy.deepcopy(
        {
            "schema_version": 1,
            "tables": {
                "orders": {
                    "scope": "tenant",
                    "tenant_column": "tenant_id",
                    "soft_delete_column": "deleted_at",
                    "columns": {
                        "id": {},
                        "tenant_id": {},
                        "user_id": {},
                        "deleted_at": {},
                    },
                },
                "users": {
                    "scope": "tenant",
                    "tenant_column": "tenant_id",
                    "columns": {"id": {}, "tenant_id": {}, "email": "pii"},
                },
            },
            "joins": [{"left": "orders.user_id", "right": "users.id"}],
        }
    )
