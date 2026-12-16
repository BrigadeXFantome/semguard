import copy
from pathlib import Path

import pytest

from semguard.catalog import SemanticCatalog, load_catalog, load_catalog_from_dict
from semguard.contracts import ActorContext
from semguard.parser import parse_query
from semguard.rules import RuleReport, evaluate_rules

EXAMPLE_CATALOG = Path(__file__).resolve().parents[1] / "examples" / "catalog.yaml"

ACTOR_DEFAULTS = {"tenant_id": "t1", "role": "analyst"}


def evaluate(catalog: SemanticCatalog, sql: str, **actor_kwargs) -> RuleReport:
    """Parse ``sql`` then run the rule layer; default actor tenant is 't1'."""
    kwargs = {**ACTOR_DEFAULTS, **actor_kwargs}
    parsed = parse_query(sql, "postgres", catalog)
    return evaluate_rules(parsed, ActorContext(**kwargs))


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
