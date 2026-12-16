import copy
from pathlib import Path

import pytest

EXAMPLE_CATALOG = Path(__file__).resolve().parents[1] / "examples" / "catalog.yaml"


@pytest.fixture
def example_catalog_path() -> Path:
    return EXAMPLE_CATALOG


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
