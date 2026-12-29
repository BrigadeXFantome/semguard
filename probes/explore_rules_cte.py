"""Exploration inc12 : comportement réel des règles sur les requêtes CTE clés."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tests.conftest import EXAMPLE_CATALOG, evaluate, rewrite_and_verify
from semguard.catalog import load_catalog, load_catalog_from_dict

cat = load_catalog(EXAMPLE_CATALOG)
syn_cat = load_catalog_from_dict(
    {
        "schema_version": 1,
        "tables": {
            "orders": {
                "scope": "tenant",
                "tenant_column": "tenant_id",
                "soft_delete_column": "deleted_at",
                "synonyms": ["factures", "bills"],
                "columns": {"id": {}, "tenant_id": {}, "deleted_at": {}, "user_id": {}, "status": {}},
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


def show(label, catalog, sql):
    r = evaluate(catalog, sql)
    print(f"--- {label}")
    for v in r.violations:
        print(f"  violation: {v.code} [{v.rule_id}] {v.message[:80]}")
    for i in r.intents:
        print(f"  intent: {i.rule_id} {i.description[:70]}")
    if not r.violations and not r.intents:
        print("  (aucune violation, aucun intent)")


show("1. PII renommé via CTE ombre table", cat,
     "WITH orders AS (SELECT u.id, u.tenant_id, u.email AS status FROM users u)"
     " SELECT o.status FROM orders o")
show("2. tenant : corps CTE sans filtre", cat,
     "WITH orders AS (SELECT u.id, u.tenant_id FROM users u) SELECT o.id FROM orders o")
show("3. tenant : corps CTE déjà filtré", cat,
     "WITH orders AS (SELECT u.id, u.tenant_id FROM users u WHERE u.tenant_id = 't1')"
     " SELECT o.id FROM orders o")
show("4. CTE ombre synonyme (factures)", syn_cat,
     "WITH factures AS (SELECT u.id, u.tenant_id FROM users u)"
     " SELECT f.id FROM factures f")

w = rewrite_and_verify(
    cat,
    "WITH orders AS (SELECT u.id, u.tenant_id FROM users u) SELECT o.id FROM orders o",
)
print("--- 5. SQL réécrit (tenant injecté):")
print("   ", w.sql)
