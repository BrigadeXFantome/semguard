import copy

import pytest
from pydantic import ValidationError

from semguard import Sensitivity
from semguard.catalog import (
    CatalogError,
    load_catalog,
    load_catalog_from_dict,
    load_catalog_from_text,
)
from semguard.catalog.loader import MAX_CATALOG_BYTES


def broken(base: dict, mutate) -> dict:
    data = copy.deepcopy(base)
    mutate(data)
    return data


def assert_invalid(data: dict, fragment: str) -> None:
    with pytest.raises(CatalogError) as exc:
        load_catalog_from_dict(data)
    assert fragment in str(exc.value), str(exc.value)


# --------------------------------------------------------------------------- #
# Happy paths
# --------------------------------------------------------------------------- #
def test_example_catalog_loads(example_catalog_path):
    catalog = load_catalog(example_catalog_path)
    assert catalog.revision == "2026-12-14"
    assert set(catalog.tables) == {"users", "orders", "payments", "countries"}
    assert catalog.limits.default_limit == 100
    assert catalog.limits.max_limit == 1000


def test_column_shorthands_and_default_sensitivity(example_catalog_path):
    catalog = load_catalog(example_catalog_path)
    assert catalog.column("users", "email").sensitivity is Sensitivity.PII  # `email: pii`
    assert catalog.column("users", "id").sensitivity is Sensitivity.INTERNAL  # `id:` (null)
    assert catalog.column("orders", "gross_margin").sensitivity is Sensitivity.RESTRICTED
    assert catalog.column("countries", "code").sensitivity is Sensitivity.PUBLIC


def test_global_table_has_no_tenant_column(example_catalog_path):
    countries = load_catalog(example_catalog_path).table("countries")
    assert countries.scope == "global"
    assert countries.tenant_column is None


def test_lookups_are_case_insensitive_and_unknowns_return_none(valid_catalog_dict):
    catalog = load_catalog_from_dict(valid_catalog_dict)
    assert catalog.table("ORDERS") is not None
    assert catalog.column("Orders", "USER_ID") is not None
    assert catalog.table("nope") is None
    assert catalog.column("orders", "nope") is None
    assert catalog.column("nope", "id") is None


def test_identifiers_are_normalised_to_lowercase(valid_catalog_dict):
    data = broken(
        valid_catalog_dict,
        lambda d: d["tables"].update({"Customers": {"scope": "global", "columns": {"ID": {}}}}),
    )
    catalog = load_catalog_from_dict(data)
    assert catalog.table("customers") is not None
    assert "id" in catalog.table("customers").columns


def test_join_lookup_is_direction_insensitive(valid_catalog_dict):
    catalog = load_catalog_from_dict(valid_catalog_dict)
    assert catalog.is_join_allowed("orders", "user_id", "users", "id")
    assert catalog.is_join_allowed("USERS", "id", "orders", "user_id")
    assert not catalog.is_join_allowed("orders", "id", "users", "id")
    assert not catalog.is_join_allowed("orders", "user_id", "unknown", "id")


def test_catalog_is_immutable(valid_catalog_dict):
    catalog = load_catalog_from_dict(valid_catalog_dict)
    with pytest.raises(ValidationError, match="frozen"):  # pydantic frozen instance
        catalog.name = "tampered"


# --------------------------------------------------------------------------- #
# Strict validation (each case breaks exactly one thing)
# --------------------------------------------------------------------------- #
def test_unknown_top_level_key_is_rejected(valid_catalog_dict):
    assert_invalid(broken(valid_catalog_dict, lambda d: d.update(surprise=1)), "surprise")


def test_unknown_table_key_is_rejected(valid_catalog_dict):
    assert_invalid(
        broken(valid_catalog_dict, lambda d: d["tables"]["orders"].update(tenent_column="x")),
        "tenent_column",
    )


def test_missing_or_wrong_schema_version(valid_catalog_dict):
    assert_invalid(broken(valid_catalog_dict, lambda d: d.pop("schema_version")), "schema_version")
    assert_invalid(
        broken(valid_catalog_dict, lambda d: d.update(schema_version=2)), "schema_version"
    )


def test_empty_tables_rejected(valid_catalog_dict):
    assert_invalid(broken(valid_catalog_dict, lambda d: d.update(tables={}, joins=[])), "tables")


def test_scope_is_mandatory(valid_catalog_dict):
    assert_invalid(
        broken(valid_catalog_dict, lambda d: d["tables"]["orders"].pop("scope")), "scope"
    )


def test_tenant_scope_requires_tenant_column(valid_catalog_dict):
    assert_invalid(
        broken(valid_catalog_dict, lambda d: d["tables"]["orders"].pop("tenant_column")),
        "requires 'tenant_column'",
    )


def test_tenant_column_must_be_declared(valid_catalog_dict):
    assert_invalid(
        broken(valid_catalog_dict, lambda d: d["tables"]["orders"].update(tenant_column="org_id")),
        "not a declared column",
    )


def test_global_scope_must_not_declare_tenant_column(valid_catalog_dict):
    assert_invalid(
        broken(valid_catalog_dict, lambda d: d["tables"]["orders"].update(scope="global")),
        "must not declare 'tenant_column'",
    )


def test_soft_delete_column_must_be_declared(valid_catalog_dict):
    assert_invalid(
        broken(
            valid_catalog_dict,
            lambda d: d["tables"]["orders"].update(soft_delete_column="removed_at"),
        ),
        "soft_delete_column",
    )


def test_soft_delete_and_tenant_columns_must_differ(valid_catalog_dict):
    assert_invalid(
        broken(
            valid_catalog_dict,
            lambda d: d["tables"]["orders"].update(soft_delete_column="tenant_id"),
        ),
        "must differ",
    )


def test_invalid_sensitivity_is_rejected(valid_catalog_dict):
    assert_invalid(
        broken(
            valid_catalog_dict, lambda d: d["tables"]["users"]["columns"].update(email="secret")
        ),
        "sensitivity",
    )


@pytest.mark.parametrize("name", ["bad name", "1abc", "a;drop", "x" * 64, ""])
def test_invalid_identifiers_are_rejected(valid_catalog_dict, name):
    data = broken(
        valid_catalog_dict,
        lambda d: d["tables"].update({name: {"scope": "global", "columns": {"id": {}}}}),
    )
    with pytest.raises(CatalogError):
        load_catalog_from_dict(data)


def test_case_only_collision_between_columns_is_rejected(valid_catalog_dict):
    assert_invalid(
        broken(valid_catalog_dict, lambda d: d["tables"]["users"]["columns"].update(ID={})),
        "case-insensitive collision",
    )


def test_case_only_collision_between_tables_is_rejected(valid_catalog_dict):
    data = broken(
        valid_catalog_dict,
        lambda d: d["tables"].update({"ORDERS": {"scope": "global", "columns": {"id": {}}}}),
    )
    assert_invalid(data, "case-insensitive collision")


def test_limits_default_cannot_exceed_max(valid_catalog_dict):
    assert_invalid(
        broken(
            valid_catalog_dict, lambda d: d.update(limits={"default_limit": 500, "max_limit": 100})
        ),
        "must not exceed max_limit",
    )


@pytest.mark.parametrize("limit", [0, -5])
def test_limits_must_be_positive(valid_catalog_dict, limit):
    with pytest.raises(CatalogError):
        load_catalog_from_dict(
            broken(valid_catalog_dict, lambda d: d.update(limits={"default_limit": limit}))
        )


def test_max_offset_defaults_to_ten_thousand(valid_catalog_dict):
    # additive policy field: pre-increment-10 catalogs load unchanged
    catalog = load_catalog_from_dict(valid_catalog_dict)
    assert catalog.limits.max_offset == 10_000


def test_max_offset_is_loaded_from_the_dict(valid_catalog_dict):
    catalog = load_catalog_from_dict(
        broken(valid_catalog_dict, lambda d: d.update(limits={"max_offset": 500}))
    )
    assert catalog.limits.max_offset == 500


@pytest.mark.parametrize("value", [-1, -100])
def test_max_offset_must_not_be_negative(valid_catalog_dict, value):
    assert_invalid(
        broken(valid_catalog_dict, lambda d: d.update(limits={"max_offset": value})),
        "greater than or equal to 0",
    )


def test_max_offset_zero_is_a_valid_strict_policy(valid_catalog_dict):
    catalog = load_catalog_from_dict(
        broken(valid_catalog_dict, lambda d: d.update(limits={"max_offset": 0}))
    )
    assert catalog.limits.max_offset == 0


# --------------------------------------------------------------------------- #
# Joins
# --------------------------------------------------------------------------- #
def test_join_with_unknown_table_is_rejected(valid_catalog_dict):
    assert_invalid(
        broken(
            valid_catalog_dict,
            lambda d: d["joins"].append({"left": "orders.id", "right": "ghosts.id"}),
        ),
        "unknown table 'ghosts'",
    )


def test_join_with_unknown_column_is_rejected(valid_catalog_dict):
    assert_invalid(
        broken(
            valid_catalog_dict,
            lambda d: d["joins"].append({"left": "orders.nope", "right": "users.id"}),
        ),
        "unknown column",
    )


def test_duplicate_join_in_either_direction_is_rejected(valid_catalog_dict):
    assert_invalid(
        broken(
            valid_catalog_dict,
            lambda d: d["joins"].append({"left": "users.id", "right": "orders.user_id"}),
        ),
        "declared twice",
    )


def test_join_of_a_column_with_itself_is_rejected(valid_catalog_dict):
    assert_invalid(
        broken(
            valid_catalog_dict,
            lambda d: d["joins"].append({"left": "orders.id", "right": "orders.id"}),
        ),
        "with itself",
    )


@pytest.mark.parametrize("ref", ["orders", "a.b.c", ""])
def test_malformed_join_reference_is_rejected(valid_catalog_dict, ref):
    with pytest.raises(CatalogError):
        load_catalog_from_dict(
            broken(
                valid_catalog_dict, lambda d: d["joins"].append({"left": ref, "right": "users.id"})
            )
        )


def test_self_join_on_different_columns_is_allowed(valid_catalog_dict):
    data = broken(
        valid_catalog_dict,
        lambda d: (
            d["tables"]["users"]["columns"].update(manager_id={}),
            d["joins"].append({"left": "users.manager_id", "right": "users.id"}),
        ),
    )
    assert load_catalog_from_dict(data).is_join_allowed("users", "manager_id", "users", "id")


# --------------------------------------------------------------------------- #
# YAML loading (fail-closed on anything odd)
# --------------------------------------------------------------------------- #
MINIMAL_YAML = """
schema_version: 1
tables:
  t:
    scope: global
    columns:
      id:
"""


def test_minimal_yaml_loads():
    assert load_catalog_from_text(MINIMAL_YAML).table("t") is not None


def test_duplicate_yaml_key_is_rejected():
    text = MINIMAL_YAML.replace("scope: global", "scope: global\n    scope: tenant")
    with pytest.raises(CatalogError, match="duplicate key"):
        load_catalog_from_text(text)


def test_duplicate_table_in_yaml_is_rejected():
    text = MINIMAL_YAML + "  t:\n    scope: global\n    columns:\n      id:\n"
    with pytest.raises(CatalogError, match="duplicate key"):
        load_catalog_from_text(text)


def test_duplicate_column_in_yaml_is_rejected():
    text = MINIMAL_YAML + "      id: pii\n"
    with pytest.raises(CatalogError, match="duplicate key"):
        load_catalog_from_text(text)


def test_yaml_syntax_error_is_wrapped():
    with pytest.raises(CatalogError, match="Invalid YAML"):
        load_catalog_from_text("tables: [unclosed")


@pytest.mark.parametrize("text", ["", "- a\n- b", "42", "just a string"])
def test_root_must_be_a_mapping(text):
    with pytest.raises(CatalogError, match="root must be a mapping"):
        load_catalog_from_text(text)


def test_unsafe_yaml_tags_are_not_executed():
    with pytest.raises(CatalogError):
        load_catalog_from_text("schema_version: !!python/object/apply:os.system ['echo pwned']")


def test_unquoted_yaml_date_revision_is_rejected_with_clear_issue():
    text = MINIMAL_YAML.replace("tables:", "revision: 2026-12-14\ntables:", 1)
    with pytest.raises(CatalogError) as exc:
        load_catalog_from_text(text)
    assert "revision" in str(exc.value)


def test_oversized_catalog_is_rejected():
    with pytest.raises(CatalogError, match="exceeds"):
        load_catalog_from_text("#" * (MAX_CATALOG_BYTES + 1))


def test_missing_file_raises_catalog_error(tmp_path):
    with pytest.raises(CatalogError, match="Cannot read catalog"):
        load_catalog(tmp_path / "nope.yaml")


def test_error_lists_every_issue_with_its_path(valid_catalog_dict):
    def two_faults(d):
        d["tables"]["orders"]["scope"] = "weird"
        d["limits"] = {"default_limit": 0}

    with pytest.raises(CatalogError) as exc:
        load_catalog_from_dict(broken(valid_catalog_dict, two_faults))
    assert len(exc.value.issues) >= 2
    assert any(i.startswith("tables.orders.scope") for i in exc.value.issues)


# --------------------------------------------------------------------------- #
# Table synonyms (increment 11)
# --------------------------------------------------------------------------- #
def _with_synonyms(base: dict, table: str, synonyms: object) -> dict:
    def mutate(d):
        d["tables"][table]["synonyms"] = synonyms

    return broken(base, mutate)


def test_synonyms_load_case_folded_and_resolvable(valid_catalog_dict):
    catalog = load_catalog_from_dict(
        _with_synonyms(valid_catalog_dict, "orders", ["FACTURES", " bills "])
    )
    assert catalog.table("orders").synonyms == ("factures", "bills")
    assert catalog.synonym("factures") == "orders"
    assert catalog.synonym("BILLS") == "orders"
    assert catalog.synonym("users") is None, "not every table is a synonym owner"
    assert catalog.synonym("nope") is None


def test_synonyms_default_to_empty(valid_catalog_dict):
    catalog = load_catalog_from_dict(valid_catalog_dict)
    assert catalog.table("orders").synonyms == ()
    assert catalog.synonym("orders") is None, "own names are never synonyms"


def test_synonyms_parse_from_yaml_text():
    catalog = load_catalog_from_text(
        "schema_version: 1\n"
        "tables:\n"
        "  orders:\n"
        "    scope: tenant\n"
        "    tenant_column: tenant_id\n"
        "    columns: {id: {}, tenant_id: {}}\n"
        "    synonyms: [factures, bills]\n"
    )
    assert catalog.synonym("factures") == "orders"


def test_reflexive_synonym_is_a_load_error(valid_catalog_dict):
    assert_invalid(
        _with_synonyms(valid_catalog_dict, "orders", ["orders"]),
        "lists itself as its own synonym",
    )


def test_table_name_collision_is_a_load_error(valid_catalog_dict):
    assert_invalid(
        _with_synonyms(valid_catalog_dict, "orders", ["users"]),
        "collides with the declared table name",
    )


def test_duplicate_synonym_is_a_load_error(valid_catalog_dict):
    assert_invalid(
        _with_synonyms(valid_catalog_dict, "orders", ["x", "X"]),
        "duplicate synonym",
    )


def test_shared_synonym_is_a_load_error(valid_catalog_dict):
    def shared(d):
        d["tables"]["orders"]["synonyms"] = ["invoice"]
        d["tables"]["users"]["synonyms"] = ["INVOICE"]

    assert_invalid(
        broken(valid_catalog_dict, shared),
        "is declared by tables",
    )


def test_a_set_of_synonyms_loads_deterministically(valid_catalog_dict):
    """Dict-API callers may pass a set; the stored order must still be stable."""
    first = load_catalog_from_dict(_with_synonyms(valid_catalog_dict, "orders", {"b", "a"}))
    second = load_catalog_from_dict(_with_synonyms(valid_catalog_dict, "orders", {"a", "b"}))
    assert first.table("orders").synonyms == second.table("orders").synonyms
    assert first.table("orders").synonyms == ("a", "b")
