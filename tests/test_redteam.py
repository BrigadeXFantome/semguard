"""Red-team regression tests: bypass attempts against the V0.1 foundation.

Every test below encodes an attack that was actually probed during the
increment 1-2 review and was blocked (fail-closed). They are frozen here so
later increments (parser, rules, rewriter, engine) cannot silently weaken
these guarantees.

Verified against: pydantic 2.12, PyYAML 6.0.3, pytest 9, Python 3.12.
"""

import copy
from pathlib import Path

import pytest
from pydantic import ValidationError

from semguard import (
    ActorContext,
    AuditTrace,
    Clarification,
    ClarificationOption,
    ProposedQuery,
    RewriteChange,
    RewriteKind,
    RiskLevel,
    Verdict,
    VerdictStatus,
)
from semguard.catalog import (
    CatalogError,
    load_catalog,
    load_catalog_from_dict,
    load_catalog_from_text,
)

MINIMAL = """
schema_version: 1
tables:
  t:
    scope: global
    columns:
      id:
"""


def assert_rejected(text: str, fragment: str) -> None:
    with pytest.raises(CatalogError) as exc:
        load_catalog_from_text(text)
    assert fragment in str(exc.value), str(exc.value)


# --------------------------------------------------------------------------- #
# Duplicate YAML keys under exotic spellings
# --------------------------------------------------------------------------- #
def test_quoted_and_unquoted_duplicate_keys_are_rejected():
    text = MINIMAL.replace("scope: global", 'scope: global\n    "scope": tenant')
    assert_rejected(text, "duplicate key")


def test_case_variant_of_a_known_key_is_still_rejected():
    # The YAML loader sees two distinct keys ("scope" / "SCOPE"); the strict
    # schema is what rejects the unknown upper-case twin. Either way: blocked.
    text = MINIMAL.replace("scope: global", "scope: global\n    SCOPE: tenant")
    assert_rejected(text, "SCOPE")


def test_duplicate_keys_inside_a_yaml_anchor_are_rejected():
    # The duplicate fires inside the anchor mapping while the root mapping is
    # being constructed, before the unknown top-level key is even evaluated.
    assert_rejected(
        """
defaults: &d
  scope: global
  scope: tenant
schema_version: 1
tables:
  t:
    <<: *d
    columns:
      id:
""",
        "duplicate key",
    )


# --------------------------------------------------------------------------- #
# YAML merge keys ("<<") cannot shadow or smuggle anything
# --------------------------------------------------------------------------- #
def test_merge_key_cannot_shadow_an_explicit_key():
    catalog = load_catalog_from_text(
        """
schema_version: 1
tables:
  t:
    <<: {description: merged}
    description: explicit
    scope: global
    columns:
      id:
"""
    )
    assert catalog.table("t").description == "explicit"


def test_merge_key_values_are_still_validated():
    # scope/tenant_column arriving through a merge are validated like any
    # explicit declaration: tenant scope requires a declared tenant column.
    catalog = load_catalog_from_text(
        """
schema_version: 1
tables:
  t:
    <<: {scope: tenant, tenant_column: id}
    columns:
      id:
"""
    )
    assert catalog.table("t").scope == "tenant"
    assert catalog.table("t").tenant_column == "id"


def test_merge_key_cannot_smuggle_an_unknown_field():
    assert_rejected(
        """
schema_version: 1
tables:
  t:
    <<: {nope: 1}
    scope: global
    columns:
      id:
""",
        "Extra inputs",
    )


# --------------------------------------------------------------------------- #
# Hostile scalars, shapes and paths
# --------------------------------------------------------------------------- #
def test_multiple_yaml_documents_are_rejected():
    assert_rejected(MINIMAL + "---\nschema_version: 2\n", "Invalid YAML")


def test_sexagesimal_revision_is_rejected():
    # PyYAML resolves `1:2` to the integer 62; the schema requires a string.
    text = MINIMAL.replace("tables:", "revision: 1:2\ntables:")
    assert_rejected(text, "revision")


def test_non_string_table_key_is_rejected():
    text = "schema_version: 1\ntables:\n  1:\n    scope: global\n    columns:\n      id:\n"
    assert_rejected(text, "tables")


def test_unicode_identifier_is_rejected_by_the_pattern():
    text = "schema_version: 1\ntables:\n  t:\n    scope: global\n    columns:\n      İd:\n"
    assert_rejected(text, "İd")


def test_directory_path_raises_catalog_error(tmp_path: Path):
    with pytest.raises(CatalogError, match="Cannot read catalog"):
        load_catalog(tmp_path)


def test_non_utf8_catalog_file_raises_catalog_error(tmp_path: Path):
    bad = tmp_path / "bad.yaml"
    bad.write_bytes(b"\xff\xfe\xff\xfe")
    with pytest.raises(CatalogError, match="UTF-8"):
        load_catalog(bad)


# --------------------------------------------------------------------------- #
# Catalog dedup must survive case tricks
# --------------------------------------------------------------------------- #
def test_join_redeclared_with_other_case_is_rejected(valid_catalog_dict):
    data = copy.deepcopy(valid_catalog_dict)
    data["joins"].append({"left": "ORDERS.USER_ID", "right": "users.ID"})
    with pytest.raises(CatalogError, match="declared twice"):
        load_catalog_from_dict(data)


def test_self_join_disguised_by_case_is_rejected(valid_catalog_dict):
    data = copy.deepcopy(valid_catalog_dict)
    data["joins"].append({"left": "orders.id", "right": "ORDERS.ID"})
    with pytest.raises(CatalogError, match="with itself"):
        load_catalog_from_dict(data)


# --------------------------------------------------------------------------- #
# Verdict invariant: gaps not covered by test_contracts.py
# --------------------------------------------------------------------------- #
def _trace() -> AuditTrace:
    return AuditTrace(
        request_id="redteam",
        dialect="postgres",
        original_sql="SELECT 1",
        risk_level=RiskLevel.LOW,
        latency_ms=0.1,
    )


def _clarification() -> Clarification:
    return Clarification(
        question="Which one?",
        options=(
            ClarificationOption(key="a", label="A"),
            ClarificationOption(key="b", label="B"),
        ),
    )


def test_allow_with_clarification_is_rejected():
    with pytest.raises(ValidationError):
        Verdict(
            status=VerdictStatus.ALLOW,
            sql="SELECT 1",
            clarification=_clarification(),
            trace=_trace(),
        )


def test_clarify_with_changes_is_rejected():
    change = RewriteChange(
        kind=RewriteKind.ADD_LIMIT,
        rule_id="limit.default",
        description="Added default LIMIT.",
        scope="root",
        after="LIMIT 100",
    )
    with pytest.raises(ValidationError):
        Verdict(
            status=VerdictStatus.CLARIFY,
            clarification=_clarification(),
            changes=(change,),
            trace=_trace(),
        )


def test_sql_of_exactly_max_length_is_accepted():
    # 7 ("SELECT ") + 2 * 49_996 ("1,") + 1 ("1") = 100_000 characters.
    sql = "SELECT " + "1," * 49_996 + "1"
    assert len(sql) == 100_000
    query = ProposedQuery(sql=sql, actor=ActorContext(tenant_id="acme", role="analyst"))
    assert len(query.sql) == 100_000
