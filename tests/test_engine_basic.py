"""End-to-end engine verdicts on the happy and rule-violating paths.

Every test asserts the full audit trace, not just the status: the trace is
the product surface of increment 6.
"""

import pytest
from conftest import propose, run

from semguard import evaluate
from semguard.catalog import load_catalog_from_dict
from semguard.contracts import RiskLevel, VerdictStatus, ViolationCode


# --------------------------------------------------------------------------- #
# ALLOW
# --------------------------------------------------------------------------- #
def test_allow_returns_input_sql_verbatim_with_low_risk(catalog):
    sql = "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 10"
    verdict = run(catalog, sql)
    assert verdict.status is VerdictStatus.ALLOW
    assert verdict.sql == sql
    assert verdict.changes == ()
    assert verdict.violations == ()
    assert verdict.pending_action is None
    assert verdict.trace.risk_level is RiskLevel.LOW
    assert verdict.trace.final_sql == sql
    assert verdict.trace.rules_triggered == ()
    assert verdict.trace.notes == ()


def test_pii_allowed_actor_gets_allow_on_pii_column(catalog):
    sql = "SELECT email FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 10"
    verdict = run(catalog, sql, pii_allowed=True)
    assert verdict.status is VerdictStatus.ALLOW


def test_allow_on_global_table_needs_no_filters(catalog):
    verdict = run(catalog, "SELECT code FROM countries LIMIT 10")
    assert verdict.status is VerdictStatus.ALLOW


# --------------------------------------------------------------------------- #
# REWRITE
# --------------------------------------------------------------------------- #
def test_rewrite_carries_exact_sql_and_changes(catalog):
    verdict = run(catalog, "SELECT id FROM users")
    assert verdict.status is VerdictStatus.REWRITE
    assert verdict.executable
    assert verdict.sql == (
        "SELECT id FROM users WHERE users.tenant_id = 't1' AND users.deleted_at IS NULL LIMIT 100"
    )
    assert [c.kind for c in verdict.changes] == [
        "ADD_TENANT_FILTER",
        "ADD_SOFT_DELETE_FILTER",
        "ADD_LIMIT",
    ]
    # the audit fragments come from the generator itself: byte-exact
    assert verdict.changes[0].after == "users.tenant_id = 't1'"
    assert verdict.changes[1].after == "users.deleted_at IS NULL"
    assert verdict.changes[2].after == "LIMIT 100"
    assert all(c.before is None for c in verdict.changes)
    for change in verdict.changes:
        assert change.after in verdict.sql
    assert verdict.trace.rules_triggered == ("R-LIMIT-001", "R-SOFTDEL-001", "R-TENANT-001")
    assert verdict.trace.final_sql == verdict.sql
    assert verdict.trace.risk_level is RiskLevel.LOW


def test_cap_limit_change_records_before_and_after(catalog):
    verdict = run(
        catalog, "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 5000"
    )
    assert verdict.status is VerdictStatus.REWRITE
    cap = next(c for c in verdict.changes if c.kind == "CAP_LIMIT")
    assert cap.before == "LIMIT 5000"
    assert cap.after == "LIMIT 1000"
    assert "LIMIT 5000" not in verdict.sql
    assert "LIMIT 1000" in verdict.sql


def test_cap_limit_survives_offset_in_sql_and_fragments(catalog):
    verdict = run(
        catalog,
        "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 5000 OFFSET 20",
    )
    assert "LIMIT 1000 OFFSET 20" in verdict.sql
    cap = next(c for c in verdict.changes if c.kind == "CAP_LIMIT")
    assert cap.before == "LIMIT 5000"
    assert cap.after == "LIMIT 1000"


def test_rewrite_of_cte_scopes_targets_inner_scopes(catalog):
    verdict = run(catalog, "WITH r AS (SELECT id FROM orders) SELECT * FROM r")
    assert verdict.status is VerdictStatus.REWRITE
    assert "FROM orders WHERE orders.tenant_id = 't1'" in verdict.sql
    scopes = {c.scope for c in verdict.changes}
    assert "root/cte:r" in scopes  # the tenant filter targets the CTE body, not the wrapper
    assert "root" in scopes  # ...while the LIMIT belongs to the wrapper


# --------------------------------------------------------------------------- #
# REJECT: business rules
# --------------------------------------------------------------------------- #
def test_reject_carries_rule_violations_verbatim(catalog):
    verdict = run(catalog, "SELECT id FROM users WHERE tenant_id = 'other'")
    assert verdict.status is VerdictStatus.REJECT
    assert not verdict.executable
    assert verdict.sql is None
    assert verdict.trace.final_sql is None
    assert len(verdict.violations) == 1
    v = verdict.violations[0]
    assert v.code is ViolationCode.TENANT_MISMATCH
    assert v.risk is RiskLevel.CRITICAL
    assert v.rule_id == "R-TENANT-001"
    assert "other" in v.message and "hint" not in v.message
    assert v.hint  # actionable: tells the agent what to send next
    assert verdict.trace.risk_level is RiskLevel.CRITICAL
    assert verdict.trace.rules_triggered == ("R-TENANT-001",)


def test_reject_on_pii_without_privilege(catalog):
    verdict = run(catalog, "SELECT email FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL")
    assert verdict.status is VerdictStatus.REJECT
    assert verdict.violations[0].code is ViolationCode.PII_DENIED


def test_reject_on_forbidden_function(catalog):
    verdict = run(catalog, "SELECT pg_sleep(3) FROM countries LIMIT 10")
    assert verdict.status is VerdictStatus.REJECT
    assert verdict.violations[0].code is ViolationCode.FORBIDDEN_FUNCTION


# --------------------------------------------------------------------------- #
# REJECT: technical / parser perimeter (fail-closed, uniformly HIGH)
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("sql", "code"),
    [
        ("SELECT FROM WHERE", ViolationCode.PARSE_ERROR),
        ("SELECT 1; SELECT 2", ViolationCode.MULTIPLE_STATEMENTS),
        ("DELETE FROM orders", ViolationCode.UNSUPPORTED_STATEMENT),
        ("SELECT x FROM not_in_catalog LIMIT 10", ViolationCode.UNKNOWN_TABLE),
    ],
    ids=["syntax", "multi-statement", "non-select", "unknown-table"],
)
def test_parse_failures_become_typed_rejects(catalog, sql, code):
    verdict = run(catalog, sql)
    assert verdict.status is VerdictStatus.REJECT
    assert verdict.sql is None
    assert len(verdict.violations) == 1
    v = verdict.violations[0]
    assert v.code is code
    assert v.risk is RiskLevel.HIGH
    assert v.rule_id == "semguard-parser"
    assert v.hint  # the parser always tells the agent what to fix
    assert verdict.trace.risk_level is RiskLevel.HIGH


def test_engine_never_raises_on_hostile_input(catalog):
    # whatever the agent sends, evaluate() answers with a Verdict
    # (blank SQL is stopped by the ProposedQuery contract, one layer earlier)
    for sql in ("DROP TABLE users", "SELECT * FROM users WHERE 1=1 UNION SELECT 1", "GRANT ALL"):
        try:
            verdict = run(catalog, sql)
        except Exception:  # noqa: BLE001 - the contract under test
            pytest.fail(f"evaluate raised on {sql!r}")
        assert verdict.status is VerdictStatus.REJECT
        assert verdict.sql is None


# --------------------------------------------------------------------------- #
# Audit trace
# --------------------------------------------------------------------------- #
def test_trace_passes_request_id_through(catalog):
    verdict = run(catalog, "SELECT code FROM countries LIMIT 10", request_id="req-42")
    assert verdict.trace.request_id == "req-42"


def test_trace_generates_a_request_id_when_missing(catalog):
    verdict = run(catalog, "SELECT code FROM countries LIMIT 10", request_id=None)
    assert verdict.trace.request_id  # non-empty, generated


def test_trace_records_dialect_and_latency(catalog):
    verdict = run(catalog, "SELECT id FROM users", dialect="duckdb")
    assert verdict.trace.dialect == "duckdb"
    assert verdict.trace.latency_ms >= 0


def test_trace_carries_catalog_revision(revision_catalog):
    verdict = run(revision_catalog, "SELECT id FROM orders")
    assert verdict.status is VerdictStatus.REWRITE
    assert verdict.trace.catalog_revision == "r7"


# --------------------------------------------------------------------------- #
# Fixture: a catalog carrying an explicit revision
# --------------------------------------------------------------------------- #
@pytest.fixture
def revision_catalog():
    return load_catalog_from_dict(
        {
            "schema_version": 1,
            "revision": "r7",
            "tables": {
                "orders": {
                    "scope": "tenant",
                    "tenant_column": "tenant_id",
                    "soft_delete_column": "deleted_at",
                    "columns": {"id": {}, "tenant_id": {}, "deleted_at": {}},
                }
            },
        }
    )


def test_top_level_evaluate_is_the_engine(catalog):
    # the public one-call API: semguard.evaluate(proposal, catalog)
    verdict = evaluate(propose("SELECT id FROM users"), catalog)
    assert verdict.status is VerdictStatus.REWRITE
    assert verdict.sql == (
        "SELECT id FROM users WHERE users.tenant_id = 't1' AND users.deleted_at IS NULL LIMIT 100"
    )
