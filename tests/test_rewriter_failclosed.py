"""Fail-closed rewriter behaviour: forged, stale or conflicting intents.

The rules only emit intents they derived from the catalog, so everything
here is defensive: a hand-built or buggy intent must raise
``RewriteError`` (the engine folds it into a REJECT), never run, and
never silently degrade the query.
"""

from dataclasses import dataclass

import pytest
from conftest import ACTOR_DEFAULTS

from semguard.contracts import ActorContext, RiskLevel
from semguard.parser import parse_query
from semguard.rewriter import RewriteError, rewrite
from semguard.rules import evaluate_rules
from semguard.rules.models import RewriteIntent


@dataclass(frozen=True)
class _BogusIntent(RewriteIntent):
    """An intent class the rewriter has never been taught."""

    scope_path: str


def _setup(catalog, sql="SELECT id FROM users"):
    parsed = parse_query(sql, "postgres", catalog)
    report = evaluate_rules(parsed, ActorContext(**ACTOR_DEFAULTS))
    assert report.violations == ()
    return parsed, report


def test_unknown_intent_class_is_rejected(catalog):
    parsed, report = _setup(catalog)
    bogus = _BogusIntent(rule_id="X", description="y", risk=RiskLevel.LOW, scope_path="root")
    with pytest.raises(RewriteError, match="unsupported rewrite intent"):
        rewrite(parsed, [*report.intents, bogus])


def test_bogus_scope_path_is_rejected(catalog):
    from dataclasses import replace

    parsed, report = _setup(catalog)
    tenant = next(i for i in report.intents if type(i).__name__ == "AddTenantFilter")
    forged = replace(tenant, scope_path="root/cte:ghost")
    with pytest.raises(RewriteError, match="does not exist"):
        rewrite(parsed, [forged])


def test_bogus_source_key_is_rejected(catalog):
    from dataclasses import replace

    parsed, report = _setup(catalog)
    tenant = next(i for i in report.intents if type(i).__name__ == "AddTenantFilter")
    forged = replace(tenant, source_key="ghost")
    with pytest.raises(RewriteError, match="which is not read in scope"):
        rewrite(parsed, [forged])


def test_forged_column_is_rejected(catalog):
    from dataclasses import replace

    parsed, report = _setup(catalog)
    tenant = next(i for i in report.intents if type(i).__name__ == "AddTenantFilter")
    # email exists on users but is not the tenant_column: an intent
    # filtering it must not run (it would filter nothing relevant and
    # hide the real isolation gap behind a green verdict).
    forged = replace(tenant, column="email")
    with pytest.raises(RewriteError, match="declared tenant_column"):
        rewrite(parsed, [forged])


def test_forged_softdelete_column_is_rejected(catalog):
    from dataclasses import replace

    parsed, report = _setup(catalog)
    softdel = next(i for i in report.intents if type(i).__name__ == "AddSoftDeleteFilter")
    # email exists on users but is not the soft-delete column: the intent
    # would look legitimate while hiding the real convention gap.
    forged = replace(softdel, column="email")
    with pytest.raises(RewriteError, match="declared soft_delete_column"):
        rewrite(parsed, [forged])


def test_table_without_convention_never_gets_softdelete_intents(catalog):
    parsed = parse_query("SELECT code FROM countries", "postgres", catalog)
    report = evaluate_rules(parsed, ActorContext(**ACTOR_DEFAULTS))
    assert not any(type(i).__name__ == "AddSoftDeleteFilter" for i in report.intents), (
        "countries declares no soft-delete convention"
    )


def test_tenant_intent_on_global_table_is_rejected(catalog):
    from dataclasses import replace

    # Forge a tenant intent for a table the query actually reads: the
    # source resolves, then the scope/convention check must stop it
    # (countries is global and has no tenant_column).
    parsed = parse_query("SELECT code FROM countries", "postgres", catalog)
    parsed2, report2 = _setup(catalog)
    tenant = next(i for i in report2.intents if type(i).__name__ == "AddTenantFilter")
    forged = replace(tenant, source_key="countries", column="code")
    with pytest.raises(RewriteError, match="not tenant-scoped"):
        rewrite(parsed, [forged])


def test_addlimit_and_caplimit_conflict_is_rejected(catalog):
    from semguard.rules.models import AddLimit, CapLimit

    parsed, report = _setup(catalog)
    add = AddLimit(rule_id="R", description="d", risk=RiskLevel.LOW, value=100)
    cap = CapLimit(rule_id="R", description="d", risk=RiskLevel.LOW, value=50)
    with pytest.raises(RewriteError, match="conflicting limit intents"):
        rewrite(parsed, [add, cap])


def test_conflicting_addlimit_values_are_rejected(catalog):
    from semguard.rules.models import AddLimit

    parsed, report = _setup(catalog)
    a1 = AddLimit(rule_id="R", description="d", risk=RiskLevel.LOW, value=100)
    a2 = AddLimit(rule_id="R", description="d", risk=RiskLevel.LOW, value=200)
    with pytest.raises(RewriteError, match="multiple add-default limit intents"):
        rewrite(parsed, [a1, a2])


def test_zero_limit_intent_is_rejected(catalog):
    from semguard.rules.models import AddLimit

    parsed, report = _setup(catalog)
    bad = AddLimit(rule_id="R", description="d", risk=RiskLevel.LOW, value=0)
    with pytest.raises(RewriteError, match="not a positive row count"):
        rewrite(parsed, [bad])


def test_addlimit_never_relaxes_an_existing_limit(catalog):
    from semguard.rules.models import AddLimit

    # The query bounds itself to 10 rows; a forged AddLimit(100) would
    # RELAX it to 100 - the rewriter must refuse rather than widen.
    parsed = parse_query("SELECT code FROM countries LIMIT 10", "postgres", catalog)
    bad = AddLimit(rule_id="R", description="d", risk=RiskLevel.LOW, value=100)
    with pytest.raises(RewriteError, match="already has a LIMIT"):
        rewrite(parsed, [bad])


def test_intent_targeting_a_set_operation_scope_is_rejected(catalog):
    from dataclasses import replace

    # The 'root' of a UNION is the set-operation container: it has no FROM
    # and no WHERE to extend. The container-scope branch of the rewriter
    # is unreachable from real rules; the reachable fail-closed path is
    # the source lookup, which must also refuse (nothing is read there).
    parsed = parse_query("SELECT id FROM users UNION SELECT id FROM orders", "postgres", catalog)
    report = evaluate_rules(parsed, ActorContext(**ACTOR_DEFAULTS))
    tenant = next(i for i in report.intents if type(i).__name__ == "AddTenantFilter")
    forged = replace(tenant, scope_path="root")
    with pytest.raises(RewriteError, match="not read in scope"):
        rewrite(parsed, [forged])


def test_error_carries_actionable_fields(catalog):
    from dataclasses import replace

    parsed, report = _setup(catalog)
    tenant = next(i for i in report.intents if type(i).__name__ == "AddTenantFilter")
    forged = replace(tenant, scope_path="nope")
    with pytest.raises(RewriteError) as excinfo:
        rewrite(parsed, [forged])
    assert excinfo.value.hint  # never empty
    assert excinfo.value.location is not None
    assert "nope" in excinfo.value.message  # says WHAT failed, WHERE
