"""Increment 15 - close-out: the public API surface is frozen, not implied.

V0.1 claimed "the public API is complete at the package top level" in
prose; nothing pinned it. A host integrating against 0.2.0 must know,
from the release suite alone, exactly which names are the contract:

- the package top level: engine entry points, the approval vocabulary,
  the registry types and every contract type - no deep imports;
- the two loaders live in their submodules by the V0.1 convention
  (``semguard.catalog.load_catalog``, ``semguard.policy.load_policy``):
  loading is deployment wiring, not guard vocabulary - the convention is
  now frozen too, so removing a name from the surface is a breaking
  change the suite catches, not a silent regression.

If a name must leave the surface, this file changes in the same commit -
that is the whole point of pinning it.
"""

import semguard
from semguard import catalog as catalog_surface
from semguard import policy as policy_surface

TOP_LEVEL = {
    # engine entry points
    "evaluate",
    "evaluate_approval",
    # approval vocabulary
    "ApprovalAuthority",
    "ApprovalKey",
    "ApprovalDecision",
    "ApprovalSubmission",
    "ApproverContext",
    # host-side one-time-use state (increment 14)
    "ApprovalRegistry",
    "InMemoryApprovalRegistry",
    # guard configuration (increment 13)
    "GuardPolicy",
    # contract vocabulary
    "ActorContext",
    "AuditTrace",
    "Clarification",
    "ClarificationOption",
    "PendingAction",
    "ProposedQuery",
    "RewriteChange",
    "RewriteKind",
    "RiskLevel",
    "RuleViolation",
    "Sensitivity",
    "Verdict",
    "VerdictStatus",
    "ViolationCode",
    "max_risk",
}

CATALOG_SURFACE = {
    "CatalogError",
    "ColumnDef",
    "ColumnRef",
    "JoinDef",
    "LimitPolicy",
    "SemanticCatalog",
    "TableDef",
    "load_catalog",
    "load_catalog_from_dict",
    "load_catalog_from_text",
}

POLICY_SURFACE = {
    "MAX_POLICY_BYTES",
    "PolicyError",
    "load_policy",
    "policy_from_dict",
    "policy_from_text",
}


def test_top_level_all_is_frozen() -> None:
    assert set(semguard.__all__) == TOP_LEVEL
    assert len(semguard.__all__) == len(TOP_LEVEL)  # no duplicates either


def test_every_top_level_name_is_importable() -> None:
    for name in semguard.__all__:
        assert getattr(semguard, name, None) is not None, name


def test_catalog_loader_surface_is_frozen() -> None:
    assert set(catalog_surface.__all__) == CATALOG_SURFACE


def test_policy_loader_surface_is_frozen() -> None:
    assert set(policy_surface.__all__) == POLICY_SURFACE


def test_loaders_are_the_only_documented_deep_imports() -> None:
    """The V0.1 convention, made checkable: loaders stay in submodules.

    Everything a host integration touches must be reachable top level or
    through one of the two loader submodules - anything else is private
    by construction and the release suite refuses to bless it.
    """
    for loader in ("load_catalog", "load_catalog_from_dict", "load_catalog_from_text"):
        assert callable(getattr(catalog_surface, loader, None))
    for loader in ("load_policy", "policy_from_dict", "policy_from_text"):
        assert callable(getattr(policy_surface, loader, None))
