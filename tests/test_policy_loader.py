"""Declarative policy loading (increment 13): the YAML side of GuardPolicy.

The policy file is ENGINE configuration: strict load (duplicate keys are a
hard error), pydantic validation with located issues, and every failure is
a ``PolicyError`` - a policy that cannot be read cannot be silently
skipped. The example file doubles as living documentation and is loaded
by a test so it can never rot.
"""

from pathlib import Path

import pytest

from semguard.contracts import GuardPolicy
from semguard.policy import (
    MAX_POLICY_BYTES,
    PolicyError,
    load_policy,
    policy_from_dict,
    policy_from_text,
)

EXAMPLE_POLICY = Path(__file__).resolve().parents[1] / "examples" / "policy.yaml"


# --------------------------------------------------------------------------- #
# The example file is living documentation - it must always load
# --------------------------------------------------------------------------- #
def test_example_policy_file_loads_and_matches_its_comments():
    policy = load_policy(EXAMPLE_POLICY)
    assert policy == GuardPolicy(
        approval_on_bypass_tenant=True,
        approval_roles=frozenset({"junior_analyst", "intern"}),
        approval_cost_over=12,
        approval_on_star_select=True,
        approval_one_time_use=True,
    )


# --------------------------------------------------------------------------- #
# Nominal loading, all switches
# --------------------------------------------------------------------------- #
def test_empty_mapping_is_the_default_policy():
    assert policy_from_dict({}) == GuardPolicy()


def test_full_round_trip_text_to_contract():
    policy = policy_from_text(
        "approval_on_bypass_tenant: false\n"
        "approval_roles: [a, b]\n"
        "approval_cost_over: 3\n"
        "approval_on_star_select: true\n"
        "approval_one_time_use: true\n"
    )
    assert policy == GuardPolicy(
        approval_on_bypass_tenant=False,
        approval_roles=frozenset({"a", "b"}),
        approval_cost_over=3,
        approval_on_star_select=True,
        approval_one_time_use=True,
    )


def test_null_ceiling_disarms_the_cost_trigger():
    assert policy_from_text("approval_cost_over: null") == GuardPolicy()


# --------------------------------------------------------------------------- #
# Red-team: malformed policy never loads, every issue is located
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "text,fragment",
    [
        ("approval_cost_over: -1", "greater than or equal to 0"),
        ("approval_cost_over: 'twelve'", "approval_cost_over"),
        ("approval_on_star_select: 'yes please'", "approval_on_star_select"),
        ("approval_roles: analyst", "list of role labels"),
        ("approval_roles: ['ok', '']", "non-empty strings"),
        ("approval_roles: [' padded']", "whitespace padding"),
        ("approval_roles: ['dup', 'dup']", "duplicate approval role 'dup'"),
        ("approval_one_time_use: 'nope'", "approval_one_time_use"),
        ("surprise_switch: true", "surprise_switch"),
    ],
)
def test_invalid_policies_are_refused_with_located_issues(text, fragment):
    with pytest.raises(PolicyError) as excinfo:
        policy_from_text(text)
    assert fragment in str(excinfo.value)
    assert excinfo.value.issues, "every refusal lists its located issues"


def test_duplicate_yaml_keys_are_a_hard_error():
    # plain SafeLoader would let the second ceiling silently win
    with pytest.raises(PolicyError, match="Invalid YAML"):
        policy_from_text("approval_cost_over: 1\napproval_cost_over: 2\n")


def test_non_mapping_root_is_refused():
    with pytest.raises(PolicyError, match="mapping"):
        policy_from_text("- approval_on_star_select: true\n")


def test_empty_text_is_refused_not_defaulted():
    # a silent GuardPolicy() on empty input would hide a broken deployment
    with pytest.raises(PolicyError, match="mapping"):
        policy_from_text("")


def test_oversized_text_is_refused_without_parsing():
    with pytest.raises(PolicyError, match="exceeds"):
        policy_from_text("approval_cost_over: 1\n" + "#" + "x" * MAX_POLICY_BYTES)


def test_unreadable_file_is_refused(tmp_path):
    with pytest.raises(PolicyError, match="Cannot read policy"):
        load_policy(tmp_path / "nope.yaml")


def test_non_utf8_file_is_refused(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_bytes(b"\xff\xfe approval_on_bypass_tenant: true")
    with pytest.raises(PolicyError, match="UTF-8"):
        load_policy(path)


def test_valid_file_round_trips(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text("approval_roles: [night_shift]\napproval_cost_over: 4\n", encoding="utf-8")
    policy = load_policy(path)
    assert policy == GuardPolicy(
        approval_roles=frozenset({"night_shift"}), approval_cost_over=4
    )
