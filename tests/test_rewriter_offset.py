"""Increment 10 - rewriter: wrapper clauses survive the canonicalisation.

The rewriter generates SQL from the UNWRAPPED statement, so a
parenthesised wrapper that carries the outermost LIMIT/OFFSET must hand
them to that node before generation - or any rewrite would silently drop
the clauses the rules verified (the verification loop would catch the
loss, but as an INTERNAL_ERROR-shaped refusal of a legitimate query).
The transplant is window-exact: LIMIT and OFFSET commute on a single
SELECT. Every test here runs the full verify loop (idempotence, fixed
point, unchanged projections) through ``rewrite_and_verify``.
"""

import pytest

from tests.conftest import rewrite_and_verify

# --------------------------------------------------------------------------- #
# The AddLimit path must not drop a wrapper-carried OFFSET.
# --------------------------------------------------------------------------- #


def test_add_limit_preserves_wrapper_offset(catalog):
    result = rewrite_and_verify(
        catalog, "(SELECT id FROM orders) OFFSET 7"
    )
    # the actor's window [7, 107) is the one that executes - not [0, 100)
    assert result.sql == (
        "SELECT id FROM orders WHERE orders.tenant_id = 't1' "
        "AND orders.deleted_at IS NULL LIMIT 100 OFFSET 7"
    )


def test_add_limit_preserves_own_offset(catalog):
    # OFFSET already on the SELECT: unchanged V0.1 behaviour, regression-guarded
    result = rewrite_and_verify(catalog, "SELECT id FROM orders OFFSET 20")
    assert result.sql.endswith("LIMIT 100 OFFSET 20")


def test_double_paren_wrapper_offset_survives(catalog):
    result = rewrite_and_verify(
        catalog, "((SELECT id FROM orders)) OFFSET 7"
    )
    assert result.sql.endswith("LIMIT 100 OFFSET 7")


def test_inner_offset_untouched_while_outer_default_added(catalog):
    result = rewrite_and_verify(
        catalog, "SELECT id FROM (SELECT id FROM users LIMIT 4 OFFSET 8) d LIMIT 2 OFFSET 3"
    )
    assert "LIMIT 4 OFFSET 8" in result.sql  # the derived branch keeps its own window
    assert result.sql.endswith("LIMIT 2 OFFSET 3")


# --------------------------------------------------------------------------- #
# The CapLimit path must not drop a wrapper-carried OFFSET either.
# --------------------------------------------------------------------------- #


def test_cap_limit_preserves_wrapper_offset(catalog):
    result = rewrite_and_verify(
        catalog, "(SELECT id FROM orders) LIMIT 5000 OFFSET 7"
    )
    assert result.sql.endswith("LIMIT 1000 OFFSET 7")


# --------------------------------------------------------------------------- #
# WHERE-only rewrites: the pre-increment-10 latent loss, now fixed.
# --------------------------------------------------------------------------- #


def test_where_rewrite_preserves_wrapper_limit(catalog):
    # before increment 10 this shape lost its LIMIT 500 in generation and
    # the verification loop refused it as INTERNAL_ERROR
    result = rewrite_and_verify(catalog, "(SELECT id FROM orders) LIMIT 500")
    assert result.sql == (
        "SELECT id FROM orders WHERE orders.tenant_id = 't1' "
        "AND orders.deleted_at IS NULL LIMIT 500"
    )


def test_where_rewrite_preserves_wrapper_limit_and_offset(catalog):
    result = rewrite_and_verify(
        catalog, "(SELECT id FROM orders) LIMIT 500 OFFSET 7"
    )
    assert result.sql.endswith("IS NULL LIMIT 500 OFFSET 7")


# --------------------------------------------------------------------------- #
# Set-operation roots: wrapper clauses adopt onto the UNION.
# --------------------------------------------------------------------------- #


def test_setop_wrapper_offset_survives_the_default_limit(catalog):
    result = rewrite_and_verify(
        catalog, "(SELECT id FROM orders UNION SELECT id FROM orders) OFFSET 9"
    )
    assert result.sql.endswith("LIMIT 100 OFFSET 9")


def test_setop_trailing_offset_survives_the_default_limit(catalog):
    result = rewrite_and_verify(
        catalog,
        "SELECT id FROM orders UNION SELECT id FROM orders LIMIT 5 OFFSET 40",
    )
    assert result.sql.endswith("LIMIT 5 OFFSET 40")


# --------------------------------------------------------------------------- #
# Cross-dialect sweep of the wrapper shapes.
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("dialect", ["postgres", "duckdb", "snowflake"])
def test_wrapper_offset_survives_in_every_dialect(catalog, dialect):
    result = rewrite_and_verify(
        catalog, "(SELECT id FROM orders) OFFSET 7", dialect=dialect
    )
    assert result.sql.endswith("LIMIT 100 OFFSET 7")
