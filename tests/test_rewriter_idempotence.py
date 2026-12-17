"""Idempotence and determinism of the rewriter.

The ``rewrite_and_verify`` loop already asserts convergence for every
case; these tests add the corpus sweep, the zero-intent no-op contract,
determinism across shuffled intent input, and the generation fixed-point
on queries that need no rewriting at all.
"""

import pytest
from conftest import ACTOR_DEFAULTS, rewrite_and_verify

from semguard.contracts import ActorContext
from semguard.parser import parse_query
from semguard.rewriter import rewrite
from semguard.rules import evaluate_rules

CORPUS = [
    "SELECT id FROM users",
    "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id",
    "WITH r AS (SELECT id FROM orders) SELECT * FROM r",
    "SELECT u.id FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)",
    "SELECT id FROM users UNION SELECT id FROM orders",
    "SELECT code FROM countries",
    "SELECT id FROM users WHERE country_code = 'FR' OR country_code = 'DE'",
    "SELECT u.id, (SELECT count(*) FROM orders o WHERE o.user_id = u.id) FROM users u",
    "SELECT * FROM (SELECT id FROM orders LIMIT 5) x",
    "WITH RECURSIVE r(id) AS (SELECT id FROM users UNION ALL SELECT id + 1 FROM r "
    "WHERE id < 100) SELECT id FROM r",
    "SELECT status, count(*) FROM orders GROUP BY status HAVING count(*) > 5",
    "(SELECT id FROM users) LIMIT 5000",
    "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 5000",
]


@pytest.mark.parametrize("sql", CORPUS)
def test_corpus_converges_and_is_idempotent(catalog, sql):
    rewrite_and_verify(catalog, sql)


@pytest.mark.parametrize("dialect", ["postgres", "duckdb", "snowflake"], ids=lambda d: d)
def test_corpus_converges_on_every_dialect(catalog, dialect):
    for sql in CORPUS[:5]:
        rewrite_and_verify(catalog, sql, dialect=dialect)


def test_zero_intents_is_verbatim_noop(catalog):
    sql = "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 10"
    parsed = parse_query(sql, "postgres", catalog)
    report = evaluate_rules(parsed, ActorContext(**ACTOR_DEFAULTS))
    assert report.intents == () and report.violations == ()

    result = rewrite(parsed, report.intents)
    assert result.sql == sql
    assert result.applied == ()


def test_deterministic_output_regardless_of_intent_input_order(catalog):
    sql = "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id"
    parsed = parse_query(sql, "postgres", catalog)
    report = evaluate_rules(parsed, ActorContext(**ACTOR_DEFAULTS))

    forward = rewrite(parsed, list(report.intents))
    shuffled = rewrite(parsed, list(reversed(report.intents)))
    assert forward.sql == shuffled.sql
    assert tuple(map(type, forward.applied)) == tuple(map(type, shuffled.applied))


def test_duplicate_intents_collapse_to_one_conjunct(catalog):
    sql = "SELECT id FROM users"
    parsed = parse_query(sql, "postgres", catalog)
    report = evaluate_rules(parsed, ActorContext(**ACTOR_DEFAULTS))
    doubled = rewrite(parsed, [*report.intents, *report.intents])
    single = rewrite(parsed, report.intents)
    assert doubled.sql == single.sql
    assert len(doubled.applied) == len(single.applied)


def test_generation_fixed_point_without_rewrites(catalog):
    """Even when nothing is rewritten, parse->generate->parse->generate
    must be stable, so the engine's canonical-SQL assumption holds."""
    sql = "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 10"
    gen1 = parse_query(sql, "postgres", catalog).statement.sql(dialect="postgres")
    gen2 = parse_query(gen1, "postgres", catalog).statement.sql(dialect="postgres")
    assert gen1 == gen2
