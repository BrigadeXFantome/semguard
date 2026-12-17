"""Increment 3: AST parser (sqlglot tree -> semguard IR).

Public API: :func:`parse_query` plus the IR and error types. Fail-closed:
any query the parser cannot fully resolve raises :class:`ParseFailure`.
"""

from semguard.parser.analyzer import parse_query
from semguard.parser.errors import ParseFailure
from semguard.parser.ir import (
    AmbiguityCandidate,
    AmbiguousColumn,
    CatalogColumn,
    ColumnUse,
    EquiJoinPredicate,
    FunctionUse,
    JoinEdge,
    LimitInfo,
    OutputColumn,
    ParsedQuery,
    PredicateFact,
    ScopeNode,
    Source,
    SourceKind,
    StarUse,
)

__all__ = [
    "AmbiguityCandidate",
    "AmbiguousColumn",
    "CatalogColumn",
    "ColumnUse",
    "EquiJoinPredicate",
    "FunctionUse",
    "JoinEdge",
    "LimitInfo",
    "OutputColumn",
    "ParseFailure",
    "ParsedQuery",
    "PredicateFact",
    "ScopeNode",
    "Source",
    "SourceKind",
    "StarUse",
    "parse_query",
]
