"""Semantic catalog: the business model the guard enforces.

Fail-closed by construction: anything not declared here is unknown to the guard.
Identifiers are normalised to lowercase; case-only collisions are rejected so a
declaration can never silently shadow another.

Known V0.1 limit: tables are keyed by bare name. The parser (increment 3) must
treat any schema/database-qualified reference (``other.orders``) as UNKNOWN_TABLE.
"""

from collections.abc import Mapping
from typing import Annotated, Any, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from semguard.contracts import Sensitivity

Identifier = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        pattern=r"^[A-Za-z_][A-Za-z0-9_]*$",
        max_length=63,  # PostgreSQL identifier limit
    ),
]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _reject_case_collisions(mapping: Mapping[Any, Any], what: str) -> None:
    seen: dict[str, str] = {}
    for key in mapping:
        lowered = str(key).strip().lower()
        if lowered in seen:
            raise ValueError(
                f"duplicate {what} '{key}' (case-insensitive collision with '{seen[lowered]}')"
            )
        seen[lowered] = str(key)


class ColumnDef(_Strict):
    """A column. Default sensitivity is INTERNAL: PII/RESTRICTED must be explicit."""

    sensitivity: Sensitivity = Sensitivity.INTERNAL
    description: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _accept_shorthands(cls, data: Any) -> Any:
        # YAML shorthands:  `id:` (null)  and  `email: pii`
        if data is None:
            return {}
        if isinstance(data, str):
            return {"sensitivity": data}
        return data


class ColumnRef(_Strict):
    """A ``table.column`` reference, written as a string in YAML."""

    table: Identifier
    column: Identifier

    @model_validator(mode="before")
    @classmethod
    def _parse_dotted(cls, data: Any) -> Any:
        if isinstance(data, str):
            parts = data.split(".")
            if len(parts) != 2:
                raise ValueError(f"expected 'table.column', got '{data}'")
            return {"table": parts[0], "column": parts[1]}
        return data

    def __str__(self) -> str:
        return f"{self.table}.{self.column}"


class TableDef(_Strict):
    """A table and its isolation / soft-delete conventions.

    ``scope`` is mandatory (no default): a table is either tenant-scoped (and then
    ``tenant_column`` is required) or explicitly global (reference data).

    ``synonyms`` (increment 11) are alternative names the table answers to.
    A synonym resolves to exactly ONE table - the one declaring it: two
    tables listing the same synonym is a load error (``SemanticCatalog``
    validates that cross-table), so multi-target synonym ambiguity cannot
    exist in a validated catalog. A single-target synonym is a deterministic
    mapping: the guard rewrites the reference to the canonical name instead
    of asking a question.
    """

    description: str | None = None
    scope: Literal["tenant", "global"]
    tenant_column: Identifier | None = None
    soft_delete_column: Identifier | None = None
    columns: dict[Identifier, ColumnDef] = Field(min_length=1)
    synonyms: tuple[Identifier, ...] = ()

    @field_validator("columns", mode="before")
    @classmethod
    def _columns_unique(cls, value: Any) -> Any:
        if isinstance(value, Mapping):
            _reject_case_collisions(value, "column")
        return value

    @field_validator("synonyms", mode="before")
    @classmethod
    def _synonyms_unique(cls, value: Any) -> Any:
        # Fail-closed on duplicates BEFORE normalisation hides them: the
        # Identifier constraint lowercases silently, so ['Factures', 'factures']
        # would otherwise collapse to one entry with no error at all.
        if isinstance(value, (set, frozenset)):
            # A set's iteration order is unstable; sort for determinism.
            value = sorted(value, key=str.lower)
        if isinstance(value, (list, tuple)):
            seen: set[str] = set()
            for item in value:
                lowered = str(item).strip().lower()
                if lowered in seen:
                    raise ValueError(f"duplicate synonym '{item}'")
                seen.add(lowered)
            return tuple(value)
        return value

    @model_validator(mode="after")
    def _check_conventions(self) -> Self:
        if self.scope == "tenant":
            if self.tenant_column is None:
                raise ValueError("scope 'tenant' requires 'tenant_column'")
            if self.tenant_column not in self.columns:
                raise ValueError(f"tenant_column '{self.tenant_column}' is not a declared column")
        elif self.tenant_column is not None:
            raise ValueError("scope 'global' must not declare 'tenant_column'")

        if self.soft_delete_column is not None:
            if self.soft_delete_column not in self.columns:
                raise ValueError(
                    f"soft_delete_column '{self.soft_delete_column}' is not a declared column"
                )
            if self.soft_delete_column == self.tenant_column:
                raise ValueError("soft_delete_column and tenant_column must differ")
        return self


class JoinDef(_Strict):
    """An allowed equality join between two columns (direction-insensitive)."""

    left: ColumnRef
    right: ColumnRef
    description: str | None = None

    @model_validator(mode="after")
    def _distinct_sides(self) -> Self:
        if self.left == self.right:
            raise ValueError(f"join compares {self.left} with itself")
        return self

    def key(self) -> frozenset[tuple[str, str]]:
        return frozenset(
            {(self.left.table, self.left.column), (self.right.table, self.right.column)}
        )


class LimitPolicy(_Strict):
    default_limit: int = Field(default=100, ge=1)  # added when the query has no LIMIT
    max_limit: int = Field(default=1000, ge=1)  # explicit larger LIMITs are capped
    # Deepest literal OFFSET any scope may carry (increment 10). An OFFSET
    # positions the result window instead of bounding it, so a deeper one is
    # refused, never capped: capping would move the window and change which
    # rows the actor receives, and semguard only ever rewrites restrictively.
    # 0 means every OFFSET beyond the identity (OFFSET 0) is refused.
    max_offset: int = Field(default=10_000, ge=0)

    @model_validator(mode="after")
    def _default_within_max(self) -> Self:
        if self.default_limit > self.max_limit:
            raise ValueError(
                f"default_limit ({self.default_limit}) must not exceed max_limit ({self.max_limit})"
            )
        return self


class SemanticCatalog(_Strict):
    """Validated, immutable catalog."""

    schema_version: Literal[1]
    name: str | None = None
    # Free-form version of the *content*, copied into every AuditTrace.
    # Quote it in YAML ("2025-01-12"): an unquoted date is not a string.
    revision: str | None = None
    limits: LimitPolicy = Field(default_factory=LimitPolicy)
    tables: dict[Identifier, TableDef] = Field(min_length=1)
    joins: tuple[JoinDef, ...] = ()

    @field_validator("tables", mode="before")
    @classmethod
    def _tables_unique(cls, value: Any) -> Any:
        if isinstance(value, Mapping):
            _reject_case_collisions(value, "table")
        return value

    @model_validator(mode="after")
    def _check_joins(self) -> Self:
        seen: set[frozenset[tuple[str, str]]] = set()
        for join in self.joins:
            for ref in (join.left, join.right):
                table = self.tables.get(ref.table)
                if table is None:
                    raise ValueError(
                        f"join {join.left} = {join.right}: unknown table '{ref.table}'"
                    )
                if ref.column not in table.columns:
                    raise ValueError(f"join {join.left} = {join.right}: unknown column '{ref}'")
            key = join.key()
            if key in seen:
                raise ValueError(f"join {join.left} = {join.right} is declared twice")
            seen.add(key)
        return self

    @model_validator(mode="after")
    def _check_synonyms(self) -> Self:
        """Every synonym names exactly one table, and no declared table name.

        Fail-closed at load time, where the invariants are cheapest to
        enforce and impossible to violate later:
        - a table listing its own name as a synonym is a declaration mistake;
        - a synonym colliding with ANY declared table name would shadow that
          table (the catalog is keyed by bare name, the parser resolves
          table names first);
        - two tables sharing a synonym would make the mapping
          multi-target - and a multi-target synonym is a question, not a
          deterministic rewrite, which is out of scope on purpose.
        """
        owner: dict[str, str] = {}
        for name, table in self.tables.items():
            for synonym in table.synonyms:
                if synonym == name:
                    raise ValueError(
                        f"table '{name}' lists itself as its own synonym - "
                        "a synonym must be a different name"
                    )
                if synonym in self.tables:
                    raise ValueError(
                        f"synonym '{synonym}' of table '{name}' collides with the "
                        "declared table name - every table name is unique already"
                    )
                if synonym in owner:
                    raise ValueError(
                        f"synonym '{synonym}' is declared by tables '{owner[synonym]}' "
                        f"and '{name}': a synonym maps to exactly one table"
                    )
                owner[synonym] = name
        return self

    # ------------------------------------------------------------------ #
    # Lookups (inputs are normalised; unknown names return None / False)
    # ------------------------------------------------------------------ #
    def table(self, name: str) -> TableDef | None:
        return self.tables.get(name.lower())

    def synonym(self, name: str) -> str | None:
        """Canonical table name a synonym resolves to (None if not a synonym).

        Only called on a ``table()`` miss, so a linear scan is fine; the
        load-time cross-table validation guarantees at most one owner, so
        the first hit IS the answer.
        """
        lowered = name.lower()
        for table_name, table in self.tables.items():
            if lowered in table.synonyms:
                return table_name
        return None

    def column(self, table: str, column: str) -> ColumnDef | None:
        table_def = self.table(table)
        return None if table_def is None else table_def.columns.get(column.lower())

    def is_join_allowed(self, table_a: str, col_a: str, table_b: str, col_b: str) -> bool:
        wanted = frozenset({(table_a.lower(), col_a.lower()), (table_b.lower(), col_b.lower())})
        return any(join.key() == wanted for join in self.joins)
