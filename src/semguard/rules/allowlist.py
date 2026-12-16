"""Function allowlist: default deny, names as produced by the parser.

The parser canonicalises names (``FunctionUse.name``): typed sqlglot classes
map to their SQL name (``date_trunc`` -> ``timestamp_trunc``, ``ifnull`` ->
``coalesce``, ``substr`` -> ``substring``, ``position``/``strpos`` ->
``str_position``, ``every``/``bool_and`` -> ``logical_and``) while
``Anonymous`` calls keep the written name (``pg_sleep``, ``nextval``,
user-defined functions). Only the names below may run: anything else -
dangerous (``dblink``, ``pg_read_file``, ``current_setting``), stateful
(``nextval``, ``setval``) or simply unknown (``my_udf``) - is rejected.

Extending the list is a deliberate security decision: keep it minimal,
read-only, and require a catalog owner's review per addition.
"""

ALLOWED_FUNCTIONS: frozenset[str] = frozenset(
    {
        # aggregates
        "avg",
        "count",
        "logical_and",
        "logical_or",
        "max",
        "min",
        "sum",
        # strings
        "concat",
        "concat_ws",
        "initcap",
        "left",
        "length",
        "lower",
        "pad",
        "replace",
        "reverse",
        "right",
        "split_part",
        "str_position",
        "substring",
        "trim",
        "upper",
        # math
        "abs",
        "ceil",
        "floor",
        "greatest",
        "least",
        "power",
        "round",
        "sqrt",
        # conditionals and typing
        "case",
        "cast",
        "coalesce",
        "if",
        "nullif",
        # date and time (read-only clocks included)
        "current_date",
        "current_time",
        "current_timestamp",
        "extract",
        "timestamp_trunc",
        # window analytics
        "dense_rank",
        "first_value",
        "lag",
        "last_value",
        "lead",
        "ntile",
        "rank",
        "row_number",
        # hashing (pseudonymisation-friendly)
        "md5",
    }
)
