# Red-team probes

These scripts are the out-of-tree adversarial probes written alongside the
guard itself. Every increment was red-teamed before it was sealed: the
in-tree suites freeze the contract, these probes try to break it.

They are published for methodology transparency, as-is:

- They were authored in a French-speaking working environment; their
  console output is French.
- They are NOT part of the quality gates: `ruff check .` deliberately
  excludes this directory, and the gates cover `src/`, `tests/` and
  `examples/` only.
- Every probe here has been re-run green against the v0.2.0 tree. Probes
  that no longer applied to the released tree are not published, and the
  seal-checking scripts (which compare the tree against the private
  development archives) stay out of the repository.

## Running them

From the repository root, after `pip install -e ".[dev]"`:

    python probes/redteam_inc15.py

Each script exits non-zero at the first fail-open it detects and prints a
final verdict line. The `redteam_inc*` family sweeps one increment each
(synonyms, policy triggers, one-time-use approvals, cross-feature
close-out); `probe_*_redteam.py` probes the parser, rules, rewriter and
engine; `inc10_probes_*` are the OFFSET deep-dives; `probe_cte_binding*`
and `explore_rules_cte.py` document the increment-11/12 CTE-binding
investigation.
