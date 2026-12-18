"""Increment 11 - release: the example and the tag are tested.

The end-to-end demo is part of the shipped surface: it must run clean
from a plain interpreter and print every verdict, every time. The tag
(v0.2.0) must agree between pyproject and the package.
"""

import subprocess
import sys
import tomllib
from pathlib import Path

import semguard

REPO = Path(__file__).resolve().parents[1]
EXAMPLE = REPO / "examples" / "end_to_end.py"


def test_end_to_end_example_runs_clean_and_prints_every_verdict() -> None:
    result = subprocess.run(
        [sys.executable, str(EXAMPLE)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, "stderr:\n" + result.stderr + "\nstdout:\n" + result.stdout
    for marker in (
        "1. REJECT",
        "2. REWRITE",
        "3. ALLOW",
        "4. CLARIFY",
        "5. APPROVAL_REQUIRED",
        "APPROVAL_DENIED",
        "bypass_tenant",
        "8. REJECT",
        "OFFSET_TOO_DEEP",
        "9. REWRITE",
        "RENAME_TABLE",
        "10. APPROVAL_REQUIRED",
        "APPROVAL_STALE",
        "11. APPROVAL_REQUIRED",
        "APPROVAL_REPLAY",
        "0 unexpected",
    ):
        assert marker in result.stdout, marker


def test_release_is_tagged_v020() -> None:
    with (REPO / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)["project"]
    assert project["version"] == semguard.__version__ == "0.2.0"
