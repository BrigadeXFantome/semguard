"""Declarative ``GuardPolicy`` loading (increment 13).

The policy is ENGINE configuration, not data model: it lives in its own
YAML file, next to the catalog but never inside it - a deployment can arm
or disarm escalation triggers without touching the business model, and
vice versa. The loader is deliberately boring and mirrors the catalog
loader's contract:

- strict safe load: duplicate YAML keys are a hard error (a second
  ``approval_roles`` entry must not silently win like plain SafeLoader
  would let it);
- the mapping is validated by ``GuardPolicy`` itself (unknown keys are
  forbidden, types and bounds enforced), and every pydantic issue is
  reported with its location, exactly like ``CatalogError`` does;
- empty text, non-mapping roots, unreadable or oversized files are
  refused - a policy that cannot be read cannot be silently skipped.

Fail-safe by default: no file at all means ``GuardPolicy()`` - the
V0.1 single-switch behaviour - and the file itself defaults every
trigger to off.
"""

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from semguard.catalog._yaml import strict_safe_load
from semguard.contracts import GuardPolicy

__all__ = ["MAX_POLICY_BYTES", "PolicyError", "load_policy", "policy_from_dict", "policy_from_text"]

# Same order of magnitude as the catalog guard: a policy is a handful of
# keys; anything bigger is not a policy file and never gets parsed.
MAX_POLICY_BYTES = 32 * 1024


class PolicyError(Exception):
    """The policy is unreadable or invalid. ``issues`` lists each problem."""

    def __init__(self, message: str, issues: tuple[str, ...] = ()) -> None:
        super().__init__(
            message if not issues else f"{message}\n  - " + "\n  - ".join(issues)
        )
        self.issues = issues


def _issues_of(exc: ValidationError) -> tuple[str, ...]:
    issues = []
    for err in exc.errors():
        location = ".".join(str(part) for part in err["loc"]) or "<root>"
        issues.append(f"{location}: {err['msg']}")
    return tuple(issues)


def policy_from_dict(data: Mapping[str, Any]) -> GuardPolicy:
    """Validate a plain mapping into a frozen ``GuardPolicy``."""
    try:
        return GuardPolicy.model_validate(data)
    except ValidationError as exc:
        raise PolicyError("Invalid policy", _issues_of(exc)) from exc


def policy_from_text(text: str) -> GuardPolicy:
    """Parse and validate one YAML document into a ``GuardPolicy``."""
    if len(text.encode("utf-8")) > MAX_POLICY_BYTES:
        raise PolicyError(f"Policy exceeds {MAX_POLICY_BYTES} bytes")
    try:
        data = strict_safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"Invalid YAML: {exc}") from exc
    if not isinstance(data, Mapping):
        raise PolicyError("Policy root must be a mapping")
    return policy_from_dict(data)


def load_policy(path: str | Path) -> GuardPolicy:
    """Load and validate the policy file at ``path``."""
    file = Path(path)
    try:
        if file.stat().st_size > MAX_POLICY_BYTES:
            raise PolicyError(f"Policy exceeds {MAX_POLICY_BYTES} bytes: {file}")
        text = file.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"Cannot read policy '{file}': {exc}") from exc
    except UnicodeDecodeError as exc:
        raise PolicyError(f"Policy '{file}' is not valid UTF-8") from exc
    return policy_from_text(text)
