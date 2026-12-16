"""Load and validate a semantic catalog. Every failure raises ``CatalogError``."""

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from semguard.catalog._yaml import strict_safe_load
from semguard.catalog.models import SemanticCatalog

# Bounds YAML alias expansion ("billion laughs") on untrusted-ish input.
MAX_CATALOG_BYTES = 256 * 1024


class CatalogError(Exception):
    """The catalog is unreadable or invalid. ``issues`` lists each problem."""

    def __init__(self, message: str, issues: tuple[str, ...] = ()) -> None:
        super().__init__(message if not issues else f"{message}\n  - " + "\n  - ".join(issues))
        self.issues = issues


def _format_validation_error(exc: ValidationError) -> tuple[str, ...]:
    issues = []
    for err in exc.errors():
        location = ".".join(str(part) for part in err["loc"]) or "<root>"
        issues.append(f"{location}: {err['msg']}")
    return tuple(issues)


def load_catalog_from_dict(data: Mapping[str, Any]) -> SemanticCatalog:
    try:
        return SemanticCatalog.model_validate(data)
    except ValidationError as exc:
        raise CatalogError("Invalid catalog", _format_validation_error(exc)) from exc


def load_catalog_from_text(text: str) -> SemanticCatalog:
    if len(text.encode("utf-8")) > MAX_CATALOG_BYTES:
        raise CatalogError(f"Catalog exceeds {MAX_CATALOG_BYTES} bytes")
    try:
        data = strict_safe_load(text)
    except yaml.YAMLError as exc:
        raise CatalogError(f"Invalid YAML: {exc}") from exc
    if not isinstance(data, Mapping):
        raise CatalogError("Catalog root must be a mapping")
    return load_catalog_from_dict(data)


def load_catalog(path: str | Path) -> SemanticCatalog:
    file = Path(path)
    try:
        if file.stat().st_size > MAX_CATALOG_BYTES:
            raise CatalogError(f"Catalog exceeds {MAX_CATALOG_BYTES} bytes: {file}")
        text = file.read_text(encoding="utf-8")
    except OSError as exc:
        raise CatalogError(f"Cannot read catalog '{file}': {exc}") from exc
    except UnicodeDecodeError as exc:
        raise CatalogError(f"Catalog '{file}' is not valid UTF-8") from exc
    return load_catalog_from_text(text)
