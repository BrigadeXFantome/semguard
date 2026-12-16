"""Strict YAML parsing for security-relevant configuration.

PyYAML silently keeps the *last* value of a duplicated key. In a guard's catalog
that is dangerous: a second ``pii_allowed``-like entry, or a table declared twice,
would quietly override the first. This loader makes duplicates a hard error.
"""

from typing import Any

import yaml
from yaml.constructor import ConstructorError

_MERGE_TAG = "tag:yaml.org,2002:merge"


class StrictSafeLoader(yaml.SafeLoader):
    """``yaml.SafeLoader`` that rejects duplicate mapping keys."""


def _construct_mapping_no_duplicates(
    loader: StrictSafeLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        if key_node.tag == _MERGE_TAG:
            continue
        key = loader.construct_object(key_node, deep=True)
        try:
            is_duplicate = key in seen
        except TypeError:  # unhashable key: SafeLoader reports it just below
            continue
        if is_duplicate:
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping_no_duplicates
)


def strict_safe_load(text: str) -> Any:
    """Parse one YAML document; raises ``yaml.YAMLError`` on syntax or duplicate keys."""
    return yaml.load(text, Loader=StrictSafeLoader)  # noqa: S506 - SafeLoader subclass
