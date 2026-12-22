"""Parse a home-wardenette check list and reject a repeated mapping key."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import yaml
else:
    try:
        import yaml
    except ImportError:  # reading a check list fails closed when PyYAML is absent; importing this module still works
        yaml = None


def load_yaml(text: str) -> object:
    """Parse checks.yml and reject a repeated mapping key, which PyYAML would otherwise keep only the last of."""
    if yaml is None:
        raise ValueError("PyYAML is required to read a check list")
    loader = None
    try:
        # Construction reads the text. A non-printable character raises ReaderError here, which is a YAMLError.
        loader = _UniqueLoader(text)
        return loader.get_single_data()
    except yaml.YAMLError as exc:
        raise ValueError(str(exc)) from exc
    except RecursionError as exc:
        raise ValueError("the check list is nested too deeply") from exc
    except TypeError as exc:
        raise ValueError("mapping keys must be scalars") from exc
    finally:
        if loader is not None:
            loader.dispose()


if yaml is not None:

    class _UniqueLoader(yaml.SafeLoader):
        pass


def _construct_mapping(
    loader: yaml.SafeLoader, node: yaml.nodes.MappingNode, deep: bool = False
) -> dict[object, object]:
    mapping: dict[object, object] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            repeated = key in mapping
        except TypeError as exc:
            raise ValueError("mapping keys must be scalars") from exc
        if repeated:
            raise ValueError(f"duplicate key {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


if yaml is not None:
    _UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)
