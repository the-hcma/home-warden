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
        loader.checked = set()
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
        checked: set[int]


def _check_mapping(loader: yaml.SafeLoader, node: yaml.nodes.MappingNode) -> None:
    """Reject a repeated key written in this mapping. A merge source is checked on its own keys.

    SafeLoader flattens `<<` without this constructor, and an explicit key overrides the merged one, which is not
    a duplicate. A node is checked once: afterwards its pairs include the ones it inherited.
    """
    checked = getattr(loader, "checked")
    if id(node) in checked:
        return
    checked.add(id(node))
    seen: set[object] = set()
    for key_node, value_node in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            sources = value_node.value if isinstance(value_node, yaml.SequenceNode) else [value_node]
            for source in sources:
                if isinstance(source, yaml.MappingNode):
                    _check_mapping(loader, source)
            continue
        key = loader.construct_object(key_node, deep=True)
        try:
            repeated = key in seen
        except TypeError as exc:
            raise ValueError("mapping keys must be scalars") from exc
        if repeated:
            raise ValueError(f"duplicate key {key!r}")
        seen.add(key)


def _construct_mapping(
    loader: yaml.SafeLoader, node: yaml.nodes.MappingNode, deep: bool = False
) -> dict[object, object]:
    _check_mapping(loader, node)
    # Flatten merges the way safe_load does. The explicit keys of this mapping override the merged ones.
    mapping = yaml.SafeLoader.construct_mapping(loader, node, deep)
    return {key: mapping[key] for key in mapping}


if yaml is not None:
    _UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)
