"""Check-list YAML loading rejects a document nested too deeply to parse."""

from __future__ import annotations

import pytest

from app.wardenette_yaml import load_yaml


def test_a_deeply_nested_check_list_is_a_configuration_error() -> None:
    text = "[" * 4000 + "]" * 4000
    with pytest.raises(ValueError, match="nested too deeply"):
        load_yaml(text)


def test_a_merge_key_is_flattened_and_an_explicit_key_wins() -> None:
    loaded = load_yaml("base: &base\n  kind: disk\n  path: /data\ncheck:\n  <<: *base\n  path: /other\n")
    assert loaded == {"base": {"kind": "disk", "path": "/data"}, "check": {"kind": "disk", "path": "/other"}}


def test_a_repeated_explicit_key_is_still_rejected() -> None:
    with pytest.raises(ValueError, match="duplicate key"):
        load_yaml("kind: disk\nkind: ups\n")
