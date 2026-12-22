"""Check-list YAML loading rejects a document nested too deeply to parse."""

from __future__ import annotations

import pytest

from app.wardenette_yaml import load_yaml


def test_a_deeply_nested_check_list_is_a_configuration_error() -> None:
    text = "[" * 4000 + "]" * 4000
    with pytest.raises(ValueError, match="nested too deeply"):
        load_yaml(text)
