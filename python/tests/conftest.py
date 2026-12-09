from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

SPEC = Path(__file__).resolve().parents[2] / "spec"


def load(name: str) -> dict[str, Any]:
    return json.loads((SPEC / "vectors" / name).read_text())


@pytest.fixture(scope="session")
def test_keys() -> dict[str, dict[str, Any]]:
    return {k["kid"]: k for k in json.loads((SPEC / "keys" / "test-keys.json").read_text())["keys"]}
