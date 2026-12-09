from pathlib import Path

import pytest

from src.synthetic_gen import SCENARIOS, write_scenario


@pytest.fixture(scope="session")
def scenario_root(tmp_path_factory) -> Path:
    """All six scenarios generated once per test session into a temp directory."""
    root = tmp_path_factory.mktemp("scenarios")
    for s in SCENARIOS:
        write_scenario(s, root / s, seed=42)
    return root
