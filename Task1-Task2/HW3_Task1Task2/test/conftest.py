import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "script"))

import LOADER  # noqa: E402
import STRIDE  # noqa: E402

NETWORK = ROOT / "data" / "network.json"
ASSUMPTIONS = ROOT / "data" / "assumptions.json"


@pytest.fixture(scope="session")
def raw():
    return json.loads(NETWORK.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def model():
    return LOADER.build_model(NETWORK, ASSUMPTIONS)


@pytest.fixture(scope="session")
def strict_model():
    return LOADER.build_model(NETWORK, ASSUMPTIONS, strict=True)


@pytest.fixture(scope="session")
def flat_model():
    return LOADER.build_model(NETWORK, ASSUMPTIONS, intra_zone="allow")


@pytest.fixture(scope="session")
def engine(model):
    return STRIDE.run(model)


@pytest.fixture
def write_variant(tmp_path, raw):
    """Write a modified copy of network.json and return its path."""
    def _write(mutate=None, text=None):
        p = tmp_path / "network_variant.json"
        if text is not None:
            p.write_text(text, encoding="utf-8")
        else:
            data = copy.deepcopy(raw)
            mutate(data)
            p.write_text(json.dumps(data), encoding="utf-8")
        return p
    return _write
