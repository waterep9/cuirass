from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from cuirass.ctx import Clock  # noqa: E402
from cuirass.main import create_app  # noqa: E402

BASE_NOW = 1_800_000_000.0  # 2027-01-15T08:00:00Z


@pytest.fixture
def base_now() -> float:
    return BASE_NOW


@pytest.fixture
def clock() -> Clock:
    return Clock(BASE_NOW)


@pytest.fixture
def app(tmp_path, clock):
    return create_app(str(tmp_path / "cuirass-test.db"), clock=clock, start_worker=False)


@pytest.fixture
def ctx(app):
    return app.state.ctx


@pytest.fixture
def admin(ctx) -> str:
    return ctx.bootstrap_token


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c
