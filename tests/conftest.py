"""pytest 公共夹具：每个测试使用独立的内存 Store 与 TestClient。"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.main import create_app  # noqa: E402
from app.seed import build_seed  # noqa: E402
from app.store import Store  # noqa: E402


@pytest.fixture
def store() -> Store:
    return Store()


@pytest.fixture
def client(store: Store) -> TestClient:
    app = create_app(store=store, seed_on_start=False)
    with TestClient(app) as c:
        yield c


@pytest.fixture
def seeded_store() -> Store:
    st = Store()
    st.reset_with_seed(build_seed())
    return st


@pytest.fixture
def seeded_client(seeded_store: Store) -> TestClient:
    app = create_app(store=seeded_store, seed_on_start=False)
    with TestClient(app) as c:
        yield c


RESOLVER_ID = "resolver-shanghai-01"
