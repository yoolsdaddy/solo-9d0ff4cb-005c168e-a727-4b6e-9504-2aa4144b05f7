"""状态文件持久化与 Compose 清单的轻量核对。"""

from __future__ import annotations

import json
from pathlib import Path

from app.models import CaptureObservationIn, InstanceIn, VersionIn
from app.store import Store

ROOT = Path(__file__).resolve().parent.parent


def test_store_state_file_roundtrip(tmp_path: Path):
    state = tmp_path / "state.json"
    s1 = Store(state_file=state)
    s1.upsert_instances([InstanceIn(instance_id="auth-1", zones=["example.test"])], mode="replace")
    s1.add_versions([VersionIn(
        instance_id="auth-1", version_id="v1", qname="a.example.test", qtype="A",
        value="192.0.2.1", ttl=120,
        valid_from="2026-12-06T00:00:00Z", valid_to="2026-12-07T00:00:00Z")])
    s1.ingest_captures("r1", [CaptureObservationIn(
        ts="2026-12-06T02:00:00Z", qname="a.example.test", qtype="A",
        value="192.0.2.1", ttl_remaining=120)], resolver_name="递归1")
    assert state.exists()

    # 重新打开（模拟容器重启）
    s2 = Store(state_file=state)
    assert s2.get_instance("auth-1") is not None
    assert len(s2.list_history()) == 1
    bucket = s2.query_captures("r1")
    assert bucket is not None and bucket["count"] == 1
    # 持久化文件本身是合法 JSON 且带 schema 版本
    payload = json.loads(state.read_text(encoding="utf-8"))
    assert payload["schema_version"] == 1


def test_compose_and_dockerfile_present_and_consistent():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "8000:8000" in compose
    assert '"app.main:app"' in dockerfile and '"uvicorn"' in dockerfile
    assert "DNS_TRACE_STATE_FILE" in compose and "/data/state.json" in compose
    assert "dns-trace-data" in compose
    # 依赖清单与 Docker 安装一致
    req = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "fastapi==" in req and "uvicorn" in req and "pydantic==" in req
