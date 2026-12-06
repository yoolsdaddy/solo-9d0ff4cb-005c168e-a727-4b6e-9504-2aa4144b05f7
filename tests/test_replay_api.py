"""离线回放 API 的 HTTP 端到端测试：内联历史、存储历史、校验与 /docs 可见性。"""

from __future__ import annotations

from app.seed import replay_demo_payload


def _inline_body(**overrides) -> dict:
    body = {
        "instance_id": "auth-demo",
        "latency_a_seconds": 3,
        "latency_cname_seconds": 2,
        "history": [
            {"instance_id": "auth-demo", "version_id": "a1",
             "qname": "h.test", "qtype": "A", "value": "203.0.113.1",
             "ttl": 100, "valid_from": "2026-12-06T00:00:00Z"},
        ],
        "queries": [
            {"query_id": "q1", "arrival_second": 0, "qname": "h.test",
             "qtype": "A", "wait_limit_seconds": 10},
            {"query_id": "q2", "arrival_second": 1, "qname": "h.test",
             "qtype": "A", "wait_limit_seconds": 10},
        ],
    }
    body.update(overrides)
    return body


def test_replay_inline_comparison_and_query_rows(client):
    r = client.post("/api/v1/replay", json=_inline_body())
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["history_source"] == "inline"
    assert body["comparison"] == {
        "upstream_requests_coalescing_on": 1,
        "upstream_requests_coalescing_off": 2,
        "upstream_requests_saved": 1,
        "saved_ratio": 0.5,
    }
    on, off = body["runs"]["coalescing_on"], body["runs"]["coalescing_off"]
    assert on["query_counters"] == {"ok": 2, "failed": 0, "timeout": 0}
    rows = {row["query_id"]: row for row in on["queries"]}
    assert rows["q1"]["address"] == "203.0.113.1"
    assert rows["q1"]["completed_at"] == 3
    assert rows["q1"]["completed_at_iso"] == "2026-12-06T00:00:03Z"
    assert on["upstream_request_log"][0]["waiter_query_ids"] == ["q1", "q2"]
    # 两次回放都从空缓存开始：各自独立计数
    assert off["upstream_request_log"][0]["sent_at"] == 0


def test_replay_validation_duplicate_query_id_and_nonpositive_latency(client):
    bad = _inline_body(queries=[
        {"query_id": "q1", "arrival_second": 0, "qname": "h.test", "qtype": "A",
         "wait_limit_seconds": 10},
        {"query_id": "q1", "arrival_second": 1, "qname": "h.test", "qtype": "A",
         "wait_limit_seconds": 10},
    ])
    r = client.post("/api/v1/replay", json=bad)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"

    r2 = client.post("/api/v1/replay", json=_inline_body(latency_a_seconds=0))
    assert r2.status_code == 422


def test_replay_inline_history_instance_mismatch_rejected(client):
    body = _inline_body()
    body["history"][0]["instance_id"] = "other-auth"
    r = client.post("/api/v1/replay", json=body)
    assert r.status_code == 422
    assert "instance_id" in r.text


def test_replay_uses_store_history_when_inline_omitted(client):
    # 未内联且实例清单不存在 → 422
    r = client.post("/api/v1/replay", json={
        "instance_id": "auth-1", "latency_a_seconds": 1, "latency_cname_seconds": 1,
        "queries": [{"query_id": "q1", "arrival_second": 0, "qname": "h.test",
                     "qtype": "A", "wait_limit_seconds": 5}]})
    assert r.status_code == 422 and r.json()["error"]["code"] == "UNKNOWN_INSTANCE"

    client.post("/api/v1/instances", json={"instances": [
        {"instance_id": "auth-1", "zones": ["h.test"]}]})
    # 实例存在但无历史 → 422
    r2 = client.post("/api/v1/replay", json={
        "instance_id": "auth-1", "latency_a_seconds": 1, "latency_cname_seconds": 1,
        "queries": [{"query_id": "q1", "arrival_second": 0, "qname": "h.test",
                     "qtype": "A", "wait_limit_seconds": 5}]})
    assert r2.status_code == 422 and r2.json()["error"]["code"] == "INSTANCE_HISTORY_EMPTY"

    client.post("/api/v1/history/auth-1", json={"versions": [
        {"instance_id": "auth-1", "version_id": "v1", "qname": "h.test", "qtype": "A",
         "value": "192.0.2.9", "ttl": 50, "valid_from": "2026-12-06T00:00:00Z"}]})
    r3 = client.post("/api/v1/replay", json={
        "instance_id": "auth-1", "latency_a_seconds": 2, "latency_cname_seconds": 1,
        "queries": [{"query_id": "q1", "arrival_second": 0, "qname": "h.test",
                     "qtype": "A", "wait_limit_seconds": 5}]})
    assert r3.status_code == 200, r3.text
    body = r3.json()
    assert body["history_source"] == "store"
    assert body["runs"]["coalescing_on"]["queries"][0]["address"] == "192.0.2.9"


def test_replay_demo_endpoint_and_openapi_docs(client):
    r = client.get("/api/v1/replay/demo")
    assert r.status_code == 200
    payload = r.json()
    assert payload["instance_id"] == "auth-demo" and len(payload["queries"]) == 9

    # demo 载荷必须能直接回放
    run = client.post("/api/v1/replay", json=payload)
    assert run.status_code == 200, run.text
    body = run.json()
    spec = client.get("/openapi.json").json()
    assert "/api/v1/replay" in spec["paths"]
    assert "/api/v1/replay/demo" in spec["paths"]
    assert any("离线回放" in t["name"] for t in spec["tags"])

    rows = {row["query_id"]: row for row in body["runs"]["coalescing_on"]["queries"]}
    on_run = body["runs"]["coalescing_on"]
    # 合并省单
    assert body["comparison"]["upstream_requests_saved"] > 0
    # 缓存到期当秒未命中：q3 命中缓存（无请求），到期当秒触发重取（请求日志可见 t=9 发出）
    assert rows["q3"]["status"] == "ok" and rows["q3"]["requests"]["a_request_id"] is None
    assert rows["q4"]["status"] == "ok"
    a_sends = [(r["qname"], r["sent_at"]) for r in on_run["upstream_request_log"] if r["qtype"] == "A"]
    assert ("direct.example.net", 1) in a_sends
    assert ("direct.example.net", 9) in a_sends
    # 首个等待者超时，但在途请求照常回包并被 q6 命中
    assert rows["q5"]["status"] == "timeout" and rows["q5"]["completed_at"] == 8
    assert rows["q6"]["status"] == "ok" and rows["q6"]["completed_at"] == 10
    # 无唯一版本 → 失败回包
    assert rows["q7"]["status"] == "failed" and rows["q7"]["fail_reason"] == "NO_UNIQUE_VERSION"
    # 版本切换边界后取到新版本
    assert rows["q8"]["status"] == "ok" and rows["q8"]["address"] == "203.0.113.20"
    # CNAME 链：q1/q2 共等一次 CNAME + 一次 A
    assert rows["q1"]["status"] == "ok"
    assert rows["q1"]["cname_target"] == "cdn.example.net"
    assert rows["q1"]["address"] == "203.0.113.30"


def test_replay_demo_payload_matches_helper():
    assert replay_demo_payload()["queries"][0]["query_id"] == "q1"
