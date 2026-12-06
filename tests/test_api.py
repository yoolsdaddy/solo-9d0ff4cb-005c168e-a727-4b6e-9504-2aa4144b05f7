"""HTTP 端到端测试：/docs、有状态排查、内联排查、补报/更正审计、抓包批查。"""

from __future__ import annotations

import json

from app.seed import headline_inline_payload

RESOLVER = "resolver-shanghai-01"


# ---------------------------------------------------------------------------
# 文档与健康
# ---------------------------------------------------------------------------

def test_health_docs_and_openapi(client):
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["counts"]["instances"] == 0

    assert client.get("/docs").status_code == 200
    assert "text/html" in client.get("/docs").headers["content-type"]
    spec = client.get("/openapi.json").json()
    paths = set(spec["paths"])
    for p in [
        "/api/v1/instances", "/api/v1/history", "/api/v1/captures",
        "/api/v1/investigations", "/api/v1/history/{instance_id}/{version_id}",
        "/api/v1/demo/load-seed", "/api/v1/demo/scenario",
    ]:
        assert p in paths, p
    assert "DNS" in spec["info"]["title"]


def test_root_landing_page_links_docs(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "/docs" in r.text and "DNS 答复溯源" in r.text


def test_post_instances_merges_while_put_replaces(client):
    client.post("/api/v1/instances", json={"instances": [
        {"instance_id": "auth-a", "zones": ["a.test"]}]})
    client.post("/api/v1/instances", json={"instances": [
        {"instance_id": "auth-b", "zones": ["b.test"]}]})
    ids = {i["instance_id"] for i in client.get("/api/v1/instances").json()["instances"]}
    assert ids == {"auth-a", "auth-b"}

    client.put("/api/v1/instances", json={"instances": [
        {"instance_id": "auth-c", "zones": ["c.test"]}]})
    ids_after_put = {i["instance_id"] for i in client.get("/api/v1/instances").json()["instances"]}
    assert ids_after_put == {"auth-c"}


# ---------------------------------------------------------------------------
# 演示种子的完整有状态排查
# ---------------------------------------------------------------------------

def test_seeded_stateful_investigation(seeded_client):
    assert seeded_client.get("/api/v1/instances").json()["count"] == 7
    assert seeded_client.get("/api/v1/history").json()["count"] == 6
    cap = seeded_client.get(f"/api/v1/captures?resolver_id={RESOLVER}").json()
    assert cap["count"] == 15

    r = seeded_client.post("/api/v1/investigations", json={
        "resolver_id": RESOLVER,
        "incident": {"root_qname": "www.example.test", "wrong_values": ["203.0.113.66"]},
    })
    assert r.status_code == 200, r.text
    report = r.json()
    assert report["report_set_id"].startswith("rs-")
    assert report["summary"]["observation_count"] == 15
    assert report["summary"]["cross_instance_chains"] == 1
    codes = {f["code"] for f in report["findings"]}
    assert {"CROSS_INSTANCE_RETRIEVAL", "WRONG_ANSWER_ATTRIBUTED",
            "MISSING_INSTANCE_HISTORY", "HISTORY_RECORD_MISMATCH",
            "CAPTURE_CONFLICT_OVERLAPPING_GENERATIONS"} <= codes

    inv_id = report["investigation_id"]
    again = seeded_client.get(f"/api/v1/investigations/{inv_id}")
    assert again.status_code == 200
    assert again.json()["investigation_id"] == inv_id
    listed = seeded_client.get("/api/v1/investigations").json()["investigations"]
    assert any(x["investigation_id"] == inv_id for x in listed)


def test_demo_load_seed_endpoint(client):
    r = client.post("/api/v1/demo/load-seed")
    assert r.status_code == 200 and r.json()["loaded"] is True
    assert client.get("/api/v1/instances").json()["count"] == 7
    scenario = client.get("/api/v1/demo/scenario")
    assert scenario.status_code == 200
    assert scenario.json()["captures"]


def test_inline_investigation_endpoint(client):
    payload = headline_inline_payload()
    r = client.post("/api/v1/investigations", json=payload)
    assert r.status_code == 200, r.text
    report = r.json()
    assert report["report_set_id"].startswith("rs-inline-")
    chain = report["chains"][0]
    assert chain["cross_instance"] is True
    assert chain["retrieval_pairs"][0]["target_instance_id"] == "auth-a-02"


def test_investigate_requires_source(client):
    r = client.post("/api/v1/investigations", json={})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_unknown_resolver_returns_404(client):
    r = client.post("/api/v1/investigations", json={"resolver_id": "nope"})
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "CAPTURES_NOT_FOUND"
    r2 = client.get("/api/v1/captures?resolver_id=nope")
    assert r2.status_code == 404
    assert r2.json()["error"]["code"] == "CAPTURES_NOT_FOUND"


# ---------------------------------------------------------------------------
# 清单 / 历史写入校验与原子性
# ---------------------------------------------------------------------------

def _setup_one_instance(client):
    r = client.put("/api/v1/instances", json={"instances": [
        {"instance_id": "auth-x", "name": "X", "zones": ["example.test"]}
    ]})
    assert r.status_code == 200


def test_unknown_instance_history_rejected_and_original_store_kept(client):
    _setup_one_instance(client)
    r = client.post("/api/v1/history", json={"versions": [
        {"instance_id": "ghost", "version_id": "v1", "qname": "a.example.test",
         "qtype": "A", "value": "192.0.2.1", "ttl": 300,
         "valid_from": "2026-12-06T00:00:00Z", "valid_to": "2026-12-07T00:00:00Z"}
    ]})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "UNKNOWN_INSTANCE"
    assert client.get("/api/v1/history").json()["count"] == 0
    audit = client.get("/api/v1/history/audit").json()["audit"]
    assert any(e["ok"] is False and e["code"] == "UNKNOWN_INSTANCE" for e in audit)


def test_batch_atomic_on_duplicate_version(client):
    _setup_one_instance(client)
    body = {"versions": [
        {"instance_id": "auth-x", "version_id": "v1", "qname": "a.example.test",
         "qtype": "A", "value": "192.0.2.1", "ttl": 300,
         "valid_from": "2026-12-06T00:00:00Z", "valid_to": "2026-12-07T00:00:00Z"}
    ]}
    assert client.post("/api/v1/history", json=body).status_code == 200

    # 第二批里一个合法新版本 + 一个已存在版本 → 整体拒绝，合法的也不得写入
    mixed = {"versions": [
        {"instance_id": "auth-x", "version_id": "v2", "qname": "b.example.test",
         "qtype": "A", "value": "192.0.2.2", "ttl": 300,
         "valid_from": "2026-12-06T00:00:00Z", "valid_to": "2026-12-07T00:00:00Z"},
        body["versions"][0],
    ]}
    r = client.post("/api/v1/history", json=mixed)
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "VERSION_EXISTS"
    rows = client.get("/api/v1/history").json()["versions"]
    assert {v["version_id"] for v in rows} == {"v1"}


def test_bad_window_rejected_by_validation(client):
    _setup_one_instance(client)
    r = client.post("/api/v1/history", json={"versions": [
        {"instance_id": "auth-x", "version_id": "v1", "qname": "a.example.test",
         "qtype": "A", "value": "192.0.2.1", "ttl": 300,
         "valid_from": "2026-12-07T00:00:00Z", "valid_to": "2026-12-06T00:00:00Z"}
    ]})
    assert r.status_code == 422
    assert client.get("/api/v1/history").json()["count"] == 0


# ---------------------------------------------------------------------------
# 补报 → 排查 → 更正（旧历史保留）→ 再排查（同一报告集合语义）
# ---------------------------------------------------------------------------

def _capture_body():
    # E = 02:03:20（两条观测恒等）；剩余 TTL 最大值 200，
    # 因此原始 T0=300 与更正后 T0=240 都能解释，仅反推出的取回时刻不同。
    return {
        "resolver_id": "resolver-demo",
        "resolver_name": "演示递归",
        "observations": [
            {"observation_id": "o1", "ts": "2026-12-06T02:00:00Z",
             "qname": "host.example.test", "qtype": "A", "value": "192.0.2.1",
             "ttl_remaining": 200},
            {"observation_id": "o2", "ts": "2026-12-06T02:01:00Z",
             "qname": "host.example.test", "qtype": "A", "value": "192.0.2.1",
             "ttl_remaining": 140},
        ],
    }


def test_correction_keeps_original_and_new_batch_uses_new_set(client):
    _setup_one_instance(client)
    hist = {"versions": [
        {"instance_id": "auth-x", "version_id": "v1", "qname": "host.example.test",
         "qtype": "A", "value": "192.0.2.1", "ttl": 300,
         "valid_from": "2026-12-06T00:00:00Z", "valid_to": "2026-12-07T00:00:00Z",
         "note": "初报 TTL=300"}
    ]}
    assert client.post("/api/v1/history", json=hist).status_code == 200
    assert client.post("/api/v1/captures", json=_capture_body()).status_code == 200

    # 第一次排查：E=02:03:20，T0=300 → R=01:58:20
    r1 = client.post("/api/v1/investigations", json={"resolver_id": "resolver-demo"})
    assert r1.status_code == 200, r1.text
    rep1 = r1.json()
    inv1 = rep1["investigation_id"]
    rs1 = rep1["report_set_id"]
    e1 = rep1["segments"][0]["explanations"][0]
    assert e1["retrieval_time"] == "2026-12-06T01:58:20Z"
    assert e1["revision"] == 1

    # 更正 TTL 300 → 240（权威日志补证）
    corr = {
        "qname": "host.example.test", "qtype": "A", "value": "192.0.2.1",
        "ttl": 240, "valid_from": "2026-12-06T00:00:00Z",
        "valid_to": "2026-12-07T00:00:00Z", "reason": "权威日志核对 TTL",
    }
    rc = client.put("/api/v1/history/auth-x/v1", json=corr)
    assert rc.status_code == 200, rc.text
    assert rc.json()["corrected"]["revision"] == 2
    assert rc.json()["previous_revision"] == 1

    # 当前历史已是新版；旧版本完整保留在修订链
    cur = client.get("/api/v1/history", params={"instance_id": "auth-x"}).json()["versions"][0]
    assert cur["ttl"] == 240 and cur["revision"] == 2
    revs = client.get("/api/v1/history/revisions", params={"instance_id": "auth-x"}).json()["revisions"]
    assert len(revs) == 1
    assert revs[0]["previous"]["ttl"] == 300
    assert revs[0]["previous"]["revision"] == 1
    assert revs[0]["current"]["ttl"] == 240
    assert revs[0]["reason"] == "权威日志核对 TTL"

    # 第二次排查使用新报告集合：R = E(02:03:20) - 240 = 01:59:20
    r2 = client.post("/api/v1/investigations", json={"resolver_id": "resolver-demo"})
    rep2 = r2.json()
    assert rep2["report_set_id"] != rs1
    e2 = rep2["segments"][0]["explanations"][0]
    assert e2["ttl_original"] == 240 and e2["revision"] == 2
    assert e2["retrieval_time"] == "2026-12-06T01:59:20Z"

    # 旧报告不可变，仍指向旧集合与旧取回时刻
    old = client.get(f"/api/v1/investigations/{inv1}").json()
    assert old["report_set_id"] == rs1
    old_e = old["segments"][0]["explanations"][0]
    assert old_e["ttl_original"] == 300 and old_e["retrieval_time"] == "2026-12-06T01:58:20Z"

    # 错误更正（时间窗非法）被拒绝，当前历史保持 revision 2 / ttl 240
    bad = dict(corr, valid_from="2026-12-08T00:00:00Z", valid_to="2026-12-07T00:00:00Z")
    rb = client.put("/api/v1/history/auth-x/v1", json=bad)
    assert rb.status_code == 422
    cur2 = client.get("/api/v1/history", params={"instance_id": "auth-x"}).json()["versions"][0]
    assert cur2["ttl"] == 240 and cur2["revision"] == 2

    # 更正不存在的版本 → 404，且审计记录被拒
    rn = client.put("/api/v1/history/auth-x/missing", json=corr)
    assert rn.status_code == 404
    assert rn.json()["error"]["code"] == "VERSION_NOT_FOUND"
    audit = client.get("/api/v1/history/audit").json()["audit"]
    assert any(e["ok"] is False and e["code"] == "VERSION_NOT_FOUND" for e in audit)


def test_capture_idempotent_ingest_and_replace(client):
    body = _capture_body()
    assert client.post("/api/v1/captures", json=body).status_code == 200
    again = client.post("/api/v1/captures", json=body).json()
    assert again["total"] == 2  # 同 observation_id 幂等
    body2 = dict(body, mode="replace", observations=[body["observations"][0]])
    rep = client.post("/api/v1/captures", json=body2).json()
    assert rep["total"] == 1
    resolvers = client.get("/api/v1/resolvers").json()["resolvers"]
    assert any(r["resolver_id"] == "resolver-demo" and r["observation_count"] == 1 for r in resolvers)
