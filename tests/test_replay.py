"""离线回放引擎单元测试：请求合并、缓存到期、超时、CNAME 一跳、无唯一版本。

时间均为相对 epoch 的整秒偏移；默认 lat_a=3、lat_cname=2。
"""

from __future__ import annotations

import pytest

from app.replay import (
    CNAME_MULTI_HOP,
    DEADLINE_BEFORE_SEND,
    FAILED,
    NO_UNIQUE_VERSION,
    OK,
    TIMEOUT,
    WAIT_DEADLINE_EXCEEDED,
    HistoryVersion,
    ReplayQuery,
    build_versions,
    resolve_version,
    run_replay,
)

EPOCH = 0


def ver(version_id: str, qname: str, qtype: str, value: str, ttl: int,
        vf: int = 0, vt: int | None = None) -> HistoryVersion:
    return HistoryVersion(version_id=version_id, qname=qname, qtype=qtype,
                          value=value, ttl=ttl, vf=vf, vt=vt)


def q(query_id: str, arrival: int, qname: str, qtype: str, wait: int) -> ReplayQuery:
    return ReplayQuery(query_id=query_id, arrival=arrival, qname=qname, qtype=qtype,
                       deadline=arrival + wait, index=int(query_id[1:]) - 1)


def by_id(result: dict) -> dict[str, dict]:
    return {row["query_id"]: row for row in result["queries"]}


def test_build_versions_accepts_epoch_and_iso_forms():
    raw = [
        {"version_id": "v1", "qname": "A.Test", "qtype": "a", "value": "203.0.113.1",
         "ttl": 10, "vf_epoch": 100, "vt_epoch": 110},
        {"version_id": "v2", "qname": "b.test.", "qtype": "CNAME", "value": "C.Test.",
         "ttl": 20, "valid_from": "2026-12-06T00:00:00Z", "valid_to": None},
    ]
    versions = build_versions(raw)
    assert versions[0].qname == "a.test" and versions[0].qtype == "A"
    assert versions[0].vf == 100 and versions[0].vt == 110
    assert versions[1].qname == "b.test" and versions[1].value == "c.test"


def test_resolve_version_half_open_window_and_ambiguity():
    versions = [
        ver("v1", "h.test", "A", "1.1.1.1", 10, vf=0, vt=5),
        ver("v2", "h.test", "A", "2.2.2.2", 10, vf=5, vt=10),
        ver("v3", "h.test", "A", "3.3.3.3", 10, vf=5, vt=8),
    ]
    got, reason = resolve_version(versions, "h.test", "A", 4)
    assert got and got.version_id == "v1" and reason is None
    # t=5：v1 半开已失效；v2/v3 同时生效 → 无唯一版本
    got, reason = resolve_version(versions, "h.test", "A", 5)
    assert got is None and reason == NO_UNIQUE_VERSION
    # t=9：只剩 v2
    got, _ = resolve_version(versions, "h.test", "A", 9)
    assert got and got.version_id == "v2"
    # 无任何覆盖
    got, reason = resolve_version(versions, "h.test", "A", 100)
    assert got is None and reason == NO_UNIQUE_VERSION


def test_coalescing_saves_upstream_requests_for_concurrent_misses():
    versions = [ver("a1", "h.test", "A", "203.0.113.1", ttl=100)]
    queries = [q("q1", 0, "h.test", "A", 10), q("q2", 0, "h.test", "A", 10),
               q("q3", 1, "h.test", "A", 10)]
    on = run_replay(versions, queries, latency_a=3, latency_cname=2,
                    coalescing=True, epoch=EPOCH)
    off = run_replay(versions, queries, latency_a=3, latency_cname=2,
                     coalescing=False, epoch=EPOCH)
    assert on["upstream_requests"] == 1
    assert off["upstream_requests"] == 3
    rows_on, rows_off = by_id(on), by_id(off)
    for rows in (rows_on, rows_off):
        assert all(r["status"] == OK for r in rows.values())
        assert all(r["address"] == "203.0.113.1" for r in rows.values())
        assert rows["q1"]["completed_at"] == 3
    # 合并模式下后到者同样在回包秒完成，且挂在同一个请求上
    assert on["upstream_request_log"][0]["waiter_query_ids"] == ["q1", "q2", "q3"]
    assert rows_on["q3"]["completed_at"] == 3
    # 关闭模式各发各的，请求发出秒不同 → 回包秒也不同
    assert sorted(r["completed_at"] for r in rows_off.values()) == [3, 3, 4]


def test_cache_expiry_second_is_a_miss():
    # t=0 发出，t=3 回包，TTL=5 → 到期秒 t=8；t=8 当秒算未命中
    versions = [ver("a1", "h.test", "A", "203.0.113.1", ttl=5)]
    queries = [
        q("q1", 0, "h.test", "A", 10),   # 回包缓存，t=3 完成
        q("q2", 7, "h.test", "A", 10),   # t=7 < 8，命中
        q("q3", 8, "h.test", "A", 10),   # 到期当秒，未命中 → 重新上游
    ]
    on = run_replay(versions, queries, 3, 2, True, EPOCH)
    rows = by_id(on)
    assert rows["q1"]["status"] == OK and rows["q1"]["completed_at"] == 3
    assert rows["q2"]["status"] == OK and rows["q2"]["completed_at"] == 7
    assert rows["q3"]["status"] == OK and rows["q3"]["completed_at"] == 11
    assert on["upstream_requests"] == 2
    assert [r["sent_at"] for r in on["upstream_request_log"]] == [0, 8]


def test_first_waiter_timeout_but_inflight_replies_and_caches():
    versions = [ver("a1", "slow.test", "A", "198.51.100.50", ttl=40)]
    queries = [
        q("q1", 7, "slow.test", "A", 1),    # 截止 t=8；回包 t=10 → 超时
        q("q2", 10, "slow.test", "A", 6),   # t=10 先收回包写缓存，再到达 → 命中
    ]
    on = run_replay(versions, queries, 3, 2, True, EPOCH)
    off = run_replay(versions, queries, 3, 2, False, EPOCH)
    for result, expected_requests in ((on, 1), (off, 1)):
        rows = by_id(result)
        assert result["upstream_requests"] == expected_requests
        assert rows["q1"]["status"] == TIMEOUT
        assert rows["q1"]["fail_reason"] == WAIT_DEADLINE_EXCEEDED
        assert rows["q1"]["completed_at"] == 8
        # 超时者不被补答
        assert rows["q1"]["address"] is None
        # 在途请求照常回包并缓存，后来者同秒命中
        assert rows["q2"]["status"] == OK
        assert rows["q2"]["address"] == "198.51.100.50"
        assert rows["q2"]["completed_at"] == 10
        assert rows["q2"]["requests"]["a_request_id"] is None  # 纯缓存命中，无请求


def test_reply_at_deadline_second_is_accepted_but_no_new_send():
    # t=4 发出、lat=3 → t=7 回包；截止秒恰好 t=7：可收回包
    versions = [ver("a1", "h.test", "A", "203.0.113.9", ttl=10)]
    queries = [q("q1", 4, "h.test", "A", 3)]
    result = run_replay(versions, queries, 3, 2, True, EPOCH)
    rows = by_id(result)
    assert rows["q1"]["status"] == OK and rows["q1"]["completed_at"] == 7

    # 到达即截止：不能发新请求（新请求只在截止前发出）
    queries2 = [q("q2", 4, "h.test", "A", 0)]
    # wait_limit 模型层 >=1，引擎层直接构造 deadline==arrival 模拟边界
    edge = ReplayQuery("q2", arrival=4, qname="h.test", qtype="A", deadline=4, index=0)
    result2 = run_replay(versions, [edge], 3, 2, True, EPOCH)
    row = result2["queries"][0]
    assert row["status"] == FAILED and row["fail_reason"] == DEADLINE_BEFORE_SEND
    assert result2["upstream_requests"] == 0


def test_cname_one_hop_shares_wait_budget_and_chains_requests():
    versions = [
        ver("c1", "www.example.test", "CNAME", "cdn.example.net", ttl=100),
        ver("a1", "cdn.example.net", "A", "203.0.113.10", ttl=50),
    ]
    queries = [
        q("q1", 0, "www.example.test", "CNAME", 20),
        q("q2", 1, "www.example.test", "CNAME", 20),  # 在途 CNAME 合并
    ]
    on = run_replay(versions, queries, 3, 2, True, EPOCH)
    off = run_replay(versions, queries, 3, 2, False, EPOCH)
    rows = by_id(on)
    assert rows["q1"]["status"] == OK
    assert rows["q1"]["cname_target"] == "cdn.example.net"
    assert rows["q1"]["address"] == "203.0.113.10"
    # CNAME t=2 回包同秒发 A，A t=5 回包 → 完成 t=5
    assert rows["q1"]["completed_at"] == 5
    assert on["upstream_requests_by_qtype"] == {"A": 1, "CNAME": 1}
    assert on["upstream_requests"] == 2
    # 关闭合并：两段各发各的
    assert off["upstream_requests_by_qtype"] == {"A": 2, "CNAME": 2}
    assert off["upstream_requests"] == 4


def test_cname_second_segment_missing_send_window_times_out():
    versions = [
        ver("c1", "www.example.test", "CNAME", "cdn.example.net", ttl=100),
        ver("a1", "cdn.example.net", "A", "203.0.113.10", ttl=50),
    ]
    # t=0 到，截止 t=2：CNAME t=2 回包（截止秒可收），同秒想发 A 但已不能发新请求
    queries = [q("q1", 0, "www.example.test", "CNAME", 2)]
    result = run_replay(versions, queries, 3, 2, True, EPOCH)
    row = result["queries"][0]
    assert row["status"] == FAILED
    assert row["fail_reason"] == DEADLINE_BEFORE_SEND
    assert row["cname_target"] == "cdn.example.net"  # CNAME 段本身成功
    assert row["address"] is None


def test_cached_cname_continues_to_a_in_same_second():
    # q1 先把 CNAME 与 A 都取回缓存；q2 到达时两段都应直接命中并完成
    versions = [
        ver("c1", "www.example.test", "CNAME", "cdn.example.net", ttl=100),
        ver("a1", "cdn.example.net", "A", "203.0.113.10", ttl=50),
    ]
    queries = [
        q("q1", 0, "www.example.test", "CNAME", 20),   # t=5 完成
        q("q2", 6, "www.example.test", "CNAME", 20),   # 两段均在缓存内
    ]
    result = run_replay(versions, queries, 3, 2, True, EPOCH)
    rows = by_id(result)
    assert rows["q2"]["status"] == OK
    assert rows["q2"]["cname_target"] == "cdn.example.net"
    assert rows["q2"]["address"] == "203.0.113.10"
    assert rows["q2"]["completed_at"] == 6  # 到达当秒纯缓存完成
    # 只有 q1 触发的 2 个上游请求
    assert result["upstream_requests"] == 2


def test_multi_hop_cname_rejected():
    versions = [
        ver("c1", "a.test", "CNAME", "b.test", ttl=10),
        ver("c2", "b.test", "CNAME", "c.test", ttl=10),
    ]
    result = run_replay(versions, [q("q1", 0, "a.test", "CNAME", 10)], 3, 2, True, EPOCH)
    row = result["queries"][0]
    assert row["status"] == FAILED and row["fail_reason"] == CNAME_MULTI_HOP


def test_no_unique_version_returns_failure_and_is_not_cached():
    versions = [
        ver("v1", "h.test", "A", "1.1.1.1", 10, vf=0, vt=8),
        ver("v2", "h.test", "A", "2.2.2.2", 10, vf=6, vt=20),  # t=6/7 与 v1 重叠
    ]
    queries = [
        q("q1", 6, "h.test", "A", 10),   # 发出秒 t=6 歧义 → 失败回包
        q("q2", 9, "h.test", "A", 10),   # 失败不缓存 → 重新上游；t=9 仅 v2 生效 → 成功
    ]
    result = run_replay(versions, queries, 3, 2, True, EPOCH)
    rows = by_id(result)
    assert rows["q1"]["status"] == FAILED
    assert rows["q1"]["fail_reason"] == NO_UNIQUE_VERSION
    assert rows["q1"]["completed_at"] == 9
    assert rows["q2"]["status"] == OK and rows["q2"]["address"] == "2.2.2.2"
    assert result["failed_upstream_replies"] == 1
    assert result["upstream_requests"] == 2


def test_coalescing_off_never_joins_inflight():
    versions = [ver("a1", "h.test", "A", "203.0.113.1", ttl=100)]
    # 四个查询都在首个回包（t=3）之前到达：OFF 模式各发各的，共 4 个请求
    queries = [q(f"q{i}", i, "h.test", "A", 20) for i in range(3)]
    off = run_replay(versions, queries, 3, 2, False, EPOCH)
    assert off["upstream_requests"] == 3
    assert all(len(r["waiter_query_ids"]) == 1 for r in off["upstream_request_log"])
    on = run_replay(versions, queries, 3, 2, True, EPOCH)
    assert on["upstream_requests"] == 1


def test_deterministic_same_second_ordering():
    versions = [ver("a1", "h.test", "A", "203.0.113.1", ttl=100)]
    queries = [q("q3", 0, "h.test", "A", 10), q("q1", 0, "h.test", "A", 10),
               q("q2", 0, "h.test", "A", 10)]
    # index 按输入顺序而不是 id 字典序
    queries = [ReplayQuery(qq.query_id, qq.arrival, qq.qname, qq.qtype, qq.deadline, i)
               for i, qq in enumerate(queries)]
    on = run_replay(versions, queries, 3, 2, True, EPOCH)
    assert on["upstream_request_log"][0]["waiter_query_ids"] == ["q3", "q1", "q2"]
