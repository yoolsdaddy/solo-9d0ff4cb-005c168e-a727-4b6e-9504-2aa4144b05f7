"""引擎场景测试：TTL 钉时刻、跨实例取回、冲突、漏报、历史对不上、歧义与边界。"""

from __future__ import annotations

import pytest

from app.engine import analyze_batch
from app.models import InstanceIn, VersionIn
from app.seed import headline_inline_payload
from app.store import Store

WIN_FROM = "2026-12-06T00:00:00Z"
WIN_TO = "2026-12-07T00:00:00Z"


def inst(iid: str, zones: list[str] | None = None, name: str | None = None) -> InstanceIn:
    return InstanceIn(instance_id=iid, name=name or iid, zones=zones or [])


def ver(iid: str, vid: str, qname: str, qtype: str, value: str, ttl: int,
        valid_from: str = WIN_FROM, valid_to: str | None = WIN_TO) -> VersionIn:
    return VersionIn(instance_id=iid, version_id=vid, qname=qname, qtype=qtype,
                     value=value, ttl=ttl, valid_from=valid_from, valid_to=valid_to)


def obs(ts: str, qname: str, qtype: str, value: str, remaining: int, oid: str | None = None) -> dict:
    d = {"ts": ts, "qname": qname, "qtype": qtype, "value": value, "ttl_remaining": remaining}
    if oid:
        d["observation_id"] = oid
    return d


def run_engine(instances: list[InstanceIn], versions: list[VersionIn],
               observations: list[dict], **kw) -> dict:
    st = Store()
    st.upsert_instances(instances, mode="replace")
    if versions:
        st.add_versions(versions)
    rs = st.current_report_set()
    return analyze_batch(report_set=rs, observations=observations, **kw)


def segment(report: dict, qname: str, qtype: str) -> dict:
    matches = [s for s in report["segments"] if s["qname"] == qname and s["qtype"] == qtype]
    assert len(matches) == 1, f"段 {qname} {qtype} 数量={len(matches)}"
    return matches[0]


def codes(report: dict) -> set[str]:
    return {f["code"] for f in report["findings"]}


# ---------------------------------------------------------------------------
# 1. TTL 整秒扣减把取回时刻唯一钉死
# ---------------------------------------------------------------------------

def test_ttl_decay_pins_retrieval_time_with_whole_seconds():
    observations = [
        obs("2026-12-06T02:00:00Z", "host.example.test", "A", "192.0.2.10", 300, "o1"),
        obs("2026-12-06T02:01:00Z", "host.example.test", "A", "192.0.2.10", 240, "o2"),
        obs("2026-12-06T02:03:30Z", "host.example.test", "A", "192.0.2.10", 90, "o3"),
    ]
    report = run_engine(
        [inst("auth-1", ["example.test"])],
        [ver("auth-1", "v1", "host.example.test", "A", "192.0.2.10", 300)],
        observations,
    )
    seg = segment(report, "host.example.test", "A")
    assert seg["status"] == "explained"
    assert seg["generation_count"] == 1
    assert len(seg["explanations"]) == 1
    e = seg["explanations"][0]
    assert e["instance_id"] == "auth-1"
    assert e["version_id"] == "v1"
    assert e["retrieval_time"] == "2026-12-06T02:00:00Z"   # E=02:05:00 - 300s
    assert e["expiry_time"] == "2026-12-06T02:05:00Z"
    assert all(c["ok"] for c in e["ttl_verification"])
    assert report["summary"]["explained_segments"] == 1
    assert report["report_set_id"].startswith("rs-")


# ---------------------------------------------------------------------------
# 2. 跨实例取回：CNAME 与目标 A 来自不同权威实例（含错地址归因）
# ---------------------------------------------------------------------------

def test_cross_instance_cname_and_target_a_from_different_instances():
    payload = headline_inline_payload()
    instances = [InstanceIn(**i) for i in payload["instances"]]
    versions = [VersionIn(**v) for v in payload["history"]]
    st = Store()
    rs = st.inline_report_set(instances, versions)
    report = analyze_batch(report_set=rs, observations=payload["captures"],
                           incident=payload["incident"], resolver_id="inline-demo")

    cname_seg = segment(report, "www.example.test", "CNAME")
    assert cname_seg["status"] == "explained"
    c = cname_seg["explanations"][0]
    assert (c["instance_id"], c["version_id"]) == ("auth-cname-01", "c-v1")
    assert c["retrieval_time"] == "2026-12-06T02:00:00Z"
    # 备实例的不同 CNAME 版本不得成为候选
    assert all(e["instance_id"] != "auth-cname-02" for g in cname_seg["generations"] for e in g["explanations"])

    a_seg = segment(report, "cdn.example.net", "A")
    assert a_seg["status"] == "explained"
    a = a_seg["explanations"][0]
    assert (a["instance_id"], a["version_id"]) == ("auth-a-02", "a-bad-v1")
    assert a["value"] == "203.0.113.66"
    assert a["retrieval_time"] == "2026-12-06T02:02:00Z"
    assert a["is_wrong_value"] is True

    chain = report["chains"][0]
    assert chain["status"] == "cross_instance"
    assert chain["cross_instance"] is True
    pair = chain["retrieval_pairs"][0]
    assert pair["alias_instance_id"] == "auth-cname-01"
    assert pair["target_instance_id"] == "auth-a-02"
    assert pair["cross_instance"] is True

    assert "WRONG_ANSWER_ATTRIBUTED" in codes(report)
    wrong = next(f for f in report["findings"] if f["code"] == "WRONG_ANSWER_ATTRIBUTED")
    assert wrong["details"]["instance_id"] == "auth-a-02"
    assert "跨实例取回" in report["conclusion"]
    assert report["report_set_id"].startswith("rs-inline-")


# ---------------------------------------------------------------------------
# 3. 抓包冲突：TTL 斜率矛盾导致缓存代重叠
# ---------------------------------------------------------------------------

def test_capture_conflict_overlapping_generations():
    observations = [
        obs("2026-12-06T03:00:00Z", "conflict.example.test", "A", "198.51.100.20", 120, "cf1"),
        obs("2026-12-06T03:00:30Z", "conflict.example.test", "A", "198.51.100.20", 100, "cf2"),
    ]
    report = run_engine(
        [inst("auth-conflict", ["conflict.example.test"])],
        [ver("auth-conflict", "cf-v1", "conflict.example.test", "A", "198.51.100.20", 120)],
        observations,
    )
    seg = segment(report, "conflict.example.test", "A")
    assert seg["status"] == "conflict"
    assert seg["hard_capture_conflict"] is True
    assert "CAPTURE_CONFLICT_OVERLAPPING_GENERATIONS" in codes(report)
    # 第二代单独看能凑出 R=03:00:10，但早于旧代到期 03:02:00，被刷新规则拒绝
    gen2 = seg["generations"][1]
    rejected_codes = {r for rc in gen2["rejected_candidates"] for r in rc["failure_reasons"]}
    assert "REFRESH_BEFORE_PREVIOUS_EXPIRY" in rejected_codes
    assert report["summary"]["conflict_segments"] == 1


def test_same_instant_different_values_is_hard_conflict():
    observations = [
        obs("2026-12-06T04:00:00Z", "dup.example.test", "A", "203.0.113.1", 300, "d1"),
        obs("2026-12-06T04:00:00Z", "dup.example.test", "A", "203.0.113.2", 280, "d2"),
    ]
    report = run_engine(
        [inst("auth-d", ["dup.example.test"])],
        [ver("auth-d", "v1", "dup.example.test", "A", "203.0.113.1", 300)],
        observations,
    )
    seg = segment(report, "dup.example.test", "A")
    assert seg["status"] == "conflict"
    assert "CAPTURE_CONFLICT_SAME_INSTANT" in codes(report)


# ---------------------------------------------------------------------------
# 4. 漏报实例 vs 历史对不上
# ---------------------------------------------------------------------------

def test_missing_instance_in_inventory_naming_ghost():
    observations = [
        obs("2026-12-06T04:00:00Z", "api.example.org", "A", "203.0.113.77", 200, "g1"),
        obs("2026-12-06T04:01:00Z", "api.example.org", "A", "203.0.113.77", 140, "g2"),
    ]
    report = run_engine(
        [inst("auth-ghost", ["example.org"], name="权威-未报送")],
        [],  # 清单里有实例，但它没有任何历史
        observations,
    )
    seg = segment(report, "api.example.org", "A")
    assert seg["status"] == "unexplained"
    assert "MISSING_INSTANCE_HISTORY" in codes(report)
    diag = next(f for f in report["findings"] if f["code"] == "MISSING_INSTANCE_HISTORY")
    assert diag["details"]["missing_instance_ids"] == ["auth-ghost"]
    assert "auth-ghost" in diag["message"]


def test_history_record_mismatch_reports_closest_version():
    observations = [
        obs("2026-12-06T05:00:00Z", "mismatch.example.net", "A", "198.51.100.9", 180, "m1"),
        obs("2026-12-06T05:01:00Z", "mismatch.example.net", "A", "198.51.100.9", 120, "m2"),
    ]
    report = run_engine(
        [inst("auth-mm", ["mismatch.example.net"])],
        [ver("auth-mm", "mm-v1", "mismatch.example.net", "A", "198.51.100.1", 180)],
        observations,
    )
    seg = segment(report, "mismatch.example.net", "A")
    assert seg["status"] == "unexplained"
    assert "HISTORY_RECORD_MISMATCH" in codes(report)
    gen = seg["generations"][0]
    assert gen["near_misses"] and "VALUE_MISMATCH" in gen["near_misses"][0]["failure_reasons"]


def test_remaining_ttl_cannot_exceed_original_ttl():
    observations = [obs("2026-12-06T00:00:00Z", "short.example.test", "A", "192.0.2.7", 120)]
    report = run_engine(
        [inst("auth-s", ["short.example.test"])],
        [ver("auth-s", "v1", "short.example.test", "A", "192.0.2.7", 60)],
        observations,
    )
    seg = segment(report, "short.example.test", "A")
    gen = seg["generations"][0]
    reasons = {r for rc in gen["rejected_candidates"] for r in rc["failure_reasons"]}
    assert "TTL_REMAINING_EXCEEDS_ORIGINAL" in reasons
    assert seg["status"] == "unexplained"


# ---------------------------------------------------------------------------
# 5. 多候选歧义 / 到期刷新边界 / 窗口边界
# ---------------------------------------------------------------------------

def test_two_instances_identical_history_yields_ambiguous_candidates():
    observations = [obs("2026-12-06T02:00:00Z", "shared.example.test", "A", "198.51.100.5", 300)]
    report = run_engine(
        [inst("auth-x", ["shared.example.test"]), inst("auth-y", ["shared.example.test"])],
        [
            ver("auth-x", "v1", "shared.example.test", "A", "198.51.100.5", 300),
            ver("auth-y", "v1", "shared.example.test", "A", "198.51.100.5", 300),
        ],
        observations,
    )
    seg = segment(report, "shared.example.test", "A")
    assert seg["status"] == "ambiguous"
    assert seg["generations"][0]["candidate_count"] == 2
    assert {e["instance_id"] for e in seg["explanations"]} == {"auth-x", "auth-y"}


def test_refresh_exactly_at_previous_expiry_is_legal():
    observations = [
        # 错误代 E1=02:07:00（R1=02:02:00, T0=300）
        obs("2026-12-06T02:02:45Z", "cdn.example.net", "A", "203.0.113.66", 255, "b1"),
        obs("2026-12-06T02:06:50Z", "cdn.example.net", "A", "203.0.113.66", 10, "b2"),
        # 正确代在 E1 边界刷新，E2=02:12:00（R2=02:07:00）
        obs("2026-12-06T02:07:30Z", "cdn.example.net", "A", "203.0.113.10", 270, "g1"),
        obs("2026-12-06T02:09:00Z", "cdn.example.net", "A", "203.0.113.10", 180, "g2"),
    ]
    report = run_engine(
        [inst("auth-bad", ["cdn.example.net"]), inst("auth-good", ["cdn.example.net"])],
        [
            ver("auth-bad", "bad", "cdn.example.net", "A", "203.0.113.66", 300,
                valid_from="2026-12-06T01:00:00Z", valid_to="2026-12-06T05:00:00Z"),
            ver("auth-good", "good", "cdn.example.net", "A", "203.0.113.10", 300),
        ],
        observations,
    )
    seg = segment(report, "cdn.example.net", "A")
    assert seg["status"] == "explained"
    assert seg["generation_count"] == 2
    g1, g2 = seg["generations"]
    assert g1["explanations"][0]["instance_id"] == "auth-bad"
    assert g1["explanations"][0]["retrieval_time"] == "2026-12-06T02:02:00Z"
    assert g2["explanations"][0]["instance_id"] == "auth-good"
    assert g2["explanations"][0]["retrieval_time"] == "2026-12-06T02:07:00Z"
    assert "CAPTURE_CONFLICT_OVERLAPPING_GENERATIONS" not in codes(report)


def test_effective_window_boundary_half_open_vs_closed():
    # E=02:01:40，T0=100 → R=02:00:00，恰好等于 valid_to
    observations = [obs("2026-12-06T02:00:00Z", "bound.example.test", "A", "192.0.2.9", 100)]
    versions = [ver("auth-b", "v1", "bound.example.test", "A", "192.0.2.9", 100,
                    valid_from="2026-12-06T01:00:00Z", valid_to="2026-12-06T02:00:00Z")]
    half = run_engine([inst("auth-b", ["bound.example.test"])], versions, observations,
                      options={"window_boundary": "half_open"})
    seg_h = segment(half, "bound.example.test", "A")
    assert seg_h["status"] == "unexplained"
    reasons = {r for rc in seg_h["generations"][0]["rejected_candidates"] for r in rc["failure_reasons"]}
    assert "RETRIEVAL_OUTSIDE_EFFECTIVE_WINDOW" in reasons

    closed = run_engine([inst("auth-b", ["bound.example.test"])], versions, observations,
                        options={"window_boundary": "closed"})
    seg_c = segment(closed, "bound.example.test", "A")
    assert seg_c["status"] == "explained"
    assert seg_c["explanations"][0]["retrieval_time"] == "2026-12-06T02:00:00Z"


def test_unparseable_observation_is_reported_not_raised():
    report = run_engine(
        [inst("auth-1")], [],
        [{"ts": "not-a-time", "qname": "x.test", "qtype": "A", "value": "1.2.3.4", "ttl_remaining": 10}],
    )
    assert "UNPARSEABLE_OBSERVATION" in codes(report)
    assert report["summary"]["parsed_observation_count"] == 0
