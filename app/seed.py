"""内置演示场景（确定性时间线，固定在 2026-12-06 UTC）。

场景：上海递归解析器 ``resolver-shanghai-01`` 上，客户端查询
``www.example.test`` 被解析到错误地址 ``203.0.113.66``。

时间线（所有 TTL 算术均可手算复核）::

    02:00:00  解析器从 auth-cname-01 取回 CNAME www→cdn.example.net（T0=600，E=02:10:00）
    02:02:00  解析器从 auth-a-02  取回 cdn A=203.0.113.66（错误版本，T0=300，E=02:07:00）
    02:07:00  错误 A 缓存到期，恰好刷新，从 auth-a-01 取回正确 A=203.0.113.10（E=02:12:00）

同批还包含：conflict.example.test 的抓包冲突、api.example.org 的漏报实例、
mismatch.example.net 对不上历史的记录。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from .models import CaptureObservationIn, InstanceIn, VersionIn

DAY = datetime(2026, 12, 6, tzinfo=timezone.utc)


def T(hour: int, minute: int = 0, second: int = 0) -> datetime:
    return datetime(2026, 12, 6, hour, minute, second, tzinfo=timezone.utc)


def D(end_day: int = 7) -> datetime:
    return datetime(2026, 12, end_day, 0, 0, 0, tzinfo=timezone.utc)


@dataclass
class SeedBundle:
    instances: list[InstanceIn]
    versions: list[VersionIn]
    captures: dict[str, tuple[str, list[CaptureObservationIn]]]
    incident: dict = field(default_factory=dict)
    resolver_id: str = "resolver-shanghai-01"


def build_seed() -> SeedBundle:
    instances = [
        InstanceIn(instance_id="auth-cname-01", name="权威-CNAME-主",
                   zones=["example.test"], role="primary",
                   endpoints=["10.10.0.11:53"], tags={"site": "shanghai"}),
        InstanceIn(instance_id="auth-cname-02", name="权威-CNAME-备",
                   zones=["example.test"], role="secondary",
                   endpoints=["10.10.0.12:53"], tags={"site": "beijing"}),
        InstanceIn(instance_id="auth-a-01", name="权威-A-北京",
                   zones=["cdn.example.net"], role="primary",
                   endpoints=["10.20.0.21:53"], tags={"site": "beijing"}),
        InstanceIn(instance_id="auth-a-02", name="权威-A-上海",
                   zones=["cdn.example.net"], role="authoritative",
                   endpoints=["10.20.0.22:53"], tags={"site": "shanghai"}),
        InstanceIn(instance_id="auth-ghost", name="权威-未报送历史",
                   zones=["example.org"], role="authoritative",
                   endpoints=["10.30.0.31:53"], tags={"site": "unknown"}),
        InstanceIn(instance_id="auth-mm", name="权威-对照",
                   zones=["mismatch.example.net"], role="authoritative",
                   endpoints=["10.40.0.41:53"]),
        InstanceIn(instance_id="auth-conflict", name="权威-冲突样例",
                   zones=["conflict.example.test"], role="authoritative",
                   endpoints=["10.50.0.51:53"]),
    ]

    versions = [
        # --- www.example.test 的 CNAME：主实例稳定指向 cdn.example.net，T0=600 ---
        VersionIn(instance_id="auth-cname-01", version_id="c-v1",
                  qname="www.example.test", qtype="CNAME", value="cdn.example.net",
                  ttl=600, valid_from=T(0, 0), valid_to=T(6, 0),
                  note="主用 CNAME，全天演练窗口内未变更"),
        # 备实例的版本值/TTL 不同，因此不可能解释本批 CNAME 抓包
        VersionIn(instance_id="auth-cname-02", version_id="c-backup-v1",
                  qname="www.example.test", qtype="CNAME", value="cdn-backup.example.net",
                  ttl=300, valid_from=T(0, 0), valid_to=D(7),
                  note="备用 CNAME 目标，与本次抓包值不符"),
        # --- cdn.example.net 的 A：北京实例始终是正确地址 ---
        VersionIn(instance_id="auth-a-01", version_id="a-good-v1",
                  qname="cdn.example.net", qtype="A", value="203.0.113.10",
                  ttl=300, valid_from=T(0, 0), valid_to=T(12, 0),
                  note="正确地址版本"),
        # --- 上海实例在 01:00-05:00 发出错误地址（事件根因版本）---
        VersionIn(instance_id="auth-a-02", version_id="a-bad-v1",
                  qname="cdn.example.net", qtype="A", value="203.0.113.66",
                  ttl=300, valid_from=T(1, 0), valid_to=T(5, 0),
                  note="演练中被误配置的错误地址版本"),
        # --- 对不上历史的记录：历史只有 .1，抓包却是 .9 ---
        VersionIn(instance_id="auth-mm", version_id="mm-v1",
                  qname="mismatch.example.net", qtype="A", value="198.51.100.1",
                  ttl=180, valid_from=T(0, 0), valid_to=T(12, 0),
                  note="该域名唯一报送版本"),
        # --- 冲突样例域名的历史 ---
        VersionIn(instance_id="auth-conflict", version_id="cf-v1",
                  qname="conflict.example.test", qtype="A", value="198.51.100.20",
                  ttl=120, valid_from=T(0, 0), valid_to=D(7),
                  note="冲突样例"),
    ]

    def obs(oid: str, ts: datetime, qname: str, qtype: str, value: str, rem: int) -> CaptureObservationIn:
        return CaptureObservationIn(observation_id=oid, ts=ts, qname=qname, qtype=qtype,
                                    value=value, ttl_remaining=rem)

    observations = [
        # CNAME 段：R=02:00:00, T0=600, E=02:10:00；四条观测 E 恒等
        obs("c-obs-1", T(2, 1, 0), "www.example.test", "CNAME", "cdn.example.net", 540),
        obs("c-obs-2", T(2, 3, 0), "www.example.test", "CNAME", "cdn.example.net", 420),
        obs("c-obs-3", T(2, 5, 0), "www.example.test", "CNAME", "cdn.example.net", 300),
        obs("c-obs-4", T(2, 9, 0), "www.example.test", "CNAME", "cdn.example.net", 60),

        # 目标 A 错误代 gen1：R=02:02:00, T0=300, E=02:07:00（含非整分钟秒，验证整秒扣减）
        obs("a-obs-1", T(2, 2, 45), "cdn.example.net", "A", "203.0.113.66", 255),
        obs("a-obs-2", T(2, 4, 10), "cdn.example.net", "A", "203.0.113.66", 170),
        obs("a-obs-3", T(2, 6, 50), "cdn.example.net", "A", "203.0.113.66", 10),

        # 目标 A 正确代 gen2：02:07:00 旧缓存到期即刷新，R=02:07:00, E=02:12:00
        obs("a-obs-4", T(2, 7, 30), "cdn.example.net", "A", "203.0.113.10", 270),
        obs("a-obs-5", T(2, 9, 0), "cdn.example.net", "A", "203.0.113.10", 180),

        # 抓包冲突段：第一条自洽（E=03:02:00）；第二条 30s 后剩余 TTL 应为 90 却报 100，
        # 反推 E=03:02:10，且第二条时刻 03:00:30 早于旧代到期 03:02:00 → 重叠冲突
        obs("cf-obs-1", T(3, 0, 0), "conflict.example.test", "A", "198.51.100.20", 120),
        obs("cf-obs-2", T(3, 0, 30), "conflict.example.test", "A", "198.51.100.20", 100),

        # 漏报实例段：抓包自洽 E=04:03:20，但 auth-ghost 负责 example.org 却未报 api 历史
        obs("org-obs-1", T(4, 0, 0), "api.example.org", "A", "203.0.113.77", 200),
        obs("org-obs-2", T(4, 1, 0), "api.example.org", "A", "203.0.113.77", 140),

        # 历史对不上段：E=05:03:00，值 .9 与唯一历史版本 .1 不符
        obs("mm-obs-1", T(5, 0, 0), "mismatch.example.net", "A", "198.51.100.9", 180),
        obs("mm-obs-2", T(5, 1, 0), "mismatch.example.net", "A", "198.51.100.9", 120),
    ]

    incident = {
        "title": "上海递归解析器客户端解析到错误地址 203.0.113.66",
        "root_qname": "www.example.test",
        "wrong_values": ["203.0.113.66"],
        "expected_values": ["203.0.113.10"],
    }

    return SeedBundle(
        instances=instances,
        versions=versions,
        captures={"resolver-shanghai-01": ("上海递归解析器-01", observations)},
        incident=incident,
    )


def replay_demo_payload() -> dict:
    """离线回放演示请求体：一份载荷同时覆盖三类关键口径。

    * **合并省单**：q1/q2 同秒 CNAME 未命中，合并开时共等一次在途请求；
    * **缓存到期当秒未命中**：q3 在 t=8 命中 TTL=5 的 A 缓存（t=4 取回，t=9 到期），
      q4 在到期当秒 t=9 到达 → 未命中并重新发起上游请求；
    * **首个等待者超时、在途请求照常回包缓存**：q5 等待上限 1 秒（t=8 截止），
      A 回包耗时 3 秒（t=10 才回）→ q5 超时；q6 在 t=10 同秒先收回包写缓存，
      再处理到达 → 直接命中缓存成功。
    另含 q7：发出时刻存在两个同时生效版本 → 无唯一版本，回失败包；
    q8：t=12 版本切换边界（半开区间）后取回新版本地址。
    """
    return {
        "instance_id": "auth-demo",
        "latency_a_seconds": 3,
        "latency_cname_seconds": 2,
        "epoch": "2026-12-06T00:00:00Z",
        "history": [
            {"instance_id": "auth-demo", "version_id": "c1",
             "qname": "www.example.test", "qtype": "CNAME", "value": "cdn.example.net",
             "ttl": 100, "valid_from": "2026-12-06T00:00:00Z"},
            {"instance_id": "auth-demo", "version_id": "a-cdn-1",
             "qname": "cdn.example.net", "qtype": "A", "value": "203.0.113.30",
             "ttl": 60, "valid_from": "2026-12-06T00:00:00Z"},
            # 缓存到期演示专用：t=1 发出 → t=4 回包，TTL=5 → t=9 到期当秒未命中
            {"instance_id": "auth-demo", "version_id": "a-direct",
             "qname": "direct.example.net", "qtype": "A", "value": "203.0.113.40",
             "ttl": 5, "valid_from": "2026-12-06T00:00:00Z"},
            {"instance_id": "auth-demo", "version_id": "a1",
             "qname": "edge.example.net", "qtype": "A", "value": "203.0.113.10",
             "ttl": 5, "valid_from": "2026-12-06T00:00:00Z",
             "valid_to": "2026-12-06T00:00:12Z"},
            {"instance_id": "auth-demo", "version_id": "a2",
             "qname": "edge.example.net", "qtype": "A", "value": "203.0.113.20",
             "ttl": 60, "valid_from": "2026-12-06T00:00:12Z"},
            {"instance_id": "auth-demo", "version_id": "a-slow",
             "qname": "slow.example.net", "qtype": "A", "value": "198.51.100.50",
             "ttl": 40, "valid_from": "2026-12-06T00:00:00Z"},
            {"instance_id": "auth-demo", "version_id": "a-ambig",
             "qname": "ambig.example.net", "qtype": "A", "value": "198.51.100.7",
             "ttl": 30, "valid_from": "2026-12-06T00:00:06Z",
             "valid_to": "2026-12-06T00:00:08Z"},
            {"instance_id": "auth-demo", "version_id": "a-base",
             "qname": "ambig.example.net", "qtype": "A", "value": "198.51.100.8",
             "ttl": 30, "valid_from": "2026-12-06T00:00:00Z"},
        ],
        "queries": [
            {"query_id": "q1", "arrival_second": 0, "qname": "www.example.test",
             "qtype": "CNAME", "wait_limit_seconds": 20},
            {"query_id": "q2", "arrival_second": 0, "qname": "www.example.test",
             "qtype": "CNAME", "wait_limit_seconds": 20},
            # t=1 发出 → t=4 回包缓存（TTL 5，t=9 到期）
            {"query_id": "q0", "arrival_second": 1, "qname": "direct.example.net",
             "qtype": "A", "wait_limit_seconds": 10},
            {"query_id": "q3", "arrival_second": 8, "qname": "direct.example.net",
             "qtype": "A", "wait_limit_seconds": 5},
            {"query_id": "q4", "arrival_second": 9, "qname": "direct.example.net",
             "qtype": "A", "wait_limit_seconds": 8},
            {"query_id": "q5", "arrival_second": 7, "qname": "slow.example.net",
             "qtype": "A", "wait_limit_seconds": 1},
            {"query_id": "q6", "arrival_second": 10, "qname": "slow.example.net",
             "qtype": "A", "wait_limit_seconds": 6},
            {"query_id": "q7", "arrival_second": 6, "qname": "ambig.example.net",
             "qtype": "A", "wait_limit_seconds": 6},
            {"query_id": "q8", "arrival_second": 12, "qname": "edge.example.net",
             "qtype": "A", "wait_limit_seconds": 5},
        ],
    }


def headline_inline_payload() -> dict:
    """返回只含主链路（跨实例取回）的无状态排查请求体，供 /docs 一键演示。"""
    seed = build_seed()
    cname_obs = [o for o in seed.captures[seed.resolver_id][1] if o.qname == "www.example.test"]
    a_obs = [o for o in seed.captures[seed.resolver_id][1]
             if o.qname == "cdn.example.net" and o.value == "203.0.113.66"]
    keep_ids = {o.observation_id for o in cname_obs + a_obs}
    return {
        "title": "主链路演示：CNAME 与目标 A 跨实例取回",
        "instances": [i.model_dump() for i in seed.instances if i.instance_id in
                      ("auth-cname-01", "auth-a-01", "auth-a-02", "auth-cname-02")],
        "history": [v.model_dump(mode="json") for v in seed.versions if (v.instance_id, v.version_id) in
                    {("auth-cname-01", "c-v1"), ("auth-cname-02", "c-backup-v1"),
                     ("auth-a-01", "a-good-v1"), ("auth-a-02", "a-bad-v1")}],
        "captures": [o.model_dump(mode="json") for o in seed.captures[seed.resolver_id][1]
                     if o.observation_id in keep_ids],
        "incident": seed.incident,
    }
