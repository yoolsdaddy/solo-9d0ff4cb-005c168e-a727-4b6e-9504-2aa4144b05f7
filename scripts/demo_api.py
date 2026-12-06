#!/usr/bin/env python3
"""端到端演示脚本：对正在运行的 dns-answer-trace 服务走一遍完整值班排查流程。

用法（本地已安装依赖时）::

    BASE_URL=http://127.0.0.1:8000 python3 scripts/demo_api.py

脚本只依赖 httpx（见 requirements-dev.txt）；在 Docker Compose 启动后，
也可以直接在宿主机运行本脚本，或按 README 用 /docs 手工点击。
"""

from __future__ import annotations

import json
import os
import sys
import time

import httpx

BASE_URL = os.environ.get("BASE_URL", "http://127.0.0.1:8000").rstrip("/")
RESOLVER = "resolver-shanghai-01"


def hr(title: str) -> None:
    print("\n" + "=" * 78)
    print(f"  {title}")
    print("=" * 78)


def show(obj: dict) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def wait_for_health(client: httpx.Client, tries: int = 30) -> None:
    for i in range(tries):
        try:
            r = client.get("/health", timeout=2)
            if r.status_code == 200:
                print(f"[OK] 服务健康：{r.json()['counts']}")
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    print(f"[FATAL] 无法连接 {BASE_URL}/health，请先启动服务（docker compose up --build 或 uvicorn）")
    sys.exit(1)


def print_report_brief(report: dict, max_segments: int = 10) -> None:
    s = report["summary"]
    print(f"\n报告 ID={report['investigation_id']}  报告集合={report['report_set_id']}")
    print("汇总：" + json.dumps(s, ensure_ascii=False))
    for seg in report["segments"][:max_segments]:
        print(f"\n● 段 {seg['qname']} [{seg['qtype']}] role={seg['role']} "
              f"status={seg['status']} 观测={seg['observation_count']} 缓存代={seg['generation_count']}")
        for gen in seg["generations"]:
            line = (f"   - 代 {gen['generation_id']} 值={gen['value']} 到期={gen['expiry_time']} "
                    f"候选数={gen['candidate_count']} status={gen['status']}")
            print(line)
            for e in gen["explanations"]:
                flag = "  <<< 错地址命中" if e.get("is_wrong_value") else ""
                print(f"       实例={e['instance_id']} 版本={e['version_id']}(rev{e['revision']}) "
                      f"原始TTL={e['ttl_original']} 取回时刻={e['retrieval_time']}{flag}")
            for d in gen["diagnostics"]:
                print(f"       [{d['severity']}] {d['code']}: {d['message']}")
        for d in seg["diagnostics"]:
            print(f"   [段级 {d['severity']}] {d['code']}: {d['message']}")
    for chain in report["chains"]:
        print(f"\n◆ 链路 {chain['root_qname']} -> {chain['target_qname']} "
              f"status={chain['status']} cross_instance={chain['cross_instance']}")
        for p in chain["retrieval_pairs"]:
            print(f"   CNAME: {p['alias_instance_id']}/{p['alias_version_id']} @ {p['alias_retrieval_time']}"
                  f"  ==>  A: {p['target_instance_id']}/{p['target_version_id']} @ {p['target_retrieval_time']}"
                  f"  跨实例={p['cross_instance']}")
    print("\n结论：")
    for line in report["conclusion"].splitlines():
        print("  " + line)


def main() -> None:
    with httpx.Client(base_url=BASE_URL, timeout=30) as client:
        hr("0. 连接服务")
        wait_for_health(client)

        hr("1. 载入内置演示场景（幂等重置）")
        r = client.post("/api/v1/demo/load-seed")
        r.raise_for_status()
        print(json.dumps(r.json(), ensure_ascii=False, indent=2))

        hr("2. 接收权威实例清单")
        inv = client.get("/api/v1/instances").json()
        for i in inv["instances"]:
            print(f"  - {i['instance_id']:<18} {i['name']:<16} zones={i['zones']}")

        hr("3. 查看各版 DNS 答复历史（生效时段 + 原始 TTL）")
        hist = client.get("/api/v1/history").json()
        for v in hist["versions"]:
            print(f"  - {v['instance_id']:<16} {v['version_id']:<16} {v['qname']:<24} "
                  f"{v['qtype']:<6} value={v['value']:<16} TTL={v['ttl']:<4} "
                  f"窗口=[{v['valid_from']}, {v['valid_to'] or '∞'})")

        hr("4. 批查同一递归解析器的抓包摘要")
        caps = client.get(f"/api/v1/captures", params={"resolver_id": RESOLVER}).json()
        print(f"  解析器 {caps['resolver_id']}（{caps['resolver_name']}）共 {caps['count']} 条：")
        for o in caps["observations"]:
            print(f"  - {o['ts']} {o['qname']:<24} {o['qtype']:<6} {o['value']:<16} rem={o['ttl_remaining']}")

        hr("5. 整批溯源（有状态：resolver_id + 事件错地址）")
        r = client.post("/api/v1/investigations", json={
            "title": "值班排查：上海递归解析器错地址事件",
            "resolver_id": RESOLVER,
            "incident": {
                "title": "客户端解析到错误地址 203.0.113.66",
                "root_qname": "www.example.test",
                "wrong_values": ["203.0.113.66"],
                "expected_values": ["203.0.113.10"],
            },
        })
        r.raise_for_status()
        report = r.json()
        print_report_brief(report)
        inv_id = report["investigation_id"]

        hr("6. 无状态内联排查：只含主链路（CNAME + 错误 A 两代前的那一代）")
        scenario = client.get("/api/v1/demo/scenario").json()
        r = client.post("/api/v1/investigations", json=scenario)
        r.raise_for_status()
        inline = r.json()
        print(f"  报告集合 {inline['report_set_id']}")
        print_report_brief(inline)

        hr("7. 抓包冲突专项（同一秒矛盾 + TTL 斜率冲突）")
        conflict_payload = {
            "title": "冲突抓包专项",
            "instances": [{"instance_id": "auth-cf", "name": "冲突权威", "zones": ["cf.test"]}],
            "history": [{
                "instance_id": "auth-cf", "version_id": "v1", "qname": "cf.test", "qtype": "A",
                "value": "198.51.100.20", "ttl": 120,
                "valid_from": "2026-12-06T00:00:00Z", "valid_to": "2026-12-07T00:00:00Z",
            }],
            "captures": [
                {"observation_id": "c1", "ts": "2026-12-06T03:00:00Z", "qname": "cf.test",
                 "qtype": "A", "value": "198.51.100.20", "ttl_remaining": 120},
                {"observation_id": "c2", "ts": "2026-12-06T03:00:30Z", "qname": "cf.test",
                 "qtype": "A", "value": "198.51.100.20", "ttl_remaining": 100},
                {"observation_id": "c3", "ts": "2026-12-06T04:00:00Z", "qname": "dup.cf.test",
                 "qtype": "A", "value": "203.0.113.1", "ttl_remaining": 300},
                {"observation_id": "c4", "ts": "2026-12-06T04:00:00Z", "qname": "dup.cf.test",
                 "qtype": "A", "value": "203.0.113.2", "ttl_remaining": 280},
            ],
        }
        cr = client.post("/api/v1/investigations", json=conflict_payload)
        cr.raise_for_status()
        crep = cr.json()
        for f in crep["findings"]:
            if f["severity"] in ("error", "critical"):
                print(f"  [{f['code']}] {f['message']}")

        hr("8. 单台实例历史补报 → 排查 → 更正（错误更新保留原历史）")
        # 用 POST（merge/upsert）把更正演示实例并入清单；PUT 才是整体替换。
        client.post("/api/v1/instances", json={"instances": [
            {"instance_id": "auth-demo-fix", "name": "更正演示实例", "zones": ["fix.test"]}
        ]})
        client.post("/api/v1/history", json={"versions": [{
            "instance_id": "auth-demo-fix", "version_id": "fix-v1",
            "qname": "host.fix.test", "qtype": "A", "value": "192.0.2.77",
            "ttl": 300, "valid_from": "2026-12-06T00:00:00Z", "valid_to": "2026-12-07T00:00:00Z",
        }]})
        client.post("/api/v1/captures", json={
            "resolver_id": "resolver-fix-demo",
            "observations": [
                {"ts": "2026-12-06T02:00:00Z", "qname": "host.fix.test", "qtype": "A",
                 "value": "192.0.2.77", "ttl_remaining": 200},
                {"ts": "2026-12-06T02:01:00Z", "qname": "host.fix.test", "qtype": "A",
                 "value": "192.0.2.77", "ttl_remaining": 140},
            ],
        })
        r_before = client.post("/api/v1/investigations",
                               json={"resolver_id": "resolver-fix-demo"}).json()
        e_before = r_before["segments"][0]["explanations"][0]
        print(f"  更正前：T0={e_before['ttl_original']} 取回时刻={e_before['retrieval_time']} "
              f"报告集合={r_before['report_set_id']}")

        corr = {"qname": "host.fix.test", "qtype": "A", "value": "192.0.2.77", "ttl": 240,
                "valid_from": "2026-12-06T00:00:00Z", "valid_to": "2026-12-07T00:00:00Z",
                "reason": "演示：权威日志核对原始 TTL 应为 240"}
        rc = client.put("/api/v1/history/auth-demo-fix/fix-v1", json=corr)
        print(f"  更正响应：revision {rc.json()['previous_revision']} -> "
              f"{rc.json()['corrected']['revision']}")

        # 故意提交非法更正（时间窗倒置），应被拒绝且原历史不变
        bad = dict(corr, valid_from="2026-12-08T00:00:00Z", valid_to="2026-12-07T00:00:00Z")
        rb = client.put("/api/v1/history/auth-demo-fix/fix-v1", json=bad)
        print(f"  非法更正 HTTP {rb.status_code}：{rb.json()['error']['code']}（原历史保留）")

        r_after = client.post("/api/v1/investigations",
                              json={"resolver_id": "resolver-fix-demo"}).json()
        e_after = r_after["segments"][0]["explanations"][0]
        print(f"  更正后：T0={e_after['ttl_original']} rev={e_after['revision']} "
              f"取回时刻={e_after['retrieval_time']} 报告集合={r_after['report_set_id']}")
        revs = client.get("/api/v1/history/revisions",
                          params={"instance_id": "auth-demo-fix"}).json()["revisions"]
        print(f"  修订链保留原历史：previous.ttl={revs[0]['previous']['ttl']} "
              f"current.ttl={revs[0]['current']['ttl']}")
        old_report = client.get(f"/api/v1/investigations/{r_before['investigation_id']}").json()
        old_e = old_report["segments"][0]["explanations"][0]
        print(f"  旧报告 {r_before['investigation_id']} 不可变：仍为 T0={old_e['ttl_original']} "
              f"R={old_e['retrieval_time']} / 集合 {old_report['report_set_id']}")

        hr("完成")
        print(f"  Swagger UI 演示入口：{BASE_URL}/docs")
        print(f"  核心报告可重复取回：GET {BASE_URL}/api/v1/investigations/{inv_id}")


if __name__ == "__main__":
    main()
