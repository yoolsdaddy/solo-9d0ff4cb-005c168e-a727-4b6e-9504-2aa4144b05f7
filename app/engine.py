"""批量溯源引擎（纯逻辑，不依赖 FastAPI / 存储）。

输入：

* ``ReportSet``：一份同批排查共用的报告集合（权威实例清单 + 当前历史版本）；
* 一批抓包观测（同一递归解析器）。

输出：每个答复段（``(qname, qtype)``）的缓存代、可解释整批观测的
``(实例, 版本, 取回时刻)`` 候选、冲突 / 漏报 / 对不上历史等结构化诊断，
以及单跳 CNAME → 目标 A 的跨实例链路结论。
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from .normalization import (
    covers_zone,
    epoch_seconds,
    iso_z,
    normalize_name,
    normalize_record_value,
    parse_datetime,
    values_equal,
)

# ---------------------------------------------------------------------------
# 数据结构
# ---------------------------------------------------------------------------


@dataclass
class ReportSet:
    """一次整批排查使用的同一份报告集合快照。"""

    id: str
    instances: dict[str, dict[str, Any]]
    records: list[dict[str, Any]]
    inline: bool = False
    created_at: str = ""

    def records_for(self, qname: str, qtype: str) -> list[dict[str, Any]]:
        q = normalize_name(qname)
        qt = qtype.upper()
        return [r for r in self.records if r["qname"] == q and r["qtype"] == qt]

    def records_for_qname(self, qname: str) -> list[dict[str, Any]]:
        q = normalize_name(qname)
        return [r for r in self.records if r["qname"] == q]

    def zone_instances(self, qname: str) -> list[dict[str, Any]]:
        q = normalize_name(qname)
        out = []
        for inst in self.instances.values():
            zones = inst.get("zones") or []
            if any(covers_zone(q, z) for z in zones):
                out.append(inst)
        return out


@dataclass
class _Obs:
    obs_id: str
    t: int                      # 整秒 epoch
    ts_iso: str
    qname: str
    qtype: str
    value: str                  # 规范化值
    raw_value: str
    remaining: int
    source_index: int


@dataclass
class _Gen:
    gen_id: str
    qname: str
    qtype: str
    value: str
    raw_value: str
    expiry: int                 # E = t + remaining，代内恒定
    obs: list[_Obs] = field(default_factory=list)

    @property
    def first_t(self) -> int:
        return self.obs[0].t

    @property
    def last_t(self) -> int:
        return self.obs[-1].t

    @property
    def max_remaining(self) -> int:
        return max(o.remaining for o in self.obs)


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------


def _finding(code: str, severity: str, message: str, **details: Any) -> dict[str, Any]:
    return {"code": code, "severity": severity, "message": message, "details": details}


def _parse_obs(raw: dict[str, Any], index: int) -> _Obs:
    """把 API 模型 dump / 原始 dict 规范化为内部观测。"""
    ts = raw["ts"]
    t = epoch_seconds(ts)
    qname = normalize_name(raw["qname"])
    qtype = str(raw["qtype"]).strip().upper()
    if qtype not in ("A", "CNAME"):
        raise ValueError(f"仅支持 A / CNAME 观测，收到 {qtype!r}（{qname}）")
    raw_value = str(raw["value"])
    value = normalize_record_value(qtype, raw_value)
    remaining = int(raw["ttl_remaining"])
    if remaining < 0:
        raise ValueError(f"ttl_remaining 不能为负：{remaining}")
    obs_id = str(raw.get("observation_id") or f"obs-{index + 1:03d}")
    return _Obs(
        obs_id=obs_id, t=t, ts_iso=iso_z(t), qname=qname, qtype=qtype,
        value=value, raw_value=raw_value, remaining=remaining, source_index=index,
    )


def _window_contains(rec: dict[str, Any], retrieval_epoch: int, boundary: str) -> bool:
    vf = int(rec["vf_epoch"])
    vt = rec.get("vt_epoch")
    if boundary == "closed":
        return vf <= retrieval_epoch and (vt is None or retrieval_epoch <= int(vt))
    return vf <= retrieval_epoch and (vt is None or retrieval_epoch < int(vt))


def _explanation(rec: dict[str, Any], gen: _Gen, retrieval_epoch: int, boundary: str) -> dict[str, Any]:
    checks = []
    for o in gen.obs:
        expected = gen.expiry - o.t  # = T0 - (o.t - R)，由 E=R+T0 得
        checks.append({
            "observation_id": o.obs_id,
            "at": o.ts_iso,
            "remaining_actual": o.remaining,
            "remaining_expected": expected,
            "whole_second_delta_ok": expected == o.remaining,
            "ok": expected == o.remaining,
        })
    inst = None
    return {
        "instance_id": rec["instance_id"],
        "instance_name": rec.get("instance_name"),
        "version_id": rec.get("version_id"),
        "revision": rec.get("revision", 1),
        "record_uid": rec.get("record_uid"),
        "qname": rec["qname"],
        "qtype": rec["qtype"],
        "value": rec["value"],
        "ttl_original": int(rec["ttl"]),
        "valid_from": rec.get("valid_from"),
        "valid_to": rec.get("valid_to"),
        "window_boundary": boundary,
        "retrieval_time": iso_z(retrieval_epoch),
        "retrieval_epoch": retrieval_epoch,
        "expiry_time": iso_z(gen.expiry),
        "effective_window_match": True,
        "ttl_verification": checks,
        "matches_all_observations": all(c["ok"] for c in checks),
        "note": rec.get("note"),
    }


# ---------------------------------------------------------------------------
# 缓存代聚类
# ---------------------------------------------------------------------------


def _cluster_generations(obs_sorted: list[_Obs], seg_id: str) -> list[_Gen]:
    """按 ``(记录值, 到期时刻 E=t+remaining)`` 有序聚类。

    同一缓存代内 E 恒定（等价于剩余 TTL 按整秒随时间递减）；
    值变化或 E 跳变意味着到期后重新取回（新一代）。
    """
    gens: list[_Gen] = []
    for o in obs_sorted:
        e = o.t + o.remaining
        if gens and gens[-1].value == o.value and gens[-1].expiry == e:
            gens[-1].obs.append(o)
        else:
            gens.append(_Gen(
                gen_id=f"{seg_id}-gen-{len(gens) + 1}",
                qname=o.qname, qtype=o.qtype, value=o.value,
                raw_value=o.raw_value, expiry=e, obs=[o],
            ))
    return gens


def _detect_capture_conflicts(seg_key: tuple[str, str], obs_sorted: list[_Obs], gens: list[_Gen]) -> list[dict[str, Any]]:
    """纯抓包层面的冲突检测（不依赖历史）。"""
    findings: list[dict[str, Any]] = []
    qname, qtype = seg_key

    # 1) 同一整秒时刻、同一域名/类型出现互相矛盾的记录值或剩余 TTL
    by_instant: dict[int, list[_Obs]] = defaultdict(list)
    for o in obs_sorted:
        by_instant[o.t].append(o)
    for t, group in by_instant.items():
        if len(group) < 2:
            continue
        values = {o.value for o in group}
        expiries = {o.t + o.remaining for o in group}
        if len(values) > 1 or len(expiries) > 1:
            findings.append(_finding(
                "CAPTURE_CONFLICT_SAME_INSTANT", "error",
                f"抓包冲突：{iso_z(t)} 同一时刻对 {qname} {qtype} 出现不一致的摘要"
                f"（记录值 {sorted(values)}，到期时刻 {sorted(iso_z(e) for e in expiries)}），"
                f"同一递归解析器同一缓存项不可能在同一秒返回两种状态。",
                at=iso_z(t), qname=qname, qtype=qtype,
                observations=[o.obs_id for o in group],
                values=sorted(values), expiry_times=[iso_z(e) for e in sorted(expiries)],
            ))

    # 2) 相邻缓存代时间重叠：新一代首条观测早于旧代到期时刻
    #    （新取回时刻 R <= 新一代首条观测时刻 < 旧代 E，违反“到期前不刷新”）
    for prev, cur in zip(gens, gens[1:]):
        if cur.first_t < prev.expiry:
            findings.append(_finding(
                "CAPTURE_CONFLICT_OVERLAPPING_GENERATIONS", "error",
                f"抓包冲突：{qname} {qtype} 的后一批观测（{iso_z(cur.first_t)} 起，值 {cur.value}）"
                f"出现在前一缓存代到期时刻 {iso_z(prev.expiry)} 之前；"
                f"按“同一条缓存到期前不会刷新”，两批摘要不能同属一个递归解析器的连续缓存。",
                previous_generation=prev.gen_id, next_generation=cur.gen_id,
                previous_expiry=iso_z(prev.expiry), next_first_at=iso_z(cur.first_t),
                previous_value=prev.value, next_value=cur.value,
                overlap_seconds=prev.expiry - cur.first_t,
            ))

    # 3) 相邻观测的整秒斜率显式校验（审计证据）。
    #    斜率不符且值相同意味着存在一次刷新跳变：若跳变发生在旧代到期之前，
    #    上面的 OVERLAPPING_GENERATIONS 已报冲突；若发生在到期之后则是合法刷新，
    #    这里仅在“同代”（聚类键本应保证不会发生）时作为防御性冲突记录。
    gen_of_obs: dict[str, _Gen] = {}
    for g in gens:
        for o in g.obs:
            gen_of_obs[o.obs_id] = g
    for a, b in zip(obs_sorted, obs_sorted[1:]):
        dt = b.t - a.t
        expected_remaining = a.remaining - dt
        if a.value == b.value and b.remaining != expected_remaining:
            same_gen = gen_of_obs.get(a.obs_id) is gen_of_obs.get(b.obs_id)
            if same_gen:
                findings.append(_finding(
                    "CAPTURE_CONFLICT_TTL_SLOPE", "error",
                    f"抓包冲突：{qname} {qtype} 在 {a.obs_id}→{b.obs_id} 间隔 {dt}s，"
                    f"剩余 TTL 应从 {a.remaining} 整秒扣减至 {expected_remaining}，实测 {b.remaining}。",
                    earlier_observation=a.obs_id, later_observation=b.obs_id,
                    elapsed_seconds=dt, expected_remaining=expected_remaining, actual_remaining=b.remaining,
                ))
    return findings


# ---------------------------------------------------------------------------
# 单代候选匹配与诊断
# ---------------------------------------------------------------------------


def _match_generation(
    gen: _Gen,
    report_set: ReportSet,
    options: dict[str, Any],
    prev_gen: Optional[_Gen],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """返回 (候选解释, 被拒候选, 代级诊断)。"""
    boundary = options.get("window_boundary", "half_open")
    include_near = options.get("include_near_misses", True)
    candidates: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    near_misses: list[dict[str, Any]] = []

    records = report_set.records_for(gen.qname, gen.qtype)
    for rec in records:
        t0 = int(rec["ttl"])
        reasons: list[str] = []
        retrieval_epoch = gen.expiry - t0

        value_ok = values_equal(gen.qtype, rec["value"], gen.value)
        if not value_ok:
            reasons.append("VALUE_MISMATCH")

        if gen.max_remaining > t0:
            reasons.append("TTL_REMAINING_EXCEEDS_ORIGINAL")

        window_ok = _window_contains(rec, retrieval_epoch, boundary)
        if not window_ok:
            reasons.append("RETRIEVAL_OUTSIDE_EFFECTIVE_WINDOW")

        refresh_ok = True
        if prev_gen is not None and retrieval_epoch < prev_gen.expiry:
            refresh_ok = False
            reasons.append("REFRESH_BEFORE_PREVIOUS_EXPIRY")

        detail = {
            "instance_id": rec["instance_id"],
            "instance_name": rec.get("instance_name"),
            "version_id": rec.get("version_id"),
            "revision": rec.get("revision", 1),
            "record_value": rec["value"],
            "ttl_original": t0,
            "valid_from": rec.get("valid_from"),
            "valid_to": rec.get("valid_to"),
            "derived_retrieval_time": iso_z(retrieval_epoch),
            "derived_retrieval_epoch": retrieval_epoch,
            "failure_reasons": reasons,
        }

        if not reasons:
            candidates.append(_explanation(rec, gen, retrieval_epoch, boundary))
        else:
            rejected.append(detail)
            if include_near and ("VALUE_MISMATCH" in reasons or "RETRIEVAL_OUTSIDE_EFFECTIVE_WINDOW" in reasons
                                 or "TTL_REMAINING_EXCEEDS_ORIGINAL" in reasons):
                near_misses.append(detail)

    candidates.sort(key=lambda c: (c["instance_id"], str(c["version_id"]), c["retrieval_time"]))
    return candidates, rejected, near_misses


def _generation_diagnostics(
    gen: _Gen,
    report_set: ReportSet,
    candidates: list[dict[str, Any]],
    near_misses: list[dict[str, Any]],
    segment_conflicts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if candidates:
        return []
    findings: list[dict[str, Any]] = []
    qname, qtype = gen.qname, gen.qtype

    # 抓包自身冲突优先：冲突未排除时，历史对不上可能只是抓包不可信。
    if segment_conflicts:
        findings.append(_finding(
            "NO_EXPLANATION_DUE_TO_CAPTURE_CONFLICT", "error",
            f"该缓存代（值 {gen.value}，到期 {iso_z(gen.expiry)}）没有任何历史版本能解释；"
            f"且同段抓包存在 {len(segment_conflicts)} 处冲突，应先核对抓包来源与时间戳。",
            generation_id=gen.gen_id, expiry_time=iso_z(gen.expiry), value=gen.value,
            conflict_codes=[f["code"] for f in segment_conflicts],
        ))
        return findings

    zone_insts = report_set.zone_instances(qname)
    key_records = report_set.records_for(qname, qtype)
    missing_insts = [
        inst for inst in zone_insts
        if not any(r["instance_id"] == inst["instance_id"] for r in key_records)
    ]

    if missing_insts:
        names = ", ".join(
            f"{i['instance_id']}" + (f"（{i.get('name')}）" if i.get("name") else "")
            for i in missing_insts
        )
        findings.append(_finding(
            "MISSING_INSTANCE_HISTORY", "error",
            f"漏报实例：清单中负责 {qname} 所在区域的实例 {names} 没有报送 {qname} {qtype} 的任何历史版本；"
            f"本代抓包自洽（值 {gen.value}，剩余 TTL 反推到期时刻 {iso_z(gen.expiry)}），"
            f"答复很可能来自这些未补报实例，请补报其历史后重新排查。",
            generation_id=gen.gen_id, expiry_time=iso_z(gen.expiry), observed_value=gen.value,
            missing_instance_ids=[i["instance_id"] for i in missing_insts],
            missing_instances=[{"instance_id": i["instance_id"], "name": i.get("name"), "zones": i.get("zones", [])}
                               for i in missing_insts],
        ))
    elif key_records:
        findings.append(_finding(
            "HISTORY_RECORD_MISMATCH", "error",
            f"历史对不上：{qname} {qtype} 的抓包值 {gen.value}（到期时刻 {iso_z(gen.expiry)}）"
            f"无法被任何已报送版本同时满足「记录值 + 原始 TTL + 生效时段」。",
            generation_id=gen.gen_id, expiry_time=iso_z(gen.expiry), observed_value=gen.value,
            closest_versions=near_misses,
        ))
    else:
        findings.append(_finding(
            "INSTANCE_NOT_LISTED_OR_NO_HISTORY", "error",
            f"清单中没有覆盖 {qname} 区域的实例，且报告集合中不存在 {qname} {qtype} 的任何历史；"
            f"可能存在清单外的权威实例或完全漏报，请核对权威实例清单与历史报送。",
            generation_id=gen.gen_id, expiry_time=iso_z(gen.expiry), observed_value=gen.value,
            zone_instances=[i["instance_id"] for i in zone_insts],
        ))
    return findings


# ---------------------------------------------------------------------------
# 段 / 链路 / 结论
# ---------------------------------------------------------------------------


def _segment_status(gens_reports: list[dict[str, Any]], hard_conflict: bool) -> str:
    if hard_conflict:
        return "conflict"
    statuses = [g["status"] for g in gens_reports]
    if any(s == "unexplained" for s in statuses):
        return "unexplained"
    if any(s == "ambiguous" for s in statuses):
        return "ambiguous"
    return "explained"


def _build_chain(
    cname_seg: dict[str, Any],
    target_seg: Optional[dict[str, Any]],
) -> dict[str, Any]:
    target_qname = cname_seg["observed_values"][0] if cname_seg.get("observed_values") else None
    alias_instances: set[str] = set()
    target_instances: set[str] = set()
    pairs: list[dict[str, Any]] = []
    for g in cname_seg["generations"]:
        for e in g["explanations"]:
            alias_instances.add(e["instance_id"])
    if target_seg is not None:
        for g in target_seg["generations"]:
            for e in g["explanations"]:
                target_instances.add(e["instance_id"])
        # 以每段首个缓存代的首选候选构造取回配对（演示主链路）
        a = cname_seg["generations"][0]["explanations"][0] if cname_seg["generations"][0]["explanations"] else None
        t = target_seg["generations"][0]["explanations"][0] if target_seg["generations"][0]["explanations"] else None
        if a and t:
            pairs.append({
                "alias_instance_id": a["instance_id"],
                "alias_version_id": a["version_id"],
                "alias_retrieval_time": a["retrieval_time"],
                "target_instance_id": t["instance_id"],
                "target_version_id": t["version_id"],
                "target_retrieval_time": t["retrieval_time"],
                "cross_instance": a["instance_id"] != t["instance_id"],
            })

    cross = bool(alias_instances and target_instances and not (alias_instances & target_instances))
    if target_seg is None:
        status = "target_a_not_captured"
        message = f"CNAME 目标 {target_qname} 的 A 段不在本批抓包中，无法核对目标 A 是否来自另一实例。"
    elif cross:
        status = "cross_instance"
        message = (f"单跳链路跨实例取回：CNAME 段来自 {sorted(alias_instances)}，"
                   f"目标 A 段来自 {sorted(target_instances)}，两段可分别归属不同权威实例。")
    elif alias_instances & target_instances:
        status = "same_instance"
        message = f"CNAME 段与目标 A 段的候选实例集合相交：{sorted(alias_instances & target_instances)}。"
    else:
        status = "unresolved"
        message = "链路两段均无可用候选，无法判断取回实例。"

    return {
        "chain_id": f"chain-{normalize_name(cname_seg['qname'])}",
        "root_qname": cname_seg["qname"],
        "alias_segment_id": cname_seg["segment_id"],
        "target_segment_id": target_seg["segment_id"] if target_seg else None,
        "target_qname": target_qname,
        "hops": 1,
        "status": status,
        "cross_instance": cross,
        "alias_instance_ids": sorted(alias_instances),
        "target_instance_ids": sorted(target_instances),
        "retrieval_pairs": pairs,
        "message": message,
    }


def _build_conclusion(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines: list[str] = []
    lines.append(
        f"本批排查覆盖 {s['observation_count']} 条观测、{s['segment_count']} 个答复段、"
        f"{s['generation_count']} 个缓存代；"
        f"唯一归因 {s['explained_segments']} 段，候选歧义 {s['ambiguous_segments']} 段，"
        f"抓包冲突 {s['conflict_segments']} 段，无法解释 {s['unexplained_segments']} 段；"
        f"跨实例取回链路 {s['cross_instance_chains']} 条。"
    )
    for chain in report["chains"]:
        if chain["status"] == "cross_instance":
            p = chain["retrieval_pairs"][0] if chain["retrieval_pairs"] else {}
            lines.append(
                f"链路 {chain['root_qname']} → {chain['target_qname']}："
                f"CNAME 由实例 {p.get('alias_instance_id')}（版本 {p.get('alias_version_id')}，"
                f"取回时刻 {p.get('alias_retrieval_time')}）发出；"
                f"目标 A 由另一实例 {p.get('target_instance_id')}（版本 {p.get('target_version_id')}，"
                f"值见段报告，取回时刻 {p.get('target_retrieval_time')}）发出，属跨实例取回。"
            )
        elif chain["status"] == "target_a_not_captured":
            lines.append(f"链路 {chain['root_qname']} → {chain['target_qname']}：目标 A 未在本批抓包中覆盖。")

    for seg in report["segments"]:
        if seg["status"] == "conflict":
            codes = ", ".join(sorted({f["code"] for g in seg["generations"] for f in g.get("diagnostics", [])}
                                     | {f["code"] for f in seg["diagnostics"]}))
            lines.append(f"段 {seg['qname']} {seg['qtype']} 存在抓包冲突（{codes or '见诊断'}），结论不可直接采信。")
        elif seg["status"] == "unexplained":
            codes = ", ".join(sorted({f["code"] for g in seg["generations"] for f in g.get("diagnostics", [])}
                                     | {f["code"] for f in seg["diagnostics"]}))
            lines.append(f"段 {seg['qname']} {seg['qtype']} 无法用报告集合解释（{codes or '见诊断'}）。")
        elif seg["status"] == "ambiguous":
            ids = sorted({e["instance_id"] for g in seg["generations"] for e in g["explanations"]})
            lines.append(f"段 {seg['qname']} {seg['qtype']} 存在多个等价来源候选：{ids}，需结合权威侧日志进一步定责。")

    wrong = [f for f in report["findings"] if f["code"] == "WRONG_ANSWER_ATTRIBUTED"]
    for f in wrong:
        d = f["details"]
        lines.append(
            f"错地址归因：{d['qname']} {d['qtype']} 的错误值 {d['wrong_value']} 可由实例 "
            f"{d['instance_id']}（版本 {d['version_id']}）在 {d['retrieval_time']} 取回的答复解释。"
        )
    if not any(seg["status"] in ("conflict", "unexplained") for seg in report["segments"]):
        lines.append("所有答复段均已在同一份报告集合内找到与整批抓包一致的实例 / 版本 / 取回时刻。")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------


def analyze_batch(
    *,
    report_set: ReportSet,
    observations: list[dict[str, Any]],
    resolver_id: Optional[str] = None,
    resolver_name: Optional[str] = None,
    title: Optional[str] = None,
    incident: Optional[dict[str, Any]] = None,
    options: Optional[dict[str, Any]] = None,
    investigation_id: Optional[str] = None,
) -> dict[str, Any]:
    """对一批抓包摘要执行整批溯源，返回完整报告 dict（可直接 JSON 序列化）。"""
    options = options or {}
    incident = incident or {}
    inv_id = investigation_id or f"inv-{uuid.uuid4().hex[:12]}"

    # 1) 规范化观测并按段分组
    parsed: list[_Obs] = []
    unsupported: list[dict[str, Any]] = []
    for idx, raw in enumerate(observations):
        try:
            parsed.append(_parse_obs(raw, idx))
        except (ValueError, KeyError, TypeError) as exc:
            unsupported.append(_finding(
                "UNPARSEABLE_OBSERVATION", "error",
                f"第 {idx + 1} 条观测无法解析，已跳过：{exc}", index=idx, error=str(exc),
            ))

    grouped: dict[tuple[str, str], list[_Obs]] = defaultdict(list)
    for o in parsed:
        grouped[(o.qname, o.qtype)].append(o)

    segments: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = list(unsupported)
    seg_index = 0

    # 固定顺序：域名升序，同域名 CNAME 在前、A 在后（便于链路阅读）
    for key in sorted(grouped.keys(), key=lambda k: (k[0], 0 if k[1] == "CNAME" else 1)):
        qname, qtype = key
        seg_index += 1
        seg_id = f"seg-{seg_index}"
        obs_sorted = sorted(grouped[key], key=lambda o: (o.t, o.obs_id))
        gens = _cluster_generations(obs_sorted, seg_id)
        conflict_findings = _detect_capture_conflicts(key, obs_sorted, gens)

        gen_reports: list[dict[str, Any]] = []
        for gi, gen in enumerate(gens):
            prev = gens[gi - 1] if gi > 0 else None
            candidates, rejected, near_misses = _match_generation(gen, report_set, options, prev)
            gen_diags = _generation_diagnostics(gen, report_set, candidates, near_misses, conflict_findings)
            for f in gen_diags:
                f["segment_id"] = seg_id
                f["generation_id"] = gen.gen_id
            findings.extend(gen_diags)

            if candidates:
                gstatus = "explained" if len(candidates) == 1 else "ambiguous"
            else:
                gstatus = "unexplained"
            gen_reports.append({
                "generation_id": gen.gen_id,
                "value": gen.value,
                "raw_value": gen.raw_value,
                "observation_count": len(gen.obs),
                "observation_ids": [o.obs_id for o in gen.obs],
                "first_at": iso_z(gen.first_t),
                "last_at": iso_z(gen.last_t),
                "expiry_time": iso_z(gen.expiry),
                "ttl_consistency": "exact_whole_second",
                "explanations": candidates,
                "candidate_count": len(candidates),
                "rejected_candidates": rejected,
                "near_misses": near_misses,
                "status": gstatus,
                "diagnostics": gen_diags,
            })

        for f in conflict_findings:
            f["segment_id"] = seg_id
            findings.append(f)

        hard_conflict = bool(conflict_findings)
        status = _segment_status(gen_reports, hard_conflict)
        # 角色：CNAME 段为 alias；若存在指向本域名的 CNAME 观测，则本 A 段是目标 A；否则直连 A。
        is_target_a = qtype == "A" and any(
            o.qtype == "CNAME" and normalize_name(o.value) == qname for o in parsed
        )
        role = "alias" if qtype == "CNAME" else ("target_a" if is_target_a else "direct_a")

        # 整段单一缓存代时，explanations 即“解释整批抓包”的候选全集（题目口径）。
        whole_batch = gen_reports[0]["explanations"] if len(gen_reports) == 1 else []
        seg_diags = [f for f in conflict_findings]
        segments.append({
            "segment_id": seg_id,
            "qname": qname,
            "qtype": qtype,
            "role": role,
            "observed_values": sorted({g["value"] for g in gen_reports}),
            "observation_count": len(obs_sorted),
            "observation_ids": [o.obs_id for o in obs_sorted],
            "time_range": {"first": obs_sorted[0].ts_iso, "last": obs_sorted[-1].ts_iso},
            "status": status,
            "hard_capture_conflict": hard_conflict,
            "generation_count": len(gens),
            "generations": gen_reports,
            "explanations": whole_batch,
            "diagnostics": seg_diags,
        })

    # 2) 单跳 CNAME → 目标 A 链路
    seg_by_key = {(s["qname"], s["qtype"]): s for s in segments}
    chains: list[dict[str, Any]] = []
    for seg in segments:
        if seg["qtype"] != "CNAME":
            continue
        # 每个 CNAME 代可能有不同目标；按首个代的目标找 A 段（题目限定单跳）。
        first_target = seg["generations"][0]["value"] if seg["generations"] else None
        target_seg = seg_by_key.get((first_target, "A")) if first_target else None
        # 检测多跳：目标域名本身以 CNAME 出现
        if first_target and (first_target, "CNAME") in seg_by_key:
            findings.append(_finding(
                "CNAME_MULTI_HOP_UNSUPPORTED", "warning",
                f"CNAME 目标 {first_target} 本身又是 CNAME，构成多跳链；本服务只处理单跳 CNAME，"
                f"该链路的后续跳未纳入自动归因。",
                root_qname=seg["qname"], target_qname=first_target, segment_id=seg["segment_id"],
            ))
        chain = _build_chain(seg, target_seg)
        chain["chain_id"] = f"chain-{seg['segment_id']}"
        chains.append(chain)
        if chain["status"] == "cross_instance":
            findings.append(_finding(
                "CROSS_INSTANCE_RETRIEVAL", "info",
                chain["message"], chain_id=chain["chain_id"],
                alias_segment_id=seg["segment_id"], target_segment_id=chain["target_segment_id"],
                alias_instance_ids=chain["alias_instance_ids"],
                target_instance_ids=chain["target_instance_ids"],
                retrieval_pairs=chain["retrieval_pairs"],
            ))
        elif chain["status"] == "target_a_not_captured":
            findings.append(_finding(
                "CNAME_TARGET_A_NOT_CAPTURED", "warning",
                chain["message"], chain_id=chain["chain_id"],
                root_qname=seg["qname"], target_qname=chain["target_qname"],
            ))

    # 3) 事件错地址标记
    wrong_values = {normalize_record_value("A", v) if _is_ip(v) else normalize_name(v)
                    for v in incident.get("wrong_values", [])}
    if wrong_values:
        for seg in segments:
            for g in seg["generations"]:
                for e in g["explanations"]:
                    if e["qtype"] == "A" and e["value"] in wrong_values:
                        e["is_wrong_value"] = True
                        findings.append(_finding(
                            "WRONG_ANSWER_ATTRIBUTED", "critical",
                            f"错误地址 {e['value']}（{seg['qname']} A）可归因于实例 {e['instance_id']} "
                            f"版本 {e['version_id']}：递归解析器于 {e['retrieval_time']} 取回该版本，"
                            f"缓存到期 {e['expiry_time']}，批内剩余 TTL 全部吻合。",
                            qname=seg["qname"], qtype="A", wrong_value=e["value"],
                            instance_id=e["instance_id"], instance_name=e.get("instance_name"),
                            version_id=e["version_id"], revision=e.get("revision"),
                            retrieval_time=e["retrieval_time"], expiry_time=e["expiry_time"],
                            segment_id=seg["segment_id"], generation_id=g["generation_id"],
                        ))
                    else:
                        e.setdefault("is_wrong_value", False)

    # 4) 汇总
    code_counts: dict[str, int] = defaultdict(int)
    for f in findings:
        code_counts[f["code"]] += 1
    summary = {
        "observation_count": len(observations),
        "parsed_observation_count": len(parsed),
        "segment_count": len(segments),
        "generation_count": sum(s["generation_count"] for s in segments),
        "explained_segments": sum(1 for s in segments if s["status"] == "explained"),
        "ambiguous_segments": sum(1 for s in segments if s["status"] == "ambiguous"),
        "conflict_segments": sum(1 for s in segments if s["status"] == "conflict"),
        "unexplained_segments": sum(1 for s in segments if s["status"] == "unexplained"),
        "cross_instance_chains": sum(1 for c in chains if c["status"] == "cross_instance"),
        "findings_by_code": dict(sorted(code_counts.items())),
    }

    report = {
        "investigation_id": inv_id,
        "report_set_id": report_set.id,
        "report_set_inline": report_set.inline,
        "title": title or incident.get("title"),
        "resolver_id": resolver_id,
        "resolver_name": resolver_name,
        "created_at": iso_z(datetime.now(timezone.utc)),
        "options": {"whole_second_decrement": True, **options},
        "incident": incident or None,
        "summary": summary,
        "segments": segments,
        "chains": chains,
        "findings": findings,
        "conclusion": "",
    }
    report["conclusion"] = _build_conclusion(report)
    return report


def _is_ip(v: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(str(v).strip())
        return True
    except ValueError:
        return False
