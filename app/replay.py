"""递归解析器离线回放引擎（纯逻辑，不依赖 FastAPI / 存储）。

给定一台权威实例的历史版本（含生效时段与原始 TTL）、A / CNAME 各自的
固定回包耗时（正整数秒）以及一批客户端查询，分别在

* ``coalescing=True``：开启请求合并——同名同类型的未命中查询共等一次在途请求；
* ``coalescing=False``：关闭合并——每个未命中查询各自发出一次上游请求；

两种模式下做离散事件回放（两次都从空缓存开始、共用同一份权威历史），
统计各自发出的上游请求数，并逐笔给出完成时刻与地址（或失败 / 超时原因）。

口径（与需求逐条对应）：

* 时间以整秒推进；每一秒的处理顺序固定为
  **先处理到期回包 → 再处理本秒到达的新查询 → 最后做截止秒超时扫描**。
* 上游按**请求发出时刻**唯一生效的版本回包；该时刻没有版本或同时有多个
  生效版本（无“唯一版本”）时，回包为失败（``NO_UNIQUE_VERSION``），
  失败回包不写缓存，但仍计入上游请求数。
* 仅成功回包才按版本的**原始 TTL** 写缓存，到期时刻 = 回包时刻 + TTL；
  缓存“到期当秒算未命中”，即 ``t >= expiry`` 视为未命中。
* 查询的等待上限为整段链路共用（直查 A 或一跳 CNAME 后再查 A）；
  **截止秒仍可收回包或读缓存**，但新的上游请求只允许在 ``t < deadline``
  的秒发出；截止秒扫描时仍未完成的查询记为超时（``TIMEOUT``）。
* 等待者超时后，已发出的在途请求照常回包：成功结果照常写缓存，
  后续到达的其他查询仍可命中该缓存；超时者本身不被补答。
* CNAME 限定一跳：CNAME 回包目标若仍是 CNAME，按不支持处理
  （``CNAME_MULTI_HOP_UNSUPPORTED``）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .normalization import epoch_seconds, iso_z, normalize_name, normalize_record_value

# 查询最终状态
OK = "ok"
FAILED = "failed"
TIMEOUT = "timeout"

# 失败 / 超时原因码
NO_UNIQUE_VERSION = "NO_UNIQUE_VERSION"
CNAME_MULTI_HOP = "CNAME_MULTI_HOP_UNSUPPORTED"
DEADLINE_BEFORE_SEND = "DEADLINE_BEFORE_SEND"
WAIT_DEADLINE_EXCEEDED = "WAIT_DEADLINE_EXCEEDED"


@dataclass
class HistoryVersion:
    """回放所用的一个权威历史版本（已规范化）。"""

    version_id: str
    qname: str
    qtype: str
    value: str
    ttl: int
    vf: int                    # valid_from，epoch 整秒（含）
    vt: Optional[int]          # valid_to，epoch 整秒（半开，不含）；None=长期有效

    def covers(self, t: int) -> bool:
        return t >= self.vf and (self.vt is None or t < self.vt)


@dataclass
class ReplayQuery:
    """一笔客户端查询（到达时刻为相对 epoch 的整秒偏移）。"""

    query_id: str
    arrival: int
    qname: str
    qtype: str                 # 首查类型：A 或 CNAME
    deadline: int              # 截止秒（含），相对 epoch
    index: int                 # 输入顺序，保证同秒确定性


@dataclass
class _PendingRequest:
    """一次已发出、尚未回包的上游请求。"""

    request_id: str
    qname: str
    qtype: str
    sent_at: int
    reply_at: int
    latency: int
    version_id: Optional[str]  # 按发出时刻解析；None=失败回包
    ok: bool
    value: Optional[str]
    ttl: Optional[int]
    fail_reason: Optional[str]
    waiters: list[str] = field(default_factory=list)  # query_id，按加入顺序


@dataclass
class _QueryState:
    q: ReplayQuery
    status: Optional[str] = None
    fail_reason: Optional[str] = None
    cname_target: Optional[str] = None
    cname_request_id: Optional[str] = None
    a_request_id: Optional[str] = None
    a_qname: Optional[str] = None          # CNAME 链中 A 段实际查询的域名
    # 结果
    address: Optional[str] = None
    cname_value: Optional[str] = None
    completed_at: Optional[int] = None
    # 已挂在某个在途请求上等待（用于回包处理时核对归属）
    waiting_on: Optional[str] = None

def build_versions(raw_versions: list[dict[str, Any]], epoch: int = 0) -> list[HistoryVersion]:
    """把内联 VersionIn / 存储 record 形态的历史统一转为 HistoryVersion。

    ``epoch`` 为回放基准时刻：版本窗口统一换算为相对该基准的整秒偏移，
    与查询的 ``arrival_second`` / 请求发出秒处于同一时间坐标系。
    """
    out: list[HistoryVersion] = []
    for i, v in enumerate(raw_versions):
        qtype = str(v["qtype"]).upper()
        qname = normalize_name(v["qname"])
        if "vf_epoch" in v and v.get("vf_epoch") is not None:
            vf = int(v["vf_epoch"]) - epoch
            vt = v.get("vt_epoch")
            vt = int(vt) - epoch if vt is not None else None
        else:
            vf = epoch_seconds(v["valid_from"]) - epoch
            vt = (epoch_seconds(v["valid_to"]) - epoch
                  if v.get("valid_to") is not None else None)
        out.append(HistoryVersion(
            version_id=str(v.get("version_id") or f"v{i + 1}"),
            qname=qname,
            qtype=qtype,
            value=normalize_record_value(qtype, v["value"]),
            ttl=int(v["ttl"]),
            vf=vf,
            vt=vt,
        ))
    return out


def resolve_version(versions: list[HistoryVersion], qname: str, qtype: str,
                    sent_at: int) -> tuple[Optional[HistoryVersion], Optional[str]]:
    """按请求发出时刻解析唯一生效版本。

    半开区间 ``[valid_from, valid_to)``；无版本或多于一个生效版本都视为
    “无唯一版本”，上游回失败包。
    """
    active = [v for v in versions
              if v.qname == qname and v.qtype == qtype and v.covers(sent_at)]
    if len(active) == 1:
        return active[0], None
    if not active:
        return None, NO_UNIQUE_VERSION
    # 多个版本同时生效：版本 ID 排序仅用于稳定输出，语义仍是歧义失败。
    return None, NO_UNIQUE_VERSION


def run_replay(
    versions: list[HistoryVersion],
    queries: list[ReplayQuery],
    latency_a: int,
    latency_cname: int,
    coalescing: bool,
    epoch: int,
) -> dict[str, Any]:
    """执行一次完整离线回放，返回可直接序列化的结果 dict。"""

    latency = {"A": int(latency_a), "CNAME": int(latency_cname)}

    states: dict[str, _QueryState] = {
        q.query_id: _QueryState(q=q) for q in queries
    }
    # 缓存 key=(qname, qtype) -> (value, expiry_epoch_second)
    cache: dict[tuple[str, str], tuple[str, int]] = {}
    # 在途请求：request_id -> _PendingRequest；coalescing 模式另维护索引
    inflight: dict[str, _PendingRequest] = {}
    inflight_index: dict[tuple[str, str], str] = {}
    request_log: list[dict[str, Any]] = []
    request_log_index: dict[str, dict[str, Any]] = {}
    request_seq = 0

    def new_request_id() -> str:
        return f"req-{request_seq + 1:04d}"

    def cache_get(key: tuple[str, str], t: int) -> Optional[str]:
        hit = cache.get(key)
        if hit is None:
            return None
        value, expiry = hit
        if t >= expiry:  # 到期当秒算未命中
            return None
        return value

    def send_upstream(qname: str, qtype: str, t: int, waiter_ids: list[str]) -> _PendingRequest:
        nonlocal request_seq
        request_seq += 1
        rid = new_request_id()
        lat = latency[qtype]
        ver, reason = resolve_version(versions, qname, qtype, t)
        if ver is not None:
            req = _PendingRequest(
                request_id=rid, qname=qname, qtype=qtype, sent_at=t,
                reply_at=t + lat, latency=lat,
                version_id=ver.version_id, ok=True, value=ver.value,
                ttl=ver.ttl, fail_reason=None, waiters=list(waiter_ids),
            )
        else:
            req = _PendingRequest(
                request_id=rid, qname=qname, qtype=qtype, sent_at=t,
                reply_at=t + lat, latency=lat,
                version_id=None, ok=False, value=None, ttl=None,
                fail_reason=reason, waiters=list(waiter_ids),
            )
        inflight[rid] = req
        if coalescing:
            inflight_index[(qname, qtype)] = rid
        for wid in waiter_ids:
            states[wid].waiting_on = rid
        log_entry = {
            "request_id": rid,
            "qname": qname,
            "qtype": qtype,
            "sent_at": t,
            "sent_at_iso": iso_z(epoch + t),
            "latency_seconds": lat,
            "reply_at": req.reply_at,
            "reply_at_iso": iso_z(epoch + req.reply_at),
            "ok": req.ok,
            "version_id": req.version_id,
            "value": req.value,
            "ttl": req.ttl,
            "fail_reason": req.fail_reason,
            "waiter_query_ids": list(waiter_ids),
        }
        request_log.append(log_entry)
        request_log_index[rid] = log_entry
        return req

    def lookup(st: _QueryState, qname: str, qtype: str, t: int) -> str:
        """在时刻 t 发起对 (qname, qtype) 的解析，返回下一步动作。

        * ``"done"``：已命中缓存，查询当场完成；
        * ``"waiting"``：已发出 / 加入在途请求，等回包事件处理；
        * ``"cannot_send"``：已到截止秒，不能再发新请求。
        """
        key = (qname, qtype)
        cached = cache_get(key, t)
        if cached is not None:
            if qtype == "A":
                st.address = cached
                st.status = OK
                st.completed_at = t
                st.a_qname = qname
            else:
                st.cname_value = cached
            return "done"

        # 未命中：截止秒（含）之后不允许发新请求
        if t >= st.q.deadline:
            return "cannot_send"

        if coalescing:
            existing_id = inflight_index.get(key)
            if existing_id is not None and existing_id in inflight:
                req = inflight[existing_id]
                req.waiters.append(st.q.query_id)
                st.waiting_on = req.request_id
                request_log_index[req.request_id]["waiter_query_ids"].append(st.q.query_id)
                return "waiting"

        send_upstream(qname, qtype, t, [st.q.query_id])
        return "waiting"

    def fail_query(st: _QueryState, reason: str, at: int) -> None:
        st.status = FAILED
        st.fail_reason = reason
        st.completed_at = at
        st.waiting_on = None

    def timeout_query(st: _QueryState, at: int) -> None:
        st.status = TIMEOUT
        st.fail_reason = WAIT_DEADLINE_EXCEEDED
        st.completed_at = at
        st.waiting_on = None

    def continue_cname_to_a(st: _QueryState, target: str, t: int) -> None:
        """CNAME 段已解析（回包或缓存命中）后，在同一秒续查目标 A。

        两段共用该查询的等待上限；目标本身仍是 CNAME → 不支持多跳。
        """
        st.cname_target = target
        target_is_cname = any(
            v.qname == target and v.qtype == "CNAME" for v in versions
        )
        if target_is_cname:
            fail_query(st, CNAME_MULTI_HOP, t)
            return
        action = lookup(st, target, "A", t)
        if action == "cannot_send":
            fail_query(st, DEADLINE_BEFORE_SEND, t)
        # waiting → 等 A 回包；done → 已在 lookup 内完成

    def handle_reply(req: _PendingRequest) -> None:
        """处理一个到期回包（在 reply_at 秒的最前面执行）。"""
        t = req.reply_at
        del inflight[req.request_id]
        if coalescing and inflight_index.get((req.qname, req.qtype)) == req.request_id:
            del inflight_index[(req.qname, req.qtype)]

        if req.ok:
            # 仅成功回包才按原始 TTL 缓存
            cache[(req.qname, req.qtype)] = (req.value, t + int(req.ttl))  # type: ignore[arg-type]

        waiter_ids = list(req.waiters)
        for wid in waiter_ids:
            st = states[wid]
            if st.status is not None:
                continue  # 已超时 / 已失败的等待者：回包照常处理，但不补答
            if st.waiting_on != req.request_id:
                continue
            st.waiting_on = None

            if not req.ok:
                fail_query(st, req.fail_reason or NO_UNIQUE_VERSION, t)
                continue

            if req.qtype == "A":
                st.address = req.value
                st.a_request_id = req.request_id
                st.a_qname = req.qname
                st.status = OK
                st.completed_at = t
            else:  # CNAME 回包
                st.cname_request_id = req.request_id
                st.cname_value = req.value
                # 同一秒立刻继续 A 段（两段共用等待上限）
                continue_cname_to_a(st, req.value, t)

    # 按到达秒分组（同秒按输入顺序，保证确定性）
    arrivals: dict[int, list[_QueryState]] = {}
    for st in sorted(states.values(), key=lambda s: s.q.index):
        arrivals.setdefault(st.q.arrival, []).append(st)

    if not queries:
        horizon = 0
    else:
        horizon = max(q.deadline for q in queries) + max(latency_a, latency_cname) + 1

    t = min(arrivals) if arrivals else 0
    while t <= horizon:
        # 1) 先处理本秒到期的回包（按发出顺序，确定且稳定）
        due = sorted((r for r in inflight.values() if r.reply_at == t),
                     key=lambda r: (r.sent_at, r.request_id))
        for req in due:
            handle_reply(req)

        # 2) 再处理本秒到达的新查询
        for st in arrivals.get(t, []):
            q = st.q
            if q.qtype == "A":
                st.a_qname = q.qname
                action = lookup(st, q.qname, "A", t)
                if action == "cannot_send":
                    fail_query(st, DEADLINE_BEFORE_SEND, t)
            else:  # 首查 CNAME
                action = lookup(st, q.qname, "CNAME", t)
                if action == "cannot_send":
                    fail_query(st, DEADLINE_BEFORE_SEND, t)
                elif action == "done":
                    # CNAME 缓存命中：同秒继续 A 段（两段共用等待上限）
                    continue_cname_to_a(st, st.cname_value, t)
                # waiting → 等 CNAME 回包事件处理

        # 3) 截止秒超时扫描：截止秒的回包 / 缓存已在上面两步处理过，
        #    此刻仍未完成且 deadline==t 的查询记超时
        for st in states.values():
            if st.status is None and st.q.deadline == t:
                timeout_query(st, t)

        t += 1

    # 防御性兜底：理论上 horizon 足够所有在途请求回包
    for st in states.values():
        if st.status is None:
            timeout_query(st, horizon)

    query_results = []
    counters = {OK: 0, FAILED: 0, TIMEOUT: 0}
    for st in sorted(states.values(), key=lambda s: s.q.index):
        q = st.q
        counters[st.status] = counters.get(st.status, 0) + 1  # type: ignore[index]
        query_results.append({
            "query_id": q.query_id,
            "arrival": q.arrival,
            "arrival_iso": iso_z(epoch + q.arrival),
            "qname": q.qname,
            "qtype": q.qtype,
            "deadline": q.deadline,
            "deadline_iso": iso_z(epoch + q.deadline),
            "status": st.status,
            "address": st.address,
            "cname_target": st.cname_target,
            "completed_at": st.completed_at,
            "completed_at_iso": iso_z(epoch + st.completed_at) if st.completed_at is not None else None,
            "fail_reason": st.fail_reason,
            "requests": {
                "cname_request_id": st.cname_request_id,
                "a_request_id": st.a_request_id,
                "a_qname": st.a_qname,
            },
        })

    return {
        "coalescing": coalescing,
        "upstream_requests": request_seq,
        "upstream_requests_by_qtype": {
            "A": sum(1 for r in request_log if r["qtype"] == "A"),
            "CNAME": sum(1 for r in request_log if r["qtype"] == "CNAME"),
        },
        "failed_upstream_replies": sum(1 for r in request_log if not r["ok"]),
        "query_counters": counters,
        "queries": query_results,
        "upstream_request_log": request_log,
    }
