"""FastAPI 请求 / 响应数据模型。

所有时间字段接受 ISO 8601（如 ``2026-12-06T02:00:00Z``），内部统一按
UTC 整秒处理；域名与记录值在进入模型时即规范化，保证后续算术口径一致。
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .normalization import MAX_TTL, normalize_name, normalize_record_value

QType = Literal["A", "CNAME"]


class InstanceIn(BaseModel):
    """一台权威实例（权威服务器）的清单条目。"""

    model_config = ConfigDict(json_schema_extra={"example": {
        "instance_id": "auth-a-02",
        "name": "权威-A-上海",
        "zones": ["cdn.example.net"],
        "role": "authoritative",
        "endpoints": ["10.0.0.21:53"],
        "tags": {"site": "shanghai"},
    }})

    instance_id: str = Field(
        min_length=1, max_length=128,
        pattern=r"^[A-Za-z0-9_.\-:]+$",
        description="权威实例唯一 ID，历史记录通过它归属到具体实例。",
        examples=["auth-a-02"],
    )
    name: Optional[str] = Field(default=None, description="实例可读名称。")
    zones: list[str] = Field(
        default_factory=list,
        description="该实例权威负责的区域（zone），用于判断某域名是否应由它报送历史。",
        examples=[["cdn.example.net"]],
    )
    role: Optional[str] = Field(default="authoritative", description="角色，如 primary/secondary/authoritative。")
    endpoints: list[str] = Field(default_factory=list, description="监听地址（可选，仅备查）。")
    tags: dict[str, str] = Field(default_factory=dict, description="任意标签。")

    @field_validator("zones")
    @classmethod
    def _norm_zones(cls, v: list[str]) -> list[str]:
        return [normalize_name(z) for z in v]


class VersionIn(BaseModel):
    """某台实例上某个域名某类记录的一个历史版本。

    一个版本 = 记录值 + 原始 TTL + 生效时段 ``[valid_from, valid_to)``
    （``valid_to`` 为空表示至今有效；边界口径可在分析选项中改为闭区间）。
    """

    model_config = ConfigDict(json_schema_extra={"example": {
        "instance_id": "auth-a-02",
        "version_id": "a-bad-v1",
        "qname": "cdn.example.net",
        "qtype": "A",
        "value": "203.0.113.66",
        "ttl": 300,
        "valid_from": "2026-12-06T01:00:00Z",
        "valid_to": "2026-12-06T05:00:00Z",
        "note": "演练中被误配置的地址版本",
    }})

    instance_id: str = Field(min_length=1, max_length=128, description="所属权威实例 ID，必须在实例清单中。")
    version_id: Optional[str] = Field(
        default=None, min_length=1, max_length=128,
        pattern=r"^[A-Za-z0-9_.\-:]+$",
        description="版本稳定 ID；补报时可省略（服务端生成）。更正时用它定位既有版本。",
    )
    qname: str = Field(min_length=1, description="域名（QNAME），大小写与末尾根点会被规范化。")
    qtype: QType = Field(description="记录类型；本服务只处理单地址 A 与单跳 CNAME。")
    value: str = Field(min_length=1, description="A 记录为单个 IPv4/IPv6 地址；CNAME 为目标域名。")
    ttl: int = Field(ge=1, le=MAX_TTL, description="该版本答复的原始 TTL（秒）。")
    valid_from: datetime = Field(description="生效开始时刻（含），ISO 8601。")
    valid_to: Optional[datetime] = Field(default=None, description="生效结束时刻；默认按半开区间 [from, to) 处理，空表示长期有效。")
    note: Optional[str] = Field(default=None, description="备注（来源、变更原因等）。")

    @field_validator("qname")
    @classmethod
    def _norm_qname(cls, v: str) -> str:
        return normalize_name(v)

    @model_validator(mode="after")
    def _normalize_value_and_window(self) -> "VersionIn":
        self.value = normalize_record_value(self.qtype, self.value)
        if self.valid_to is not None and self.valid_to <= self.valid_from:
            raise ValueError("生效时段要求 valid_to 为空或严格晚于 valid_from")
        return self


class HistoryBatchIn(BaseModel):
    """批量补报历史（可跨多台实例）。整批原子生效：任一版本不合法则全部不写入。"""

    versions: list[VersionIn] = Field(min_length=1, description="待补报的版本列表。")


class InstanceUpsertIn(BaseModel):
    instances: list[InstanceIn] = Field(min_length=1)
    mode: Literal["merge", "replace"] = Field(
        default="merge",
        description="merge=按 instance_id 合并/新增；replace=用本清单整体替换现有清单。",
    )


class InventoryReplaceIn(BaseModel):
    instances: list[InstanceIn] = Field(min_length=1)


class CaptureObservationIn(BaseModel):
    """一条抓包摘要观测：递归解析器上看到的一次 DNS 答复片段。"""

    model_config = ConfigDict(json_schema_extra={"example": {
        "observation_id": "obs-a-1",
        "ts": "2026-12-06T02:03:00Z",
        "qname": "cdn.example.net",
        "qtype": "A",
        "value": "203.0.113.66",
        "ttl_remaining": 240,
    }})

    observation_id: Optional[str] = Field(default=None, max_length=128, description="抓包摘要内的观测 ID（可选，用于去重与结果回引）。")
    ts: datetime = Field(description="抓包时刻（UTC，ISO 8601）。")
    qname: str = Field(min_length=1, description="观测到的域名。")
    qtype: QType = Field(description="记录类型：A 或 CNAME。")
    value: str = Field(min_length=1, description="记录值：单个地址或 CNAME 目标域名。")
    ttl_remaining: int = Field(ge=0, le=MAX_TTL, description="抓包时答复中携带的剩余 TTL（整秒）。")

    @field_validator("qname")
    @classmethod
    def _norm_qname(cls, v: str) -> str:
        return normalize_name(v)

    @model_validator(mode="after")
    def _norm_value(self) -> "CaptureObservationIn":
        self.value = normalize_record_value(self.qtype, self.value)
        return self


class CapturesBatchIn(BaseModel):
    """向同一递归解析器批量上报抓包摘要。"""

    model_config = ConfigDict(json_schema_extra={"example": {
        "resolver_id": "resolver-shanghai-01",
        "resolver_name": "上海递归解析器-01",
        "mode": "append",
        "observations": [
            {"ts": "2026-12-06T02:03:00Z", "qname": "cdn.example.net", "qtype": "A", "value": "203.0.113.66", "ttl_remaining": 240}
        ],
    }})

    resolver_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.\-:]+$", description="递归解析器 ID；整批排查限定同一解析器。")
    resolver_name: Optional[str] = Field(default=None, description="递归解析器可读名称。")
    mode: Literal["append", "replace"] = Field(default="append", description="append=追加（同 observation_id 幂等）；replace=清空该解析器旧摘要后写入。")
    observations: list[CaptureObservationIn] = Field(min_length=1)


class CorrectionIn(BaseModel):
    """更正单台实例的一个历史版本。

    更正为原子操作：校验失败时原历史原样保留；成功后旧版本进入修订
    审计链，当前版本 revision 加一。
    """

    model_config = ConfigDict(json_schema_extra={"example": {
        "qname": "cdn.example.net",
        "qtype": "A",
        "value": "203.0.113.66",
        "ttl": 300,
        "valid_from": "2026-12-06T01:00:00Z",
        "valid_to": "2026-12-06T05:00:00Z",
        "note": "经权威日志核对，原始 TTL 应为 300",
        "reason": "权威实例日志补证",
    }})

    qname: str
    qtype: QType
    value: str
    ttl: int = Field(ge=1, le=MAX_TTL)
    valid_from: datetime
    valid_to: Optional[datetime] = None
    note: Optional[str] = None
    reason: Optional[str] = Field(default=None, description="更正原因，记入审计。")

    @field_validator("qname")
    @classmethod
    def _norm_qname(cls, v: str) -> str:
        return normalize_name(v)

    @model_validator(mode="after")
    def _normalize(self) -> "CorrectionIn":
        self.value = normalize_record_value(self.qtype, self.value)
        if self.valid_to is not None and self.valid_to <= self.valid_from:
            raise ValueError("生效时段要求 valid_to 为空或严格晚于 valid_from")
        return self


class AnalysisOptionsIn(BaseModel):
    window_boundary: Literal["half_open", "closed"] = Field(
        default="half_open",
        description="生效时段边界口径：half_open=[from,to)（默认）；closed=[from,to]。",
    )
    include_near_misses: bool = Field(default=True, description="无候选时是否返回最接近的历史版本及其不符项。")


class IncidentHintIn(BaseModel):
    """事件背景（可选）：用于把“错地址”与归因结果直接关联。"""

    title: Optional[str] = Field(default=None, description="事件标题，如：客户端解析到错误地址。")
    root_qname: Optional[str] = Field(default=None, description="客户端直接查询的域名（链路根，如 www.example.test）。")
    wrong_values: list[str] = Field(default_factory=list, description="已知错误记录值（IP/域名），命中的解释会被标记为错答复。")
    expected_values: list[str] = Field(default_factory=list, description="预期正确记录值（仅用于报告对照）。")

    @model_validator(mode="after")
    def _norm_lists(self) -> "IncidentHintIn":
        self.wrong_values = [normalize_record_value("A", v) if _looks_like_ip(v) else normalize_name(v) for v in self.wrong_values]
        self.expected_values = [normalize_record_value("A", v) if _looks_like_ip(v) else normalize_name(v) for v in self.expected_values]
        if self.root_qname:
            self.root_qname = normalize_name(self.root_qname)
        return self


def _looks_like_ip(v: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(v.strip())
        return True
    except ValueError:
        return False


class ReplayQueryIn(BaseModel):
    """离线回放中的一笔客户端查询。"""

    model_config = ConfigDict(json_schema_extra={"example": {
        "query_id": "q1", "arrival_second": 0, "qname": "www.example.test",
        "qtype": "CNAME", "wait_limit_seconds": 10,
    }})

    query_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.\-:]+$",
                          description="查询 ID，结果按该 ID 逐笔回引。")
    arrival_second: int = Field(ge=0, description="到达秒（相对 epoch 的非负整数秒偏移）。")
    qname: str = Field(min_length=1, description="查询域名；大小写与末尾根点会被规范化。")
    qtype: QType = Field(description="首查类型：直查 A，或先查 CNAME（一跳后自动查 A）。")
    wait_limit_seconds: int = Field(ge=1, description="等待上限（正整数秒）；CNAME 两段共用该上限，截止秒=到达秒+等待上限。")

    @field_validator("qname")
    @classmethod
    def _norm_qname(cls, v: str) -> str:
        return normalize_name(v)


class ReplayRequest(BaseModel):
    """递归解析器离线回放请求：合并开 / 关各跑一次，共用同一份权威历史。"""

    model_config = ConfigDict(json_schema_extra={"examples": [
        {
            "instance_id": "auth-demo",
            "latency_a_seconds": 3,
            "latency_cname_seconds": 2,
            "history": [
                {"instance_id": "auth-demo", "version_id": "c1",
                 "qname": "www.example.test", "qtype": "CNAME", "value": "cdn.example.net",
                 "ttl": 10, "valid_from": "2026-12-06T00:00:00Z"},
                {"instance_id": "auth-demo", "version_id": "a1",
                 "qname": "cdn.example.net", "qtype": "A", "value": "203.0.113.10",
                 "ttl": 5, "valid_from": "2026-12-06T00:00:00Z"},
            ],
            "queries": [
                {"query_id": "q1", "arrival_second": 0, "qname": "www.example.test",
                 "qtype": "CNAME", "wait_limit_seconds": 10},
                {"query_id": "q2", "arrival_second": 1, "qname": "www.example.test",
                 "qtype": "CNAME", "wait_limit_seconds": 10},
                {"query_id": "q3", "arrival_second": 20, "qname": "cdn.example.net",
                 "qtype": "A", "wait_limit_seconds": 4},
            ],
        },
    ]})

    instance_id: str = Field(
        min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.\-:]+$",
        description="指定的一台权威实例 ID。内联历史时仅作为标签；引用存储历史时必须在实例清单中。",
    )
    latency_a_seconds: int = Field(ge=1, description="A 查询的权威回包耗时（正整数秒）。")
    latency_cname_seconds: int = Field(ge=1, description="CNAME 查询的权威回包耗时（正整数秒）。")
    history: Optional[list[VersionIn]] = Field(
        default=None,
        description="该权威实例的历史版本（无状态内联）；省略则从服务端已存储的该实例历史读取。",
    )
    queries: list[ReplayQueryIn] = Field(min_length=1, description="待回放的一批查询。")
    epoch: Optional[datetime] = Field(
        default=None,
        description="相对秒偏移映射的基准时刻（默认 2026-12-06T00:00:00Z）；仅用于输出 ISO 时刻。",
    )

    @model_validator(mode="after")
    def _check_history_scope_and_ids(self) -> "ReplayRequest":
        ids = [q.query_id for q in self.queries]
        if len(set(ids)) != len(ids):
            raise ValueError("queries 内 query_id 必须唯一")
        if self.history is not None:
            bad = {v.instance_id for v in self.history if v.instance_id != self.instance_id}
            if bad:
                raise ValueError(
                    f"内联历史的 instance_id 必须与指定权威实例一致，异常值：{sorted(bad)}"
                )
        return self


class InvestigateRequest(BaseModel):
    """批量溯源请求。

    两种用法：

    1. 有状态：先 ``PUT /instances``、``POST /history``、``POST /captures``，
       然后只传 ``resolver_id``（可带 ``report_set_id`` 固定报告集合）；
    2. 无状态：直接在本请求内联 ``instances`` + ``history`` + ``captures``，
       一次请求完成“接收清单/历史 → 批查抓包 → 溯源”。
    """

    model_config = ConfigDict(json_schema_extra={"examples": [
        {
            "title": "上海递归解析器错地址事件",
            "resolver_id": "resolver-shanghai-01",
            "incident": {"root_qname": "www.example.test", "wrong_values": ["203.0.113.66"]},
        },
        {
            "title": "内联整批排查示例",
            "instances": [
                {"instance_id": "auth-cname-01", "name": "CNAME主", "zones": ["example.test"]},
                {"instance_id": "auth-a-02", "name": "A上海", "zones": ["cdn.example.net"]},
            ],
            "history": [
                {"instance_id": "auth-cname-01", "version_id": "c-v1", "qname": "www.example.test", "qtype": "CNAME",
                 "value": "cdn.example.net", "ttl": 600, "valid_from": "2026-12-06T00:00:00Z", "valid_to": "2026-12-06T06:00:00Z"},
                {"instance_id": "auth-a-02", "version_id": "a-bad-v1", "qname": "cdn.example.net", "qtype": "A",
                 "value": "203.0.113.66", "ttl": 300, "valid_from": "2026-12-06T01:00:00Z", "valid_to": "2026-12-06T05:00:00Z"},
            ],
            "captures": [
                {"ts": "2026-12-06T02:01:00Z", "qname": "www.example.test", "qtype": "CNAME", "value": "cdn.example.net", "ttl_remaining": 540},
                {"ts": "2026-12-06T02:03:00Z", "qname": "www.example.test", "qtype": "CNAME", "value": "cdn.example.net", "ttl_remaining": 420},
                {"ts": "2026-12-06T02:03:00Z", "qname": "cdn.example.net", "qtype": "A", "value": "203.0.113.66", "ttl_remaining": 240},
                {"ts": "2026-12-06T02:04:10Z", "qname": "cdn.example.net", "qtype": "A", "value": "203.0.113.66", "ttl_remaining": 170},
            ],
            "incident": {"root_qname": "www.example.test", "wrong_values": ["203.0.113.66"]},
        },
    ]})

    title: Optional[str] = Field(default=None, description="本次排查标题。")
    resolver_id: Optional[str] = Field(default=None, description="使用已上报的该递归解析器抓包摘要。")
    resolver_name: Optional[str] = Field(default=None)
    report_set_id: Optional[str] = Field(default=None, description="固定使用某份历史报告集合（默认当前集合快照）。")
    instances: Optional[list[InstanceIn]] = Field(default=None, description="内联权威实例清单（无状态模式）。")
    history: Optional[list[VersionIn]] = Field(default=None, description="内联各版本 DNS 答复历史（无状态模式）。")
    captures: Optional[list[CaptureObservationIn]] = Field(default=None, description="内联抓包摘要批次。")
    observations: Optional[list[CaptureObservationIn]] = Field(default=None, description="captures 的别名。")
    incident: Optional[IncidentHintIn] = Field(default=None)
    options: AnalysisOptionsIn = Field(default_factory=AnalysisOptionsIn)

    @model_validator(mode="after")
    def _check_source(self) -> "InvestigateRequest":
        if not self.captures and not self.observations and not self.resolver_id:
            raise ValueError("必须提供 resolver_id（使用已上报抓包）或 captures/observations（内联抓包批次）")
        return self
