"""域名 / 记录值规范化与整秒时间、TTL 算术。

核心恒等式（同一缓存代内）::

    E = t_obs + ttl_remaining          # 该缓存条目的到期时刻（整秒）
    R = E - ttl_original              # 递归解析器从权威实例取回的时刻
    ttl_remaining(t_obs) = T0 - (t_obs - R)

因此同一缓存代的所有观测 ``t + remaining`` 必须相等；批内多条观测
可把取回时刻 R 唯一钉死（在已知历史版本原始 TTL 的前提下）。
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Union

# 与 DNS 标签宽松匹配：字母、数字、下划线、连字符、点；允许末尾根点。
_NAME_RE = re.compile(
    r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?)*\.?$"
)

MAX_TTL = 2**31 - 1

DateTimeLike = Union[datetime, str, int, float]


class NormalizationError(ValueError):
    """输入的域名 / 地址 / 时间无法规范化。"""


def normalize_name(name: str) -> str:
    """规范化域名：去空白、小写、去末尾根点。"""
    if not isinstance(name, str):
        raise NormalizationError(f"域名必须是字符串，收到 {type(name).__name__}")
    s = name.strip().lower()
    if not s:
        raise NormalizationError("域名不能为空")
    if s == ".":
        return ""
    if any(ch.isspace() for ch in s):
        raise NormalizationError(f"域名包含空白字符: {name!r}")
    if s.endswith("."):
        s = s[:-1]
    if not _NAME_RE.match(s):
        raise NormalizationError(f"非法域名: {name!r}")
    return s


def normalize_record_value(qtype: str, value: str) -> str:
    """按记录类型规范化记录值。

    * A：必须是合法 IP（题目限定单地址 A，实际场景为 IPv4），返回压缩形式；
    * CNAME：按域名规范化。
    """
    if not isinstance(value, str):
        raise NormalizationError(f"记录值必须是字符串，收到 {type(value).__name__}")
    qt = qtype.strip().upper()
    if qt == "A":
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError as exc:
            raise NormalizationError(f"A 记录值不是合法 IP 地址: {value!r}") from exc
    if qt == "CNAME":
        return normalize_name(value)
    raise NormalizationError(f"仅支持 A / CNAME，收到 qtype={qtype!r}")


def values_equal(qtype: str, left: str, right: str) -> bool:
    """比较两个记录值是否等价（规范化后比较）。"""
    try:
        return normalize_record_value(qtype, left) == normalize_record_value(qtype, right)
    except NormalizationError:
        return str(left).strip().lower().rstrip(".") == str(right).strip().lower().rstrip(".")


def parse_datetime(value: DateTimeLike) -> datetime:
    """把 ISO8601 字符串 / datetime / epoch 统一为带 UTC 时区的 datetime。"""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    else:
        s = str(value).strip()
        if not s:
            raise NormalizationError("时间不能为空")
        if s.endswith(("Z", "z")):
            s = s[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(s)
        except ValueError as exc:
            raise NormalizationError(f"无法解析时间 {value!r}（需要 ISO 8601）") from exc
    if dt.tzinfo is None:
        # 无时区信息按 UTC 处理，避免静默使用本地时区。
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def epoch_seconds(value: DateTimeLike) -> int:
    """转为整秒 epoch（小数秒向零截断，即按整秒扣减的口径）。"""
    return int(parse_datetime(value).timestamp())


def iso_z(value: DateTimeLike | None = None) -> str:
    """输出秒精度、带 Z 后缀的 UTC ISO 字符串；不传参数表示当前时刻。"""
    if value is None:
        dt = datetime.now(tz=timezone.utc)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
    else:
        dt = parse_datetime(value)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def whole_second_elapsed(earlier: DateTimeLike, later: DateTimeLike) -> int:
    """两个时刻之间经过的整秒数。"""
    return epoch_seconds(later) - epoch_seconds(earlier)


def covers_zone(qname: str, zone: str) -> bool:
    """qname 是否落在 zone 区域内（zone 自身或其子域）。"""
    q = normalize_name(qname)
    z = normalize_name(zone)
    if not z:
        return False
    return q == z or q.endswith("." + z)
