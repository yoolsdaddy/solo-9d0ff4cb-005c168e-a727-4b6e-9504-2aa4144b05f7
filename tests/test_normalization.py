"""规范化与整秒 TTL 算术的单元测试。"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.normalization import (
    covers_zone,
    epoch_seconds,
    iso_z,
    normalize_name,
    normalize_record_value,
    parse_datetime,
    whole_second_elapsed,
)


def test_normalize_name_lowercase_and_root_dot():
    assert normalize_name("  WWW.Example.TEST. ") == "www.example.test"
    assert normalize_name("CDN.Example.NET") == "cdn.example.net"


@pytest.mark.parametrize("bad", ["", "   ", "bad name.example", "exa mple.test", ""])
def test_normalize_name_rejects_bad(bad):
    with pytest.raises(ValueError):
        normalize_name(bad)


def test_normalize_a_canonicalizes():
    assert normalize_record_value("A", " 203.0.113.66 ") == "203.0.113.66"
    assert normalize_record_value("CNAME", "WWW.Example.Test.") == "www.example.test"
    with pytest.raises(ValueError):
        normalize_record_value("A", "not-an-ip")
    with pytest.raises(ValueError):
        normalize_record_value("TXT", "x")


def test_parse_datetime_z_and_naive_utc():
    assert parse_datetime("2026-12-06T02:00:00Z") == datetime(2026, 12, 6, 2, 0, tzinfo=timezone.utc)
    assert parse_datetime("2026-12-06T10:00:00+08:00") == datetime(2026, 12, 6, 2, 0, tzinfo=timezone.utc)
    # 无时区按 UTC
    assert parse_datetime("2026-12-06T02:00:00").tzinfo is timezone.utc


def test_epoch_whole_seconds_truncates_fraction():
    assert epoch_seconds("2026-12-06T02:00:00.900Z") == epoch_seconds("2026-12-06T02:00:00Z")
    assert whole_second_elapsed("2026-12-06T02:00:00Z", "2026-12-06T02:03:30Z") == 210
    assert iso_z(epoch_seconds("2026-12-06T02:00:00Z")) == "2026-12-06T02:00:00Z"
    assert iso_z()  # 不传参返回当前时间字符串且可解析
    parse_datetime(iso_z())


def test_covers_zone():
    assert covers_zone("www.example.test", "example.test")
    assert covers_zone("example.test", "example.test")
    assert not covers_zone("example.other", "example.test")
    assert covers_zone("a.b.cdn.example.net", "cdn.example.net")
