"""The report chart keeps time between uploads and explains what it counts."""

from __future__ import annotations

import copy
import re

import pytest

from iotaudit.redact import redact_audit
from iotaudit.report import format_bytes, render_html, traffic_timeline

T = 1_700_000_000


def _bars(html):
    chart = html.split('<div class="chart"', 1)[1].split('<div class="chart-axis', 1)[0]
    return re.findall(r'<div class="bar([^"]*)"[^>]*title="([^"]*)"', chart)


def test_silent_intervals_stay_between_uploads():
    device = {"ip": "192.0.2.10", "series_total": {str(T + 60): 4000, str(T): 2000}}
    before = copy.deepcopy(device)
    bars = _bars(render_html([device]))
    assert len(bars) == 7
    assert bars[0] == ("", "0 s to 10 s: 2 KB")
    assert all(b[0] == " silent" for b in bars[1:6])
    assert bars[6] == ("", "1 min to 1 min 10 s: 4 KB")
    assert device == before


def test_chart_explains_direction_peak_and_silence():
    device = {
        "ip": "192.0.2.10",
        "series_total": {T: 3000, T + 30: 6000},
        "bursts": [
            {"kind": "active", "start": T, "end": T + 10, "bytes": 3000},
            {"kind": "idle", "start": T + 10, "end": T + 30, "bytes": 0},
            {"kind": "active", "start": T + 30, "end": T + 40, "bytes": 6000},
        ],
    }
    html = render_html([device])
    assert "Data this device sent to internet destinations" in html
    assert "Total sent: 9 KB" in html
    assert "from 30 s to 40 s" in html
    assert "No outgoing internet data for 20 s of these 40 s." in html
    assert "2 active upload periods. The largest carried 6 KB." in html
    assert "Bursts:" not in html
    redacted = redact_audit({"devices": [device]})
    assert render_html(redacted["devices"]).count('<div class="bar') == 4
    assert str(T) not in render_html(redacted["devices"])


def test_long_capture_combines_intervals_without_losing_data():
    series = {T: 1000, T + 3600: 2000, T + 3 * 86400: 3000}
    tl = traffic_timeline(series)
    assert tl["combined"]
    assert len(tl["bars"]) <= 120
    assert tl["total"] == "6 KB"
    assert sum(not b["silent"] for b in tl["bars"]) == 3
    assert tl["duration"] == "72 h 10 s"
    assert "combined from 10 second intervals" in render_html(
        [{"ip": "192.0.2.10", "series_total": series}])


def test_zero_and_unusable_series_do_not_break_report():
    html = render_html([{"ip": "192.0.2.10", "series_total": {T: 0}}])
    assert "Total sent: 0 bytes" in html
    assert _bars(html)[0][0] == " silent"
    assert traffic_timeline({"bad": 3}) is None
    assert traffic_timeline({T: "bad"}) is None
    assert "192.0.2.10" in render_html([{"ip": "192.0.2.10", "series_total": {"bad": 3}}])


@pytest.mark.parametrize("value, expected", [
    (0, "0 bytes"), (1, "1 byte"), (999, "999 bytes"), (1000, "1 KB"),
    (1530, "1.5 KB"), (999_999, "1 MB"), (2_500_000, "2.5 MB"), (4_000_000_000, "4 GB"),
])
def test_readable_sizes(value, expected):
    assert format_bytes(value) == expected
