"""Multi-device reports start with an overview that links to each device."""

from __future__ import annotations

import copy

from iotaudit.report import device_overview, render_html


def _dev(ip, grade, score=70, **kw):
    return {"ip": ip, "grade": grade, "score": score, "findings": [], **kw}


def _overview(html):
    return html.split('<div class="card overview">', 1)[1].split('<div class="card device', 1)[0]


def test_overview_orders_worst_devices_first_and_links_to_sections():
    devices = [
        _dev("192.0.2.10", "A", 96, hostname="lamp.local"),
        _dev("192.0.2.11", "F", 20),
        _dev("192.0.2.12", None, None),
        _dev("192.0.2.13", "F", 10, profile="Example camera"),
    ]
    before = copy.deepcopy(devices)
    html = render_html(devices)
    overview = _overview(html)
    positions = [overview.index(f'href="#device-{i}"') for i in (4, 2, 1, 3)]
    assert positions == sorted(positions)
    for i in range(1, 5):
        assert f'id="device-{i}"' in html
    assert "not graded" in overview
    assert "lamp.local" in overview
    sections = [html.index(f'id="device-{i}"') for i in range(1, 5)]
    assert sections == sorted(sections)
    assert devices == before


def test_overview_counts_only_serious_findings():
    devices = [
        _dev("192.0.2.10", "D", findings=[
            {"severity": "info", "title": "Routine lookup"},
            {"severity": "high", "title": "Telnet open"},
            {"severity": "critical", "title": "Password visible"},
        ]),
        _dev("192.0.2.11", "A"),
    ]
    overview = _overview(render_html(devices))
    assert "2: Password visible and 1 more" in overview
    assert "Routine lookup" not in overview
    assert "none observed" in overview
    assert device_overview(devices)[0]["serious"] == 2


def test_overview_escapes_network_names():
    html = render_html([
        _dev("192.0.2.10", "C", hostname='<script>alert(1)</script>',
             findings=[{"severity": "high", "title": "<b>bad</b>"}]),
        _dev("192.0.2.11", "A"),
    ])
    assert "<script>" not in html
    assert "<b>bad</b>" not in html
    assert "&lt;script&gt;" in _overview(html)


def test_single_device_and_empty_reports_have_no_overview():
    assert 'class="card overview"' not in render_html([_dev("192.0.2.10", "A")])
    assert 'class="card overview"' not in render_html([])
