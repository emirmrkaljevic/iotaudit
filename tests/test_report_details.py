"""HTML report details: serious findings first, readable sizes, named local peers."""

from __future__ import annotations

import copy

from iotaudit.redact import redact_audit
from iotaudit.report import render_html


def _device():
    return {
        "ip": "192.0.2.10",
        "findings": [
            {"severity": "info", "title": "Routine observation", "detail": "one"},
            {"severity": "medium", "title": "First medium issue", "detail": "two"},
            {"severity": "low", "title": "Minor issue", "detail": "three"},
            {"severity": "high", "title": "Serious issue", "detail": "four"},
            {"severity": "medium", "title": "Second medium issue", "detail": "five"},
        ],
        "destination_countries": [
            {"country": "US", "destinations": 1, "bytes_out": 2_500_000, "bytes_in": 500, "orgs": []},
        ],
        "destinations": [
            {"ip": "203.0.113.5", "domains": ["cloud.example.com"], "ports": [443],
             "bytes_out": 2_500_000, "bytes_in": 500},
        ],
        "lan_peers": [
            {"ip": "192.0.2.20", "ports": [8080], "bytes_out": 12_000, "bytes_in": 0,
             "domains": ["living-room-phone.local"], "looks_like": "Living room phone (SSDP)"},
        ],
        "ipv6": {"any_ipv6_seen": True, "flows": 1, "bytes": 3000, "link_local_bytes": 1000,
                 "ndp": {}, "neighbors": 0},
    }


def test_findings_are_most_serious_first_and_stable():
    d = _device()
    before = copy.deepcopy(d)
    html = render_html([d])
    titles = ["Serious issue", "First medium issue", "Second medium issue", "Minor issue", "Routine observation"]
    positions = [html.index(f"<b>{title}</b>") for title in titles]
    assert positions == sorted(positions)
    assert d == before


def test_data_amounts_use_readable_units():
    html = render_html([_device()])
    assert html.count("2.5 MB out / 500 bytes in") == 2
    assert "12 KB out / 0 bytes in" in html
    assert "3 KB (1 KB on link-local fe80::)" in html
    assert html.count("<th>Data sent / received</th>") == 2


def test_local_peers_show_known_names_with_escaping():
    d = _device()
    d["lan_peers"][0]["domains"].append("<i>other</i>")
    html = render_html([d])
    assert "<h3>Local devices (same network)</h3>" in html
    assert "living-room-phone.local" in html
    # Identification labels on LAN peers are not cleared by redaction, so only
    # the domain names, which are redacted, are shown here.
    assert "Living room phone (SSDP)" not in html
    assert "<i>other</i>" not in html
    assert "&lt;i&gt;other&lt;/i&gt;" in html


def test_redacted_report_hides_local_peer_names():
    redacted = redact_audit({"devices": [_device()]})
    html = render_html(redacted["devices"], redacted["meta"])
    assert "living-room-phone.local" not in html
    assert "Living room phone" not in html
    assert "192.0.2.20" not in html
