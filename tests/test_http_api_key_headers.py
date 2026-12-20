"""Plaintext HTTP and RTSP API key and token headers."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, parse_http_auth_scheme
from iotaudit.report import render_html

DEV = "192.0.2.10"
CLOUD = "203.0.113.41"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _send(col: Collector, payload: bytes, *, dst: str = CLOUD, dport: int = 80,
          sport: int = 52100, seq: int = 1) -> None:
    col.add(Ether(src="02:00:00:00:00:10") / IP(src=DEV, dst=dst)
            / TCP(sport=sport, dport=dport, seq=seq, flags="PA") / Raw(payload))


def _creds(dev) -> list[dict]:
    return [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]


def test_parse_http_api_key_headers_unit():
    assert parse_http_auth_scheme(
        b"GET /api/state HTTP/1.1\r\nHost: hub.example.com\r\nX-API-Key: k123\r\n\r\n"
    ) == "HTTP API key header"
    assert parse_http_auth_scheme(
        b"GET /api/state HTTP/1.1\r\nHost: hub.example.com\r\nX-Auth-Token: t999\r\n\r\n"
    ) == "HTTP API key header"
    assert parse_http_auth_scheme(
        b"POST /push HTTP/1.1\r\nHost: hub.example.com\r\nApi-Key: abc\r\n\r\n"
    ) == "HTTP API key header"
    assert parse_http_auth_scheme(
        b"GET /api/state HTTP/1.1\r\nHost: hub.example.com\r\nX-Access-Token: tok\r\n\r\n"
    ) == "HTTP API key header"
    assert parse_http_auth_scheme(
        b"GET /api/state HTTP/1.1\r\nHost: hub.example.com\r\nX-Token: tok\r\n\r\n"
    ) == "HTTP API key header"
    # Empty value is ignored.
    assert parse_http_auth_scheme(
        b"GET /api/state HTTP/1.1\r\nHost: hub.example.com\r\nX-API-Key:   \r\n\r\n"
    ) is None
    # Authorization header takes precedence when both are present.
    assert parse_http_auth_scheme(
        b"GET /api/state HTTP/1.1\r\nX-API-Key: k1\r\nAuthorization: Bearer b1\r\n\r\n"
    ) == "HTTP Bearer"
    # RTSP requests get the RTSP prefix.
    assert parse_http_auth_scheme(
        b"DESCRIBE rtsp://cam.local/live RTSP/1.0\r\nCSeq: 1\r\nX-Auth-Token: rt1\r\n\r\n"
    ) == "RTSP API key header"


def test_plaintext_api_key_header_to_cloud_is_flagged_without_secret():
    secret = "api-key-secret-value-88"
    col = Collector({DEV})
    req = (f"GET /v1/readings HTTP/1.1\r\nHost: cloud.example.com\r\n"
           f"X-API-Key: {secret}\r\n\r\n").encode()
    _send(col, req)
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert creds[0]["severity"] == "high"
    assert "HTTP API key header" in creds[0]["detail"]
    assert secret not in render_html([to_dict(dev)])


def test_split_http_headers_carrying_x_auth_token_are_flagged():
    secret = "split-token-secret-77"
    col = Collector({DEV})
    part1 = b"GET /v1/status HTTP/1.1\r\nHost: hub.example.com\r\n"
    part2 = f"X-Auth-Token: {secret}\r\n\r\n".encode()
    _send(col, part1, seq=1)
    _send(col, part2, seq=1 + len(part1))
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert "HTTP API key header" in creds[0]["detail"]
    assert secret not in render_html([to_dict(dev)])


def test_ipv6_lan_api_key_header_is_flagged():
    secret = "ipv6-api-secret-66"
    col = Collector({DEV})
    # Learn the device's MAC via an IPv4 packet first.
    _send(col, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", dport=80, sport=52101)
    req = (f"GET /local/api HTTP/1.1\r\nHost: hub.local\r\n"
           f"X-Access-Token: {secret}\r\n\r\n").encode()
    col.add(Ether(src="02:00:00:00:00:10") / IPv6(src="fe80::10", dst="fe80::20")
            / TCP(sport=52200, dport=8080, seq=1, flags="PA") / Raw(req))
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert any("HTTP API key header" in c["detail"] and "local network" in c["detail"] for c in creds)
    assert secret not in render_html([to_dict(dev)])
