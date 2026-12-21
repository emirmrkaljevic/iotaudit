"""Tests for plaintext HTTP session and auth cookie detection."""

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_http_auth_scheme


def test_parse_http_session_cookie_variants():
    req = (
        b"GET /api/status HTTP/1.1\r\n"
        b"Host: hub.example\r\n"
        b"Cookie: theme=dark; PHPSESSID=secret-cookie-value-9911\r\n\r\n"
    )
    assert parse_http_auth_scheme(req) == "HTTP session cookie"

    req_jwt = (
        b"GET /status HTTP/1.1\r\n"
        b"Host: cam.example\r\n"
        b"Cookie: auth_token=tok-never-store-1234\r\n\r\n"
    )
    assert parse_http_auth_scheme(req_jwt) == "HTTP session cookie"

    req_asp = (
        b"GET /admin HTTP/1.1\r\n"
        b"Host: nvr.example\r\n"
        b"Cookie: ASPSESSIONIDQACSRDBR=abc123456\r\n\r\n"
    )
    assert parse_http_auth_scheme(req_asp) == "HTTP session cookie"


def test_non_auth_and_empty_cookies_are_not_flagged():
    plain = (
        b"GET / HTTP/1.1\r\n"
        b"Host: cam.example\r\n"
        b"Cookie: lang=en; tz=UTC; layout=compact\r\n\r\n"
    )
    assert parse_http_auth_scheme(plain) is None

    empty = (
        b"GET / HTTP/1.1\r\n"
        b"Host: cam.example\r\n"
        b"Cookie: sessionid=; PHPSESSID=deleted; token=none\r\n\r\n"
    )
    assert parse_http_auth_scheme(empty) is None


def test_authorization_header_takes_precedence_over_cookie():
    req = (
        b"GET /api HTTP/1.1\r\n"
        b"Host: cam.example\r\n"
        b"Cookie: sessionid=abc123\r\n"
        b"Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
    )
    assert parse_http_auth_scheme(req) == "HTTP Basic"


def test_pcap_ipv4_and_ipv6_session_cookie_never_stores_value(tmp_path):
    secret = "tok-super-secret-cookie-value-7788"
    payload = (
        b"GET /cgi-bin/state HTTP/1.1\r\n"
        b"Host: panel.example\r\n"
        + f"Cookie: WebSession={secret}\r\n\r\n".encode()
    )
    pkts = [
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="203.0.113.10")
        / TCP(sport=50100, dport=80, flags="PA")
        / Raw(load=payload),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::10")
        / TCP(sport=50101, dport=80, flags="PA")
        / Raw(load=payload),
    ]
    pcap = tmp_path / "cookie.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector())
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert any("HTTP session cookie" in f["detail"] for f in dev.findings if f["severity"] == "high")
