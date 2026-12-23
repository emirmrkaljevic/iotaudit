"""Tests for plaintext HTTP Set-Cookie session and auth cookie detection."""

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_http_set_cookie_auth


def test_parse_http_set_cookie_auth():
    resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html\r\n"
        b"Set-Cookie: PHPSESSID=9f8e7d6c5b4a; Path=/; HttpOnly\r\n\r\n"
    )
    assert parse_http_set_cookie_auth(resp) == "HTTP Set-Cookie"

    resp2 = (
        b"HTTP/1.0 302 Found\r\n"
        b"Set-Cookie: auth_token=tok_live_12345; Path=/\r\n\r\n"
    )
    assert parse_http_set_cookie_auth(resp2) == "HTTP Set-Cookie"


def test_set_cookie_logout_empty_and_non_auth_ignored():
    non_auth = (
        b"HTTP/1.1 200 OK\r\n"
        b"Set-Cookie: lang=en; Path=/\r\n\r\n"
    )
    assert parse_http_set_cookie_auth(non_auth) is None

    deleted = (
        b"HTTP/1.1 200 OK\r\n"
        b"Set-Cookie: PHPSESSID=deleted; Path=/\r\n\r\n"
    )
    assert parse_http_set_cookie_auth(deleted) is None

    max_age_zero = (
        b"HTTP/1.1 200 OK\r\n"
        b"Set-Cookie: session_id=oldtok; Max-Age=0; Path=/\r\n\r\n"
    )
    assert parse_http_set_cookie_auth(max_age_zero) is None

    empty_val = (
        b"HTTP/1.1 200 OK\r\n"
        b"Set-Cookie: WebSession=; Path=/\r\n\r\n"
    )
    assert parse_http_set_cookie_auth(empty_val) is None


def test_pcap_http_set_cookie_ipv4_ipv6_never_stores_secret(tmp_path):
    secret = "sess-super-secret-8899"
    payload = (
        b"HTTP/1.1 200 OK\r\n"
        b"Set-Cookie: PHPSESSID=" + secret.encode() + b"; Path=/\r\n"
        b"Content-Length: 0\r\n\r\n"
    )
    pkts = [
        # Device's web UI sends Set-Cookie over plain HTTP to LAN client
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.10")
        / TCP(sport=80, dport=54000, flags="PA")
        / Raw(load=payload),
        # Device sends Set-Cookie over IPv6
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::40")
        / TCP(sport=80, dport=54001, flags="PA")
        / Raw(load=payload),
    ]
    pcap = tmp_path / "set_cookie.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector())
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert any("HTTP Set-Cookie" in f["detail"] for f in dev.findings if f["severity"] == "high")
