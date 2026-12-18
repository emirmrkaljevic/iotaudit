"""Tests for detecting plaintext HTTP and MQTT credentials without storing secrets."""

from __future__ import annotations

import base64

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, parse_http_auth_scheme, parse_mqtt_connect_creds
from iotaudit.report import render_html


def _mqtt_connect(*, proto: bytes = b"MQTT", level: int = 4, flags: int = 0xC2,
                  client_id: bytes = b"dev1", user: bytes = b"u", password: bytes = b"p") -> bytes:
    var_hdr = len(proto).to_bytes(2, "big") + proto + bytes([level, flags, 0, 60])
    body = len(client_id).to_bytes(2, "big") + client_id
    if flags & 0x80:
        body += len(user).to_bytes(2, "big") + user
    if flags & 0x40:
        body += len(password).to_bytes(2, "big") + password
    rem = len(var_hdr) + len(body)
    return bytes([0x10, rem]) + var_hdr + body


def test_parse_http_auth_scheme_variants():
    req_basic = b"GET / HTTP/1.1\r\nHost: a.example\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n"
    assert parse_http_auth_scheme(req_basic) == "HTTP Basic"
    assert parse_http_auth_scheme(b"POST /api HTTP/1.1\r\nAuthorization: Bearer tok123\r\n\r\n") == "HTTP Bearer"
    req_proxy = b"GET / HTTP/1.1\r\nProxy-Authorization: Digest username=a\r\n\r\n"
    assert parse_http_auth_scheme(req_proxy) == "HTTP Digest"
    req_custom = b"GET / HTTP/1.1\r\nAuthorization: CustomScheme xyz\r\n\r\n"
    assert parse_http_auth_scheme(req_custom) == "HTTP Authorization"
    assert parse_http_auth_scheme(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n") is None
    assert parse_http_auth_scheme(b"not http at all") is None


def test_parse_mqtt_connect_creds_variants():
    assert parse_mqtt_connect_creds(_mqtt_connect(flags=0xC2)) == "MQTT username and password"
    assert parse_mqtt_connect_creds(_mqtt_connect(flags=0x82)) == "MQTT username"
    assert parse_mqtt_connect_creds(_mqtt_connect(flags=0x42)) == "MQTT password"
    assert parse_mqtt_connect_creds(_mqtt_connect(flags=0x02)) is None
    assert parse_mqtt_connect_creds(_mqtt_connect(proto=b"MQIsdp", level=3, flags=0xC2)) == "MQTT username and password"
    assert parse_mqtt_connect_creds(_mqtt_connect(level=5, flags=0xC2)) == "MQTT username and password"
    # Reserved bit 0 set is invalid MQTT CONNECT
    assert parse_mqtt_connect_creds(_mqtt_connect(flags=0xC3)) is None
    assert parse_mqtt_connect_creds(b"\x10\x02\x00") is None


def test_split_http_basic_auth_flagged_and_secret_not_stored():
    secret = "super-secret-feeder-pass"
    token = base64.b64encode(f"admin:{secret}".encode()).decode()
    req = (
        f"GET /status HTTP/1.1\r\nHost: api.example.test\r\n"
        f"Authorization: Basic {token}\r\n\r\n"
    ).encode()
    part1, part2 = req[:32], req[32:]

    col = Collector({"192.168.1.50"})
    col.add(Ether(src="d8:1f:12:00:00:01") / IP(src="192.168.1.50", dst="93.184.216.34")
            / TCP(sport=51000, dport=80, seq=100, flags="PA") / Raw(part1))
    col.add(Ether(src="d8:1f:12:00:00:01") / IP(src="192.168.1.50", dst="93.184.216.34")
            / TCP(sport=51000, dport=80, seq=100 + len(part1), flags="PA") / Raw(part2))

    devs = build_devices(col, None)
    dev = devs[0]
    creds = [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]
    assert len(creds) == 1
    assert creds[0]["severity"] == "high"
    assert creds[0]["category"] == "credential"
    assert "HTTP Basic" in creds[0]["detail"]

    html = render_html([to_dict(dev)])
    assert secret not in html
    assert token not in html


def test_mqtt_connect_creds_flagged_and_secret_not_stored():
    col = Collector({"192.168.1.50"})
    pkt = _mqtt_connect(flags=0xC2, user=b"feeder42", password=b"mqtt-secret-999")
    col.add(Ether(src="d8:1f:12:00:00:01") / IP(src="192.168.1.50", dst="93.184.216.35")
            / TCP(sport=51001, dport=1883, seq=1, flags="PA") / Raw(pkt))

    devs = build_devices(col, None)
    dev = devs[0]
    d = dev.destinations["93.184.216.35"]
    assert d.encryption_kind == "plaintext"
    creds = [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]
    assert len(creds) == 1
    assert "MQTT username and password" in creds[0]["detail"]
    html = render_html([to_dict(dev)])
    assert "mqtt-secret-999" not in html
    assert "feeder42" not in html


def test_ipv6_http_bearer_auth_flagged():
    col = Collector({"192.168.1.50"})
    col.add(Ether(src="d8:1f:12:00:00:02") / IP(src="192.168.1.50", dst="192.168.1.1")
            / TCP(sport=40000, dport=80, seq=1, flags="S"))
    req = b"POST /v1/ping HTTP/1.1\r\nHost: v6.example.test\r\nAuthorization: Bearer topsecretv6\r\n\r\n"
    col.add(Ether(src="d8:1f:12:00:00:02") / IPv6(src="2001:db8:1::50", dst="2001:db8:2::9")
            / TCP(sport=52000, dport=80, seq=1, flags="PA") / Raw(req))

    devs = build_devices(col, None)
    dev = devs[0]
    creds = [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]
    assert len(creds) == 1
    assert "HTTP Bearer" in creds[0]["detail"]
    assert "topsecretv6" not in render_html([to_dict(dev)])
