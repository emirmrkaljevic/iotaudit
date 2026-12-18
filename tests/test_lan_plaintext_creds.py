"""Credentials sent in the clear to a hub, broker or camera on the home network."""

from __future__ import annotations

import base64

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector
from iotaudit.report import render_html

DEV = "192.168.1.50"
DEV_MAC = "02:00:00:00:00:50"


def _mqtt_connect(user: bytes = b"u", password: bytes = b"p") -> bytes:
    proto = b"MQTT"
    flags = 0xC2
    var_hdr = len(proto).to_bytes(2, "big") + proto + bytes([4, flags, 0, 60])
    body = b"\x00\x04dev1" + len(user).to_bytes(2, "big") + user
    body += len(password).to_bytes(2, "big") + password
    return bytes([0x10, len(var_hdr) + len(body)]) + var_hdr + body


def _creds(dev) -> list[dict]:
    return [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]


def test_http_basic_to_lan_hub_is_flagged_without_secret():
    secret = "lan-hub-secret"
    token = base64.b64encode(f"admin:{secret}".encode()).decode()
    req = (f"GET /status HTTP/1.1\r\nHost: hub.example\r\n"
           f"Authorization: Basic {token}\r\n\r\n").encode()
    col = Collector({DEV})
    col.add(Ether(src=DEV_MAC) / IP(src=DEV, dst="192.168.1.10")
            / TCP(sport=51000, dport=80, seq=1, flags="PA") / Raw(req))
    dev = build_devices(col, None)[0]
    assert dev.lan_peers["192.168.1.10"].plaintext_auth == {"HTTP Basic"}
    creds = _creds(dev)
    assert len(creds) == 1
    assert creds[0]["severity"] == "high"
    assert creds[0]["evidence"] == {"methods": ["HTTP Basic"], "lan": True}
    assert "local network" in creds[0]["detail"]
    html = render_html([to_dict(dev)])
    assert secret not in html and token not in html


def test_mqtt_login_to_lan_broker_is_flagged():
    col = Collector({DEV})
    col.add(Ether(src=DEV_MAC) / IP(src=DEV, dst="192.168.1.11")
            / TCP(sport=51001, dport=1883, seq=1, flags="PA")
            / Raw(_mqtt_connect(user=b"feeder42", password=b"broker-secret-7")))
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert "MQTT username and password" in creds[0]["detail"]
    html = render_html([to_dict(dev)])
    assert "broker-secret-7" not in html and "feeder42" not in html


def test_split_http_request_to_lan_peer_is_flagged():
    req = b"POST /api HTTP/1.1\r\nHost: hub.example\r\nAuthorization: Bearer lanbearertoken\r\n\r\n"
    col = Collector({DEV})
    col.add(Ether(src=DEV_MAC) / IP(src=DEV, dst="192.168.1.10")
            / TCP(sport=51002, dport=8080, seq=100, flags="PA") / Raw(req[:30]))
    col.add(Ether(src=DEV_MAC) / IP(src=DEV, dst="192.168.1.10")
            / TCP(sport=51002, dport=8080, seq=130, flags="PA") / Raw(req[30:]))
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert "HTTP Bearer" in creds[0]["detail"]


def test_ipv6_link_local_peer_credentials_are_flagged():
    req = b"GET /status HTTP/1.1\r\nHost: cam.example\r\nAuthorization: Basic bGFuOnY2c2VjcmV0\r\n\r\n"
    col = Collector({DEV})
    col.add(Ether(src=DEV_MAC) / IP(src=DEV, dst="192.168.1.1")
            / TCP(sport=40000, dport=80, seq=1, flags="S"))
    col.add(Ether(src=DEV_MAC) / IPv6(src="fe80::50", dst="fe80::9")
            / TCP(sport=52000, dport=80, seq=1, flags="PA") / Raw(req))
    dev = build_devices(col, None)[0]
    creds = _creds(dev)
    assert len(creds) == 1
    assert "HTTP Basic" in creds[0]["detail"] and "local network" in creds[0]["detail"]
    assert "v6secret" not in render_html([to_dict(dev)])


def test_login_sent_to_the_device_is_not_reported_as_sent_by_it():
    # A phone logging in to the device's own web page is traffic the device
    # receives, not credentials the device sends.
    req = b"GET / HTTP/1.1\r\nHost: device.example\r\nAuthorization: Basic cGhvbmU6cHc=\r\n\r\n"
    col = Collector({DEV})
    col.add(Ether(src="02:00:00:00:00:20") / IP(src="192.168.1.20", dst=DEV)
            / TCP(sport=51003, dport=80, seq=1, flags="PA") / Raw(req))
    for dev in build_devices(col, None):
        if dev.ip == DEV:
            assert _creds(dev) == []


def test_lan_request_without_credentials_is_not_flagged():
    req = b"GET /status HTTP/1.1\r\nHost: hub.example\r\n\r\n"
    col = Collector({DEV})
    col.add(Ether(src=DEV_MAC) / IP(src=DEV, dst="192.168.1.10")
            / TCP(sport=51004, dport=80, seq=1, flags="PA") / Raw(req))
    dev = build_devices(col, None)[0]
    assert _creds(dev) == []
