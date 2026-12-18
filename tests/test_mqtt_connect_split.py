"""MQTT CONNECT packets whose Connect Flags byte arrives in a later TCP segment."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, mqtt_connect_header_end
from iotaudit.report import render_html

DEV = "192.0.2.10"
MAC = "02:00:00:00:00:10"
BROKER = "203.0.113.5"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _mqtt_connect(*, proto: bytes = b"MQTT", level: int = 4, flags: int = 0xC2,
                  user: bytes = b"feeder42", password: bytes = b"mqtt-split-secret") -> bytes:
    var_hdr = len(proto).to_bytes(2, "big") + proto + bytes([level, flags, 0, 60])
    body = b"\x00\x04dev1"
    if flags & 0x80:
        body += len(user).to_bytes(2, "big") + user
    if flags & 0x40:
        body += len(password).to_bytes(2, "big") + password
    return bytes([0x10, len(var_hdr) + len(body)]) + var_hdr + body


def _collector() -> Collector:
    col = Collector({DEV})
    # Learn the device MAC so IPv6 traffic is attributed to it.
    col.add(Ether(src=MAC) / IP(src=DEV, dst="192.0.2.1") / TCP(sport=40000, dport=443, seq=1, flags="S"))
    return col


def _segments(col: Collector, pieces: list[tuple[int, bytes]], *, dst: str = BROKER,
              v6: bool = False) -> None:
    for seq, data in pieces:
        if v6:
            pkt = IPv6(src="2001:db8:1::10", dst="2001:db8:2::5")
        else:
            pkt = IP(src=DEV, dst=dst)
        col.add(Ether(src=MAC) / pkt / TCP(sport=51000, dport=1883, seq=seq, flags="PA") / Raw(data))


def _auth(col: Collector) -> set[str]:
    out: set[str] = set()
    for dev in build_devices(col, None):
        for d in list(dev.destinations.values()) + list(dev.lan_peers.values()):
            out |= set(d.plaintext_auth)
    return out


def test_header_end_offsets():
    m = _mqtt_connect()
    assert mqtt_connect_header_end(m[:1]) == 2
    assert mqtt_connect_header_end(m[:3]) == 4
    assert mqtt_connect_header_end(m[:6]) == 10
    assert mqtt_connect_header_end(m) == 10
    assert mqtt_connect_header_end(b"\x30\x0c" + m[2:]) is None  # PUBLISH, not CONNECT
    assert mqtt_connect_header_end(b"\x10\x0c\x00\x04HTTP") is None


def test_connect_split_before_flags_is_flagged_without_secret():
    m = _mqtt_connect()
    col = _collector()
    _segments(col, [(100, m[:6]), (106, m[6:])])
    devs = build_devices(col, None)
    dev = next(d for d in devs if d.ip == DEV)
    creds = [x for x in dev.findings if x["title"] == "Credentials sent unencrypted"]
    assert len(creds) == 1
    assert "MQTT username and password" in creds[0]["detail"]
    html = render_html([to_dict(dev)])
    assert "mqtt-split-secret" not in html and "feeder42" not in html


def test_connect_split_into_three_segments_and_mqtt31():
    m = _mqtt_connect(proto=b"MQIsdp", level=3, flags=0x82)
    col = _collector()
    _segments(col, [(1, m[:2]), (3, m[2:5]), (6, m[5:])])
    assert _auth(col) == {"MQTT username"}


def test_retransmitted_first_segment_does_not_break_join():
    m = _mqtt_connect()
    col = _collector()
    _segments(col, [(100, m[:4]), (100, m[:4]), (104, m[4:])])
    assert _auth(col) == {"MQTT username and password"}


def test_gap_drops_attempt_and_connect_without_login_is_not_flagged():
    m = _mqtt_connect()
    col = _collector()
    _segments(col, [(100, m[:6]), (108, m[8:])])
    assert _auth(col) == set()
    plain = _mqtt_connect(flags=0x02)
    col = _collector()
    _segments(col, [(1, plain[:6]), (7, plain[6:])])
    assert _auth(col) == set()


def test_split_connect_to_lan_broker_and_over_ipv6():
    m = _mqtt_connect()
    col = _collector()
    _segments(col, [(1, m[:7]), (8, m[7:])], dst="192.168.1.11")
    assert _auth(col) == {"MQTT username and password"}
    col = _collector()
    _segments(col, [(1, m[:3]), (4, m[3:])], v6=True)
    assert _auth(col) == {"MQTT username and password"}
