"""Devices whose ClientHello offers at most TLS 1.0 or 1.1 get a finding."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.all import IP, TCP, Ether, Raw
from scapy.utils import wrpcap

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_client_hello
from iotaudit.report import render_html

DEV = "192.0.2.10"
MAC = "02:00:00:00:00:10"
CLOUD = "203.0.113.30"
SNI = "fw.device.example.com"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private", lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _hello(version: bytes, sni: str = SNI, supported: bytes | None = None, pad: int = 0) -> bytes:
    name = sni.encode()
    exts = _ext(0, (len(name) + 3).to_bytes(2, "big") + b"\x00" + len(name).to_bytes(2, "big") + name)
    if supported:
        exts = _ext(43, bytes([len(supported)]) + supported) + exts
    if pad:
        exts = _ext(21, b"\x00" * pad) + exts
    body = version + b"\x11" * 32 + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00" + len(exts).to_bytes(2, "big") + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def _ext(etype: int, body: bytes) -> bytes:
    return etype.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body


def _pkt(payload: bytes, sport: int = 40000, seq: int = 1) -> Ether:
    return (Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=CLOUD)
            / TCP(sport=sport, dport=443, flags="PA", seq=seq) / Raw(payload))


def _device(tmp_path, pkts):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), pkts)
    col = from_pcap(str(path), Collector([DEV]))
    return next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)


def _outdated(dev):
    return [f for f in dev["findings"] if f["title"] == "Outdated TLS version offered"]


def test_versions_are_read_from_the_hello():
    assert parse_client_hello(_hello(b"\x03\x01"))[0] == "TLS1.0"
    assert parse_client_hello(_hello(b"\x03\x02"))[0] == "TLS1.1"
    assert parse_client_hello(_hello(b"\x03\x00"))[0] == "SSL3.0"
    assert parse_client_hello(_hello(b"\x03\x03", supported=b"\x03\x04\x03\x03"))[0] == "TLS1.3"


def test_tls_1_0_only_device_gets_a_medium_finding(tmp_path):
    dev = _device(tmp_path, [_pkt(_hello(b"\x03\x01"))])
    found = _outdated(dev)
    assert len(found) == 1
    assert found[0]["severity"] == "medium" and found[0]["category"] == "encryption"
    assert SNI in found[0]["detail"] and "TLS 1.0" in found[0]["detail"]
    dest = dev["destinations"][0]
    assert dest["tls_versions"] == ["TLS1.0"]
    html = render_html([dev])
    assert "highest offered: 1.0" in html


def test_modern_tls_gets_no_finding(tmp_path):
    dev = _device(tmp_path, [_pkt(_hello(b"\x03\x03")), _pkt(_hello(b"\x03\x03", supported=b"\x03\x04"), sport=40001)])
    assert _outdated(dev) == []
    assert dev["destinations"][0]["tls_versions"] == ["TLS1.2", "TLS1.3"]


def test_first_segment_of_a_split_hello_does_not_count_as_an_offer(tmp_path):
    # supported_versions comes last here, in the second segment.
    name = SNI.encode()
    exts = (_ext(21, b"\x00" * 1500)
            + _ext(0, (len(name) + 3).to_bytes(2, "big") + b"\x00" + len(name).to_bytes(2, "big") + name)
            + _ext(43, b"\x02\x03\x04"))
    body = (b"\x03\x01" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
            + len(exts).to_bytes(2, "big") + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    hello = b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
    dev = _device(tmp_path, [_pkt(hello[:1448]), _pkt(hello[1448:], seq=1 + 1448)])
    assert dev["destinations"][0]["tls_versions"] == ["TLS1.3"]
    assert _outdated(dev) == []
