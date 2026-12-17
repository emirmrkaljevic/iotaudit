"""UDP port 853 is DNS-over-QUIC (RFC 9250), TCP port 853 is DNS-over-TLS."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.all import IP, TCP, UDP, Ether, Raw
from scapy.utils import wrpcap

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap
from iotaudit.enrich import dest_uses_doq, dest_uses_dot
from iotaudit.models import Destination

DEV = "192.0.2.50"
MAC = "02:00:00:00:00:50"
RESOLVER = "203.0.113.53"



@pytest.fixture(autouse=True)
def _resolver_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private", lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _flow(proto: str, dport: int = 853, dst: str = RESOLVER):
    l4 = UDP(sport=40000, dport=dport) if proto == "udp" else TCP(sport=40000, dport=dport, flags="PA")
    if proto == "udp":
        payload = b"\xc3\x00\x00\x00\x01\x08" + b"\x11" * 8 + b"\x00" * 200
    else:
        payload = b"\x16\x03\x01" + b"a" * 40
    return Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=dst) / l4 / Raw(payload)


def _device(tmp_path, packets):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [Ether(bytes(p)) for p in packets])
    col = from_pcap(str(path), Collector([DEV]))
    return next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)


def _titles(dev):
    return [f["title"] for f in dev["findings"]]


def test_udp_853_is_reported_as_dns_over_quic(tmp_path):
    dev = _device(tmp_path, [_flow("udp")])
    row = {d["ip"]: d for d in dev["destinations"]}[RESOLVER]
    assert "DNS-over-QUIC" in row["protocols"]
    assert "DNS-over-TLS" not in row["protocols"]
    assert "DNS-over-QUIC (bypasses router)" in _titles(dev)
    assert "DNS-over-TLS (bypasses router)" not in _titles(dev)
    bypass = {r["ip"]: r for r in dev["dns_bypass"]}[RESOLVER]
    assert bypass["methods"] == ["DNS-over-QUIC"]
    assert "DNS-over-QUIC" in dev["summary"]
    assert "DNS-over-TLS" not in dev["summary"]


def test_tcp_853_is_still_dns_over_tls(tmp_path):
    dev = _device(tmp_path, [_flow("tcp")])
    row = {d["ip"]: d for d in dev["destinations"]}[RESOLVER]
    assert "DNS-over-TLS" in row["protocols"]
    assert "DNS-over-QUIC" not in row["protocols"]
    assert "DNS-over-TLS (bypasses router)" in _titles(dev)
    assert "DNS-over-QUIC (bypasses router)" not in _titles(dev)
    assert {r["ip"]: r for r in dev["dns_bypass"]}[RESOLVER]["methods"] == ["DNS-over-TLS"]


def test_both_transports_to_one_resolver_are_both_listed(tmp_path):
    dev = _device(tmp_path, [_flow("tcp"), _flow("udp")])
    row = {d["ip"]: d for d in dev["destinations"]}[RESOLVER]
    assert {"DNS-over-TLS", "DNS-over-QUIC"} <= set(row["protocols"])
    assert {"DNS-over-TLS (bypasses router)", "DNS-over-QUIC (bypasses router)"} <= set(_titles(dev))
    assert {r["ip"]: r for r in dev["dns_bypass"]}[RESOLVER]["methods"] == ["DNS-over-TLS", "DNS-over-QUIC"]


def test_port_853_without_recorded_transport_stays_dns_over_tls():
    d = Destination(ip=RESOLVER, ports={853})
    assert dest_uses_dot(d)
    assert not dest_uses_doq(d)


def test_udp_853_counts_as_dns_only_traffic():
    from iotaudit.enrich import dest_is_dns_only

    d = Destination(ip=RESOLVER, ports={853})
    d.__dict__["_transports"] = {(853, "udp")}
    assert dest_is_dns_only(d)
