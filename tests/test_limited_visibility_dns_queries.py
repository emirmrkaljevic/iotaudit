"""The limited visibility note does not say no DNS was seen when the device sent DNS queries."""

from __future__ import annotations

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether
from scapy.packet import Raw

from iotaudit.analyze import build_devices
from iotaudit.capture import Collector

DEV = "192.168.0.50"


def _coverage(col):
    dev = next(d for d in build_devices(col, None) if d.ip == DEV)
    return [f for f in dev.findings if f.get("category") == "coverage"]


def _tls(dst):
    return (Ether() / IP(src=DEV, dst=dst) / TCP(sport=40001, dport=443, flags="PA")
            / Raw(b"\x16\x03\x01\x00\x40\x01\x00\x00\x3c\x03\x03" + b"\x00" * 60))


def test_dns_query_without_answer_is_acknowledged():
    col = Collector({DEV})
    col.add(Ether() / IP(src=DEV, dst="192.168.0.1") / UDP(sport=40000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="api.example.com")))
    col.add(_tls("8.8.4.4"))
    found = _coverage(col)
    assert len(found) == 1
    assert found[0]["title"] == "Limited visibility (destinations not matched to names)"
    assert "no DNS" not in found[0]["detail"]
    assert "1 DNS query (api.example.com)" in found[0]["detail"]


def test_no_dns_at_all_keeps_the_original_note():
    col = Collector({DEV})
    col.add(_tls("8.8.4.4"))
    found = _coverage(col)
    assert len(found) == 1
    assert found[0]["title"] == "Limited visibility (no DNS/SNI seen)"
