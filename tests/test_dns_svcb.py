"""Tests for reading ipv4hint and ipv6hint from DNS HTTPS (65) and SVCB (64) answers."""

from __future__ import annotations

import ipaddress

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from iotaudit.analyze import build_devices
from iotaudit.capture import Collector, _svcb_hint_ips


def _svcb_rdata(*, priority: int = 1, target: bytes = b"\x00",
                v4: list[str] = (), v6: list[str] = ()) -> bytes:
    out = priority.to_bytes(2, "big") + target
    if v4:
        raw = b"".join(ipaddress.IPv4Address(x).packed for x in v4)
        out += (4).to_bytes(2, "big") + len(raw).to_bytes(2, "big") + raw
    if v6:
        raw = b"".join(ipaddress.IPv6Address(x).packed for x in v6)
        out += (6).to_bytes(2, "big") + len(raw).to_bytes(2, "big") + raw
    return out


def test_https_record_maps_ipv4_and_ipv6_hints_to_domain():
    col = Collector({"192.168.1.50"})
    rdata = _svcb_rdata(v4=["93.184.216.34"], v6=["2001:db8:9::50"])
    ans = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:50")
        / IP(src="192.168.1.1", dst="192.168.1.50")
        / UDP(sport=53, dport=53000)
        / DNS(
            qr=1,
            qd=DNSQR(qname="cloud.example.test", qtype=65),
            an=DNSRR(rrname="cloud.example.test", type=65, rdata=rdata),
        )
    )
    # Round-trip through bytes so Scapy dissects DNSRRHTTPS as it would from a pcap.
    col.add(Ether(bytes(ans)))
    col.add(
        Ether(src="02:00:00:00:00:50", dst="02:00:00:00:00:01")
        / IP(src="192.168.1.50", dst="93.184.216.34")
        / TCP(sport=51000, dport=443, flags="S")
    )
    col.add(
        Ether(src="02:00:00:00:00:50", dst="02:00:00:00:00:01")
        / IPv6(src="2001:db8:1::50", dst="2001:db8:9::50")
        / TCP(sport=51001, dport=443, flags="S")
    )

    dev = build_devices(col, None)[0]
    assert "cloud.example.test" in dev.destinations["93.184.216.34"].domains
    assert "cloud.example.test" in dev.destinations["2001:db8:9::50"].domains


def test_svcb_record_follows_cname_alias():
    col = Collector({"192.168.1.50"})
    rdata = _svcb_rdata(v4=["93.184.216.35"])
    cname = DNSRR(rrname="app.example.test", type=5, rdata="edge.cdn.test.")
    svcb = DNSRR(rrname="edge.cdn.test", type=64, rdata=rdata)
    ans = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:50")
        / IP(src="192.168.1.1", dst="192.168.1.50")
        / UDP(sport=53, dport=53001)
        / DNS(qr=1, qd=DNSQR(qname="app.example.test", qtype=64), an=[cname, svcb])
    )
    col.add(Ether(bytes(ans)))
    assert "app.example.test" in col.dns["93.184.216.35"]
    assert "edge.cdn.test" in col.dns["93.184.216.35"]


def test_malformed_or_alias_mode_svcb_never_crashes():
    class _FakeRR:
        def __init__(self, rdata):
            self.rdata = rdata

    assert _svcb_hint_ips(_FakeRR(b"")) == []
    assert _svcb_hint_ips(_FakeRR(b"\x00\x00\x00")) == []  # AliasMode
    assert _svcb_hint_ips(_FakeRR(b"\x00\x01\x00\x00\x04\x00\x04\x01")) == []  # truncated
    assert _svcb_hint_ips(_FakeRR(b"\x00\x01\xc0\x0c")) == []  # compression pointer
    # Valid raw fallback
    raw = _svcb_rdata(v4=["93.184.216.36"], v6=["2001:db8:9::51"])
    assert _svcb_hint_ips(_FakeRR(raw)) == ["93.184.216.36", "2001:db8:9::51"]
