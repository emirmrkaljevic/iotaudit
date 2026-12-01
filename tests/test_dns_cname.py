"""DNS answers that go through a CNAME keep the name the device asked for."""

from __future__ import annotations

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector
from iotaudit.enrich import org_for

DEVICE = "192.0.2.10"
RESOLVER = "192.0.2.1"
TARGET = "192.0.2.50"


def _answer(qname: str, records: list) -> Ether:
    pkt = (
        Ether()
        / IP(src=RESOLVER, dst=DEVICE)
        / UDP(sport=53, dport=40000)
        / DNS(id=1, qr=1, qd=DNSQR(qname=qname), an=records)
    )
    return Ether(bytes(pkt))  # decode from wire bytes, as when reading a pcap


def _cname(name: str, target: str) -> DNSRR:
    return DNSRR(rrname=name, type="CNAME", rdata=target)


def test_address_behind_cname_keeps_the_queried_name():
    col = Collector([DEVICE])
    col.add(_answer("api.mixpanel.com", [
        _cname("api.mixpanel.com", "edge.example-cdn.net"),
        DNSRR(rrname="edge.example-cdn.net", type="A", rdata=TARGET),
    ]))
    assert col.dns[TARGET] == {"api.mixpanel.com", "edge.example-cdn.net"}


def test_multi_step_cname_chain_and_aaaa():
    col = Collector([DEVICE])
    col.add(_answer("telemetry.example.com", [
        _cname("telemetry.example.com", "telemetry.example.net"),
        _cname("telemetry.example.net", "e1.example-cdn.net"),
        DNSRR(rrname="e1.example-cdn.net", type="AAAA", rdata="2001:db8::5"),
    ]))
    assert col.dns["2001:db8::5"] == {
        "telemetry.example.com", "telemetry.example.net", "e1.example-cdn.net",
    }


def test_plain_a_record_is_unchanged():
    col = Collector([DEVICE])
    col.add(_answer("time.example.org", [
        DNSRR(rrname="time.example.org", type="A", rdata=TARGET),
    ]))
    assert col.dns[TARGET] == {"time.example.org"}


def test_cname_loop_does_not_hang():
    col = Collector([DEVICE])
    col.add(_answer("a.example.com", [
        _cname("a.example.com", "b.example.com"),
        _cname("b.example.com", "a.example.com"),
        DNSRR(rrname="b.example.com", type="A", rdata=TARGET),
    ]))
    assert col.dns[TARGET] == {"a.example.com", "b.example.com"}


def test_org_prefers_service_name_over_hosting_network():
    domains = {"a1.tuyaeu.com", "x.elb.amazonaws.com"}
    assert org_for(domains) == "Tuya"
    assert org_for({"x.elb.amazonaws.com"}) == "Amazon AWS"
    assert org_for({"unknown.example"}) is None


def test_tracker_behind_cdn_alias_is_reported():
    col = Collector([DEVICE])
    col.add(_answer("api.mixpanel.com", [
        _cname("api.mixpanel.com", "d1.cloudfront.net"),
        DNSRR(rrname="d1.cloudfront.net", type="A", rdata=TARGET),
    ]))
    col.add(Ether() / IP(src=DEVICE, dst=TARGET) / TCP(sport=40001, dport=443) / (b"\x17" * 64))
    device = to_dict(build_devices(col)[0])
    peer = next(p for p in device["lan_peers"] if p["ip"] == TARGET)
    assert "api.mixpanel.com" in peer["domains"]
    assert peer["tracker"] is True
