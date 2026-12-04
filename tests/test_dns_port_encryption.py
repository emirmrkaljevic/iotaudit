"""Plain DNS on port 53 must not make a destination with TLS on another port look plaintext."""

from __future__ import annotations

import time

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap

DEV = "192.168.0.50"
RESOLVER = "9.9.9.9"


def _dns_query():
    return Ether() / IP(src=DEV, dst=RESOLVER) / UDP(sport=40000, dport=53) / DNS(
        rd=1, qd=DNSQR(qname="time.example.org"))


def _quic():
    # QUIC long header, version 1
    return Ether() / IP(src=DEV, dst=RESOLVER) / UDP(sport=40001, dport=443) / Raw(
        bytes([0xC0, 0, 0, 0, 1, 0, 0]) + b"\x00" * 100)


def _http():
    return Ether() / IP(src=DEV, dst=RESOLVER) / TCP(sport=40002, dport=80) / Raw(
        b"GET /status HTTP/1.1\r\nHost: example.org\r\n\r\n")


def _tls():
    return Ether() / IP(src=DEV, dst=RESOLVER) / TCP(sport=40003, dport=8443) / Raw(
        b"\x16\x03\x01\x00\x40" + b"\x01\x00\x00\x3c\x03\x03" + b"\x00" * 60)


def _analyze(tmp_path, packets):
    path = tmp_path / "c.pcap"
    out = []
    t = time.time()
    for i in range(4):
        for p in packets:
            q = Ether(bytes(p))
            q.time = t + i * 10
            out.append(q)
    wrpcap(str(path), out)
    col = from_pcap(str(path), Collector([DEV]))
    devices = [to_dict(d) for d in build_devices(col, None) if d.ip == DEV]
    assert devices
    return devices[0]


def _resolver(device):
    return next(x for x in device["destinations"] if x["ip"] == RESOLVER)


def _titles(device):
    return [f["title"] for f in device["findings"]]


def test_dns_plus_quic_to_public_resolver_is_tls(tmp_path):
    dev = _analyze(tmp_path, [_dns_query(), _quic()])
    dest = _resolver(dev)
    assert sorted(dest["ports"]) == [53, 443]
    assert dest["encryption_kind"] == "tls"
    assert dest["encrypted"] is True
    assert "Unencrypted traffic to the internet" not in _titles(dev)
    assert "Hardcoded public DNS (bypasses router)" in _titles(dev)


def test_dns_plus_tls_on_other_port_is_tls(tmp_path):
    dev = _analyze(tmp_path, [_tls(), _dns_query()])
    dest = _resolver(dev)
    assert dest["encryption_kind"] == "tls"
    assert "Unencrypted traffic to the internet" not in _titles(dev)


def test_dns_only_stays_plaintext_without_unencrypted_finding(tmp_path):
    dev = _analyze(tmp_path, [_dns_query()])
    dest = _resolver(dev)
    assert dest["encryption_kind"] == "plaintext"
    assert "Unencrypted traffic to the internet" not in _titles(dev)


def test_dns_plus_plaintext_http_is_still_unencrypted(tmp_path):
    dev = _analyze(tmp_path, [_dns_query(), _http()])
    dest = _resolver(dev)
    assert dest["encryption_kind"] == "plaintext"
    assert "Unencrypted traffic to the internet" in _titles(dev)
