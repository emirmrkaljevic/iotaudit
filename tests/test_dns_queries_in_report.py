"""The HTML report lists DNS names the device asked for."""

from __future__ import annotations

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.cli import main

DEV = "192.168.0.50"


def _report(tmp_path, packets):
    pcap = tmp_path / "c.pcap"
    wrpcap(str(pcap), [Ether(bytes(p)) for p in packets])
    out = tmp_path / "report.html"
    assert main(["analyze", str(pcap), "--no-scan", "--device", DEV, "--out", str(out)]) == 0
    return out.read_text(encoding="utf-8")


def _query(name: str):
    return (
        Ether()
        / IP(src=DEV, dst="192.168.0.1")
        / UDP(sport=40000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=name))
    )


def _tls():
    return Ether() / IP(src=DEV, dst="8.8.4.4") / TCP(sport=40000, dport=443) / Raw(
        b"\x16\x03\x01" + b"a" * 40
    )


def test_report_lists_dns_queries(tmp_path):
    html = _report(tmp_path, [_query("time.example.org"), _query("api.vendor.example"), _tls()])
    assert "<h3>DNS queries</h3>" in html
    assert "time.example.org" in html
    assert "api.vendor.example" in html
    assert "Names this device asked a resolver for" in html


def test_report_has_no_dns_section_without_queries(tmp_path):
    html = _report(tmp_path, [_tls()] * 3)
    assert "<h3>DNS queries</h3>" not in html


def test_report_caps_a_long_query_list(tmp_path):
    names = [f"host{i:02d}.example.org" for i in range(45)]
    html = _report(tmp_path, [_query(n) for n in names] + [_tls()])
    assert "host00.example.org" in html
    assert "host39.example.org" in html
    assert "host40.example.org" not in html
    assert "and 5 more" in html
