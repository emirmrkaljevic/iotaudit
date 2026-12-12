"""Per-device list of resolvers that skip the router, in JSON and in the HTML report."""

from __future__ import annotations

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap
from iotaudit.cli import main

DEV = "192.168.0.50"


def _dns(dst):
    return Ether() / IP(src=DEV, dst=dst) / UDP(sport=40000, dport=53) / DNS(
        rd=1, qd=DNSQR(qname="api.vendor.example"))


def _tcp(dst, port):
    return Ether() / IP(src=DEV, dst=dst) / TCP(sport=40001, dport=port) / Raw(
        b"\x16\x03\x01" + b"a" * 40)


def _write(tmp_path, packets):
    pcap = tmp_path / "c.pcap"
    wrpcap(str(pcap), [Ether(bytes(p)) for p in packets * 3])
    return pcap


def _device(tmp_path, packets):
    col = from_pcap(str(_write(tmp_path, packets)), Collector([DEV]))
    return next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)


def test_rows_for_plain_dot_and_doh(tmp_path):
    dev = _device(tmp_path, [
        _dns("223.5.5.5"),
        _tcp("1.1.1.1", 853),
        _tcp("8.8.8.8", 443),
        _tcp("203.0.113.10", 443),
    ])
    rows = {r["ip"]: r for r in dev["dns_bypass"]}
    assert set(rows) == {"223.5.5.5", "1.1.1.1", "8.8.8.8"}
    assert rows["223.5.5.5"]["methods"] == ["plain DNS"]
    assert rows["223.5.5.5"]["operator"] == "AliDNS"
    assert rows["223.5.5.5"]["ports"] == [53]
    assert rows["1.1.1.1"]["methods"] == ["DNS-over-TLS"]
    assert rows["8.8.8.8"]["methods"] == ["likely DNS-over-HTTPS"]


def test_router_dns_is_not_a_bypass(tmp_path):
    dev = _device(tmp_path, [_dns("192.168.0.1"), _tcp("203.0.113.10", 443)])
    assert dev["dns_bypass"] == []


def test_report_section(tmp_path):
    pcap = _write(tmp_path, [_dns("114.114.114.114"), _tcp("203.0.113.10", 443)])
    out = tmp_path / "r.html"
    assert main(["analyze", str(pcap), "--no-scan", "--device", DEV, "--out", str(out)]) == 0
    html = out.read_text(encoding="utf-8")
    assert "<h3>DNS that skips your router</h3>" in html
    assert "<td>114.114.114.114</td><td>114DNS</td><td>plain DNS</td>" in html


def test_no_report_section_without_bypass(tmp_path):
    pcap = _write(tmp_path, [_tcp("203.0.113.10", 443)])
    out = tmp_path / "r.html"
    assert main(["analyze", str(pcap), "--no-scan", "--device", DEV, "--out", str(out)]) == 0
    assert "DNS that skips your router" not in out.read_text(encoding="utf-8")
