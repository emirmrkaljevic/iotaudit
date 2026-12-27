"""--device rejects values that are not IP addresses instead of reporting no traffic."""

from __future__ import annotations

from scapy.all import IP, TCP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.cli import main

DEV = "192.168.0.50"


def _pcap(tmp_path):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [Ether() / IP(src=DEV, dst="192.168.0.60") / TCP(sport=40001, dport=80, flags="PA")
                       / Raw(b"GET / HTTP/1.1\r\nHost: cam\r\n\r\n")])
    return path


def test_non_ip_device_is_rejected(tmp_path, capsys):
    pcap = _pcap(tmp_path)
    rc = main(["analyze", str(pcap), "--no-scan", "--device", "camera",
               "--out", str(tmp_path / "r.html")])
    err = capsys.readouterr().err
    assert rc == 2
    assert "--device expects an IP address" in err
    assert not (tmp_path / "r.html").exists()


def test_ipv4_and_ipv6_device_values_are_accepted(tmp_path):
    pcap = _pcap(tmp_path)
    assert main(["analyze", str(pcap), "--no-scan", "--device", DEV,
                 "--out", str(tmp_path / "r.html")]) == 0
    assert main(["analyze", str(pcap), "--no-scan", "--device", "fe80::1",
                 "--out", str(tmp_path / "r6.html")]) == 0
