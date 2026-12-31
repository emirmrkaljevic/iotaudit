"""A device with no internet destinations gets a plain note instead of an empty table."""

from __future__ import annotations

from scapy.all import IP, TCP, UDP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.cli import main

DEV = "192.168.0.50"


def _report(tmp_path, packets):
    pcap = tmp_path / "c.pcap"
    wrpcap(str(pcap), packets)
    out = tmp_path / "report.html"
    assert main(["analyze", str(pcap), "--no-scan", "--device", DEV, "--out", str(out)]) == 0
    return out.read_text(encoding="utf-8")


def test_lan_only_device_gets_note_instead_of_empty_table(tmp_path):
    lan = Ether() / IP(src=DEV, dst="192.168.0.60") / UDP(sport=6668, dport=6668) / Raw(b"x" * 30)
    html = _report(tmp_path, [lan] * 5)
    assert "No internet destinations observed for this device in this capture." in html
    assert "only talked to addresses on the local network" in html
    section = html.split("<h3>Internet destinations</h3>", 1)[1].split("<h3>Local devices", 1)[0]
    assert "<table" not in section


def test_device_with_internet_destination_keeps_the_table(tmp_path):
    wan = Ether() / IP(src=DEV, dst="8.8.4.4") / TCP(sport=40000, dport=443) / Raw(b"\x16\x03\x01" + b"a" * 60)
    html = _report(tmp_path, [wan] * 5)
    assert "No internet destinations observed" not in html
    section = html.split("<h3>Internet destinations</h3>", 1)[1]
    assert "<table" in section and "8.8.4.4" in section
