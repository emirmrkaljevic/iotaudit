"""A failed port scan must not cost the user the report."""

import subprocess

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from iotaudit import cli, scan
from iotaudit.auto import _scan_one

DEV = "192.168.12.50"


def _pcap(tmp_path):
    e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    pkts = [
        e / IP(src=DEV, dst="192.168.12.1") / UDP(sport=5000, dport=53) / DNS(qd=DNSQR(qname="a1.tuyaeu.com")),
        e / IP(src=DEV, dst="47.1.2.3") / TCP(sport=40000, dport=80, flags="PA")
        / b"GET /up HTTP/1.1\r\nHost: log.example.com\r\n\r\n",
    ]
    path = tmp_path / "c.pcap"
    wrpcap(str(path), pkts)
    return path


@pytest.mark.parametrize("exc", [
    RuntimeError("nmap not found. Install it (e.g. `sudo apt install nmap`)."),
    subprocess.TimeoutExpired(["nmap"], 300),
    OSError("permission denied"),
])
def test_analyze_writes_the_report_when_the_scan_fails(tmp_path, monkeypatch, capsys, exc):
    def boom(ip):
        raise exc

    monkeypatch.setattr(scan, "nmap_scan", boom)
    out = tmp_path / "report.html"
    rc = cli.main(["analyze", str(_pcap(tmp_path)), "--device", DEV, "--out", str(out)])
    assert rc == 0
    assert out.exists() and out.with_suffix(".json").exists()
    html = out.read_text(encoding="utf-8")
    assert f"port scan: skipped for {DEV}" in html
    err = capsys.readouterr().err
    assert f"Port scan skipped for {DEV}" in err
    assert "--no-scan" in err


def test_successful_scan_has_no_skip_note(tmp_path, monkeypatch):
    monkeypatch.setattr(scan, "nmap_scan", lambda ip: [])
    out = tmp_path / "report.html"
    assert cli.main(["analyze", str(_pcap(tmp_path)), "--device", DEV, "--out", str(out)]) == 0
    assert "port scan: skipped" not in out.read_text(encoding="utf-8")


def test_auto_scan_timeout_is_skipped_not_fatal(capsys):
    def slow(ip):
        raise subprocess.TimeoutExpired(["nmap"], 300)

    assert _scan_one(slow, DEV) == []
    assert "Port scan skipped" in capsys.readouterr().err
