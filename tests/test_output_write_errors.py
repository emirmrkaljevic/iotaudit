"""An output path that cannot be written gives a short error, not a traceback."""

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


def test_missing_json_directory_is_a_short_error(tmp_path, capsys):
    pcap = _pcap(tmp_path)
    rc = main(["analyze", str(pcap), "--no-scan", "--out", str(tmp_path / "r.html"),
               "--json", str(tmp_path / "missing" / "r.json")])
    err = capsys.readouterr().err
    assert rc == 1
    assert "error: cannot write" in err
    assert "Traceback" not in err


def test_html_output_that_is_a_directory_is_a_short_error(tmp_path, capsys):
    pcap = _pcap(tmp_path)
    target = tmp_path / "outdir"
    target.mkdir()
    rc = main(["analyze", str(pcap), "--no-scan", "--out", str(target)])
    err = capsys.readouterr().err
    assert rc == 1
    assert "error: cannot write" in err


def test_writable_output_still_succeeds(tmp_path):
    pcap = _pcap(tmp_path)
    rc = main(["analyze", str(pcap), "--no-scan", "--out", str(tmp_path / "r.html")])
    assert rc == 0
    assert (tmp_path / "r.html").exists()
    assert (tmp_path / "r.json").exists()
