"""An audit that graded nothing, or missed a requested device, must say why."""

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.capture import Collector, coverage_warnings, from_pcap
from iotaudit.cli import main
from iotaudit.ha import fail_under_exit

DEV = "192.0.2.50"
OTHER = "192.0.2.77"
ETHER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


def _device_pcap(path, src=DEV):
    pkt = ETHER / IP(src=src, dst="8.8.8.8") / TCP(sport=40000, dport=443, flags="PA") / Raw(b"x" * 40)
    wrpcap(str(path), [pkt] * 3)
    return path


def _run(tmp_path, pcap, *extra):
    out = tmp_path / "report.html"
    rc = main(["analyze", str(pcap), "--no-scan", "--out", str(out), *extra])
    return rc, out.read_text(encoding="utf-8")


def test_wrong_device_ip_is_explained_and_lists_seen_addresses(tmp_path, capsys):
    pcap = _device_pcap(tmp_path / "c.pcap")
    rc, html = _run(tmp_path, pcap, "--device", OTHER)
    assert rc == 0
    err = capsys.readouterr().err
    assert f"warning: No IPv4 traffic to or from {OTHER} was found" in err
    assert f"{DEV} (3 packets)" in err
    assert "Check the capture." in html and OTHER in html


def test_one_missing_device_out_of_two_still_reports_the_other(tmp_path, capsys):
    pcap = _device_pcap(tmp_path / "c.pcap")
    rc, html = _run(tmp_path, pcap, "--device", DEV, "--device", OTHER)
    assert rc == 0
    err = capsys.readouterr().err
    assert f"to or from {OTHER}" in err
    assert f"to or from {DEV}" not in err
    assert f"<h2>{DEV}</h2>" in html


def test_capture_with_the_device_has_no_warning(tmp_path, capsys):
    pcap = _device_pcap(tmp_path / "c.pcap")
    rc, html = _run(tmp_path, pcap, "--device", DEV)
    assert rc == 0
    assert "warning:" not in capsys.readouterr().err
    assert "Check the capture." not in html


def test_header_only_capture_says_it_has_no_packets(tmp_path, capsys):
    pcap = tmp_path / "empty.pcap"
    wrpcap(str(pcap), [])
    rc, html = _run(tmp_path, pcap)
    assert rc == 0
    err = capsys.readouterr().err
    assert "The capture contains no packets" in err
    assert "The capture contains no packets" in html


def test_non_ip_capture_points_to_monitor_mode(tmp_path):
    pcap = tmp_path / "l2.pcap"
    wrpcap(str(pcap), [ETHER / Raw(b"\x00" * 46)] * 2)
    col = from_pcap(str(pcap), Collector())
    msgs = coverage_warnings(col, None, [])
    assert len(msgs) == 1
    assert "2 packet(s)" in msgs[0] and "monitor-mode" in msgs[0]


def test_only_public_sources_means_no_local_device(tmp_path):
    pcap = tmp_path / "pub.pcap"
    wrpcap(str(pcap), [ETHER / IP(src="8.8.8.8", dst="8.8.4.4") / TCP(dport=443)])
    col = from_pcap(str(pcap), Collector())
    assert coverage_warnings(col, None, []) == [
        "No IPv4 traffic from a local (private) address was found, so there is no device to grade."
    ]


def test_fail_under_does_not_pass_when_nothing_was_graded(tmp_path, capsys):
    pcap = _device_pcap(tmp_path / "c.pcap")
    rc, _html = _run(tmp_path, pcap, "--device", OTHER, "--fail-under", "F")
    assert rc == 1
    assert "no device was graded, so --fail-under F cannot pass" in capsys.readouterr().err


def test_fail_under_empty_list_still_rejects_unknown_grade():
    with pytest.raises(ValueError):
        fail_under_exit([], "G")
    assert fail_under_exit([], None) == 0


def test_warnings_have_no_dashes_as_punctuation(tmp_path):
    pcap = _device_pcap(tmp_path / "c.pcap")
    col = from_pcap(str(pcap), Collector([OTHER]))
    for msg in coverage_warnings(col, [OTHER], []):
        assert "\u2014" not in msg and "\u2013" not in msg and " - " not in msg
