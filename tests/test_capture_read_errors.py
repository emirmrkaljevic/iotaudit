"""Plain-English errors for capture files that are empty or not captures."""

from __future__ import annotations

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from iotaudit import cli
from iotaudit.capture import CaptureReadError, Collector, from_pcap
from iotaudit.web import analyze_pcap_file


def _run(argv, capsys):
    code = cli.main(argv)
    return code, capsys.readouterr().err


def test_empty_file_is_explained(tmp_path):
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b"")
    with pytest.raises(CaptureReadError, match="the file is empty"):
        from_pcap(str(empty), Collector(None))


def test_text_file_is_not_a_capture(tmp_path):
    text = tmp_path / "notes.pcap"
    text.write_text("these are my notes, not a capture\n")
    with pytest.raises(CaptureReadError, match="not a pcap or pcapng capture file"):
        from_pcap(str(text), Collector(None))


def test_very_short_file_is_explained(tmp_path):
    short = tmp_path / "short.pcap"
    short.write_bytes(b"\xd4\xc3")
    with pytest.raises(CaptureReadError):
        from_pcap(str(short), Collector(None))


def test_capture_read_error_is_a_value_error():
    # auto mode and the MCP server already report ValueError messages to the user.
    assert issubclass(CaptureReadError, ValueError)


def test_missing_file_still_raises_os_error(tmp_path):
    with pytest.raises(OSError):
        from_pcap(str(tmp_path / "missing.pcap"), Collector(None))


def test_valid_capture_still_reads(tmp_path):
    good = tmp_path / "good.pcap"
    wrpcap(str(good), [Ether(src="02:00:00:00:00:01") / IP(src="192.168.0.50", dst="192.168.0.1")
                       / UDP(sport=5000, dport=5001)])
    col = from_pcap(str(good), Collector(None))
    assert col.packets_seen == 1


def test_analyze_command_prints_plain_reason(tmp_path, capsys):
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b"")
    code, err = _run(["analyze", str(empty), "--out", str(tmp_path / "r.html")], capsys)
    assert code == 1
    assert "the file is empty" in err
    assert "No data could be read" not in err
    assert not (tmp_path / "r.html").exists()


def test_web_upload_error_has_no_exception_name(tmp_path):
    text = tmp_path / "upload.pcap"
    text.write_text("hello")
    with pytest.raises(CaptureReadError) as info:
        analyze_pcap_file(text, tmp_path / "out.html")
    assert "Scapy" not in str(info.value)
