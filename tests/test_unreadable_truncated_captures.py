"""Cut off or damaged captures are not mistaken for unsupported files."""

import gzip
import struct

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import PcapNgWriter, wrpcap

from iotaudit import cli
from iotaudit.capture import CaptureReadError, Collector, from_pcap
from iotaudit.pcapcheck import truncation_warning
from iotaudit.web import analyze_pcap_file


@pytest.fixture
def captures(tmp_path):
    pkt = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
           / IP(src="192.0.2.10", dst="192.0.2.20") / UDP(sport=5000, dport=5001))
    pcap = tmp_path / "good.pcap"
    ng = tmp_path / "good.pcapng"
    wrpcap(str(pcap), [pkt])
    with PcapNgWriter(str(ng)) as writer:
        writer.write(pkt)
    return pcap.read_bytes(), ng.read_bytes()


def _case(captures, name):
    pcap, ng = captures
    if name == "pcap":
        return pcap[:10]
    if name == "pcap-big-endian":
        return bytes([0xA1, 0xB2, 0xC3, 0xD4]) + b"\x00" * 6
    if name == "pcapng":
        return ng[:6]
    if name == "pcapng-header":
        return ng[:12]
    if name == "gzip-header":
        return gzip.compress(pcap)[:6]
    if name == "gzip-body":
        return gzip.compress(pcap)[:12]
    if name == "gzip-inner":
        return gzip.compress(pcap[:10])
    if name == "gzip-bad":
        return b"\x1f\x8b" + b"x" * 30
    if name == "gzip-corrupt":
        return gzip.compress(pcap)[:10] + b"\xff" * 30
    if name == "pcapng-bad":
        return ng[:4] + struct.pack("<I", 3) + ng[8:]
    raise AssertionError(name)


@pytest.mark.parametrize("name,expected", [
    ("pcap", "inside the pcap header"),
    ("pcap-big-endian", "inside the pcap header"),
    ("pcapng", "incomplete block header"),
    ("pcapng-header", "incomplete"),
    ("gzip-header", "cut off"),
    ("gzip-body", "cut off"),
    ("gzip-inner", "inside the pcap header"),
    ("gzip-bad", "damaged"),
    ("gzip-corrupt", "damaged"),
    ("pcapng-bad", "damaged"),
])
def test_unreadable_capture_explains_problem(tmp_path, captures, name, expected):
    path = tmp_path / "broken.pcap"
    path.write_bytes(_case(captures, name))
    with pytest.raises(CaptureReadError) as info:
        from_pcap(str(path), Collector(None))
    assert expected in str(info.value)
    assert "not a pcap or pcapng" not in str(info.value)


def test_analyze_and_web_report_cut_off_header(tmp_path, captures, capsys):
    path = tmp_path / "broken.pcap"
    path.write_bytes(captures[0][:10])
    out = tmp_path / "report.html"
    assert cli.main(["analyze", str(path), "--out", str(out)]) == 1
    assert "inside the pcap header" in capsys.readouterr().err
    assert not out.exists()
    with pytest.raises(CaptureReadError, match="inside the pcap header"):
        analyze_pcap_file(path, out)


@pytest.mark.parametrize("cut,expected", [(1, "(1 byte missing after 2 complete blocks)"),
                                          (2, "(2 bytes missing after 2 complete blocks)")])
def test_pcapng_warning_counts_missing_bytes_once(tmp_path, captures, cut, expected):
    path = tmp_path / "cut.pcapng"
    path.write_bytes(captures[1][:-cut])
    warning = truncation_warning(path)
    assert warning is not None
    assert expected in warning


def test_corrupt_gzip_after_readable_header_warns(tmp_path):
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    compressor_data = gzip.compress(header)
    path = tmp_path / "corrupt.pcap.gz"
    # A single stored block keeps the header, followed by an invalid deflate block.
    stored = b"\x00" + struct.pack("<HH", len(header), len(header) ^ 0xFFFF) + header
    path.write_bytes(compressor_data[:10] + stored + b"\x07" * 20)
    warning = truncation_warning(path)
    assert warning == "The compressed capture file looks damaged."


@pytest.mark.parametrize("compressed", [False, True])
def test_complete_captures_still_read(tmp_path, captures, compressed):
    for index, data in enumerate(captures):
        path = tmp_path / f"ok-{index}.pcap"
        path.write_bytes(gzip.compress(data) if compressed else data)
        assert from_pcap(str(path), Collector(None)).packets_seen == 1
        assert truncation_warning(path) is None
