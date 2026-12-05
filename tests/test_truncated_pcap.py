"""A capture file that ends in the middle of a record is reported as cut off."""

from __future__ import annotations

import gzip
import struct

from scapy.all import IP, TCP, Ether
from scapy.packet import Raw
from scapy.utils import PcapNgWriter, PcapWriter

from iotaudit.cli import main
from iotaudit.pcapcheck import truncation_warning

DEV = "192.168.0.50"


def _packets(n=4):
    return [
        Ether(bytes(Ether() / IP(src=DEV, dst="8.8.4.4") / TCP(sport=40000, dport=443)
                    / Raw(b"\x16\x03\x01" + b"a" * 100)))
        for _ in range(n)
    ]


def _pcap(tmp_path, name="c.pcap", endian="<", nano=False):
    path = tmp_path / name
    magic = {(False, "<"): b"\xd4\xc3\xb2\xa1", (False, ">"): b"\xa1\xb2\xc3\xd4",
             (True, "<"): b"\x4d\x3c\xb2\xa1", (True, ">"): b"\xa1\xb2\x3c\x4d"}[(nano, endian)]
    writer = PcapWriter(str(path), endianness=endian, nano=nano)
    for pkt in _packets():
        writer.write(pkt)
    writer.close()
    data = bytearray(path.read_bytes())
    data[:4] = magic
    path.write_bytes(bytes(data))
    return path


def test_complete_pcap_has_no_warning(tmp_path):
    for endian in "<>":
        for nano in (False, True):
            assert truncation_warning(_pcap(tmp_path, f"{endian}{nano}.pcap", endian, nano)) is None


def test_cut_inside_last_packet_is_reported(tmp_path):
    path = _pcap(tmp_path)
    path.write_bytes(path.read_bytes()[:-30])
    msg = truncation_warning(path)
    assert msg is not None
    assert "last packet" in msg and "incomplete" in msg
    assert "30 byte(s) missing after 3 complete packets" in msg


def test_cut_inside_record_header_is_reported(tmp_path):
    path = _pcap(tmp_path)
    data = path.read_bytes()
    # drop the last record completely and 8 bytes of nothing: keep 3 records plus a partial header
    record = 16 + len(bytes(_packets(1)[0]))
    path.write_bytes(data[:24 + 3 * record + 8])
    msg = truncation_warning(path)
    assert msg is not None and "incomplete packet record header" in msg


def test_big_endian_cut_file_is_reported(tmp_path):
    path = _pcap(tmp_path, "be.pcap", endian=">")
    path.write_bytes(path.read_bytes()[:-10])
    msg = truncation_warning(path)
    assert msg is not None and "10 byte(s) missing" in msg


def test_impossible_record_length_is_damaged(tmp_path):
    path = _pcap(tmp_path)
    data = bytearray(path.read_bytes())
    data[24 + 8:24 + 12] = struct.pack("<I", 0x0FFFFFFF)
    path.write_bytes(bytes(data))
    msg = truncation_warning(path)
    assert msg is not None and "damaged" in msg


def test_pcapng_complete_and_cut(tmp_path):
    path = tmp_path / "c.pcapng"
    writer = PcapNgWriter(str(path))
    for pkt in _packets(3):
        writer.write(pkt)
    writer.close()
    assert truncation_warning(path) is None
    path.write_bytes(path.read_bytes()[:-10])
    msg = truncation_warning(path)
    assert msg is not None and "last block" in msg and "incomplete" in msg


def test_unknown_or_missing_file_is_ignored(tmp_path):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"garbage data")
    assert truncation_warning(bad) is None
    assert truncation_warning(tmp_path / "missing.pcap") is None


def test_analyze_prints_warning_and_shows_it_in_report(tmp_path, capsys):
    path = _pcap(tmp_path)
    path.write_bytes(path.read_bytes()[:-30])
    out = tmp_path / "report.html"
    rc = main(["analyze", str(path), "--no-scan", "--device", DEV, "--out", str(out)])
    assert rc == 0
    err = capsys.readouterr().err
    assert "warning: The last packet in the capture file is incomplete" in err
    html = out.read_text(encoding="utf-8")
    assert "Check the capture." in html and "last packet in the capture file is incomplete" in html


def test_analyze_complete_file_has_no_cut_warning(tmp_path, capsys):
    path = _pcap(tmp_path)
    out = tmp_path / "report.html"
    main(["analyze", str(path), "--no-scan", "--device", DEV, "--out", str(out)])
    assert "incomplete" not in capsys.readouterr().err
    assert "incomplete" not in out.read_text(encoding="utf-8")



def _gzip_copy(src, dest):
    dest.write_bytes(gzip.compress(src.read_bytes()))
    return dest


def test_complete_gzip_pcap_has_no_warning(tmp_path):
    src = _pcap(tmp_path, "ok.pcap")
    path = _gzip_copy(src, tmp_path / "ok.pcap.gz")
    assert truncation_warning(path) is None


def test_gzip_of_cut_pcap_is_reported(tmp_path):
    src = _pcap(tmp_path, "cut.pcap")
    src.write_bytes(src.read_bytes()[:-30])
    path = _gzip_copy(src, tmp_path / "cut.pcap.gz")
    msg = truncation_warning(path)
    assert msg is not None
    assert "last packet" in msg and "30 byte(s) missing after 3 complete packets" in msg


def test_cut_gzip_wrapper_is_reported(tmp_path):
    src = _pcap(tmp_path, "ok.pcap")
    path = tmp_path / "wrap.pcap.gz"
    path.write_bytes(gzip.compress(src.read_bytes())[:-12])
    msg = truncation_warning(path)
    assert msg is not None
    assert "cut off" in msg or "incomplete" in msg or "damaged" in msg


def test_gzip_pcapng_cut_is_reported(tmp_path):
    ng = tmp_path / "c.pcapng"
    writer = PcapNgWriter(str(ng))
    for pkt in _packets(3):
        writer.write(pkt)
    writer.close()
    assert truncation_warning(_gzip_copy(ng, tmp_path / "ok.pcapng.gz")) is None
    ng.write_bytes(ng.read_bytes()[:-10])
    msg = truncation_warning(_gzip_copy(ng, tmp_path / "cut.pcapng.gz"))
    assert msg is not None and "last block" in msg and "incomplete" in msg


def test_analyze_warns_on_gzip_of_cut_pcap(tmp_path, capsys):
    src = _pcap(tmp_path, "cut.pcap")
    src.write_bytes(src.read_bytes()[:-30])
    path = _gzip_copy(src, tmp_path / "cut.pcap.gz")
    out = tmp_path / "report.html"
    rc = main(["analyze", str(path), "--no-scan", "--device", DEV, "--out", str(out)])
    assert rc == 0
    err = capsys.readouterr().err
    assert "warning: The last packet in the capture file is incomplete" in err
    assert "last packet in the capture file is incomplete" in out.read_text(encoding="utf-8")
