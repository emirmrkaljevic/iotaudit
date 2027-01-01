"""Reports regenerated from saved JSON keep the original capture warnings."""

import json

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import PcapWriter

from iotaudit.cli import main
from iotaudit.report import GEOIP_SAVED_WARNING, render_html
from iotaudit.web import analyze_pcap_file

DEV = "192.0.2.10"
MISSING = "192.0.2.99"


def _capture(tmp_path):
    path = tmp_path / "capture.pcap"
    writer = PcapWriter(str(path), sync=True)
    for _ in range(2):
        packet = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                  / IP(src=DEV, dst="192.0.2.20") / TCP(sport=40000, dport=8000)
                  / Raw(b"x" * 100))
        writer.write(Ether(bytes(packet)))
    writer.close()
    path.write_bytes(path.read_bytes()[:-20])
    return path


@pytest.mark.parametrize("mode", ["html", "redacted", "redacted-json", "pdf"])
def test_regenerated_report_keeps_warnings(tmp_path, monkeypatch, mode):
    capture = _capture(tmp_path)
    original = tmp_path / "original.html"
    assert main(["analyze", str(capture), "--no-scan", "--device", DEV,
                 "--device", MISSING, "--out", str(original)]) == 0
    saved = original.with_suffix(".json")
    data = json.loads(saved.read_text())
    assert isinstance(data, list)
    assert len(data[0]["capture_warnings"]) == 2
    out = tmp_path / "again.html"
    captured = []

    def fake_pdf(html, dest):
        captured.append(html)

    if mode == "html":
        args = ["report", str(saved), "--out", str(out)]
    elif mode == "redacted":
        args = ["report", str(saved), "--redact", "--out", str(out)]
    elif mode == "redacted-json":
        redacted = tmp_path / "redacted.json"
        assert main(["redact", str(saved), "--out", str(redacted)]) == 0
        args = ["report", str(redacted), "--out", str(out)]
    else:
        monkeypatch.setattr("iotaudit.cli.write_pdf", fake_pdf)
        args = ["report", str(saved), "--pdf", "--out", str(tmp_path / "again.pdf")]
    assert main(args) == 0
    html = captured[0] if captured else out.read_text(encoding="utf-8")
    assert html.count("The last packet in the capture file is incomplete") == 1
    assert html.count("No IPv4 traffic to or from") == 1
    assert original.read_text(encoding="utf-8").count("Check the capture.") == 2
    if "redacted" in mode:
        assert MISSING not in html
        assert DEV not in html


def test_saved_country_database_warning_omits_file_path(tmp_path):
    capture = _capture(tmp_path)
    missing_db = tmp_path / "private-country-file.mmdb"
    out = tmp_path / "report.html"
    assert main(["analyze", str(capture), "--no-scan", "--geoip", str(missing_db),
                 "--out", str(out)]) == 0
    initial = out.read_text(encoding="utf-8")
    assert "private-country-file.mmdb" in initial
    assert GEOIP_SAVED_WARNING not in initial
    saved = out.with_suffix(".json").read_text()
    assert "private-country-file.mmdb" not in saved
    again = tmp_path / "again.html"
    assert main(["report", str(out.with_suffix(".json")), "--out", str(again)]) == 0
    assert GEOIP_SAVED_WARNING in again.read_text(encoding="utf-8")


def test_web_saved_audit_keeps_warnings(tmp_path):
    out = tmp_path / "web.html"
    analyze_pcap_file(_capture(tmp_path), out)
    again = tmp_path / "again.html"
    assert main(["report", str(out.with_suffix(".json")), "--out", str(again)]) == 0
    assert "The last packet in the capture file is incomplete" in again.read_text(encoding="utf-8")


def test_saved_warnings_are_escaped_and_not_repeated():
    devices = [
        {"ip": DEV, "capture_warnings": ["<b>cut off</b>", 5]},
        {"ip": MISSING, "capture_warnings": ["<b>cut off</b>"]},
    ]
    html = render_html(devices, {"warnings": ["<b>cut off</b>"]})
    assert html.count("&lt;b&gt;cut off&lt;/b&gt;") == 1
    assert "<b>cut off</b>" not in html
