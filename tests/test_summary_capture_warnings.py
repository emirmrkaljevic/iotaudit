"""Compact summaries and exports keep warnings about incomplete captures."""

import argparse
import csv
import io
import json
from datetime import datetime

import pytest
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.auto import _write_ha
from iotaudit.cli import main
from iotaudit.ha import ha_summary, summary_csv
from iotaudit.report import GEOIP_SAVED_WARNING


def _capture(tmp_path, empty=False, truncated=False):
    path = tmp_path / "capture.pcap"
    packets = [] if empty else [IP(src="192.0.2.10", dst="192.0.2.20") / TCP(dport=8000) / Raw(b"x" * 100)]
    wrpcap(str(path), packets)
    if truncated:
        path.write_bytes(path.read_bytes()[:-20])
    return path


def _save(tmp_path, data):
    path = tmp_path / "audit.json"
    path.write_text(json.dumps(data))
    return str(path)


def test_analyze_summary_keeps_saved_warnings(tmp_path, capsys):
    capture = _capture(tmp_path, truncated=True)
    out = tmp_path / "report.html"
    assert main(["analyze", str(capture), "--no-scan", "--device", "192.0.2.10",
                 "--device", "192.0.2.99", "--geoip", str(tmp_path / "private-db.mmdb"),
                 "--summary-json", "--out", str(out)]) == 0
    summary = json.loads(capsys.readouterr().out)
    saved = json.loads(out.with_suffix(".json").read_text())
    assert summary["capture_warnings"] == saved[0]["capture_warnings"]
    assert len(summary["capture_warnings"]) == 3
    assert GEOIP_SAVED_WARNING in summary["capture_warnings"]
    assert "private-db.mmdb" not in json.dumps(summary)

    assert main(["export", str(out.with_suffix(".json"))]) == 0
    assert json.loads(capsys.readouterr().out)["capture_warnings"] == summary["capture_warnings"]


def test_empty_capture_summary_explains_why(tmp_path, capsys):
    capture = _capture(tmp_path, empty=True)
    out = tmp_path / "report.html"
    previous = _save(tmp_path, [])
    for extra, code in [([], 0), (["--compare", previous], 0),
                        (["--compare", str(tmp_path / "absent.json")], 2)]:
        rc = main(["analyze", str(capture), "--no-scan", "--summary-json",
                   "--out", str(out), *extra])
        assert rc == code
        summary = json.loads(capsys.readouterr().out)
        assert summary["devices"] == 0
        assert "The capture contains no packets" in summary["capture_warnings"][0]


@pytest.mark.parametrize("fmt", ["ha", "csv", "md"])
@pytest.mark.parametrize("redact", [False, True])
def test_export_formats_keep_and_redact_warnings(tmp_path, capsys, fmt, redact):
    warning = "No traffic from 192.0.2.10 or 2001:db8::10, camera kitchen-camera.local."
    data = [{"ip": "192.0.2.10", "hostname": "kitchen-camera.local", "grade": "A",
             "capture_warnings": [warning, warning, 7]},
            {"ip": "192.0.2.20", "grade": "A", "capture_warnings": [warning]}]
    args = ["export", _save(tmp_path, data), "--format", fmt]
    if redact:
        args.append("--redact")
    assert main(args) == 0
    text = capsys.readouterr().out
    if fmt == "ha":
        shown = json.loads(text)["capture_warnings"]
        assert len(shown) == 1
        text = shown[0]
    elif fmt == "csv":
        rows = list(csv.DictReader(io.StringIO(text)))
        assert len(rows) == 2
        assert rows[0]["capture_warnings"] == rows[1]["capture_warnings"]
        text = rows[0]["capture_warnings"]
    else:
        assert text.count("Capture warnings:") == 1
    if redact:
        assert "192.0.2.10" not in text
        assert "lan-1" in text and "2001:db8::10" not in text
        assert "kitchen-camera.local" not in text
    else:
        assert warning in text


def test_wrapped_empty_audit_keeps_metadata_warnings(tmp_path, capsys):
    audit = _save(tmp_path, {"devices": [], "meta": {"warnings": ["The capture contains no packets."]}})
    assert main(["export", audit]) == 0
    assert json.loads(capsys.readouterr().out)["capture_warnings"] == ["The capture contains no packets."]
    assert main(["export", audit, "--format", "csv"]) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert rows[0]["capture_warnings"] == "The capture contains no packets."


@pytest.mark.parametrize("saved", [None, [], "not a list", [None, 3, ""]])
def test_summary_without_warnings_is_unchanged(saved):
    device = {"ip": "192.0.2.10", "grade": "A"}
    if saved is not None:
        device["capture_warnings"] = saved
    summary = ha_summary([device])
    assert "capture_warnings" not in summary
    assert summary_csv(summary).splitlines()[0] == "name,ip,grade,findings,changed,status"


def test_csv_warning_is_not_a_spreadsheet_formula():
    summary = ha_summary([{"ip": "192.0.2.10", "capture_warnings": ["=1+1"]}])
    row = next(csv.DictReader(io.StringIO(summary_csv(summary))))
    assert row["capture_warnings"] == "'=1+1"


def test_auto_home_assistant_file_keeps_warnings_without_devices(tmp_path):
    path = tmp_path / "ha.json"
    args = argparse.Namespace(ha_json=str(path), ha_mqtt=None)
    assert _write_ha(args, [], None, datetime(2027, 1, 1), ["The capture contains no packets."]) == 0
    assert json.loads(path.read_text())["capture_warnings"] == ["The capture contains no packets."]
