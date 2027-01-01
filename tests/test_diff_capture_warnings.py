"""Comparisons show warnings from both audited captures."""

import json

import pytest
from scapy.layers.inet import IP, UDP
from scapy.utils import wrpcap

from iotaudit.cli import main
from iotaudit.diff import audit_from_devices, audit_from_json, diff_audits, format_diff


def _device(*warnings):
    d = {"ip": "192.0.2.10", "grade": "A"}
    if warnings:
        d["capture_warnings"] = list(warnings)
    return d


def _write(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(json.dumps(data))
    return str(path)


def test_diff_prints_which_audit_had_each_warning(tmp_path, capsys):
    old = _write(tmp_path, "old.json", [_device("Earlier capture was cut off.", "Shared warning.")])
    new = {"devices": [_device("Shared warning.", "Shared warning.")],
           "meta": {"warnings": ["Later capture missed a device."]}}
    new_path = _write(tmp_path, "new.json", new)

    assert main(["diff", old, new_path]) == 0
    text = capsys.readouterr().out
    assert "warning: earlier audit: Earlier capture was cut off." in text
    assert "warning: later audit: Later capture missed a device." in text
    assert text.count("Shared warning.") == 1
    assert "warning: both audits: Shared warning." in text

    assert main(["diff", old, new_path, "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["capture_warnings"] == {
        "old": ["Earlier capture was cut off.", "Shared warning."],
        "new": ["Later capture missed a device.", "Shared warning."],
    }
    assert result["devices"][0]["status"] == "unchanged"
    assert result["security_relevant"] is False


@pytest.mark.parametrize("side", ["old", "new"])
def test_warning_on_one_side_or_empty_audit(side):
    warned = audit_from_json({"devices": [], "meta": {"warnings": "No packets."}})
    clean = audit_from_devices([])
    result = diff_audits(warned, clean) if side == "old" else diff_audits(clean, warned)
    other = "new" if side == "old" else "old"
    assert result["capture_warnings"] == {side: ["No packets."], other: []}
    assert result["exit_code"] == 0
    assert "No packets." in format_diff(result)


def test_comparison_without_warnings_stays_unchanged():
    old = audit_from_devices([_device(), {"ip": "192.0.2.20", "capture_warnings": "bad"}])
    result = diff_audits(old, audit_from_devices([_device()]))
    assert "capture_warnings" not in result
    assert "warning:" not in format_diff(result)


def test_analyze_compare_shows_previous_warnings(tmp_path, capsys):
    capture = tmp_path / "capture.pcap"
    wrpcap(str(capture), [IP(src="192.0.2.10", dst="192.0.2.20") / UDP(sport=40000, dport=8000)])
    previous = _write(tmp_path, "previous.json", [_device("Previous capture was incomplete.")])
    rc = main(["analyze", str(capture), "--no-scan", "--device", "192.0.2.10",
               "--compare", previous, "--out", str(tmp_path / "report.html")])
    captured = capsys.readouterr()
    assert rc in (0, 1)
    assert "warning: earlier audit: Previous capture was incomplete." in captured.out
