"""Saved audits are read and checked consistently by every command."""

import json

import pytest

from iotaudit.cli import main

DEVICE = {
    "ip": "192.0.2.10",
    "hostname": "kitchen-camera",
    "grade": "A",
    "score": 100,
    "findings": [],
    "destinations": [],
    "dns_queries": ["api.example.com"],
}


def _save(tmp_path, data, bom=False):
    path = tmp_path / "audit.json"
    path.write_text(json.dumps(data), encoding="utf-8-sig" if bom else "utf-8")
    return path


@pytest.mark.parametrize("wrapped", [False, True])
@pytest.mark.parametrize("bad", [1, "oops", None, []])
@pytest.mark.parametrize("redact", [False, True])
def test_report_refuses_non_object_devices(tmp_path, capsys, wrapped, bad, redact):
    devices = [DEVICE, bad]
    src = _save(tmp_path, {"devices": devices} if wrapped else devices)
    out = tmp_path / "report.html"
    out.write_text("previous report", encoding="utf-8")
    args = ["report", str(src), "--out", str(out)] + (["--redact"] if redact else [])
    assert main(args) == 1
    assert "device 2 is not an object" in capsys.readouterr().err
    assert out.read_text(encoding="utf-8") == "previous report"


@pytest.mark.parametrize("redact", [False, True])
def test_report_renders_single_device(tmp_path, redact):
    src = _save(tmp_path, DEVICE)
    out = tmp_path / "report.html"
    args = ["report", str(src), "--out", str(out)] + (["--redact"] if redact else [])
    assert main(args) == 0
    html = out.read_text(encoding="utf-8")
    assert "<html" in html.lower()
    if redact:
        assert "192.0.2.10" not in html
        assert "kitchen-camera" not in html
    else:
        assert "192.0.2.10" in html
        assert "kitchen-camera" in html


def test_all_commands_read_utf8_bom(tmp_path, capsys):
    src = _save(tmp_path, {"devices": [DEVICE]}, bom=True)
    report = tmp_path / "report.html"
    assert main(["report", str(src), "--out", str(report)]) == 0
    redacted_report = tmp_path / "redacted.html"
    assert main(["report", str(src), "--redact", "--out", str(redacted_report)]) == 0
    assert main(["redact", str(src), "--out", str(tmp_path / "redacted.json")]) == 0
    assert main(["export", str(src), "--out", str(tmp_path / "summary.json")]) == 0
    assert main(["diff", str(src), str(src)]) == 0
    assert main(["profile", "export", str(src), "1", "--out", str(tmp_path / "p.yaml")]) == 0
    assert "error:" not in capsys.readouterr().err


def test_bom_inside_json_is_still_refused(tmp_path, capsys):
    src = tmp_path / "audit.json"
    src.write_text("[\ufeff]", encoding="utf-8-sig")
    assert main(["export", str(src)]) == 1
    assert "not JSON" in capsys.readouterr().err


def test_html_report_with_bom_can_be_read(tmp_path):
    src = tmp_path / "report.saved"
    src.write_text("<html><body>report</body></html>", encoding="utf-8-sig")
    from iotaudit.cli import _html_for_report_input

    assert _html_for_report_input(src) == "<html><body>report</body></html>"
