"""redact refuses JSON files that are not audits instead of reporting success."""

from __future__ import annotations

import json

from iotaudit import cli


def _write(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _redact(path, out, capsys):
    code = cli.main(["redact", str(path), "--out", str(out)])
    return code, capsys.readouterr()


def test_object_without_devices_is_refused(tmp_path, capsys):
    src = _write(tmp_path, "settings.json", {"theme": "dark"})
    out = tmp_path / "out.json"
    code, cap = _redact(src, out, capsys)
    assert code == 1
    assert "object with a devices list" in cap.err
    assert not out.exists()
    assert "Redacted copy written" not in cap.out


def test_devices_that_is_not_a_list_is_refused(tmp_path, capsys):
    src = _write(tmp_path, "audit.json", {"devices": 3})
    out = tmp_path / "out.json"
    code, _ = _redact(src, out, capsys)
    assert code == 1
    assert not out.exists()


def test_device_that_is_not_an_object_is_refused(tmp_path, capsys):
    src = _write(tmp_path, "audit.json", {"devices": [{"ip": "192.168.0.50"}, "oops"]})
    out = tmp_path / "out.json"
    code, cap = _redact(src, out, capsys)
    assert code == 1
    assert "device 2 is not an object" in cap.err
    assert not out.exists()


def test_single_device_object_is_still_redacted(tmp_path, capsys):
    src = _write(tmp_path, "device.json", {"ip": "192.168.0.52", "findings": []})
    out = tmp_path / "out.json"
    code, _ = _redact(src, out, capsys)
    assert code == 0
    assert "192.168.0.52" not in out.read_text(encoding="utf-8")


def test_valid_audit_is_still_redacted(tmp_path, capsys):
    src = _write(tmp_path, "audit.json", {"devices": [{"ip": "192.168.0.50", "mac": "d8:1f:12:00:00:01",
                                                        "findings": [], "destinations": []}]})
    out = tmp_path / "out.json"
    code, cap = _redact(src, out, capsys)
    assert code == 0
    assert "Redacted copy written" in cap.out
    text = out.read_text(encoding="utf-8")
    assert "192.168.0.50" not in text and "d8:1f:12:00:00:01" not in text


def test_plain_device_list_is_still_redacted(tmp_path, capsys):
    src = _write(tmp_path, "audit.json", [{"ip": "192.168.0.51", "findings": []}])
    code, _ = _redact(src, tmp_path / "out.json", capsys)
    assert code == 0


def test_report_uses_the_same_wording_for_an_object_without_devices(tmp_path, capsys):
    src = _write(tmp_path, "settings.json", {"theme": "dark"})
    code = cli.main(["report", str(src), "--out", str(tmp_path / "r.html")])
    assert code == 1
    assert "object with a devices list" in capsys.readouterr().err
