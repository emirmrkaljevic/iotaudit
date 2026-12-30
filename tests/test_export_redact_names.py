"""Redacted exports hide identifying details inside device name fields."""

import copy
import csv
import io
import json

import pytest

from iotaudit.cli import main
from iotaudit.ha import ha_summary, redact_summary


def _devices():
    return [
        {"ip": "192.0.2.1", "mac": "02:00:00:00:00:ab", "hostname": "nursery-phone",
         "looks_like": "Android phone (hostname nursery-phone)", "grade": "A"},
        {"ip": "192.0.2.2", "looks_like": "Example family TV (Example Vendor, SSDP)", "grade": "B"},
        {"ip": "192.0.2.3", "looks_like": "Example bedroom speaker (SSDP)", "grade": "A"},
        {"ip": "192.0.2.4", "looks_like": "Example home controller (HTTP title)", "grade": "A"},
        {"ip": "192.0.2.5", "looks_like": "Tuya device (LAN broadcast, gwId=example12345)", "grade": "A"},
        {"ip": "192.0.2.6", "looks_like": "Seen near NURSERY-PHONE, 192.0.2.60 and fd00::6", "grade": "A"},
        {"ip": "192.0.2.7", "mac": "02:00:00:00:00:cd",
         "looks_like": "Adapter 0200000000cd", "grade": "A"},
        {"ip": "192.0.2.8", "vendor": "Example Vendor", "grade": "A"},
        {"ip": "192.0.2.9", "grade": "A"},
    ]


SECRETS = [
    "nursery-phone", "NURSERY-PHONE", "Example family TV", "Example bedroom speaker",
    "Example home controller", "example12345", "192.0.2.", "fd00::6", "0200000000cd",
]


@pytest.mark.parametrize("fmt", ["ha", "csv", "md"])
def test_redacted_export_hides_identifiers_in_names(tmp_path, capsys, fmt):
    audit = tmp_path / "audit.json"
    audit.write_text(json.dumps(_devices()), encoding="utf-8")
    assert main(["export", str(audit), "--format", fmt, "--redact"]) == 0
    out = capsys.readouterr().out
    for secret in SECRETS:
        assert secret not in out
    assert "Example Vendor" in out
    assert "Android phone" in out
    if fmt == "csv":
        rows = list(csv.DictReader(io.StringIO(out)))
        assert len(rows) == 9
        assert rows[-1]["name"] == "device 9"


def test_export_without_redaction_keeps_names(tmp_path, capsys):
    audit = tmp_path / "audit.json"
    audit.write_text(json.dumps(_devices()), encoding="utf-8")
    assert main(["export", str(audit)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert [row["name"] for row in out["device_list"]][:2] == [
        "Android phone (hostname nursery-phone)", "Example family TV (Example Vendor, SSDP)",
    ]


def test_redacted_summary_does_not_change_original():
    devices = _devices()
    summary = ha_summary(devices)
    before = copy.deepcopy((summary, devices))
    out = redact_summary(summary, devices)
    assert (summary, devices) == before
    assert all(row["ip"] is None for row in out["device_list"])
    assert out["worst_grade"] == summary["worst_grade"]


def test_redacted_summary_without_device_details():
    summary = {"device_list": [
        {"name": "printer (hostname example-printer)", "ip": "192.0.2.1"},
        {"name": "Camera 192.0.2.1 and [2001:db8::1]:443", "ip": "192.0.2.2"},
        {"name": "unknown", "ip": None},
    ]}
    names = [row["name"] for row in redact_summary(summary)["device_list"]]
    assert names[0] == "printer (hostname device 1)"
    assert "192.0.2.1" not in names[1]
    assert "2001:db8::1" not in names[1]
    assert names[2] == "unknown"
