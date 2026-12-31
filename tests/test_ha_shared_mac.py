"""Summary exports keep a separate comparison status for each current device."""

from __future__ import annotations

from iotaudit.diff import audit_from_devices, diff_audits
from iotaudit.ha import ha_summary

ROUTER = "d8:1f:12:00:00:01"
OTHER = "d8:1f:12:00:00:02"


def _dev(ip, mac=ROUTER, grade="A"):
    return {"ip": ip, "mac": mac, "grade": grade, "vendor": "Example"}


def _summary(old, new):
    diff = diff_audits(audit_from_devices(old), audit_from_devices(new))
    return ha_summary(new, diff)


def _status(summary):
    return [(row["ip"], row["status"], row["changed"]) for row in summary["device_list"]]


def test_devices_behind_one_mac_keep_their_own_status():
    old = [_dev("192.0.2.1"), _dev("192.0.2.2")]
    new = [_dev("192.0.2.1"), _dev("192.0.2.2", grade="F")]
    summary = _summary(old, new)
    assert _status(summary) == [("192.0.2.1", "unchanged", False), ("192.0.2.2", "changed", True)]
    assert summary["changed"] == 1


def test_disappeared_device_status_is_not_given_to_current_devices():
    old = [_dev("192.0.2.1"), _dev("192.0.2.2")]
    new = [_dev("192.0.2.2"), _dev("192.0.2.3")]
    summary = _summary(old, new)
    assert _status(summary) == [("192.0.2.2", "unchanged", False), ("192.0.2.3", "new", True)]
    assert summary["gone"] == 1
    assert summary["changed"] == 2


def test_device_matched_by_mac_when_address_differs():
    diff = {"devices": [{"status": "unchanged", "ip": "192.0.2.9", "mac": ROUTER}]}
    assert _status(ha_summary([_dev("192.0.2.1")], diff)) == [("192.0.2.1", "unchanged", False)]


def test_missing_mac_falls_back_to_address():
    summary = _summary([_dev("192.0.2.1")], [_dev("192.0.2.1", mac=None)])
    assert _status(summary) == [("192.0.2.1", "unchanged", False)]
    summary = _summary([_dev("192.0.2.1", mac=None)], [_dev("192.0.2.1", mac=None)])
    assert _status(summary) == [("192.0.2.1", "unchanged", False)]


def test_address_fallback_does_not_use_a_different_hardware_address():
    diff = {"devices": [{"status": "unchanged", "ip": "192.0.2.1", "mac": OTHER}]}
    assert _status(ha_summary([_dev("192.0.2.1", ROUTER)], diff)) == [("192.0.2.1", "new", True)]
