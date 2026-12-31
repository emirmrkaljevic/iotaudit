"""Comparing audits keeps devices that share a MAC address separate."""

import pytest

from iotaudit.diff import audit_from_devices, diff_audits
from iotaudit.ha import ha_summary

ROUTER = "02:00:00:00:00:01"
OTHER = "02:00:00:00:00:02"


def _dev(ip, mac=ROUTER, **kw):
    return {"ip": ip, "mac": mac, "grade": "A", "findings": [], **kw}


def _diff(old, new):
    return diff_audits(audit_from_devices(old), audit_from_devices(new))


def _result(diff):
    return sorted(
        (d.get("old_ip") or "", d.get("new_ip") or "", d["status"])
        for d in diff["devices"]
    )


def test_reordered_devices_sharing_mac_match_by_address():
    old = [_dev("192.0.2.1"), _dev("192.0.2.2"), _dev("192.0.2.3")]
    new = [_dev("192.0.2.3"), _dev("192.0.2.1"), _dev("192.0.2.2", mac="02-00-00-00-00-01")]
    diff = _diff(old, new)
    assert diff["summary"]["unchanged"] == 3
    assert diff["summary"]["matched"] == 3
    assert not diff["security_relevant"]


def test_added_device_sharing_mac_is_new():
    old = [_dev("192.0.2.1")]
    new = [_dev("192.0.2.2", grade="F"), _dev("192.0.2.1")]
    diff = _diff(old, new)
    assert _result(diff) == [
        ("", "192.0.2.2", "new"),
        ("192.0.2.1", "192.0.2.1", "unchanged"),
    ]
    assert diff["security_relevant"]


def test_removed_devices_sharing_mac_are_gone():
    old = [_dev("192.0.2.1"), _dev("192.0.2.2"), _dev("192.0.2.3")]
    new = [_dev("192.0.2.3")]
    diff = _diff(old, new)
    assert _result(diff) == [
        ("192.0.2.1", "", "gone"),
        ("192.0.2.2", "", "gone"),
        ("192.0.2.3", "192.0.2.3", "unchanged"),
    ]
    summary = ha_summary(new, diff)
    assert summary["device_list"][0]["status"] == "unchanged"
    assert summary["gone"] == 2


def test_shared_mac_devices_that_change_address_match_by_hostname():
    old = [
        _dev("192.0.2.1", hostname="camera.example.com"),
        _dev("192.0.2.2", hostname="lamp.example.com"),
    ]
    new = [
        _dev("198.51.100.2", hostname="Lamp.Example.com."),
        _dev("198.51.100.1", hostname="camera.example.com"),
    ]
    diff = _diff(old, new)
    assert _result(diff) == [
        ("192.0.2.1", "198.51.100.1", "changed"),
        ("192.0.2.2", "198.51.100.2", "changed"),
    ]
    assert all(d["matched_by"] == "mac" for d in diff["devices"])


def test_unidentified_replacement_behind_shared_mac_is_new():
    old = [_dev("192.0.2.1"), _dev("192.0.2.2")]
    new = [_dev("192.0.2.2"), _dev("192.0.2.3")]
    diff = _diff(old, new)
    assert _result(diff) == [
        ("", "192.0.2.3", "new"),
        ("192.0.2.1", "", "gone"),
        ("192.0.2.2", "192.0.2.2", "unchanged"),
    ]
    assert diff["security_relevant"]


@pytest.mark.parametrize("named", [False, True])
def test_ambiguous_or_differently_named_shared_devices_are_not_merged(named):
    old = [_dev("192.0.2.1"), _dev("192.0.2.2")]
    new = [_dev("192.0.2.3"), _dev("192.0.2.4")]
    if named:
        old = [_dev("192.0.2.1"), _dev("192.0.2.2", hostname="camera.example.com")]
        new = [_dev("192.0.2.1"), _dev("192.0.2.3", hostname="plug.example.com")]
    diff = _diff(old, new)
    expected = 1 if named else 2
    assert diff["summary"]["new_devices"] == expected
    assert diff["summary"]["gone_devices"] == expected


def test_unique_mac_still_matches_after_address_change():
    old = [_dev("192.0.2.1"), _dev("192.0.2.2", mac=OTHER)]
    new = [_dev("192.0.2.2"), _dev("192.0.2.1", mac=OTHER)]
    diff = _diff(old, new)
    assert _result(diff) == [
        ("192.0.2.1", "192.0.2.2", "changed"),
        ("192.0.2.2", "192.0.2.1", "changed"),
    ]
