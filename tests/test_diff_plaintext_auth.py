"""Track new and resolved plaintext credential exposures in iotaudit diff."""

from __future__ import annotations

from iotaudit.diff import audit_from_devices, diff_audits, format_diff


def _dev(findings=None, destinations=None, grade="B"):
    return {
        "ip": "192.0.2.10",
        "mac": "02:00:00:00:00:10",
        "vendor": "Example Vendor",
        "grade": grade,
        "verdict": "Grade B",
        "destinations": destinations or [],
        "findings": findings or [],
    }


def test_diff_flags_new_plaintext_credential_exposure_as_security_relevant():
    old = audit_from_devices([_dev()])
    new = audit_from_devices([
        _dev(
            findings=[{
                "severity": "high",
                "title": "Credentials sent unencrypted",
                "category": "credential",
                "evidence": {"methods": ["MQTT username and password"], "lan": True},
            }],
        )
    ])
    res = diff_audits(old, new)
    assert res["security_relevant"] is True
    dev = res["devices"][0]
    assert dev["status"] == "changed"
    assert dev["new_plaintext_auth"] == ["MQTT username and password"]
    assert "new_plaintext_auth" in dev["reasons"]
    text = format_diff(res)
    assert "New plaintext credential exposure: MQTT username and password." in text


def test_diff_reports_resolved_plaintext_credential_exposure_without_security_alert():
    old = audit_from_devices([
        _dev(
            findings=[{
                "severity": "high",
                "title": "Credentials sent unencrypted",
                "category": "credential",
                "evidence": {"methods": ["HTTP Basic"]},
            }],
            grade="D",
        )
    ])
    new = audit_from_devices([_dev(grade="B")])
    res = diff_audits(old, new)
    assert res["security_relevant"] is False
    dev = res["devices"][0]
    assert dev["status"] == "changed"
    assert dev["gone_plaintext_auth"] == ["HTTP Basic"]
    text = format_diff(res)
    assert "Plaintext credential exposure gone: HTTP Basic." in text
