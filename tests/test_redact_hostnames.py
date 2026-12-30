"""Hostname redaction across spelling variants and neighbouring devices."""

from iotaudit.redact import redact_audit


def test_hostnames_are_redacted_regardless_of_case():
    data = [
        {
            "hostname": "Kitchen-Cam",
            "summary": "Kitchen-Cam and KITCHEN-CAM and kitchen-cam.local",
            "KITCHEN-CAM extra": 1,
        },
        {"hostname": "kitchen-cam", "summary": "seen with Kitchen-Cam"},
        {"hostname": "other-plug"},
    ]
    out = redact_audit(data)
    assert out[0] == {
        "hostname": "host-1",
        "summary": "host-1 and host-1 and host-1.local",
        "host-1 extra": 1,
    }
    assert out[1] == {"hostname": "host-1", "summary": "seen with host-1"}
    assert out[2]["hostname"] == "host-2"


def test_hostname_with_regex_characters_and_placeholder_text():
    out = redact_audit([
        {"hostname": "tv (room)", "summary": "TV (ROOM) and tv room"},
        {"hostname": "host", "summary": "host"},
    ])
    assert out[0]["summary"] == "host-1 and tv room"
    assert out[1]["summary"] == "host-2"
