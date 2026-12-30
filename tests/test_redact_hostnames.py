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
        "summary": "host-1 and host-1 and host-1",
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


def test_short_and_local_forms_share_one_label():
    out = redact_audit([
        {"hostname": "kitchen-cam.local", "dns_queries": ["kitchen-cam", "KITCHEN-CAM.local", "kitchen-cam.lan"]},
        {"hostname": "hall-plug", "dns_queries": ["hall-plug.local", "hall-plug"]},
        {"hostname": "tv.local", "summary": "SmartTV and tv, activity"},
    ])
    assert out[0]["dns_queries"] == ["host-1", "host-1", "host-1.lan"]
    assert out[1]["dns_queries"] == ["host-2", "host-2"]
    assert out[2]["summary"] == "SmartTV and host-3, activity"


def test_explicit_names_take_priority_over_derived_forms():
    out = redact_audit([
        {"hostname": "office.local", "summary": "office.local"},
        {"hostname": "office", "summary": "office"},
    ])
    assert out[0]["summary"] == out[0]["hostname"] == "host-1"
    assert out[1]["summary"] == out[1]["hostname"] == "host-2"


def test_local_domains_of_neighbouring_devices_are_redacted():
    out = redact_audit([{
        "hostname": "kitchen-cam",
        "dns_queries": [
            "kitchen-cam.local",
            "nursery-camera.local",
            "study-nas.home.arpa",
            "_http._tcp.local",
            "office printer._ipp._tcp.local",
            "api.example.com",
            "local.example.com",
        ],
        "lan_peers": [{"ip": "192.168.0.60", "domains": ["NURSERY-CAMERA.local"]}],
        "summary": "Nursery-Camera and office printer responded",
    }])[0]
    assert out["hostname"] == "host-1"
    assert out["dns_queries"] == [
        "host-1", "host-2", "host-3", "_http._tcp.local",
        "host-4._ipp._tcp.local", "api.example.com", "local.example.com",
    ]
    assert out["lan_peers"][0]["domains"] == ["host-2"]
    assert out["summary"] == "host-2 and host-4 responded"
