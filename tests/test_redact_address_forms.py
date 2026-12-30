"""Redaction of addresses joined to other text or written without MAC separators."""

from iotaudit.redact import redact_audit


def test_addresses_next_to_underscores_are_redacted():
    out = redact_audit([{
        "ip": "192.168.0.50",
        "mac": "d8:1f:12:00:00:01",
        "detail": "ip_192.168.0.50_backup mac_D8-1F-12-00-00-01",
    }])[0]
    assert out["detail"] == "ip_lan-1_backup mac_02:00:00:00:00:01"


def test_known_mac_is_hidden_in_compact_and_dotted_forms():
    out = redact_audit([{
        "evidence": [
            "shellyplus1-D81F12000001",
            "ESP_d81f12000001",
            "d81f.1200.0001",
            "0123456789ab",
            "ffd81f12000001ff",
        ],
        "mac": "d8:1f:12:00:00:01",
    }])[0]
    mac = "02:00:00:00:00:01"
    assert out["mac"] == mac
    assert out["evidence"] == [
        f"shellyplus1-{mac}", f"ESP_{mac}", mac, "0123456789ab", "ffd81f12000001ff",
    ]


def test_mac_field_stored_without_separators():
    out = redact_audit([{"mac": "D81F12000001", "detail": "D81F12000001"}])[0]
    assert out == {"mac": "02:00:00:00:00:01", "detail": "02:00:00:00:00:01"}
