"""Redaction of URL-encoded addresses and IPv6 addresses next to colons."""

from urllib.parse import quote

import pytest

from iotaudit.redact import redact_audit


@pytest.mark.parametrize("address", [
    "192.0.2.10",
    "2001:db8::10",
    "2001:DB8:0:0:0:0:0:10",
    "fd00::10",
    "FE80::10%wlan0",
])
def test_url_encoded_addresses_share_the_plain_address_label(address):
    plain = address.split("%", 1)[0]
    encoded = "url=https%3A%2F%2F" + quote(address, safe="") + "%2Fstatus%3Fa%3D1"
    out = redact_audit([{
        "ip": plain,
        "detail": encoded,
        quote("https://" + plain + "/", safe=""): 1,
    }])[0]
    assert out["ip"] == "lan-1"
    assert out["detail"] == "url=https%3A%2F%2Flan-1%2Fstatus%3Fa%3D1"
    assert out["https%3A%2F%2Flan-1%2F"] == 1


@pytest.mark.parametrize(("text", "expected"), [
    ("ip:FD00::1", "ip:lan-1"),
    ("peer:fd00::1/64", "peer:lan-1/64"),
    ("Found fd00::1:", "Found lan-1:"),
    ("fd00:::", "lan-1:"),
    ("fd00::1%wlan0:", "lan-1:"),
    ("src:fd00::1:dst", "src:lan-1:dst"),
    ("host:::1", "host:lan-1"),
    ("12:34:56:", "12:34:56:"),
    ("2026-12-30T08:31:50+01:00", "2026-12-30T08:31:50+01:00"),
])
def test_ipv6_next_to_labels_and_punctuation(text, expected):
    assert redact_audit([{"detail": text}])[0]["detail"] == expected


def test_encoded_mac_also_hides_compact_repetition():
    out = redact_audit([{
        "detail": "mac%3D02%3A00%3A00%3A00%3A00%3AAB",
        "other": "device_0200000000AB",
    }])[0]
    assert out == {
        "detail": "mac%3D02:00:00:00:00:01",
        "other": "device_02:00:00:00:00:01",
    }


def test_encoded_reverse_dns_name():
    out = redact_audit([{
        "ip": "192.0.2.10",
        "detail": "https%3A%2F%2F10%2E2%2E0%2E192%2Ein-addr%2Earpa%2F",
    }])[0]
    assert out["detail"] == "https%3A%2F%2Flan-1%2F"


@pytest.mark.parametrize("text", [
    "https%3A%2F%2Fapi.example.com%2Fa%3Fb%3D1",
    "100% done, %zz, %2",
    "time%3D12%3A34%3A56",
])
def test_unrelated_encoded_text_is_preserved(text):
    assert redact_audit([{"detail": text}])[0]["detail"] == text
