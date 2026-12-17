"""Encrypted Client Hello: the name in the outer hello may be a public front name."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.all import IP, TCP, UDP, Ether, Raw
from scapy.utils import wrpcap

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, client_hello_fields, from_pcap, parse_client_hello
from iotaudit.enrich import ech_summary, is_ech_public_name
from iotaudit.grading import findings_for
from iotaudit.models import Destination, Device
from iotaudit.report import render_html

DEV = "192.0.2.10"
MAC = "02:00:00:00:00:10"
CLOUD = "203.0.113.50"
PUBLIC = "cloudflare-ech.com"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private", lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _ext(etype: int, body: bytes) -> bytes:
    return etype.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body


def _ech_body(kind: int = 0) -> bytes:
    if kind == 1:  # inner: the type byte only
        return b"\x01"
    enc = b"\x22" * 32
    payload = b"\x33" * 200
    # type outer, cipher suite (HKDF-SHA256, AES-128-GCM), config id, enc, payload
    return (b"\x00" + b"\x00\x01\x00\x01" + b"\x07" + len(enc).to_bytes(2, "big") + enc
            + len(payload).to_bytes(2, "big") + payload)


def _exts(sni: str | None, ech: int | None, pad: int = 0) -> bytes:
    out = b""
    if pad:
        out += _ext(21, b"\x00" * pad)
    if sni:
        name = sni.encode()
        out += _ext(0, (len(name) + 3).to_bytes(2, "big") + b"\x00" + len(name).to_bytes(2, "big") + name)
    out += _ext(43, b"\x02\x03\x04")
    if ech is not None:
        out += _ext(0xFE0D, _ech_body(ech))
    return out


def _handshake(sni: str | None, ech: int | None = 0, pad: int = 0) -> bytes:
    exts = _exts(sni, ech, pad)
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
            + len(exts).to_bytes(2, "big") + exts)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def _record(sni: str | None, ech: int | None = 0, pad: int = 0) -> bytes:
    hs = _handshake(sni, ech, pad)
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def _tcp(payload: bytes, sport: int = 40000, seq: int = 1) -> Ether:
    return (Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=CLOUD)
            / TCP(sport=sport, dport=443, flags="PA", seq=seq) / Raw(payload))


def _device(tmp_path, pkts):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), pkts)
    col = from_pcap(str(path), Collector([DEV]))
    return next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)


def _dest(dev):
    return {d["ip"]: d for d in dev["destinations"]}[CLOUD]


def test_outer_ech_extension_is_detected():
    fields = client_hello_fields(_record(PUBLIC))
    assert fields == {"version": "TLS1.3", "sni": PUBLIC, "ech": True}
    assert parse_client_hello(_record(PUBLIC)) == ("TLS1.3", PUBLIC)


def test_hello_without_ech_or_with_inner_type_is_not_flagged():
    assert client_hello_fields(_record("api.example.com", ech=None))["ech"] is False
    # The inner type only belongs inside the encrypted hello, never in a visible one.
    assert client_hello_fields(_record("api.example.com", ech=1))["ech"] is False
    assert client_hello_fields(b"\x17\x03\x03\x00\x10" + b"\x00" * 60) is None


def test_known_public_name_is_reported_as_not_the_destination(tmp_path):
    dest = _dest(_device(tmp_path, [_tcp(_record(PUBLIC))]))
    assert dest["domains"] == [PUBLIC]
    assert dest["ech"]["outer_names"] == [PUBLIC]
    assert dest["ech"]["public_names"] == [PUBLIC]
    assert dest["ech"]["note"] == (
        "Encrypted Client Hello (ECH) in use: cloudflare-ech.com is the provider's shared public "
        "name, not the real destination. The real server name is encrypted.")


def test_unknown_name_with_ech_is_hedged(tmp_path):
    dest = _dest(_device(tmp_path, [_tcp(_record("front.example.net"))]))
    assert dest["ech"]["public_names"] == []
    note = dest["ech"]["note"]
    assert "(front.example.net) may be only the provider's public name" in note
    assert "placeholder" in note and "the name shown is the real one" in note


def test_plain_hello_has_no_ech_entry(tmp_path):
    dest = _dest(_device(tmp_path, [_tcp(_record("api.example.com", ech=None))]))
    assert dest["ech"] is None
    assert "ECH" not in render_html([_device(tmp_path, [_tcp(_record("api.example.com", ech=None))])])


def test_ech_extension_in_the_second_segment_is_found(tmp_path):
    hello = _record(PUBLIC, pad=1500)
    pkts = [_tcp(hello[:1448]), _tcp(hello[1448:], seq=1 + 1448)]
    assert client_hello_fields(hello[:1448])["ech"] is False
    dest = _dest(_device(tmp_path, pkts))
    assert dest["ech"]["public_names"] == [PUBLIC]


def test_report_shows_the_ech_note(tmp_path):
    dev = _device(tmp_path, [_tcp(_record(PUBLIC))])
    html = render_html([dev])
    assert '<span class="tag">ECH</span>' in html
    assert "provider&#39;s shared public name" in html or "provider's shared public name" in html


def test_ech_over_quic_is_detected(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from iotaudit.quic import client_initial_keys

    dcid = bytes.fromhex("0102030405060708")
    hs = _handshake(PUBLIC)
    frames = b"\x06\x00" + (0x4000 | len(hs)).to_bytes(2, "big") + hs
    frames += b"\x00" * (1100 - len(frames))
    key, iv, hp = client_initial_keys(1, dcid)
    pn = 0
    header = (b"\xc3" + (1).to_bytes(4, "big") + bytes([len(dcid)]) + dcid + b"\x00" + b"\x00"
              + (0x4000 | (len(frames) + 4 + 16)).to_bytes(2, "big") + pn.to_bytes(4, "big"))
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big"), strict=False))
    sealed = AESGCM(key).encrypt(nonce, frames, header)
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sealed[:16]) + enc.finalize()
    at = len(header) - 4
    packet = (bytes([header[0] ^ (mask[0] & 0x0F)]) + header[1:at]
              + bytes(b ^ m for b, m in zip(header[at:], mask[1:5], strict=False)) + sealed)
    pkt = (Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=CLOUD)
           / UDP(sport=50000, dport=443) / Raw(packet))
    dest = _dest(_device(tmp_path, [pkt]))
    assert dest["domains"] == [PUBLIC]
    assert dest["ech"]["public_names"] == [PUBLIC]


def test_public_name_matching():
    assert is_ech_public_name("cloudflare-ech.com")
    assert is_ech_public_name("Cloudflare-ECH.com.")
    assert not is_ech_public_name("notcloudflare-ech.com")
    assert not is_ech_public_name(None)


def test_summary_needs_the_extension():
    d = Destination(ip=CLOUD, domains={PUBLIC})
    assert ech_summary(d) is None
    d.ech = True
    assert "may be only the provider's public name" in ech_summary(d)["note"]


def test_unexpected_destination_with_ech_is_low_confidence():
    d = Destination(ip=CLOUD, domains={"front.example.net"}, ports={443}, encryption_kind="tls",
                    encrypted=True, expected=False, ech=True, ech_names={"front.example.net"})
    dev = Device(ip=DEV, profile="Example plug", destinations={CLOUD: d})
    found = [f for f in findings_for(dev) if f["title"] == "Destination not in device profile"]
    assert len(found) == 1
    assert found[0]["confidence"] == "low"
    assert "Encrypted Client Hello" in found[0]["detail"]


def test_known_public_name_does_not_make_a_destination_unexpected(tmp_path):
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    (profiles / "example.yaml").write_text(
        "id: example-plug\nname: Example plug\nmatch:\n  domains: [vendor.example.com]\n"
        "expected_domains: [vendor.example.com]\n", encoding="utf-8")
    vendor = (Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst="203.0.113.60")
              / TCP(sport=40001, dport=443, flags="PA", seq=1) / Raw(_record("api.vendor.example.com", ech=None)))
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [vendor, _tcp(_record(PUBLIC))])
    col = from_pcap(str(path), Collector([DEV]))
    dev = next(to_dict(d) for d in build_devices(col, None, extra_profiles=str(profiles)) if d.ip == DEV)
    assert dev["profile"] == "Example plug"
    assert _dest(dev)["expected"] is None
    assert not [f for f in dev["findings"] if f["title"] == "Destination not in device profile"]
