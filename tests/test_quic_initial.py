"""QUIC Initial packets: the server name inside the encrypted ClientHello.

The two protected packets are the client Initial examples from RFC 9001
appendix A.2 (QUIC v1) and RFC 9369 appendix A.2 (QUIC v2). Both carry a
ClientHello for example.com.
"""

from __future__ import annotations

import ipaddress

import pytest
from scapy.all import IP, UDP, Ether, Raw
from scapy.utils import wrpcap

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from iotaudit import capture  # noqa: E402
from iotaudit.analyze import build_devices, to_dict  # noqa: E402
from iotaudit.capture import Collector, from_pcap, parse_client_hello  # noqa: E402
from iotaudit.quic import InitialReader, client_initial_keys  # noqa: E402

DEV = "192.0.2.10"
MAC = "02:00:00:00:00:10"
CLOUD = "203.0.113.40"
DCID = bytes.fromhex("8394c8f03e515708")

RFC9001_CLIENT_INITIAL = bytes.fromhex(
    "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c"
    "0bab7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c"
    "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89"
    "eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208"
    "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e"
    "610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db"
    "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7"
    "961b7f25a9323851f681d582363aa5f89937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556"
    "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7"
    "fe942b330407abf82a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00"
    "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf"
    "330f2c603a9d48c0fcb5699dbfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd"
    "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff2"
    "8f5b766953334113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd"
    "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accd"
    "d5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e"
    "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a07"
    "1b851e6c239052172f296bfb5e72404790a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2"
    "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f355e12d439ff150aab7613499d"
    "bd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e"
    "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723"
    "c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab"
    "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905dd"
    "f3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064"
    "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934"
)
RFC9369_CLIENT_INITIAL = bytes.fromhex(
    "d76b3343cf088394c8f03e5157080000449ea0c95e82ffe67b6abcdb4298b485dd04de806071bf03dceebfa162e75d6c"
    "96058bdbfb127cdfcbf903388e99ad049f9a3dd4425ae4d0992cfff18ecf0fdb5a842d09747052f17ac2053d21f57c5d"
    "250f2c4f0e0202b70785b7946e992e58a59ac52dea6774d4f03b55545243cf1a12834e3f249a78d395e0d18f4d766004"
    "f1a2674802a747eaa901c3f10cda5500cb9122faa9f1df66c392079a1b40f0de1c6054196a11cbea40afb6ef5253cd68"
    "18f6625efce3b6def6ba7e4b37a40f7732e093daa7d52190935b8da58976ff3312ae50b187c1433c0f028edcc4c2838b"
    "6a9bfc226ca4b4530e7a4ccee1bfa2a3d396ae5a3fb512384b2fdd851f784a65e03f2c4fbe11a53c7777c023462239dd"
    "6f7521a3f6c7d5dd3ec9b3f233773d4b46d23cc375eb198c63301c21801f6520bcfb7966fc49b393f0061d974a2706df"
    "8c4a9449f11d7f3d2dcbb90c6b877045636e7c0c0fe4eb0f697545460c806910d2c355f1d253bc9d2452aaa549e27a1f"
    "ac7cf4ed77f322e8fa894b6a83810a34b361901751a6f5eb65a0326e07de7c1216ccce2d0193f958bb3850a833f7ae43"
    "2b65bc5a53975c155aa4bcb4f7b2c4e54df16efaf6ddea94e2c50b4cd1dfe06017e0e9d02900cffe1935e0491d77ffb4"
    "fdf85290fdd893d577b1131a610ef6a5c32b2ee0293617a37cbb08b847741c3b8017c25ca9052ca1079d8b78aebd4787"
    "6d330a30f6a8c6d61dd1ab5589329de714d19d61370f8149748c72f132f0fc99f34d766c6938597040d8f9e2bb522ff9"
    "9c63a344d6a2ae8aa8e51b7b90a4a806105fcbca31506c446151adfeceb51b91abfe43960977c87471cf9ad4074d30e1"
    "0d6a7f03c63bd5d4317f68ff325ba3bd80bf4dc8b52a0ba031758022eb025cdd770b44d6d6cf0670f4e990b22347a7db"
    "848265e3e5eb72dfe8299ad7481a408322cac55786e52f633b2fb6b614eaed18d703dd84045a274ae8bfa73379661388"
    "d6991fe39b0d93debb41700b41f90a15c4d526250235ddcd6776fc77bc97e7a417ebcb31600d01e57f32162a8560cacc"
    "7e27a096d37a1a86952ec71bd89a3e9a30a2a26162984d7740f81193e8238e61f6b5b984d4d3dfa033c1bb7e4f0037fe"
    "bf406d91c0dccf32acf423cfa1e7071010d3f270121b493ce85054ef58bada42310138fe081adb04e2bd901f2f13458b"
    "3d6758158197107c14ebb193230cd1157380aa79cae1374a7c1e5bbcb80ee23e06ebfde206bfb0fcbc0edc4ebec30966"
    "1bdd908d532eb0c6adc38b7ca7331dce8dfce39ab71e7c32d318d136b6100671a1ae6a6600e3899f31f0eed19e3417d1"
    "34b90c9058f8632c798d4490da4987307cba922d61c39805d072b589bd52fdf1e86215c2d54e6670e07383a27bbffb5a"
    "ddf47d66aa85a0c6f9f32e59d85a44dd5d3b22dc2be80919b490437ae4f36a0ae55edf1d0b5cb4e9a3ecabee93dfc6e3"
    "8d209d0fa6536d27a5d6fbb17641cde27525d61093f1b28072d111b2b4ae5f89d5974ee12e5cf7d5da4d6a31123041f3"
    "3e61407e76cffcdcfd7e19ba58cf4b536f4c4938ae79324dc402894b44faf8afbab35282ab659d13c93f70412e85cb19"
    "9a37ddec600545473cfb5a05e08d0b209973b2172b4d21fb69745a262ccde96ba18b2faa745b6fe189cf772a9f84cbfc"
)


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private", lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def test_initial_keys_match_rfc_9001():
    key, iv, hp = client_initial_keys(1, DCID)
    assert key.hex() == "1f369613dd76d5467730efcbe3b1a22d"
    assert iv.hex() == "fa044b2f42a3fd3b46fb255c"
    assert hp.hex() == "9f50449e04a0e810283a1e9933adedd2"
    assert client_initial_keys(0x0A0A0A0A, DCID) is None


@pytest.mark.parametrize("packet", [RFC9001_CLIENT_INITIAL, RFC9369_CLIENT_INITIAL], ids=["v1", "v2"])
def test_rfc_client_initial_gives_the_server_name(packet):
    hello = InitialReader().feed(("a", 1, "b", 443), packet)
    assert parse_client_hello(hello) == ("TLS1.3", "example.com")


def _varint(n: int) -> bytes:
    return (0x4000 | n).to_bytes(2, "big")


def _protect(frames: bytes, pn: int, dcid: bytes = DCID) -> bytes:
    """Build one client Initial (QUIC v1) around the given frames."""
    key, iv, hp = client_initial_keys(1, dcid)
    pn_bytes = pn.to_bytes(4, "big")
    header = (bytes([0xC3]) + (1).to_bytes(4, "big") + bytes([len(dcid)]) + dcid + b"\x00" + b"\x00"
              + _varint(len(frames) + 4 + 16) + pn_bytes)
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big"), strict=False))
    sealed = AESGCM(key).encrypt(nonce, frames, header)
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sealed[:16]) + enc.finalize()
    first = header[0] ^ (mask[0] & 0x0F)
    at = len(header) - 4
    masked_pn = bytes(b ^ m for b, m in zip(pn_bytes, mask[1:5], strict=False))
    return bytes([first]) + header[1:at] + masked_pn + sealed


def _hello(sni: str, filler: int) -> bytes:
    name = sni.encode()
    exts = (b"\x00\x15" + filler.to_bytes(2, "big") + b"\x00" * filler
            + b"\x00\x00" + (len(name) + 5).to_bytes(2, "big") + (len(name) + 3).to_bytes(2, "big")
            + b"\x00" + len(name).to_bytes(2, "big") + name
            + b"\x00\x2b\x00\x03\x02\x03\x04")
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
            + len(exts).to_bytes(2, "big") + exts)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def _crypto(offset: int, data: bytes) -> bytes:
    return b"\x06" + _varint(offset) + _varint(len(data)) + data


def _udp(payload: bytes, sport: int = 50000) -> Ether:
    return (Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=CLOUD)
            / UDP(sport=sport, dport=443) / Raw(payload))


def _dest(tmp_path, pkts):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), pkts)
    col = from_pcap(str(path), Collector([DEV]))
    dev = next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)
    return {d["ip"]: d for d in dev["destinations"]}[CLOUD]


def test_quic_destination_gets_its_name(tmp_path):
    dest = _dest(tmp_path, [_udp(RFC9001_CLIENT_INITIAL)])
    assert dest["domains"] == ["example.com"]
    assert dest["tls_versions"] == ["TLS1.3"]
    assert dest["encryption_kind"] == "tls"


def test_hello_split_over_two_initials_in_reverse_order(tmp_path):
    hello = _hello("media.device.example.com", 1500)
    cut = 1100
    first = _protect(_crypto(0, hello[:cut]), pn=0)
    second = _protect(_crypto(cut, hello[cut:]) + b"\x00" * 50, pn=1)
    dest = _dest(tmp_path, [_udp(second), _udp(first)])
    assert dest["domains"] == ["media.device.example.com"]


def test_coalesced_initials_in_one_datagram():
    hello = _hello("hub.device.example.com", 600)
    both = _protect(_crypto(0, hello[:400]), pn=0) + _protect(b"\x02\x00\x00\x00\x00" + _crypto(400, hello[400:]), pn=1)
    out = InitialReader().feed(("a", 1, "b", 443), both)
    assert parse_client_hello(out) == ("TLS1.3", "hub.device.example.com")


def test_other_udp_is_left_alone(tmp_path):
    junk = bytes([0xC0]) + (1).to_bytes(4, "big") + b"\x08" + DCID + b"\x00\x00\x44\x9e" + b"\x5a" * 1200
    reader = InitialReader()
    assert reader.feed(("a", 1, "b", 443), junk) is None
    assert reader.feed(("a", 1, "b", 443), b"\xff") is None
    assert reader.feed(("a", 1, "b", 443), RFC9001_CLIENT_INITIAL[:60]) is None
    dest = _dest(tmp_path, [_udp(junk)])
    assert dest["domains"] == []


def test_pending_connections_are_bounded():
    reader = InitialReader(max_pending=4)
    part = _protect(_crypto(0, _hello("x.device.example.com", 1500)[:900]), pn=0)
    for port in range(10):
        assert reader.feed(("a", port, "b", 443), part) is None
    assert len(reader._pending) == 4


def test_without_cryptography_quic_names_are_skipped(monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "cryptography", None)
    assert InitialReader().feed(("a", 1, "b", 443), RFC9001_CLIENT_INITIAL) is None
