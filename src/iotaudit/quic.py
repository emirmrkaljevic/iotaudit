"""Server name from QUIC Initial packets (RFC 9000, 9001 and 9369).

A QUIC client's first packets carry the TLS ClientHello, encrypted with keys
that anyone can derive from the packet itself. Nothing secret is involved:
this is the same step a firewall or Wireshark takes to show the server name.
Needs the ``cryptography`` package; without it QUIC names are skipped.
"""

from __future__ import annotations

import hashlib
import hmac

# version -> (initial salt, label prefix, long header type bits of Initial)
_VERSIONS = {
    0x00000001: (bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), b"quic ", 0),
    0x6B3343CF: (bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"), b"quicv2 ", 1),
}
HELLO_MAX = 16384


def _expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00"
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


def client_initial_keys(version: int, dcid: bytes) -> tuple[bytes, bytes, bytes] | None:
    """(key, iv, hp) protecting a client's Initial packets, None for an unknown version."""
    if version not in _VERSIONS:
        return None
    salt, prefix, _ = _VERSIONS[version]
    initial = hmac.new(salt, dcid, hashlib.sha256).digest()
    client = _expand_label(initial, b"client in", 32)
    return (_expand_label(client, prefix + b"key", 16), _expand_label(client, prefix + b"iv", 12),
            _expand_label(client, prefix + b"hp", 16))


def _varint(buf: bytes, i: int) -> tuple[int, int]:
    first = buf[i]
    n = 1 << (first >> 6)
    if i + n > len(buf):
        raise IndexError("varint past end")
    return int.from_bytes(bytes([first & 0x3F]) + buf[i + 1:i + n], "big"), i + n


def _decrypt_initial(pkt: bytes) -> tuple[bytes, bytes, int] | None:
    """(dcid, plaintext frames, packet length) of one client Initial, or None."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if len(pkt) < 7 or not pkt[0] & 0x80:
        return None
    version = int.from_bytes(pkt[1:5], "big")
    if version not in _VERSIONS or (pkt[0] >> 4) & 0x03 != _VERSIONS[version][2]:
        return None
    i = 5
    dcid = pkt[i + 1:i + 1 + pkt[i]]
    i += 1 + pkt[i]
    i += 1 + pkt[i]  # source connection id
    token_len, i = _varint(pkt, i)
    i += token_len
    length, pn_at = _varint(pkt, i)
    end = pn_at + length
    if len(dcid) > 20 or end > len(pkt) or length < 20:
        return None
    key, iv, hp = client_initial_keys(version, dcid)
    sample = pkt[pn_at + 4:pn_at + 20]
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    first = pkt[0] ^ (mask[0] & 0x0F)
    pn_len = (first & 0x03) + 1
    pn = bytes(b ^ m for b, m in zip(pkt[pn_at:pn_at + pn_len], mask[1:1 + pn_len], strict=False))
    header = bytes([first]) + pkt[1:pn_at] + pn
    nonce = bytes(a ^ b for a, b in zip(iv, int.from_bytes(pn, "big").to_bytes(12, "big"), strict=False))
    try:
        frames = AESGCM(key).decrypt(nonce, pkt[pn_at + pn_len:end], header)
    except InvalidTag:  # not a client Initial after all
        return None
    return dcid, frames, end


def _crypto_frames(frames: bytes) -> list[tuple[int, bytes]]:
    """CRYPTO frame (offset, data) pairs; stops at a frame type it does not know."""
    out, i = [], 0
    while i < len(frames):
        ftype = frames[i]
        i += 1
        if ftype in (0x00, 0x01):  # PADDING, PING
            continue
        if ftype == 0x06:
            off, i = _varint(frames, i)
            n, i = _varint(frames, i)
            out.append((off, frames[i:i + n]))
            i += n
        elif ftype in (0x02, 0x03):  # ACK
            _, i = _varint(frames, i)
            _, i = _varint(frames, i)
            ranges, i = _varint(frames, i)
            _, i = _varint(frames, i)
            for _ in range(2 * ranges + (3 if ftype == 0x03 else 0)):
                _, i = _varint(frames, i)
        else:
            break
    return out


class InitialReader:
    """Joins the CRYPTO data of a client's Initial packets into a ClientHello.

    A hello with a post-quantum key share spans two Initial packets, often in
    two datagrams, so data is kept per connection until the hello is whole.
    """

    def __init__(self, max_pending: int = 256):
        self.max_pending = max_pending
        self._pending: dict[tuple, dict[int, bytes]] = {}

    def feed(self, conn: tuple, datagram: bytes) -> bytes | None:
        """Return the ClientHello as a TLS record once complete, else None."""
        try:
            import cryptography  # noqa: F401
        except ImportError:
            return None
        if not datagram or not datagram[0] & 0x80:
            return None
        pos = 0
        while pos < len(datagram):
            try:
                got = _decrypt_initial(datagram[pos:])
            except (IndexError, ValueError):
                got = None
            if got is None:
                break
            dcid, frames, used = got
            pos += used
            try:
                pieces = _crypto_frames(frames)
            except IndexError:
                continue
            key = (*conn, dcid)
            if key not in self._pending:
                if len(self._pending) >= self.max_pending:
                    self._pending.pop(next(iter(self._pending)))
                self._pending[key] = {}
            chunks = self._pending[key]
            for off, data in pieces:
                if off + len(data) <= HELLO_MAX:
                    chunks.setdefault(off, data)
            hello = _assemble(chunks)
            if hello is not None:
                del self._pending[key]
                return b"\x16\x03\x01" + len(hello).to_bytes(2, "big") + hello
        return None


def _assemble(chunks: dict[int, bytes]) -> bytes | None:
    buf = b""
    for off in sorted(chunks):
        if off > len(buf):
            return None
        data = chunks[off]
        buf += data[len(buf) - off:]
        if len(buf) >= 4:
            if buf[0] != 0x01:
                return None
            need = 4 + int.from_bytes(buf[1:4], "big")
            if len(buf) >= need:
                return buf[:need]
    return None
