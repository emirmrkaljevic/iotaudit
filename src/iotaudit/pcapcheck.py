"""Check whether a pcap or pcapng file ends in the middle of a record.

Scapy stops quietly at a cut-off record (it logs "packet has been truncated"
for pcap), so a capture that was interrupted or copied incompletely still
produced a normal looking report. This walks the record headers with plain
sequential reads and reports how the file ends. It does not decode packets.
Gzip compressed captures (.gz) are decompressed on the fly and checked the
same way; a cut-off gzip member is also reported.
"""

from __future__ import annotations

import gzip
import struct
import zlib
from pathlib import Path

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",  # nanosecond timestamps
    b"\xa1\xb2\x3c\x4d": ">",
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BYTE_ORDER = b"\x4d\x3c\x2b\x1a"
# libpcap and Wireshark reject records above 256 KiB (some builds use 2 MiB).
_MAX_RECORD = 16 * 1024 * 1024
_GZIP_MAGIC = b"\x1f\x8b"


def _count(n: int, noun: str) -> str:
    return f"{n} complete {noun}" if n == 1 else f"{n} complete {noun}s"


def _bytes(n: int) -> str:
    return "1 byte" if n == 1 else f"{n} bytes"


def _after(n: int, noun: str) -> str:
    return " at the start of the file" if n == 0 else f" after {_count(n, noun)}"


def _read(f, n: int) -> bytes:
    """Read exactly n bytes, or however many remain. gzip may raise EOFError."""
    chunks: list[bytes] = []
    got = 0
    while got < n:
        try:
            part = f.read(n - got)
        except EOFError:
            # A short read in the middle of a record is returned to the
            # caller. A zero-length read means the gzip member ended early
            # at a record boundary, which the caller treats as a cut file.
            if got:
                break
            raise
        if not part:
            break
        chunks.append(part)
        got += len(part)
    return b"".join(chunks)


def _check_pcap_records(f, endian: str) -> str | None:
    records = 0
    while True:
        try:
            header = _read(f, 16)
        except EOFError:
            return (f"The compressed capture file ends in the middle of a gzip "
                    f"member after {_count(records, 'packet')}, so it looks cut off. "
                    f"The capture was probably stopped while writing or the file "
                    f"was copied incompletely.")
        if not header:
            return None
        if len(header) < 16:
            return (f"The capture file ends with an incomplete packet record header after "
                    f"{_count(records, 'packet')}, so it looks cut off.")
        caplen = struct.unpack(endian + "IIII", header)[2]
        if caplen > _MAX_RECORD:
            return (f"A packet record{_after(records, 'packet')} claims an impossible "
                    f"length, so the capture file looks damaged.")
        payload = _read(f, caplen)
        if len(payload) < caplen:
            missing = caplen - len(payload)
            return (f"The last packet in the capture file is incomplete ({_bytes(missing)} "
                    f"missing{_after(records, 'packet')}). The capture was probably "
                    f"stopped while writing or the file was copied incompletely.")
        records += 1


def _check_pcapng_stream(f, first4: bytes) -> str | None:
    endian = "<"
    blocks = 0
    leftover = first4
    while True:
        try:
            head = leftover + _read(f, 8 - len(leftover))
        except EOFError:
            if leftover or blocks:
                return (f"The compressed capture file ends in the middle of a gzip "
                        f"member after {_count(blocks, 'block')}, so it looks cut off. "
                        f"The capture was probably stopped while writing or the file "
                        f"was copied incompletely.")
            raise
        leftover = b""
        if not head:
            return None
        if len(head) < 8:
            return (f"The capture file ends with an incomplete block header after "
                    f"{_count(blocks, 'block')}, so it looks cut off.")
        already = 8
        if head[:4] == _PCAPNG_SHB:
            order = _read(f, 4)
            if len(order) < 4:
                return (f"The last block in the capture file is incomplete "
                        f"({_bytes(4 - len(order))} missing{_after(blocks, 'block')}). "
                        f"The capture was probably stopped while writing or the file "
                        f"was copied incompletely.")
            endian = ">" if order == _PCAPNG_BYTE_ORDER[::-1] else "<"
            already = 12
        block_len = struct.unpack(endian + "I", head[4:8])[0]
        if block_len < 12 or block_len % 4 or block_len > _MAX_RECORD:
            return (f"A block{_after(blocks, 'block')} has an invalid length, so the "
                    f"capture file looks damaged.")
        rest = _read(f, block_len - already)
        if len(rest) < block_len - already:
            missing = (block_len - already) - len(rest)
            return (f"The last block in the capture file is incomplete "
                    f"({_bytes(missing)} missing{_after(blocks, 'block')}). The capture was probably "
                    f"stopped while writing or the file was copied incompletely.")
        blocks += 1


def _check_stream(f, *, compressed: bool = False) -> str | None:
    magic = _read(f, 4)
    if len(magic) < 4:
        if compressed:
            return ("The compressed capture file ends inside its header, so it "
                    "looks cut off.")
        return None
    if magic in _PCAP_MAGICS:
        rest = _read(f, 20)
        if len(rest) < 20:
            return "The capture file ends inside the pcap header, so it looks cut off."
        return _check_pcap_records(f, _PCAP_MAGICS[magic])
    if magic == _PCAPNG_SHB:
        return _check_pcapng_stream(f, magic)
    return None


def truncation_warning(path: str | Path) -> str | None:
    """Return a plain-English warning when the capture file is cut off or damaged, else None.

    Gzip compressed captures are decompressed and checked. Read errors that
    are not a cut-off gzip member are left to the reader.
    """
    try:
        with Path(path).open("rb") as raw:
            peek = _read(raw, 2)
            raw.seek(0)
            if peek == _GZIP_MAGIC:
                try:
                    with gzip.GzipFile(fileobj=raw, mode="rb") as unpacked:
                        return _check_stream(unpacked, compressed=True)
                except EOFError:
                    return ("The compressed capture file ends in the middle of a gzip "
                            "member, so it looks cut off. The capture was probably "
                            "stopped while writing or the file was copied incompletely.")
                except (gzip.BadGzipFile, zlib.error):
                    return "The compressed capture file looks damaged."
            return _check_stream(raw)
    except OSError:
        return None
