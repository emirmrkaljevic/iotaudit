"""Check whether a pcap or pcapng file ends in the middle of a record.

Scapy stops quietly at a cut-off record (it logs "packet has been truncated"
for pcap), so a capture that was interrupted or copied incompletely still
produced a normal looking report. This walks the record headers with plain
file reads and reports how the file ends. It does not decode packets.
"""

from __future__ import annotations

import struct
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


def _count(n: int, noun: str) -> str:
    return f"{n} complete {noun}" if n == 1 else f"{n} complete {noun}s"


def _after(n: int, noun: str) -> str:
    return " at the start of the file" if n == 0 else f" after {_count(n, noun)}"


def _check_pcap(f, endian: str, size: int) -> str | None:
    pos = 24
    f.seek(pos)
    records = 0
    while pos < size:
        header = f.read(16)
        if len(header) < 16:
            return (f"The capture file ends with an incomplete packet record header after "
                    f"{_count(records, 'packet')}, so it looks cut off.")
        caplen = struct.unpack(endian + "IIII", header)[2]
        if caplen > _MAX_RECORD:
            return (f"A packet record{_after(records, 'packet')} claims an impossible "
                    f"length, so the capture file looks damaged.")
        end = pos + 16 + caplen
        if end > size:
            missing = end - size
            return (f"The last packet in the capture file is incomplete ({missing} byte(s) "
                    f"missing{_after(records, 'packet')}). The capture was probably "
                    f"stopped while writing or the file was copied incompletely.")
        f.seek(end)
        pos = end
        records += 1
    return None


def _check_pcapng(f, size: int) -> str | None:
    pos = 0
    endian = "<"
    blocks = 0
    while pos < size:
        f.seek(pos)
        head = f.read(8)
        if len(head) < 8:
            return (f"The capture file ends with an incomplete block header after "
                    f"{_count(blocks, 'block')}, so it looks cut off.")
        if head[:4] == _PCAPNG_SHB:
            f.seek(pos + 8)
            order = f.read(4)
            endian = ">" if order == _PCAPNG_BYTE_ORDER[::-1] else "<"
        block_len = struct.unpack(endian + "I", head[4:8])[0]
        if block_len < 12 or block_len % 4 or block_len > _MAX_RECORD:
            return (f"A block{_after(blocks, 'block')} has an invalid length, so the "
                    f"capture file looks damaged.")
        if pos + block_len > size:
            return (f"The last block in the capture file is incomplete ({pos + block_len - size} "
                    f"byte(s) missing{_after(blocks, 'block')}). The capture was probably "
                    f"stopped while writing or the file was copied incompletely.")
        pos += block_len
        blocks += 1
    return None


def truncation_warning(path: str | Path) -> str | None:
    """Return a plain-English warning when the capture file is cut off or damaged, else None.

    Compressed captures (.gz) are not checked, and read errors are left to the reader.
    """
    try:
        file = Path(path)
        size = file.stat().st_size
        with file.open("rb") as f:
            magic = f.read(4)
            if magic in _PCAP_MAGICS:
                return _check_pcap(f, _PCAP_MAGICS[magic], size)
            if magic == _PCAPNG_SHB:
                return _check_pcapng(f, size)
    except OSError:
        return None
    return None
