"""Join IPv4 and IPv6 fragments back into whole datagrams before they are read.

A router or tunnel with a small MTU can split a packet. Only the first
fragment carries the TCP or UDP header, so the later ones were ignored, the
byte counts were short, and a ClientHello, HTTP request or DNS message cut by
the split lost its server name or answer. Fragments are held per datagram
until every byte is present, then handed on as one packet.
"""

from __future__ import annotations

FRAG_PENDING_MAX = 256
FRAG_PIECES_MAX = 128
FRAG_BYTES_MAX = 65535


def _place(pieces: list[tuple[int, bytes]], off: int, data: bytes) -> None:
    """Add a fragment, keeping bytes already held where fragments overlap."""
    start, end = off, off + len(data)
    cuts = []
    for p_off, p_data in pieces:
        p_end = p_off + len(p_data)
        if p_end <= start or p_off >= end:
            continue
        if p_off > start:
            cuts.append((start, p_off))
        start = max(start, p_end)
        if start >= end:
            break
    if start < end:
        cuts.append((start, end))
    for a, b in cuts:
        pieces.append((a, data[a - off:b - off]))


def _join(pieces: list[tuple[int, bytes]], total: int | None) -> bytes | None:
    """The whole datagram payload once it is covered from 0 to total, else None."""
    if total is None:
        return None
    out = b""
    for off, data in sorted(pieces, key=lambda p: p[0]):
        if off > len(out):
            return None
        out += data[len(out) - off:]
        if len(out) >= total:
            return out[:total]
    return None


class Defragmenter:
    """Collects fragments and returns each datagram once it is complete."""

    def __init__(self) -> None:
        # key -> {"pieces": [(offset, bytes)], "total": int | None, "first": packet | None}
        self._pending: dict[tuple, dict] = {}

    def feed(self, pkt):
        """Return pkt unchanged, the reassembled datagram, or None while fragments are missing."""
        from scapy.layers.inet import IP
        from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment

        if IPv6 in pkt:
            ip6 = pkt[IPv6]
            if int(ip6.nh) != 44 or IPv6ExtHdrFragment not in pkt:
                return pkt
            frag = pkt[IPv6ExtHdrFragment]
            off = int(frag.offset) * 8
            more = bool(int(frag.m))
            if off == 0 and not more:
                return _rebuild_v6(pkt, bytes(frag.payload), int(frag.nh))
            key = (6, ip6.src, ip6.dst, int(frag.id))
            plen = int(ip6.plen) if ip6.plen is not None else len(bytes(ip6.payload))
            data = bytes(frag.payload)[: max(0, plen - 8)]
            return self._add(key, off, more, data, pkt, v6=True)
        if IP in pkt:
            ip = pkt[IP]
            off = int(ip.frag) * 8
            more = bool(int(ip.flags) & 1)
            if off == 0 and not more:
                return pkt
            key = (4, ip.src, ip.dst, int(ip.proto), int(ip.id))
            hlen = int(ip.ihl or 5) * 4
            data = bytes(ip.payload)[: max(0, int(ip.len) - hlen)]
            return self._add(key, off, more, data, pkt, v6=False)
        return pkt

    def _add(self, key, off, more, data, pkt, *, v6: bool):
        state = self._pending.get(key)
        if state is None:
            if len(self._pending) >= FRAG_PENDING_MAX:
                self._pending.pop(next(iter(self._pending)))
            state = {"pieces": [], "total": None, "first": None}
            self._pending[key] = state
        if off + len(data) > FRAG_BYTES_MAX or len(state["pieces"]) >= FRAG_PIECES_MAX:
            del self._pending[key]
            return None
        if data:
            _place(state["pieces"], off, data)
        if not more:
            state["total"] = off + len(data)
        if off == 0 and state["first"] is None:
            state["first"] = pkt
        joined = _join(state["pieces"], state["total"])
        if joined is None or state["first"] is None:
            return None
        del self._pending[key]
        first = state["first"]
        if v6:
            from scapy.layers.inet6 import IPv6ExtHdrFragment

            return _rebuild_v6(first, joined, int(first[IPv6ExtHdrFragment].nh))
        return _rebuild_v4(first, joined)


def _rebuild_v4(first, payload: bytes):
    from scapy.layers.inet import IP
    from scapy.packet import Raw

    pkt = first.copy()
    ip = pkt[IP]
    ip.remove_payload()
    ip.add_payload(Raw(payload))
    ip.frag = 0
    ip.flags = int(ip.flags) & ~1
    del ip.len
    del ip.chksum
    out = pkt.__class__(bytes(pkt))
    out.time = getattr(first, "time", out.time)
    return out


def _rebuild_v6(first, payload: bytes, nh: int):
    from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
    from scapy.packet import Raw

    pkt = first.copy()
    frag = pkt[IPv6ExtHdrFragment]
    before = frag.underlayer
    after = Raw(payload)
    before.remove_payload()
    before.add_payload(after)
    pkt[IPv6].nh = nh
    del pkt[IPv6].plen
    out = pkt.__class__(bytes(pkt))
    out.time = getattr(first, "time", out.time)
    return out
