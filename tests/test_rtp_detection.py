"""RTP headers on UDP mark a destination as a media stream; other UDP protocols do not."""

from __future__ import annotations

import os
import struct
import time

from scapy.all import IP, UDP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap
from iotaudit.traffic import looks_like_rtp, rtp_flow_stats

DEV = "192.168.0.50"
PEER = "8.8.4.4"


def _rtp(seq, payload_len, pt=96, ssrc=0x11223344):
    return bytes([0x80, 0x80 | pt]) + struct.pack("!HII", seq, seq * 3000, ssrc) + bytes(
        (i * 7 + seq) % 256 for i in range(payload_len))


def _rtcp():
    return bytes([0x81, 201]) + struct.pack("!HI", 7, 0x11223344) + b"\x00" * 24


def _stun():
    return struct.pack("!HHI", 0x0001, 0, 0x2112A442) + os.urandom(12) + b"\x00" * 20


def _quic():
    return bytes([0xC0, 0, 0, 0, 1]) + os.urandom(7) + os.urandom(1100)


def _dtls():
    return bytes([0x17, 0xFE, 0xFD]) + os.urandom(10) + os.urandom(1100)


def _analyze(tmp_path, gen, count=200, interval=0.02, port=6000):
    pk = []
    # Start 1 s into a 10 s series bucket, so the stream never crosses a bucket
    # boundary and the computed duration (and bitrate) does not depend on the clock.
    t = int(time.time()) // 10 * 10 + 1.0
    for i in range(count):
        p = Ether(bytes(Ether() / IP(src=DEV, dst=PEER) / UDP(sport=50000, dport=port) / Raw(gen(i))))
        p.time = t + i * interval
        pk.append(p)
    path = tmp_path / "c.pcap"
    wrpcap(str(path), pk)
    col = from_pcap(str(path), Collector([DEV]))
    dev = next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)
    return next(x for x in dev["destinations"] + dev["lan_peers"] if x["ip"] == PEER)


def test_looks_like_rtp_header_checks():
    assert looks_like_rtp(_rtp(1, 100))
    assert looks_like_rtp(_rtcp())
    assert not looks_like_rtp(_stun())
    assert not looks_like_rtp(_dtls())
    assert not looks_like_rtp(b"GET / HTTP/1.1\r\n")
    assert not looks_like_rtp(b"\x80\x60")  # too short
    stats = rtp_flow_stats([_rtp(i, 50) for i in range(10)])
    assert stats == {"checked": 10, "hits": 10, "ssrcs": 1}


def test_rtp_video_stream_is_labelled_rtp_and_video(tmp_path):
    dest = _analyze(tmp_path, lambda i: _rtp(i, 1200), interval=0.005)
    assert "RTP" in dest["protocols"]
    assert dest["traffic_class"]["label"] == "video"


def test_rtp_audio_stream_is_labelled_audio(tmp_path):
    dest = _analyze(tmp_path, lambda i: _rtp(i, 160, pt=0), interval=0.02)
    assert "RTP" in dest["protocols"]
    assert dest["traffic_class"]["label"] == "audio"


def test_stun_quic_and_dtls_are_not_rtp(tmp_path):
    for gen in (_stun, _quic, _dtls):
        dest = _analyze(tmp_path, lambda i, g=gen: g())
        assert "RTP" not in dest["protocols"]


def test_few_udp_packets_are_not_enough_for_rtp(tmp_path):
    dest = _analyze(tmp_path, lambda i: _rtp(i, 1200), count=4)
    assert "RTP" not in dest["protocols"]
