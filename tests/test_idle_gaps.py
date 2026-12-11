"""Silent 10 s buckets count as idle, both in burst periods and in the idle-upload verdict."""

from iotaudit.analyze import _idle_upload_verdict
from iotaudit.models import Destination, Device
from iotaudit.traffic import detect_bursts

BIG = 100_000  # bytes per 10 s bucket, 80 kbit/s


def _device(series, wan_bytes):
    dev = Device(ip="192.0.2.40")
    dev.series_total = dict(series)
    dev.destinations["203.0.113.5"] = Destination(ip="203.0.113.5", ports={443}, bytes_out=wan_bytes)
    return dev


def test_gap_between_bursts_is_idle_not_part_of_the_burst():
    periods = detect_bursts({0: BIG, 10: BIG, 30: BIG})
    assert [(p["kind"], p["start"], p["end"]) for p in periods] == [
        ("active", 0, 20), ("idle", 20, 30), ("active", 30, 40)]
    assert sum(p["bytes"] for p in periods) == 3 * BIG


def test_contiguous_buckets_still_form_one_period():
    periods = detect_bursts({0: BIG, 10: BIG, 20: BIG})
    assert [(p["kind"], p["start"], p["end"]) for p in periods] == [("active", 0, 30)]


def test_gap_before_idle_bucket_merges_into_one_idle_period():
    periods = detect_bursts({0: BIG, 10: 10, 40: 10})
    assert [(p["kind"], p["start"], p["end"]) for p in periods] == [("active", 0, 10), ("idle", 10, 50)]


def test_bursts_with_silence_between_are_detected():
    # Three 80 kbit/s buckets in five minutes, nothing in between.
    series = {0: BIG, 100: BIG, 200: BIG, 290: BIG}
    assert _idle_upload_verdict(_device(series, 400_000)) == "detected"


def test_steady_sender_is_not_a_spike():
    series = {t: BIG for t in range(0, 300, 10)}
    assert _idle_upload_verdict(_device(series, 3_000_000)) == "none detected"


def test_short_capture_is_insufficient():
    assert _idle_upload_verdict(_device({0: BIG, 10: BIG}, 200_000)) == "insufficient data"
    assert _idle_upload_verdict(_device({}, 0)) == "insufficient data"


def test_small_total_stays_signalling():
    series = {0: 80_000, 100: 80_000, 200: 80_000}
    assert _idle_upload_verdict(_device(series, 60_000)).startswith("none detected (bursts were small")
