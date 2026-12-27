"""Tests for singular and plural counts in short text summaries."""

from iotaudit.auto import summary_line
from iotaudit.ha import _count, summary_markdown


def test_count_words():
    assert _count(0, "device") == "0 devices"
    assert _count(1, "device") == "1 device"
    assert _count(2, "destination") == "2 destinations"
    assert _count(1, "known-issue hint") == "1 known-issue hint"


def test_markdown_summary_one_device():
    text = summary_markdown({"devices": 1, "worst_grade": "B", "findings": 1, "device_list": []})
    assert text.splitlines()[0] == "iotaudit summary: 1 device, worst grade B, 1 finding"
    text = summary_markdown({"devices": 3, "worst_grade": "D", "findings": 0, "device_list": []})
    assert text.splitlines()[0] == "iotaudit summary: 3 devices, worst grade D, 0 findings"


def test_auto_summary_line_counts():
    one = {"ip": "192.0.2.50", "grade": "B", "destinations": [{}], "findings": [{}],
           "known_issue_hints": [{}]}
    assert summary_line(one).endswith("(1 destination, 1 finding, 1 known-issue hint)")
    many = {"ip": "192.0.2.50", "grade": "B", "destinations": [{}, {}], "findings": [],
            "known_issue_hints": [{}, {}]}
    assert summary_line(many).endswith("(2 destinations, 0 findings, 2 known-issue hints)")
