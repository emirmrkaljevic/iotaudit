"""Custom profiles can replace a bundled profile and use ordinary domain spellings."""

from __future__ import annotations

import json

import pytest
import yaml
from scapy.all import DNS, DNSQR, IP, UDP, Ether
from scapy.utils import wrpcap

from iotaudit.cli import main
from iotaudit.models import Device
from iotaudit.profiles import ProfileError, is_expected, load_profiles, match_profile


def _write(folder, filename, data):
    (folder / filename).write_text(yaml.safe_dump(data), encoding="utf-8")
    return folder


def test_custom_profile_replaces_bundled_profile_with_same_id(tmp_path):
    custom = {
        "id": "withings",
        "name": "My scale",
        "match": {"domains": ["withings.net"]},
        "expected_domains": ["withings.net", "example.com"],
    }
    _write(tmp_path, "withings.yaml", custom)
    loaded = load_profiles(str(tmp_path))
    assert len(loaded) == len(load_profiles())
    assert [p for p in loaded if p.get("id") == "withings"] == [custom]
    device = Device(ip="192.0.2.10", dns_queries={"api.withings.net"})
    matched = match_profile(device, loaded)
    assert matched["name"] == "My scale"
    assert is_expected({"example.com"}, matched)
    assert match_profile(device, load_profiles())["name"] != "My scale"


def test_duplicate_custom_ids_are_rejected(tmp_path):
    _write(tmp_path, "a.yaml", {"id": "same", "match": {"domains": ["example.com"]}})
    _write(tmp_path, "b.yaml", {"id": "same", "match": {"domains": ["example.org"]}})
    with pytest.raises(ProfileError, match=r"a.yaml and b.yaml use the same id same"):
        load_profiles(str(tmp_path))


def test_custom_profiles_without_ids_are_still_added(tmp_path):
    _write(tmp_path, "a.yaml", {"name": "One"})
    _write(tmp_path, "b.yaml", {"name": "Two"})
    assert len(load_profiles(str(tmp_path))) == len(load_profiles()) + 2


@pytest.mark.parametrize("domain", ["Cloud.Example.COM", " cloud.example.com ", "cloud.example.com."])
def test_domain_spelling_is_normalized(domain):
    profile = {"id": "custom", "match": {"domains": [domain]}, "expected_domains": [domain]}
    device = Device(ip="192.0.2.10", dns_queries={"api.cloud.example.com"})
    assert match_profile(device, [profile]) == profile
    assert is_expected({"cloud.example.com"}, profile)
    assert not is_expected({"notcloud.example.com"}, profile)
    other = Device(ip="192.0.2.11", dns_queries={"other.example.com"})
    assert match_profile(other, [profile]) is None


def test_empty_expected_domains():
    assert is_expected({"example.com"}, {"expected_domains": None}) is False


def test_analyze_uses_replacement_profile(tmp_path):
    folder = tmp_path / "profiles"
    folder.mkdir()
    _write(folder, "scale.yaml", {
        "id": "withings", "name": "My scale",
        "match": {"domains": ["Withings.NET."]},
        "expected_domains": ["withings.net"],
    })
    capture = tmp_path / "c.pcap"
    wrpcap(str(capture), [
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="192.0.2.10", dst="203.0.113.53")
        / UDP(sport=40000, dport=53) / DNS(rd=1, qd=DNSQR(qname="api.withings.net"))
    ])
    out = tmp_path / "audit.json"
    rc = main(["analyze", str(capture), "--no-scan", "--device", "192.0.2.10",
               "--profiles", str(folder), "--out", str(tmp_path / "r.html"), "--json", str(out)])
    assert rc == 0
    saved = json.loads(out.read_text())
    devices = saved["devices"] if isinstance(saved, dict) else saved
    assert devices[0]["profile"] == "My scale"
