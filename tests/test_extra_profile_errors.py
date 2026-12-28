"""A bad --profiles directory or profile file gives a short error, not a traceback."""

from __future__ import annotations

import pytest
from scapy.all import IP, TCP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.cli import main
from iotaudit.profiles import ProfileError, load_profiles

DEV = "192.168.0.50"


def _pcap(tmp_path):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [Ether() / IP(src=DEV, dst="198.51.100.5") / TCP(sport=40000, dport=443)
                       / Raw(b"\x16\x03\x01" + b"a" * 40)])
    return path


def _run(tmp_path, capsys, profiles):
    rc = main(["analyze", str(_pcap(tmp_path)), "--no-scan", "--device", DEV,
               "--profiles", str(profiles), "--out", str(tmp_path / "r.html")])
    return rc, capsys.readouterr().err


def test_missing_profiles_directory(tmp_path, capsys):
    rc, err = _run(tmp_path, capsys, tmp_path / "missing")
    assert rc == 1
    assert "--profiles" in err and "not a directory" in err
    assert "Traceback" not in err


def test_profiles_path_that_is_a_file(tmp_path, capsys):
    rc, err = _run(tmp_path, capsys, _pcap(tmp_path))
    assert rc == 1 and "not a directory" in err


@pytest.mark.parametrize("content, fragment", [
    ("id: [unclosed\n", "not valid YAML"),
    ("", "must be a YAML mapping"),
    ("- a\n- b\n", "must be a YAML mapping"),
    ("id: y\nmatch: hello\n", "match must list"),
    ("id: y\nmatch:\n  domains: example.com\n", "match.domains must be a list"),
    ("id: y\nexpected_domains: example.com\n", "expected_domains must be a list"),
])
def test_bad_profile_file(tmp_path, capsys, content, fragment):
    folder = tmp_path / "profiles"
    folder.mkdir()
    (folder / "custom.yaml").write_text(content, encoding="utf-8")
    rc, err = _run(tmp_path, capsys, folder)
    assert rc == 1
    assert "custom.yaml" in err and fragment in err
    assert "Traceback" not in err


def test_profile_file_that_is_not_utf8(tmp_path, capsys):
    folder = tmp_path / "profiles"
    folder.mkdir()
    (folder / "custom.yaml").write_bytes(b"\xff\xfe\x00id: x")
    rc, err = _run(tmp_path, capsys, folder)
    assert rc == 1 and "not UTF-8" in err


def test_valid_extra_profile_is_loaded(tmp_path):
    folder = tmp_path / "profiles"
    folder.mkdir()
    (folder / "custom.yaml").write_text(
        "id: custom\nname: Custom device\nmatch:\n  domains: [example.com]\n", encoding="utf-8")
    ids = [p.get("id") for p in load_profiles(str(folder))]
    assert "custom" in ids
    assert len(ids) == len(load_profiles()) + 1


def test_empty_profiles_directory_is_fine(tmp_path):
    folder = tmp_path / "profiles"
    folder.mkdir()
    assert len(load_profiles(str(folder))) == len(load_profiles())
    with pytest.raises(ProfileError):
        load_profiles(str(tmp_path / "missing"))
