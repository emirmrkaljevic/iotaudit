"""Device profile library. A profile is YAML describing what a device is expected to do.

Format (see src/iotaudit/profiles/*.yaml):

    id: tuya-generic
    name: Tuya-based smart device (pet feeders, plugs, cameras)
    match:
      mac_vendors: ["Tuya", "Espressif"]
      domains: ["tuyaeu.com", "tuyaus.com"]
      hostnames: ["tuya-"]
    expected_domains: ["tuyaeu.com", "tuya.com", "pool.ntp.org"]
    expected_ports: [443, 8883, 123]
    notes: "Talks MQTT over TLS (8883) to Tuya cloud."

`hostnames` is a list of case-insensitive substrings matched against the
device hostname (mDNS or reverse DNS). A hostname or domain hit scores
higher than a MAC vendor hit, so a distinctive name can identify a
device that has cloud disabled.

`generic: true` marks a catch-all profile such as tuya-generic. When
profiles score the same, the one with distinguishing evidence wins: a
matched vendor, domain or hostname entry that the other tied profiles do
not list (for example smart321.com for the IMIPAW feeder). If that does
not decide it, a generic profile wins over a brand profile and then the
lowest profile id wins, so the result never depends on file order.
"""

from __future__ import annotations

from importlib import resources
from pathlib import Path

import yaml

from .enrich import suffix_match


def load_profiles(extra_dir: str | None = None) -> list[dict]:
    profiles = []
    pkg = resources.files("iotaudit") / "profiles"
    for entry in sorted(pkg.iterdir(), key=lambda e: e.name):
        if entry.name.endswith((".yaml", ".yml")):
            profiles.append(yaml.safe_load(entry.read_text(encoding="utf-8")))
    if extra_dir:
        for p in sorted(Path(extra_dir).glob("*.y*ml")):
            profiles.append(yaml.safe_load(p.read_text(encoding="utf-8")))
    return profiles


_KINDS = ("mac_vendors", "domains", "hostnames")


def _spec(prof: dict) -> set[tuple[str, str]]:
    """Every match entry of a profile as (kind, lowercased value)."""
    m = prof.get("match", {}) or {}
    return {(kind, str(v).lower()) for kind in _KINDS for v in m.get(kind) or [] if v}


def _evidence(prof: dict, vendor: str | None, names: set, hostname: str | None) -> tuple[int, set]:
    """Score one profile and return the match entries that hit."""
    hits = set()
    table = set()
    for kind, value in _spec(prof):
        if kind == "mac_vendors" and vendor and value in vendor.lower():
            hits.add((kind, value))
        elif kind == "hostnames" and hostname and value in hostname.lower():
            hits.add((kind, value))
        elif kind == "domains":
            table.add(value)
    hits |= {("domains", hit) for n in names if (hit := suffix_match(n, table))}
    kinds = {kind for kind, _ in hits}
    score = ("mac_vendors" in kinds) + 2 * ("domains" in kinds) + 2 * ("hostnames" in kinds)
    return score, hits


def match_profile(device, profiles: list[dict]) -> dict | None:
    names = set(device.dns_queries)
    for d in device.destinations.values():
        names |= d.domains
    hostname = getattr(device, "hostname", None)
    scored = [(prof, *_evidence(prof, device.vendor, names, hostname)) for prof in profiles]
    best_score = max((score for _, score, _ in scored), default=0)
    if best_score == 0:
        return None
    tied = [(prof, hits) for prof, score, hits in scored if score == best_score]
    specs = [_spec(prof) for prof, _ in tied]

    def tie_key(i: int):
        prof, hits = tied[i]
        others = set().union(*(spec for j, spec in enumerate(specs) if j != i))
        return (-len(hits - others), not prof.get("generic", False), str(prof.get("id", "")), i)

    return tied[min(range(len(tied)), key=tie_key)][0]


def is_expected(domains, profile: dict | None) -> bool | None:
    if not profile or not domains:
        return None
    table = set(profile.get("expected_domains", []))
    return any(suffix_match(d, table) for d in domains)
