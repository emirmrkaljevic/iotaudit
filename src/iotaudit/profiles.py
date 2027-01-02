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
device hostname (mDNS or reverse DNS). `hostname_prefixes` works the same
way but only matches the beginning of the hostname. A hostname or domain hit scores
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


class ProfileError(ValueError):
    """An extra profile file or directory given with --profiles cannot be used."""


def _check_profile(prof: object, name: str) -> dict:
    """Return the profile if it has the expected shape, else raise ProfileError."""
    if not isinstance(prof, dict):
        raise ProfileError(f"profile {name} must be a YAML mapping with an id and a match section")
    match = prof.get("match")
    if match is not None and not isinstance(match, dict):
        raise ProfileError(f"profile {name}: match must list mac_vendors, domains or hostnames")
    for kind, values in (match or {}).items():
        if values is not None and (not isinstance(values, list)
                                   or not all(isinstance(v, (str, int)) for v in values)):
            raise ProfileError(f"profile {name}: match.{kind} must be a list of strings")
    for key in ("expected_domains", "expected_ports"):
        values = prof.get(key)
        if values is not None and not isinstance(values, list):
            raise ProfileError(f"profile {name}: {key} must be a list")
    return prof


def _load_extra_profile(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeError as exc:
        raise ProfileError(f"profile {path.name} is not UTF-8 text") from exc
    except OSError as exc:
        raise ProfileError(f"cannot read profile {path.name}: {exc.strerror or exc}") from exc
    try:
        prof = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark is not None else ""
        raise ProfileError(f"profile {path.name} is not valid YAML{where}") from exc
    return _check_profile(prof, path.name)


def load_profiles(extra_dir: str | None = None) -> list[dict]:
    profiles = []
    pkg = resources.files("iotaudit") / "profiles"
    for entry in sorted(pkg.iterdir(), key=lambda e: e.name):
        if entry.name.endswith((".yaml", ".yml")):
            profiles.append(yaml.safe_load(entry.read_text(encoding="utf-8")))
    if extra_dir:
        folder = Path(extra_dir).expanduser()
        if not folder.is_dir():
            raise ProfileError(f"--profiles {extra_dir}: not a directory")
        custom: dict[str, str] = {}
        for p in sorted(folder.glob("*.y*ml")):
            prof = _load_extra_profile(p)
            pid = prof.get("id")
            if isinstance(pid, str) and pid:
                if pid in custom:
                    raise ProfileError(
                        f"profiles {custom[pid]} and {p.name} use the same id {pid}; "
                        "give each custom profile its own id"
                    )
                custom[pid] = p.name
                if any(existing.get("id") == pid for existing in profiles):
                    profiles = [prof if existing.get("id") == pid else existing for existing in profiles]
                    continue
            profiles.append(prof)
    return profiles


_KINDS = ("mac_vendors", "domains", "hostnames", "hostname_prefixes")


def _domain(value) -> str:
    return str(value).strip().lower().rstrip(".")


def _spec(prof: dict) -> set[tuple[str, str]]:
    """Every match entry of a profile as (kind, lowercased value)."""
    m = prof.get("match", {}) or {}
    return {
        (kind, _domain(v) if kind == "domains" else str(v).lower())
        for kind in _KINDS for v in m.get(kind) or [] if v
    }


def _evidence(prof: dict, vendor: str | None, names: set, hostname: str | None) -> tuple[int, set]:
    """Score one profile and return the match entries that hit."""
    hits = set()
    table = set()
    for kind, value in _spec(prof):
        if kind == "mac_vendors" and vendor and value in vendor.lower():
            hits.add((kind, value))
        elif kind == "hostnames" and hostname and value in hostname.lower():
            hits.add((kind, value))
        elif kind == "hostname_prefixes" and hostname:
            host = hostname.strip().lower()
            if host.startswith(value):
                following = host[len(value):len(value) + 1]
                # gw2000 must not match a different number such as gw20000.
                if not (value[-1:].isdigit() and following.isdigit()):
                    hits.add(("hostnames", value))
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
    specs = []
    for prof, _ in tied:
        spec = _spec(prof)
        specs.append(spec | {("hostnames", v) for k, v in spec if k == "hostname_prefixes"})

    def tie_key(i: int):
        prof, hits = tied[i]
        others = set().union(*(spec for j, spec in enumerate(specs) if j != i))
        return (-len(hits - others), not prof.get("generic", False), str(prof.get("id", "")), i)

    return tied[min(range(len(tied)), key=tie_key)][0]


def is_expected(domains, profile: dict | None) -> bool | None:
    if not profile or not domains:
        return None
    table = {_domain(v) for v in profile.get("expected_domains") or []}
    return any(suffix_match(d, table) for d in domains)
