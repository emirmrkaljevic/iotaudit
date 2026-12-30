"""Remove local network details from a saved audit before sharing it.

Private, CGNAT (100.64.0.0/10), and link-local IP addresses, MAC addresses,
local hostnames, and capture source details (interface names, SSIDs, file
paths) are replaced with stable placeholders, so the same device keeps the
same label everywhere in the file. Capture metadata is removed from the
top-level meta object and from any nested meta object. Public cloud
destinations stay as they are: they are the point of the report.
"""

from __future__ import annotations

import ipaddress
import re

_MAC = re.compile(r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(
    r"(?<![0-9A-Za-z:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}"
    r"(?:%[0-9A-Za-z._-]+)?(?![0-9A-Za-z:])"
)
# Reverse DNS writes the address backwards, for example 50.0.168.192.in-addr.arpa.
_REVERSE = re.compile(
    r"(?<![0-9A-Za-z.])(?:(?:\d{1,3}\.){4}in-addr\.arpa|(?:[0-9A-Fa-f]\.){32}ip6\.arpa)(?![0-9A-Za-z])",
    re.IGNORECASE,
)
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_LOCAL_NAME_KEYS = {"hostname", "mdns_name", "dhcp_name"}
# Capture-session keys. These are not used for findings or HTTP fields in
# iotaudit audits, so they are dropped wherever they appear as object keys.
_CAPTURE_DROP = frozenset({"iface", "interface", "ssid", "pcap"})
# "source" and "path" are capture metadata inside a meta object (auto:wlan0,
# a pcap path). The same names are kept elsewhere: hint source is "upnp" or
# "port-scan", and a destination may include an HTTP path.
_META_ONLY_DROP = frozenset({"source", "path"})
_META_DROP = _CAPTURE_DROP | _META_ONLY_DROP


def _parse_ip(text: str):
    base = text.split("%", 1)[0]
    try:
        return ipaddress.ip_address(base)
    except ValueError:
        return None


def _is_local(text: str) -> bool:
    addr = _parse_ip(text)
    if addr is None:
        return False
    return (
        addr.is_private
        or addr.is_link_local
        or addr.is_loopback
        or (addr.version == 4 and addr in _CGNAT)
    )


class Redactor:
    def __init__(self) -> None:
        self.ips: dict[str, str] = {}
        self.macs: dict[str, str] = {}
        self.names: dict[str, str] = {}
        self._name_labels: dict[str, str] = {}
        self._compiled = None
        self._compiled_count = 0

    def ip(self, text: str) -> str:
        addr = _parse_ip(text)
        key = str(addr) if addr is not None else text
        if key not in self.ips:
            self.ips[key] = f"lan-{len(self.ips) + 1}"
        return self.ips[key]

    def mac(self, text: str) -> str:
        key = text.lower().replace("-", ":")
        if key not in self.macs:
            hi, lo = divmod(len(self.macs) + 1, 256)
            self.macs[key] = f"02:00:00:00:{hi:02x}:{lo:02x}"
        return self.macs[key]

    def name(self, text: str) -> str:
        # DNS names are case insensitive, so Kitchen-Cam and kitchen-cam are one device.
        key = text.lower()
        if key not in self._name_labels:
            self._name_labels[key] = f"host-{len(self._name_labels) + 1}"
            self.names[text] = self._name_labels[key]
        return self._name_labels[key]

    def reverse_name(self, m: re.Match) -> str:
        parts = m.group(0).split(".")[:-2]
        if len(parts) == 4:
            address = ".".join(reversed(parts))
        else:
            nibbles = "".join(reversed(parts))
            address = ":".join(nibbles[i:i + 4] for i in range(0, 32, 4))
        if _is_local(address):
            return self.ip(address)
        return m.group(0)

    def addresses(self, value: str) -> str:
        value = _MAC.sub(lambda m: self.mac(m.group(0)), value)
        value = _IPV4.sub(lambda m: self.ip(m.group(0)) if _is_local(m.group(0)) else m.group(0), value)
        return _IPV6.sub(lambda m: self.ip(m.group(0)) if _is_local(m.group(0)) else m.group(0), value)

    def text(self, value: str) -> str:
        # Handle reverse names first: their digit groups otherwise look like
        # ordinary dotted addresses and get cut into meaningless pieces.
        pieces = []
        end = 0
        for m in _REVERSE.finditer(value):
            pieces.append(self.addresses(value[end:m.start()]))
            pieces.append(self.reverse_name(m))
            end = m.end()
        pieces.append(self.addresses(value[end:]))
        value = "".join(pieces)
        return self.hostnames(value)

    def hostnames(self, value: str) -> str:
        if not self._name_labels:
            return value
        if self._compiled is None or self._compiled_count != len(self._name_labels):
            self._compiled = self._compile_hostnames()
            self._compiled_count = len(self._name_labels)
        pattern, entries = self._compiled

        def replace(m: re.Match) -> str:
            return entries[(m.lastindex or 1) - 1][1]

        return pattern.sub(replace, value)

    def _compile_hostnames(self):
        # One pass, longest name first, so a replacement is never replaced again.
        entries = [(n, label, False) for n, label in self._name_labels.items()]
        seen = set(self._name_labels)
        # The same device can appear as kitchen-cam in one place and
        # kitchen-cam.local in another.
        for n, label in self._name_labels.items():
            bare = n.rstrip(".")
            if bare.endswith(".local"):
                alias = bare[:-len(".local")]
            elif "." not in bare:
                alias = bare + ".local"
            else:
                continue
            if alias and alias not in self._name_labels and alias not in seen:
                entries.append((alias, label, True))
                seen.add(alias)
        entries.sort(key=lambda e: len(e[0]), reverse=True)
        parts = []
        for n, _, bounded in entries:
            escaped = re.escape(n)
            if bounded:
                escaped = rf"(?<![A-Za-z0-9]){escaped}(?![A-Za-z0-9])"
            parts.append(f"({escaped})")
        return re.compile("|".join(parts), re.IGNORECASE), entries

    def walk(self, obj, key: str | None = None):
        if isinstance(obj, dict):
            drop = _META_DROP if key == "meta" else _CAPTURE_DROP
            return {
                self.text(k) if isinstance(k, str) else k: self.walk(v, k)
                for k, v in obj.items()
                if k not in drop
            }
        if isinstance(obj, list):
            return [self.walk(v, key) for v in obj]
        if isinstance(obj, str):
            if key in _LOCAL_NAME_KEYS and obj:
                return self.name(obj)
            return self.text(obj)
        return obj


def _collect_names(obj, red: Redactor) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _LOCAL_NAME_KEYS and isinstance(v, str) and v:
                red.name(v)
            else:
                _collect_names(v, red)
    elif isinstance(obj, list):
        for v in obj:
            _collect_names(v, red)


def redact_audit(data):
    """Return a redacted copy of a saved audit (list of devices or {devices, meta})."""
    red = Redactor()
    _collect_names(data, red)
    if isinstance(data, dict):
        out = red.walk(data)
        meta = out.get("meta")
        if isinstance(meta, dict):
            out["meta"] = {**meta, "redacted": True}
        else:
            out["meta"] = {"redacted": True}
        return out
    return red.walk(data)
