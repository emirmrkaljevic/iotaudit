"""Shared audits must not reveal local addresses through reverse DNS names."""

import ipaddress
import json

import pytest

from iotaudit.cli import main
from iotaudit.redact import redact_audit


@pytest.mark.parametrize("address", [
    "192.168.0.50", "10.0.0.8", "100.64.0.7", "fe80::1", "fd00::1234",
])
def test_reverse_dns_uses_same_label_as_local_address(address):
    ptr = ipaddress.ip_address(address).reverse_pointer
    data = [{"ip": address, "dns_queries": [ptr, ptr.upper() + "."], ptr: ["query"]}]
    out = redact_audit(data)[0]
    assert out == {"ip": "lan-1", "dns_queries": ["lan-1", "lan-1."], "lan-1": ["query"]}
    assert data[0]["dns_queries"][0] == ptr


def test_reverse_dns_only_and_public_names():
    public = [ipaddress.ip_address(a).reverse_pointer for a in ("8.8.8.8", "2606:4700::1111")]
    out = redact_audit([{"dns_queries": ["50.0.168.192.in-addr.arpa", *public]}])[0]
    assert out["dns_queries"][0] == "lan-1"
    assert out["dns_queries"][1:3] == public


def test_reverse_dns_in_redacted_html(tmp_path):
    src = tmp_path / "audit.json"
    ptr = ipaddress.ip_address("fe80::1").reverse_pointer
    src.write_text(json.dumps([{"ip": "fe80::1", "grade": "A", "dns_queries": [ptr]}]))
    assert main(["report", "--redact", str(src)]) == 0
    html = (tmp_path / "audit.redacted.html").read_text()
    assert "ip6.arpa" not in html
    assert "fe80::1" not in html
