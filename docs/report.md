---
title: Reports, PDF, and sharing
---
# Reports, PDF, and sharing

Each audit writes a one-page HTML report with an A-F grade and a one-line safety verdict per device. A matching JSON file is saved next to it. A PDF is written when the `iotaudit[pdf]` extra is installed, or when you pass `--pdf`. For a short start, see the [README](https://github.com/emirmrkaljevic/iotaudit#readme).

## Sample report

A report for a Tuya-associated pet feeder (anonymized). The one-line verdict sits beside the grade: telnet open on the LAN, public DNS, TLS cloud traffic to the US, unverified custom encryption, and a P2P video setup whose stream was not observed on this run. The longer summary is still underneath. It also shows an odd special-use "LAN peer" that is not a real device:

![Sample iotaudit report](sample-report.png)

Open [sample-report.html](examples/sample-report.html) in a browser for the full version.

## Capture warnings

If a capture is empty, was cut off, or contains no traffic for a selected device, the HTML report starts with a warning. This applies to analyze, capture, auto mode, uploads to the local web UI, and reports from the MCP server. In auto mode, discovered devices that sent and received no traffic are listed together in one warning.

## Traffic over time

The chart shows only data the device sent to internet destinations. Time starts at the first upload seen from that device and counts forward, so a chart in a redacted report adds no clock time. Intervals with no outgoing internet data stay blank, keeping the distance between uploads. Captures longer than 20 minutes combine several 10 second intervals into one bar, with at most 120 bars. The totals under the chart also appear in print and PDF, where the chart itself is hidden.

When warnings occur, they are also saved in the JSON as capture_warnings on each device, so a report made later with iotaudit report still shows them. Redaction hides local addresses in these warnings. If a country database problem caused the warning, the saved copy leaves out the file path.

## Reports with several devices

When a report covers more than one device, it starts with an overview ordered from the worst grade to the best. Each device name links to its own section below. The detail sections keep their original order.

## Findings and data sizes

Findings in the HTML report are listed from the most to the least serious; findings of equal severity keep the order in which they were detected. The saved JSON keeps its original order. Data amounts use decimal units (1 KB is 1000 bytes); exact byte counts remain in the JSON. The local devices table shows names that the audit already knows for those addresses. When both ends of a connection between audited devices are in the report, the sending and the receiving device each show the traffic, over IPv4 and IPv6.

## TLS versions

For each TLS destination the report shows the highest version the device offered in its ClientHello, for example "TLS (highest offered: 1.3)". The JSON has the same list as `tls_versions`. When a connection offers at most SSL 3.0, TLS 1.0 or TLS 1.1, the device gets an "Outdated TLS version offered" finding of medium severity. Those versions were retired in 2021 (RFC 8996), so this usually means old firmware or an old TLS library. Only a complete ClientHello counts, including one split over two TCP segments.

## Encrypted Client Hello (ECH)

With ECH (RFC 9849) the real server name is encrypted inside the ClientHello, and the visible hello carries a public name chosen by the provider, such as `cloudflare-ech.com` for every ECH site on Cloudflare. iotaudit reads the ECH extension (type 0xfe0d) in TLS ClientHellos, including ones split over two TCP segments, and in QUIC Initial packets. A destination where it was seen gets an "ECH" tag under its names, and the JSON has an `ech` object with `outer_names`, `public_names` and the `note` shown in the report.

This is not a finding against the device. ECH is good for privacy; it only means the name shown may be the provider's front name rather than the real destination:

- When the name is a known public name (currently `cloudflare-ech.com`), the report says "Encrypted Client Hello (ECH) in use: cloudflare-ech.com is the provider's shared public name, not the real destination. The real server name is encrypted." That name is also left out when checking the destination against the device profile.
- For any other name the report hedges, because clients also send the extension as a placeholder (GREASE) when a site has no ECH key, and then the visible name is the real one. A "Destination not in device profile" finding on such a destination says so and has low confidence.

Names learned from the device's own DNS lookups for the same address are still listed next to the outer name, and those are usually the better guide to where the traffic goes.

## Demo

A short walk-through of a capture, the UPnP port-forward check and the opt-in default-password check (animated SVG, no audio, no tracking):

![iotaudit terminal demo](demo.svg)

The compact `auto` demo is [auto-demo.svg](auto-demo.svg).

## PDF export

The command line, print styles, and the xhtml2pdf extra are documented in the [usage guide](usage.md#pdf-export). `--pdf` on `analyze` and `capture` writes a PDF next to the HTML. `iotaudit report --pdf` converts a report you already saved. The MCP tool `analyze_pcap` takes `pdf=true` together with `report_path`.

## Export and redaction

`iotaudit export` writes the per-device summary as JSON, CSV, or Markdown. Add `--compare` to fill in what changed, and `--redact` to leave IP addresses out of the summary (devices named only by their IP become "device 1", "device 2", and so on).

To write a normal HTML report from a saved JSON audit, use `iotaudit report audit.json --out report.html`. It keeps all the device details, for reading on your own computer. Add `--redact` to hide local addresses and hostnames.

To share a full report in one step, `iotaudit report audit.json --redact` writes `audit.redacted.html` with local IPs, MACs and hostnames replaced by labels like `lan-1`. Add `--pdf` for a PDF (needs `pip install "iotaudit[pdf]"`). Or keep the JSON copy with `iotaudit redact audit.json`.

Since 0.1.21, `--redact` also drops nested capture metadata (`source`, `iface`, `interface`, `ssid`, `path`, `pcap`) on nested `meta` objects as well as the top-level one, and drops `iface`, `interface`, `ssid` and `pcap` keys wherever they appear. Hint sources and HTTP paths are kept.

Give a redacted file a quick read before you post it. Redaction is not a guarantee of complete anonymity. The full walk-through is in [share results](share-results.md).
