---
title: Using iotaudit
---
# Using iotaudit

Install, the one-command audit, reports, diffs, and the smaller commands. For a short start, see the [README](https://github.com/emirmrkaljevic/iotaudit#readme). For ARP and hotspot capture, see [capture modes](modes.md). For Home Assistant, see the [Home Assistant guide](integrations/home-assistant.md).

I wrote it for the cheap gadgets that end up on a home Wi-Fi. The questions are usually the same: who does it talk to, is that traffic encrypted, are any surprising ports open, and did anything change since last time.

## What the report contains

Each device gets an A-F grade and a one-line verdict. Open ports, public DNS (including DNS-over-TLS and DNS-over-HTTPS), TLS or plaintext, and destination countries are observed facts. Video, audio, and other traffic patterns stay indicators with a confidence.

The report also covers:

- Who the device talks to: domains (DNS, TLS SNI, the SNI inside QUIC Initial packets, HTTP Host), IPs, country, organisation. A ClientHello split over two TCP segments or two QUIC packets is joined first, which is common with post-quantum key shares. A plaintext HTTP request whose headers span TCP segments is joined the same way, and a Host value cut off at a segment edge is not stored in shortened form. When a DNS answer goes through a CNAME, the address is listed under the name the device asked for and under the CDN name it resolved to. The report also lists the DNS names a device asked a resolver for, including names that never appear as a later destination. DNS is read too when it is sent over TCP, including answers split over several segments and several queries in one segment, and when it is sent to a resolver over IPv6. A hostname advertised in the capture (an mDNS A or AAAA record such as feeder.local, including names announced only over IPv6 mDNS, or a DHCP hostname) is shown on the device when one was not already supplied by `iotaudit auto` or a known-device list. The mDNS service types a device advertises (such as _googlecast._tcp or _ipp._tcp) are listed as `mdns_services` in the JSON audit, and together with the hostname they feed the device-type guess.
- Encryption: plaintext HTTP, unencrypted TCP, old TLS, or high-entropy "custom" protocols. Plain DNS on port 53 is unencrypted by design and has its own finding, so it does not make a destination that also uses DoH or DoT on another port look unencrypted. NTP time sync on UDP 123 is treated the same way when every packet is an NTP header: the report shows it as NTP time sync, unencrypted by design, with no plaintext finding and no traffic pattern guess. Other bytes on port 123 are still judged as plaintext or custom encryption.
- Media streams: UDP traffic whose packets carry RTP or RTCP headers is labelled "RTP", with a video, audio, or media stream indicator.
- LAN reconnaissance from the device itself: ARP who-has requests for many addresses, or TCP SYN probes to many ports or neighbours, show up as a medium finding and a verdict clause. The counts are observed facts. Calling the pattern a sweep is an indicator, not proof the device is compromised.
- An optional nmap port scan with risk notes, a read-only UPnP port-forward list, an idle-upload check, and a traffic timeline.
- Offline known-issue hints when a banner matches a curated CVE. A hint changes the grade only in a narrow case; details are in [device profiles](device-profiles.md).

A [sample report](examples/sample-report.html) and a short demo are on the [report page](report.md). A full vulnerability feed is still on the [roadmap](../ROADMAP.md).

## Install

```bash
pipx install iotaudit
# or with the MCP server extra, and PDF export:
pip install "iotaudit[mcp]"
pip install "iotaudit[pdf]"
# latest from source:
pipx install "git+https://github.com/emirmrkaljevic/iotaudit"
```

Capturing needs root (`sudo`). The optional port scan needs `nmap`. With `--device`, `capture` and `analyze` scan that device by default. If `nmap` is missing or the scan fails, iotaudit prints why, still writes the report without open-port results, and notes the skipped scan in the report header. Pass `--no-scan` to leave the scan out. A scan that nmap could not finish (an error exit, a timeout, or a UDP scan without root) counts as failed, so it never shows up as a device with no open ports. The scan covers nmap's top 200 TCP ports plus a short second pass over risky IoT ports that are outside that list: ONVIF 8899, Tuya local 6668, ADB 5555, MQTT 1883, Telnet on 2323, TR-069 7547, RTSP 8554, and the DVR control ports 34567 and 37777.

## Country database

Reports name destination countries using a DB-IP Lite database that ships with the package. To install a newer monthly file without waiting for a new iotaudit release:

```bash
iotaudit geoip update
```

The file is written to `~/iotaudit/dbip-country-lite.mmdb` and later reports use it automatically. `iotaudit geoip` shows which file is in use. Attribution: IP Geolocation by [DB-IP](https://db-ip.com).

## The one-command audit

One command does the audit. It asks you to confirm this is your network, picks the active interface, finds devices, identifies them, scans ports, lists UPnP forwards (read-only), captures passively for 60 seconds, and writes the report.

```bash
sudo iotaudit auto
```

Each device is printed on one line, then the report path. Files land in `~/iotaudit/YYYY-MM-DD/` as HTML and JSON. A PDF is written next to them when `iotaudit[pdf]` is installed (`pip install "iotaudit[pdf]"`). If that folder already has a run from today, the new run is compared with the latest one.

Skip the typed confirmation with the existing ownership flag:

```bash
sudo iotaudit auto --i-own-this-network
```

A longer capture, or an explicit folder:

```bash
sudo iotaudit auto --i-own-this-network --duration 120 --out-dir ~/iotaudit
```

`nmap` and `tcpdump` are required. If either is missing, the command prints one install line and stops:

```bash
# macOS
brew install nmap tcpdump
# Debian or Ubuntu
sudo apt install nmap tcpdump
```

On macOS, Homebrew and a pipx install often sit outside sudo's PATH:

```bash
sudo env PATH="$PATH" "$(which iotaudit)" auto --i-own-this-network
```

Default passwords are not tested. That check stays opt-in, one device at a time (`iotaudit credcheck`, which is the only command with `--yes`).

`auto` does not ARP-spoof and does not start a hotspot. It records traffic that already passes this computer. To pull one device's traffic through this machine, use `capture --mode arp` in [capture modes](modes.md).

## Analyse an existing capture

```bash
# from Wireshark, your router, OpenWrt `tcpdump -w`, or PCAPdroid
iotaudit analyze capture.pcap --device 192.168.1.50 --json results.json --out report.html
```

The report lands at `./iotaudit-report.html` with a matching `.json` next to it, unless you pass `--out` and `--json`.

If a pcap or pcapng file ends in the middle of a packet or a record header (the capture was stopped while writing, or the file was copied incompletely), `iotaudit analyze` prints a warning that says how the file ends, and the HTML report shows the same note under "Check the capture." The packets before the cut are still analysed. The same check applies to gzip compressed captures (`.pcap.gz` or `.pcapng.gz`), including a gzip member that ends early.

A full walk-through for a capture taken on an OpenWrt router is in the [OpenWrt guide](integrations/openwrt.md).

## PDF export

```bash
pip install "iotaudit[pdf]"

# Writes report.pdf next to report.html:
iotaudit analyze capture.pcap --device 192.168.1.50 --out report.html --pdf
sudo "$(which iotaudit)" capture --mode arp --i-own-this-network --pdf

# Convert a report you already saved (HTML, or the JSON list of devices):
iotaudit report --pdf report.html
iotaudit report --pdf results.json --out results.pdf
```

To write a normal HTML report, with all the device details, from a saved JSON audit:

```bash
iotaudit report audit.json --out report.html
```

`--pdf` on `analyze` and `capture` writes a PDF next to the HTML. Print styles put the grade and verdict at the top of each device (the first device shares page 1 with the title; every later device starts on a new page), keep table rows in one piece, and repeat the table header. The on-screen traffic chart is left out of the PDF.

The renderer is xhtml2pdf, a pure-Python extra (`xhtml2pdf`, pulled in by `iotaudit[pdf]`). No Cairo or Pango install is required. If the extra is not installed, `analyze` and `capture` still write the HTML and print one install line. `iotaudit report --pdf` prints that same line and exits, because the PDF is its only output. The MCP tool `analyze_pcap` takes `pdf=true` together with `report_path` and writes the PDF beside the HTML.

## Compare two audits

```bash
iotaudit diff "$HOME/iotaudit/yesterday.json" "$HOME/iotaudit/today.json"
iotaudit diff "$HOME/iotaudit/yesterday.json" "$HOME/iotaudit/today.json" --json

# Same diff, printed after the HTML and JSON report:
iotaudit analyze capture.pcap --device 192.168.1.50 \
    --json "$HOME/iotaudit/today.json" --out "$HOME/iotaudit/today.html" \
    --compare "$HOME/iotaudit/yesterday.json"
```

Devices match by MAC. If either side has no MAC, they match by IP. A different MAC at the same IP is one device gone and one device new. When several devices share a MAC address, each one matches the device with the same IP address, or else the device with the same unique hostname. For each device the report lists new and gone destination domains and IPs, new countries, new open ports, grade changes, verdict changes, newly seen unencrypted traffic, and new UPnP forwards when the JSON has them.

Exit code **1** when something security-relevant appeared: a device, a destination domain or IP, a country, an open port, a worse grade, unencrypted traffic, or a UPnP forward. Exit code **0** otherwise, including when the only changes are departures or a better grade. A verdict change is printed either way and does not by itself exit 1. Missing or unreadable input exits 2. With `--compare`, `capture` and `analyze` use that same code after they write the report.

`capture` and `analyze` already write JSON (next to the HTML, or at `--json`). Keep the previous file and pass it as `--compare`, or run `diff` on the two files later. `--json` on `diff` prints the machine-readable result. On `capture` and `analyze`, `--json` is still the path of the results file.

`--summary-json` on `auto`, `capture` and `analyze` prints the compact grade summary (the same JSON as `iotaudit export`) on stdout, so a script can read it without a second command. Human status lines then go to stderr, so the JSON stays clean to pipe. `--fail-under B` exits 1 when the worst device grade is worse than B (A is best, F is worst). A grade that equals the threshold still passes. When no device was graded (an empty capture or a `--device` address that never appears), `--fail-under` exits 1 instead of passing. `export` accepts `--fail-under` too.

Summary JSON and exported summaries keep capture warnings too, and so do the Home Assistant files and MQTT summaries from auto mode. JSON summaries have a top-level capture_warnings list, CSV adds a column with that name, and Markdown lists the warnings below the table. These appear only when there are warnings. A new audit also includes them when no device was graded. Redacted exports hide the addresses in the warnings.

If `analyze` or `capture` grades nothing, or a `--device` address has no traffic in the capture, iotaudit prints a warning that says why (no packets, no IP traffic such as a Wi-Fi monitor-mode capture, or the address was not seen) and lists the local addresses that did send traffic. The same note appears at the top of the HTML report.

```bash
iotaudit analyze capture.pcap --no-scan --summary-json --fail-under B > summary.json
```


Cron stays quiet when nothing new showed up. This script prints the diff, and exits 1, only when something security-relevant appeared:

```sh
#!/bin/sh
# 15 6 * * 1-5 "$HOME/iotaudit/check.sh"
report=$(iotaudit diff "$HOME/iotaudit/yesterday.json" "$HOME/iotaudit/today.json") || {
    printf '%s\n' "$report"
    exit 1
}
exit 0
```

Comparisons also show the capture warnings saved in either audit, naming whether they belong to the earlier audit, the later audit or both. The JSON output of diff has these as capture_warnings with old and new lists. Warnings alone do not change the exit code.

LAN peers are not compared. Open ports are the scanned `open_ports`, not the remote port a destination was contacted on. UPnP is read from findings with category `upnp`, or from a top-level `upnp.mappings` list joined on `internal_client`. An audit saved without a UPnP check has no forwards, so the next audit's forwards show up as new. Other findings are not listed one by one; a grade or verdict change still shows when those findings moved the grade or the verdict.

The earlier audit is never overwritten. If --out, --json or the PDF would replace the file given with --compare, or if two outputs would be written to the same file, analyze and capture stop with exit code 2 before reading the capture or starting to capture.

## Default-password check (opt-in)

```bash
iotaudit credcheck 192.168.0.50                 # telnet by default
iotaudit credcheck 192.168.0.50 --service telnet --service http
```

The one active login iotaudit makes, and only when you ask for it. It tries a short list of documented vendor default credentials (for example the `root`/`xc3511` that the Mirai-era cameras shipped with), never a password wordlist. You confirm the exact IP by typing a phrase, it only targets a LAN address, it waits between attempts, stops at the first login that works, and reports just "default login accepted" or "not accepted"; it never keeps or uses the session. Use it on your own devices only.

## Router port forwards (UPnP)

```bash
iotaudit upnp          # or --json
```

Many devices quietly ask the router to open a public port to themselves. `iotaudit upnp` lists every UPnP port forward and the LAN device it points to. It only sends the two read-only UPnP queries, and only to a router on a private address. It also runs after each `capture` (skip with `--no-upnp`) and adds a finding when a forward points at the audited device. If nothing answers, UPnP is off on your router, which is the safest setting.

## Web UI

```bash
iotaudit web                          # http://127.0.0.1:8765, token printed on start
sudo "$(which iotaudit)" web --lan    # also from a phone on the same Wi-Fi (token required)
```

View reports, upload a pcap (including PCAPdroid captures from Android) and run a one-click scan and capture from the browser. Localhost by default; `--lan` is opt-in, token-protected and only answers private-range clients. iPhones can use the web UI but cannot capture on their own; see [phones](integrations/phones.md) for what works on Android and iOS and what does not.

## Export, Home Assistant, and sharing

For a spreadsheet, the same per-device summary as CSV:

```bash
iotaudit export audit.json --compare earlier.json --format csv --out devices.csv
```

Or as a Markdown table to paste into an issue or forum post: `iotaudit export audit.json --format md`. Add `--redact` to leave out IP addresses before you post it. To share a full report in one step: `iotaudit report audit.json --redact` writes `audit.redacted.html` with local IPs, MACs and hostnames replaced by labels like `lan-1`. Add `--pdf` for a PDF (needs `pip install "iotaudit[pdf]"`). Or keep the JSON copy with `iotaudit redact audit.json`. More detail is on the [share results](share-results.md) and [report](report.md) pages.

To show grades in Home Assistant, publish the summary over MQTT or write a JSON file. From 0.1.20, `--ha-mqtt` also writes MQTT discovery configs so the sensors appear without YAML:

```bash
export IOTAUDIT_MQTT_PASSWORD='your-broker-password'
iotaudit export ~/iotaudit/2026-01-01/120000.json --compare earlier.json --ha-mqtt 192.168.1.2
sudo iotaudit auto --ha-json /path/to/homeassistant/config/iotaudit.json
iotaudit export ~/iotaudit/2026-01-01/120000.json --compare earlier.json --out iotaudit.json
```

Each device gets `name`, `ip`, `grade`, `findings`, and `changed` (null on the first run). Ready-to-paste sensor YAML and MQTT details are in the [Home Assistant guide](integrations/home-assistant.md).

## Device profiles

`iotaudit profile export AUDIT.json DEVICE` writes a draft profile YAML from a saved audit, after the same redaction as `iotaudit redact`. Details and how to submit one are in [device profiles](device-profiles.md).

## Consent and scope

iotaudit only audits your own network and your own devices. It refuses non-private targets and requires `--i-own-this-network` or an interactive `I OWN THIS NETWORK` confirmation. ARP or NDP spoofing on a network you do not own may be illegal. All data stays local. There is no telemetry.

Findings are indicators based on observed traffic, not proof of wrongdoing by any vendor.
