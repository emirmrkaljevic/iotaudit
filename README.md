# iotaudit

<!-- mcp-name: io.github.emirmrkaljevic/iotaudit -->

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-emirmrkaljevic-iotaudit-6fbbda70/badge.svg)](https://www.tensorblock.co/mcp/servers/github-emirmrkaljevic-iotaudit-6fbbda70)

[![CI](https://github.com/emirmrkaljevic/iotaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/emirmrkaljevic/iotaudit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![emirmrkaljevic/iotaudit MCP server](https://glama.ai/mcp/servers/emirmrkaljevic/iotaudit/badges/score.svg)](https://glama.ai/mcp/servers/emirmrkaljevic/iotaudit)

I wrote iotaudit for the cheap gadgets that end up on a home Wi-Fi: cameras, plugs, feeders, bulbs, doorbells, and the rest. It watches what a device does on your network and gives each one an A-F grade, a one-line safety verdict, and a one-page HTML report. Everything runs locally: no account, no telemetry, no cloud.

![iotaudit demo: analyze a capture, get a grade and the HTML report](docs/demo.gif)

## Install

```bash
pipx install iotaudit
```

Capturing needs root. Install notes, optional extras (PDF and MCP), and how to get iotaudit onto macOS sudo PATH are in the [usage guide](docs/usage.md).

## Quick start

One command asks you to confirm this is your network, finds devices, runs the safe checks, captures passively, and writes the report:

```bash
sudo iotaudit auto
```

If you already have a capture from Wireshark or your router, analyse it without root:

```bash
iotaudit analyze capture.pcap
```

## What it does

- Grades each device with a one-line verdict and a one-page report.
- Shows who it talks to, and whether that traffic is encrypted.
- Flags surprising open ports, public DNS, and what changed since last time.
- Optional Home Assistant export, and shareable reports you can redact.

To turn a saved JSON audit into an HTML report without redacting it:

```bash
iotaudit report audit.json --out report.html
```

This report keeps the device details from the audit. Use `--redact` for a copy to share.

Current release is **0.1.59**. `iotaudit diff` and `--compare` show what changed since the last audit. A sample report and more detail are in the [usage guide](docs/usage.md) and on the [report page](docs/report.md).

## MCP server

A local MCP server (stdio) exposes the same audit tools to a client on your machine. It is not a network service. Install, the tool list, and registry listings are in the [MCP server](docs/mcp.md) guide.

## Consent and scope

iotaudit only audits your own network and your own devices. It refuses non-private targets and asks for an explicit confirmation before it captures. All data stays local. There is no telemetry.

## Docs

**Getting started**

- [Usage](docs/usage.md)
- [Capture modes](docs/modes.md)
- [MCP server](docs/mcp.md)

**Results**

- [Reports](docs/report.md)
- [Device profiles](docs/device-profiles.md)
- [Share results](docs/share-results.md)

**Integrations**

- [Home Assistant](docs/integrations/home-assistant.md)
- [OpenWrt router captures](docs/integrations/openwrt.md)

**Project**

- [Changelog](CHANGELOG.md)
- [Roadmap](ROADMAP.md)

## License

[MIT](LICENSE)

<p align="center"><a href="https://skintoscan.com/#packages"><img src=".github/assets/skintoscan-support.svg" width="684" alt="Support my open-source work: get a SkinToScan pack"></a><br><sub>If you find this useful, you can support me by getting a SkinToScan pack, my other project. It's a one-time purchase that directly funds my open-source work.</sub></p>
<p align="center"><a href="https://skintoscan.com/checkout/?add-to-cart=138"><img src=".github/assets/skintoscan-pack-1.svg" width="220" alt="Buy Single Picture Check, €4.49"></a> <a href="https://skintoscan.com/checkout/?add-to-cart=139"><img src=".github/assets/skintoscan-pack-5.svg" width="220" alt="Buy 5 Picture Pack, €19.99 (popular)"></a> <a href="https://skintoscan.com/checkout/?add-to-cart=140"><img src=".github/assets/skintoscan-pack-15.svg" width="220" alt="Buy 15 Picture Pack, €54.99"></a></p>
