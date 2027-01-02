---
title: Device profiles and known-issue hints
---
# Device profiles and known-issue hints

For a short start, see the [README](https://github.com/emirmrkaljevic/iotaudit#readme).

iotaudit tries to recognise what a device is from traffic, hostname, and MAC vendor, then compares destinations with a bundled profile when one matches.

## Bundled profiles

The package ships YAML profiles for common consumer devices, including Tuya-based gadgets, Xiaomi / Mi Home, generic RTSP/ONVIF cameras, iotbing.com cloud cameras and feeders, Ring doorbells and cameras, Philips Hue bridges, Shelly devices, Sonoff / eWeLink switches, TP-Link Kasa and Tapo devices, Wyze cameras, eufy Security cameras, Meross plugs and switches, Roborock and Ecovacs Deebot robot vacuums, Reolink cameras, Blink cameras and Sync Modules, Google Nest cameras and thermostats, Arlo cameras and base stations, Govee lights, WiZ lights, Sonos speakers, EZVIZ cameras, Imou or Dahua cameras on the Easy4ip P2P cloud, iRobot Roomba and Braava robots, Amcrest cameras, SwitchBot hubs and devices, LIFX lights, Home Assistant hubs, Aqara hubs and cameras, Netatmo weather stations, thermostats and cameras, ecobee thermostats, tado thermostats and bridges, Nanoleaf light panels and bulbs, Rachio sprinkler controllers, PETKIT and PETLIBRO pet feeders and fountains, Withings scales and sleep analyzers, Amazon Echo and other Alexa devices, Roku players and Roku TVs, and Ecowitt weather station gateways.

A profile can match on a cloud domain, a distinctive vendor, or a hostname (for example a Shelly whose default name still starts with `shelly`, even when cloud is disabled). Generic Amazon traffic alone does not attach the Ring, Blink, Arlo, Govee, Wyze, eufy or Reolink profiles, Google traffic alone does not attach the Nest profile (it needs a nest.com or dropcam.com host), Spotify traffic alone does not attach the Sonos profile, a TP-Link MAC vendor alone does not attach the Kasa/Tapo profile (so a TP-Link router is not mistaken for a plug), a Signify vendor alone does not attach the Hue or WiZ profile, and a Hikvision or Dahua vendor alone keeps the generic IP camera profile (EZVIZ needs an ezvizlife.com host or an EZVIZ vendor, Imou or Dahua needs an easy4ipcloud.com or imoulife.com host, Amcrest needs an amcrestcloud.com or amcrestview.com host), Amazon traffic alone does not attach the iRobot or SwitchBot profiles, a visit to lifx.com does not attach the LIFX profile (it needs a lifx.co host), GitHub or Nabu Casa traffic alone does not attach the Home Assistant profile (it needs a home-assistant.io host), and mi.com traffic alone keeps the Xiaomi profile rather than the Aqara one (Aqara needs an aqara.com, aqara.cn or lumiunited.com host), a visit to the netatmo.com website alone does not attach the Netatmo profile (it needs a netatmo.net host), a visit to the www.nanoleaf.me shop does not attach the Nanoleaf profile (it needs a device host such as daemon.nanoleaf.me), and a visit to rachio.com does not attach the Rachio profile (it needs a rach.io host), and the PETKIT and PETLIBRO profiles attach only on a vendor cloud host (eu-pet.com or petkt.com, and petlibro.com), never on shared Alibaba Cloud traffic, and a visit to the withings.com website does not attach the Withings profile (it needs a withings.net host or a Withings MAC vendor), and an Amazon MAC vendor or generic Amazon traffic does not attach the Amazon Echo profile (it needs an Alexa voice endpoint such as avs-alexa-eu.amazon.com or alexa.eu.gateway.devices.a2z.com), and Weather Underground traffic alone does not attach the Ecowitt profile (it needs an ecowitt.net host or a hostname that starts with a gateway model such as GW1100).

When two profiles score the same, a brand profile wins only with evidence of its own, such as a domain the other profile does not list. A plain Tuya device with only Tuya cloud traffic gets the generic Tuya profile, and the IMIPAW feeder profile needs its smart321.com domain. Otherwise the generic profile wins, then the lowest profile id, so the result does not depend on the order of the profile files.

Once a profile matches, destinations outside its usual cloud are flagged as unexpected. Saved audits and the HTML report include the hostname when it is known, including a name advertised in the capture via mDNS or DHCP; `--redact` still replaces it.

iotaudit also has a broader device-type guess (camera, plug, hub, thermostat or weather station, and so on) from ports, the mDNS services a device advertises (such as _googlecast._tcp or _hap._tcp), its hostname, and destination names, with a confidence. That guess is an indicator, not a model claim. A destination hint that names a domain (for example ring.com) only counts for that domain and its subdomains, so monitoring.com is not read as Ring, and short hostname hints such as nas or echo have to start a word of the hostname.

Short public-documentation pages for typical destinations:

- [IP cameras](devices/ip-camera.md)
- [iotbing.com cameras and feeders](devices/pet-camera-iotbing.md)
- [Tuya smart plugs](devices/tuya-smart-plug.md)
- [Philips Hue bridges](devices/philips-hue-bridge.md)
- [Chromecast and Google Cast](devices/chromecast.md)
- [Shelly and Sonoff switches](devices/shelly-sonoff.md)
- [Ring doorbells and cameras](devices/ring-doorbell.md)
- [Wi-Fi pet feeders](devices/wifi-pet-feeder.md)
- [Xiaomi Mi Home](devices/xiaomi-mi-home.md)

The published versions of those pages live at [the docs site](https://emirmrkaljevic.github.io/iotaudit/).

0.1.60 added the Amazon Echo, Roku and Ecowitt profiles and a device type for thermostats, weather stations and sensors. 0.1.45 added the Withings profile. 0.1.43 added the PETKIT and PETLIBRO pet feeder profiles. 0.1.42 added the Nanoleaf and Rachio profiles, and traffic to public addresses ending in .255 is now graded. 0.1.41 added the Netatmo, ecobee and tado profiles. 0.1.40 added the Home Assistant hub and Aqara hub and camera profiles, and the device-type guess now uses the hostname and advertised mDNS services. 0.1.39 added LAN sweep detection and the iRobot, Amcrest, SwitchBot and LIFX profiles. 0.1.38 added the EZVIZ and Imou / Dahua camera profiles. 0.1.37 added the WiZ light and Sonos speaker profiles. 0.1.36 added the Blink, Google Nest, Arlo and Govee profiles. 0.1.34 made profile matching deterministic when two profiles score the same. 0.1.33 added the Meross, Roborock, Ecovacs Deebot and Reolink profiles. 0.1.31 added the TP-Link Kasa/Tapo, Wyze and eufy Security profiles. 0.1.22 added the Ring, Hue, Shelly and Sonoff/eWeLink profiles and hostname matching.


## Use your own profiles

Put YAML files in a folder and pass that folder with `--profiles`:

```bash
iotaudit analyze capture.pcap --profiles ~/my-profiles
```

New ids add profiles to the bundled ones. If a custom profile has the same id as a bundled profile, it replaces that bundled profile completely, so copy the whole bundled file and edit it. Two custom files with the same id are an error. Domain names are matched without regard to capital letters, surrounding spaces, or a final dot, and a domain also matches its subdomains.

## Submit a profile

You can turn a device from a saved audit into a draft profile, with local addresses already removed:

```bash
iotaudit profile export ~/iotaudit/2026-01-01/120000.json 1
# or: iotaudit profile export audit.json "Example Vendor" --out draft.yaml
```

The command redacts the audit the same way `iotaudit redact` does, then writes YAML in the bundled format. The draft contains only the vendor, an optional model, public domains (collapsed to the registrable name, so `a2.tuyaeu.com` becomes `tuyaeu.com`), destination ports, and destination countries. Device hostnames are not included, even as placeholders such as `host-1`.

Review the file before you share it. Drop any domain that is not this product's usual cloud, and add a model or a public source if you have one. Then open a GitHub issue with the Device profile template, or a pull request. The steps are also in [CONTRIBUTING.md](https://github.com/emirmrkaljevic/iotaudit/blob/main/CONTRIBUTING.md).

## Known-issue hints

iotaudit compares banners it already has with a small catalog shipped in the package (`src/iotaudit/data/known_issues.yaml`). The facts it can use are:

- an open service from the port scan, plus the nmap product and version
- an HTTP `Server` header from a response the device sent
- a UPnP or SSDP header (including an InternetGatewayDevice advertisement)
- an RTSP response that did not ask for authentication, when that was already in the capture or in the scan record

There is no lookup at runtime and no `hints --update-from` command. The file changes only when you install a newer iotaudit.

Each hint is a possibility, not proof the firmware is vulnerable. The text always includes: possible, based on version string; verify firmware. The reference is the NVD page for that CVE.

Hints show in the HTML report, in the PDF (the PDF is the same HTML), in the device JSON as `known_issue_hints`, and in the MCP `analyze_pcap` result.

**Grade rule.** A hint does not change the A-F grade unless both are true: the observed version string equals a version the entry lists exactly, and the entry severity is critical. That case subtracts 25 points, the same as one high finding, and the subtraction is applied after the limited-data cap so it still moves a thin capture. A version range, a product name without that exact version, an open port on its own, or any severity other than critical leaves the score unchanged. Telnet being open, an exposed UPnP IGD, or RTSP with no authentication is not by itself a CVE. The catalog cites one only when the banner or the service fact matches that entry.

Limits:

- The file is a short curated list (on the order of 10 to 20 issues), not the NVD and not a firmware database.
- A patched device can still show an old version string. An unpatched device can hide the version. Either way the hint says to verify the firmware.
- Banners are read from IPv4 packets and from the nmap record. IPv6 service banners are not parsed.
- RTSP with no authentication is recorded when a captured RTSP `200` has no `WWW-Authenticate` header, or when the scan extra info already says so. The shipped list does not treat that fact alone as a CVE. It is mentioned on a hint when a versioned RTSP entry also matches.
- No network access is used to refresh the list.
