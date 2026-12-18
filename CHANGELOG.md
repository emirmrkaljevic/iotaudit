# Changelog

All notable changes to iotaudit are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [0.1.47] - 2026-12-18

### Added

- IPv6 connections of a device are now listed as its internet destinations and LAN peers (matched by MAC address), with TLS server names, HTTP Host headers, ECH flags and encryption verdicts read the same way as IPv4.
- Fragmented IPv4 and IPv6 datagrams are reassembled before inspection, so split ClientHellos, HTTP requests and DNS answers are no longer lost.
- UDP port 853 is now reported as DNS-over-QUIC (RFC 9250) instead of DNS-over-TLS, with its own finding and bypass table entry.
- Credentials sent unencrypted over HTTP (Authorization and Proxy-Authorization headers, including split requests) or MQTT (CONNECT username and password flags) are flagged as a high-severity credential finding without storing any secret values.
- DNS HTTPS (type 65) and SVCB (type 64) answers now contribute their ipv4hint and ipv6hint addresses to destination domain mapping, following CNAME aliases.

### Fixed

- Offline ASN lookups now keep IPv4 and IPv6 tables separate (preventing low-32-bit IPv6 addresses from matching IPv4 cloud ranges) and cache the bisect index at load time.

## [0.1.46] - 2026-12-17

### Added

- Encrypted Client Hello (ECH, RFC 9849) is detected in TLS ClientHellos, including ones split over two TCP segments, and in QUIC Initial packets. With ECH the visible server name is only the provider's public name, so the report no longer presents it as the real destination: the destination gets an "ECH" tag and a short note, and the JSON has an `ech` object (`outer_names`, `public_names`, `note`). A known public name (`cloudflare-ech.com`) is called the provider's shared public name and is left out of the device profile check. Other names are hedged, because clients also send the extension as a placeholder when a site has no ECH key. ECH is not counted against the device.
- More DNS-over-HTTPS names: Cisco Umbrella, OpenDNS FamilyShield, CIRA Canadian Shield, Wikimedia DNS, Xfinity, Apple, TWNIC, 360 and Yandex, from the curl project's public DoH list.
- DNS sent to the resolver over IPv6 (UDP and TCP port 53) is now read, so names are no longer missing when a capture has no IPv4 DNS.

### Fixed

- A known DoH name was enough to report DNS-over-HTTPS even when the device only used port 853 or 53. Android Private DNS (dns.google over DNS-over-TLS) was reported as both DoT and DoH, with two penalties. DoH now needs HTTPS on port 443.
- A DNS question cut short by the capture snap length, or junk sent to port 53, raised an error that stopped the whole audit. It is now skipped.
- DNS messages over TCP that were split across segments, or that followed another message in the same segment, were lost. TCP DNS is now joined as a stream.
- An HTTP request split before or inside the Host line lost the name or stored a shortened one. Header blocks are now joined across segments.

## [0.1.45] - 2026-12-16

### Added

- QUIC connections now show their server name. The ClientHello in a client's QUIC Initial packets is encrypted with keys anyone can derive from the packet, so iotaudit decrypts it (QUIC v1 and v2) and reads the SNI and TLS version as it does for TCP. Before, QUIC traffic on UDP 443 showed only an IP unless the DNS lookup was in the capture. This adds `cryptography` as a dependency.
- Each TLS destination lists the highest TLS version the device offered (`tls_versions` in the JSON, next to TLS in the HTML report). A connection that offers at most SSL 3.0, TLS 1.0 or TLS 1.1 gets a medium "Outdated TLS version offered" finding. The version was parsed before but never reported.
- Device profile for Withings scales and sleep analyzers (hosts under withings.net over HTTPS, HTTP and NTP), from Withings support advice and published captures. It attaches on a withings.net host or a Withings MAC vendor, not on a visit to the withings.com website.

### Fixed

- A TLS ClientHello split over two TCP segments lost its server name when the SNI sat in the second segment, which is common with post-quantum key shares. Segments of the same connection are now joined first, and the same is done for a QUIC ClientHello spread over several Initial packets. A name cut off at a segment edge is no longer stored in shortened form.
- A destination reached over several connections with different server names on the same port only kept the last name. All names seen are now listed.

## [0.1.44] - 2026-12-12

### Added

- Each device now gets a "DNS that skips your router" table in the HTML report, and a `dns_bypass` list in the JSON output, with every resolver it used directly: the address, the operator when known, the method seen (plain DNS, DNS-over-TLS, DNS-over-HTTPS or likely DNS-over-HTTPS) and the ports. This is the list a firewall rule has to cover, and the table notes that blocking port 53 does not stop DoT or DoH, and that blocking 443 to a resolver only stops DoH to that resolver.
- Resolvers that a lot of smart devices hardcode are now recognised as public DNS: 114DNS, AliDNS, DNSPod (Tencent), Baidu DNS, Level 3 (4.2.2.1 to 4.2.2.6) and Yandex DNS. Plain DNS, DoT or DoH to them now gets the bypass finding, which before only covered the large Western resolvers. The finding names the operator next to the address.

## [0.1.43] - 2026-12-11

### Added

- Device profiles for PETKIT smart feeders and fountains (api.eu-pet.com over plain HTTP on port 80, api-eu.petkt.com, and the Alibaba Cloud IoT MQTT host on port 443) and PETLIBRO smart feeders and fountains (mqtt.us.petlibro.com over plain MQTT on port 1883, and api.us.petlibro.com), taken from published community reverse engineering. They attach only on a vendor cloud host, and the PETKIT profile does not treat the shared aliyuncs.com domain as expected as a whole.

### Fixed

- The default-login check no longer reports a web page that opens without any login as an accepted default login. It first asks for the page without credentials, and a page that answers anything other than 401 or 403 is reported as having no login to test. Devices that use Digest authentication are skipped with a reason, and a login that passes to a missing page now counts as accepted. FTP server errors such as "421 too many connections" and malformed HTTP replies are reported as "could not run" instead of ending the run with an exception.
- LAN-only fetches (the UPnP router audit, the SSDP device description and the web page title probe) no longer follow a redirect to an address outside the home network, no longer go through an HTTP proxy set in the environment, and the SSDP description is only fetched from a private http address.
- Silent 10 second buckets are now counted as idle. A gap between two bursts is no longer folded into the burst, and the "uploads while idle" verdict compares bursts against the quiet time in between, so a device that sends in short bursts with silence between them is no longer judged as always sending at the burst rate.

## [0.1.42] - 2026-12-11

### Added

- Device profiles for Nanoleaf light panels, shapes and bulbs (the daemon, collector, health, apollo, iaso and firmware hosts under nanoleaf.me, with the local OpenAPI port 16021) and Rachio sprinkler controllers (rach.io, with secure MQTT on 8883 plus HTTPS, HTTP and NTP). A visit to the www.nanoleaf.me shop or the rachio.com website attaches neither. The device-type guess treats Nanoleaf hosts and the _nanoleafapi._tcp and _nanoleafms._tcp mDNS services as plug/bulb evidence.

### Fixed

- Host headers in plaintext HTTP are read more carefully. An IPv6 literal such as `[2001:db8::1]:8080` became the bogus domain "[2001", and an IP-only Host was listed as a domain; neither is listed now. A trailing dot and the port are dropped, so `api.example.com.` and `api.example.com:8080` show as `api.example.com`. Requests from firmware that ends header lines with a bare LF now yield their Host too, and a "Host:" line in the request body is no longer read as a header. TLS SNI names get the same cleanup.
- Any IPv4 address ending in .255 was treated as a subnet broadcast, so traffic to a cloud server on such an address (cloud providers hand them out from larger blocks) was filed under LAN broadcasts and left out of the internet destinations and the grade. The .255 rule now applies only inside the home LAN ranges 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16; 255.255.255.255, 0.0.0.0 and multicast are still broadcasts everywhere.

## [0.1.41] - 2026-12-10

### Added

- Device profiles for Netatmo weather stations, thermostats and cameras (netatmo.net, with the documented UDP 500 and 4500 and the relay port 25050), ecobee thermostats (ecobee.com, with the documented TLS port 8089 and port 8190 used by newer firmware) and tado thermostats and internet bridges (tado.com over HTTPS). A visit to the netatmo.com website alone does not attach the Netatmo profile, and plain NTP or cloud provider traffic attaches none of them.

### Fixed

- A port scan that nmap could not finish was read as a device with no open ports. A UDP scan without root, an nmap error exit, a timeout or cut-off XML output now counts as a failed scan: `iotaudit scan` prints the reason (with a hint to use sudo when nmap asks for root), and `capture`, `analyze` and `auto` note the skipped scan in the report instead of showing an empty port list. A failed second pass over the IoT ports still keeps the main scan result.
- LAN discovery and ARP mode crashed on systems without the `ip`, `arp`, `ping` or `sysctl` tools (minimal installs and containers), even after the ARP sweep had found devices. A missing tool is now skipped: on Linux the neighbour cache, default gateway and interface are read from /proc/net/arp and /proc/net/route, and IP forwarding falls back to /proc/sys/net/ipv4/ip_forward.

## [0.1.40] - 2026-12-09

### Added

- The device-type guess now uses the mDNS service types a device advertises in PTR and SRV records (for example _googlecast._tcp, _hap._tcp or _ipp._tcp), attributed to the device by the sender MAC. They are listed as `mdns_services` in the JSON audit and appear in the reason line of the guess, such as "mDNS _googlecast -> tv". Only multicast DNS on UDP 5353 counts, so a unicast DNS or LLMNR reply from a resolver or another host cannot label a device, and the DNS-SD meta-query name is ignored.
- Device profiles for Home Assistant hubs (home-assistant.io, also expecting nabucasa.com, github.com, ghcr.io and githubusercontent.com) and Aqara hubs and cameras (aqara.com, aqara.cn and lumiunited.com). GitHub or Nabu Casa traffic alone does not attach the Home Assistant profile, and mi.com traffic alone keeps the Xiaomi profile. The device-type guess also treats home-assistant.io as a hub signal.

### Fixed

- The device-type guess on a saved audit never received the hostname learned from the capture, so a name such as roborock-vacuum.local did not count. It now does.
- Hostnames announced only over IPv6 mDNS (ff02::fb) were skipped, because the IPv6 path returned before any DNS parsing. They are now tied to the sender MAC and shown on the device's IPv4 entry.

## [0.1.39] - 2026-12-06

### Added

- `iotaudit analyze` now flags a device that probes its neighbours on the LAN. ARP who-has requests for 16 or more distinct addresses, TCP SYN packets to 12 or more ports on one LAN host, or SYNs to 10 or more LAN addresses produce a medium finding, a verdict clause, and a 10 point grade penalty. The report states the observed counts, and says that calling it a sweep is an indicator, not proof the device is compromised. Ordinary traffic to a gateway, a phone or an NVR stays under those floors. SYN-ACK replies and SYNs to the internet are ignored.
- Device profiles for iRobot Roomba and Braava robots (irobotapi.com, including the documented MQTT and LAN discovery ports), Amcrest cameras (amcrestcloud.com and amcrestview.com, with the documented HTTP, RTSP and DVR ports), SwitchBot hubs and devices (switch-bot.com, including MQTT on 8883) and LIFX lights (lifx.co, including the documented local UDP control port 56700). Each attaches only on the vendor cloud domain, so plain NTP or Amazon traffic does not pick one up, a visit to lifx.com does not attach the LIFX profile, and an Amcrest or Dahua MAC vendor alone keeps the generic IP camera profile.

## [0.1.38] - 2026-12-06

### Added

- Device profiles for EZVIZ cameras and doorbells (ezvizlife.com, with the control ports 8666 and 8820 and the streaming port 6500) and Imou or Dahua cameras on the Easy4ip P2P cloud (easy4ipcloud.com and imoulife.com, with the P2P server and relay ports). A Hikvision or Dahua MAC vendor alone, or a device seen only on easy4ip.com, keeps the generic IP camera profile. The device type guess also knows easy4ip and imoulife hosts.
- Port risk notes for MQTT without TLS (1883), Telnet on 2323, TR-069 remote management (7547), RTSP on 8554 and the DVR/NVR control ports 34567 and 37777, with short names in the verdict.

### Fixed

- NTP time sync on UDP 123 was judged by payload entropy, so a device that only asked an NTP server for the time got a high severity "Unencrypted traffic to the internet" finding, a plaintext clause in its verdict and a telemetry pattern guess. Traffic on port 123 whose packets are all NTP headers is now shown as NTP time sync, unencrypted by design, with no plaintext finding and no pattern guess. Like plain DNS it never relabels a destination that also has TLS or other traffic, and `iotaudit diff` no longer lists it as newly unencrypted. Other bytes on port 123 are still judged as plaintext or custom encryption.
- The default port scan used nmap's top 200 TCP ports, which leave out ONVIF 8899, Tuya local 6668 and ADB 5555, so their risk notes never showed up on a normal run. A short second nmap pass now checks every port in the risk table and merges what it finds. If that pass fails, the main scan result is kept.

## [0.1.37] - 2026-12-05

### Added

- Device profiles for WiZ lights (wiz.world and wizconnected.com, including MQTT on 8883 and the local UDP control ports) and Sonos speakers (sonos.com, including the well-known LAN control port 1400). Each attaches only on the vendor cloud domain, so plain NTP, Amazon or Spotify traffic does not pick one up. The device type guess also knows wiz.world.
- The HTML report now lists the DNS names a device asked a resolver for (up to 40, with a count of any further names). A name that never appears as a destination is still useful: the device looked it up even if no later traffic to it was captured.
- `iotaudit analyze` now reads a device hostname from the capture when one is advertised. An mDNS A or AAAA record such as feeder.local, or a DHCP hostname (option 12) on a request or ACK, is shown on the device in the report. A name supplied by `iotaudit auto` or a known-device list is kept. Service names such as _http._tcp.local are ignored.

### Fixed

- A gzip compressed capture (`.pcap.gz` or `.pcapng.gz`) that was cut off produced a normal looking report with no warning, because the cut-off check only walked uncompressed files. `iotaudit analyze` now decompresses the file and checks the record headers the same way, and also reports a gzip member that ends early (for example a copy that lost its trailer).

## [0.1.36] - 2026-12-05

### Added

- Device profiles for Blink cameras and Sync Modules, Google Nest cameras, doorbells and thermostats, Arlo cameras and base stations, and Govee lights. Each attaches only on the vendor's cloud domain (immedia-semi.com, blinkforhome.com or blink.com; nest.com or dropcam.com; arlo.com or arlo.netgear.com; govee.com), so plain Amazon, Google or AWS IoT traffic does not pick one up, and destinations outside the vendor's usual cloud are flagged as unexpected. The device type guess also knows these domains.

### Fixed

- The device type guess matched destination hints as plain substrings. Traffic to monitoring.com counted as Ring and made a device look like a camera, honest.com counted as Nest, and canonical.com (Ubuntu updates) made a computer look like a printer. A hint that names a domain now only matches that domain and its subdomains.
- Short hostname hints matched inside other words, so a hostname such as jonas-laptop was guessed as a NAS. The hints nas, echo, ipad, imac and roku now have to start a word of the hostname (nas01 and ds-nas still match).
- The WiZ bulb domain hint never matched wizconnected.com and now does.

## [0.1.35] - 2026-12-04

### Added

- RTP media streams are now recognised. When at least 8 UDP payload samples to a destination carry RTP or RTCP headers (version 2, valid payload type), the destination gets the protocol label "RTP". If the rate and packet size look like video (sustained, large packets) the traffic pattern says video; small steady packets say audio; otherwise it says a media stream, audio or video. STUN, QUIC and DTLS do not match, and the wording stays an indicator, not proof.
- The organisation column now names the operator of well-known public DNS resolvers (Quad9, Cisco OpenDNS, AdGuard DNS, Google Public DNS, Cloudflare) when nothing else identified it. The bundled ASN table has no entry for several anycast resolver ranges, so for example 9.9.9.9 was shown with an empty organisation.

### Fixed

- The HTML report showed an empty "Internet destinations" table (headers only) for a device that only talked to the local network. It now says that no internet destinations were observed in this capture, and that this does not prove the device never contacts the internet.
- A public DNS resolver that a device reached both with plain DNS (port 53) and over DoH or DoT (443 or 853) was labelled plaintext as a whole, because plain DNS is unencrypted and the worst encryption result won. The report then showed a high "Unencrypted traffic to the internet" finding and could lower the grade. Plain DNS on port 53 is now applied after the other traffic to the same destination, so it only labels a destination that has no other traffic. A destination with plaintext on another port (for example HTTP on port 80) is still reported as unencrypted, and the separate "Hardcoded public DNS" finding is unchanged.
- A capture file that ended in the middle of a packet (the capture was stopped while writing, the disk filled up, or the file was copied incompletely) still produced a normal looking report. Scapy only logs "packet has been truncated", and when the cut falls between records it says nothing. `iotaudit analyze` now checks the record headers of pcap and pcapng files and prints a warning that says how the file ends, and the HTML report shows the same note under "Check the capture." Gzip compressed captures are not checked.

## [0.1.34] - 2026-12-04

### Fixed

- Profile matching depended on file order when two profiles scored the same. A plain Tuya device with only Tuya cloud traffic could be labelled as an IMIPAW pet feeder, depending on how the file system listed the profile files. Profiles now load in a fixed order, and on a tie a brand profile wins only with evidence of its own (for example smart321.com for the IMIPAW feeder). Otherwise the generic profile (tuya-generic, generic-ip-camera) wins, then the lowest profile id.

## [0.1.33] - 2026-12-04

### Added

- Device profiles for Meross plugs and switches, Roborock robot vacuums, Ecovacs Deebot robot vacuums, and Reolink cameras and NVRs. Each attaches only on the vendor's cloud domain (meross.com, roborock.com, ecouser.net or ecovacs.com, reolink.com), so plain Amazon or NTP traffic does not pick one up, and an older Roborock on the Xiaomi cloud keeps the Xiaomi profile.

### Fixed

- A Deebot that only talks to ecouser.net hosts is now guessed as a robot vacuum. The device type guess only knew the ecovacs name.

## [0.1.32] - 2026-12-03

### Fixed
- `iotaudit analyze` and `iotaudit capture` wrote an empty report that only said "No devices observed" when the capture had no packets, no IP traffic, or no traffic from the `--device` address (for example after the router gave the device a new address). They now print a warning with the reason and list the local addresses that did send traffic, and the HTML report shows the same note at the top. A requested device that is missing next to others that were found gets its own warning.
- `--fail-under` passed when no device was graded, so a script could treat an empty capture as a clean result. It now exits 1 with "no device was graded".

## [0.1.31] - 2026-12-02

### Added

- Device profiles for TP-Link Kasa and Tapo plugs, bulbs and cameras, Wyze cameras, and eufy Security cameras. Each attaches on the vendor's cloud domain (Wyze also on a hostname containing "wyze"), so a TP-Link router or plain Amazon traffic does not pick up a camera profile, and destinations outside the vendor's usual cloud are flagged as unexpected.

## [0.1.30] - 2026-12-01

### Fixed
- Domains learned from DNS answers ignored CNAME records. When a device asked for a name that pointed to a CDN (for example an analytics host served through CloudFront), the address was labelled only with the CDN name. Tracker checks and the organisation column then missed the service the device actually contacted. The address is now listed under every name in the CNAME chain of that answer, so trackers behind a CDN alias are reported.
- When a destination matches both a service and a hosting network (for example a Tuya name on an AWS address), the organisation column now shows the service instead of picking one at random.

## [0.1.29] - 2026-11-30

### Fixed
- `iotaudit analyze` and `iotaudit capture` with `--device` stopped with "error: nmap not found" and wrote no report when nmap was not installed, because the port scan is on by default. After a live capture this threw the capture away. A failed scan (nmap missing, timeout, unreachable device, cut-off output) is now skipped with a message, the HTML and JSON reports are still written, and the report header says "port scan: skipped for" the device.
- `iotaudit auto` no longer stops when an nmap scan times out or returns cut-off output. It skips the scan for that device like other scan errors.

## [0.1.28] - 2026-11-29

### Fixed
- A destination with no TLS handshake and no payload to inspect was shown as "TLS/encrypted" in the HTML report and as `"encrypted": true` in the JSON. It now shows "unknown (not verified)", and `encrypted` is `null`.
- The one-line verdict no longer says "encrypted cloud traffic" when some cloud traffic could not be checked. It says "TLS cloud traffic; some traffic with encryption not verified" instead.

### Added
- An info finding, "Encryption not verified", lists the destinations iotaudit could not check. It does not change the score.

### Changed
- In the JSON, `encrypted` is `true` only for TLS and `false` for plaintext. Custom-protocol, STUN and unchecked traffic are `null`. `encryption_kind` still has the detail.

## [0.1.27] - 2026-11-28

### Fixed
- The official MCP Registry entry started the server with `uvx iotaudit mcp`, which does not install the optional `mcp` package, so the server crashed on start with `ModuleNotFoundError`. The entry now adds `--with mcp>=1.2`.
- `iotaudit-mcp` and `iotaudit mcp` without the `mcp` package now print the install commands and exit with code 2 instead of a traceback.
