# Changelog

All notable changes to iotaudit are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- The Ecowitt profile and the sensor device-type guess now match Ecowitt gateway hostnames only when the name starts with the gateway model, as documented. A device whose name merely contains one of those models, such as a backup server, is no longer labelled as a weather station. Traffic to ecowitt.net still identifies the device under any hostname. Custom profiles can use match.hostname_prefixes for the same kind of match.
- report now refuses a JSON device list containing something that is not an object, with the same short error as the other commands, instead of failing with a traceback. It also renders a single saved device, which diff, export and redact already accepted.
- report, redact, diff, export and profile export now read saved JSON audits that start with a UTF-8 byte order mark, as some Windows editors and PowerShell write them.
- A capture that is cut off or damaged before any packet can be read now says so, including gzip compressed captures, instead of saying the file is not a pcap or pcapng capture. A compressed capture with damaged gzip data now gets a warning even when some packets could be read, and pcapng truncation warnings no longer repeat the number of missing bytes.

## [0.1.60] - 2027-01-02

### Added

- An Amazon Echo profile for Echo speakers and other Alexa devices. It attaches only on a regional Alexa voice endpoint, so Ring, Blink and other devices with an Amazon MAC vendor keep their own profiles.
- A Roku profile for Roku players and Roku TVs, matched on roku.com or rokutime.com hosts or a Roku MAC vendor. It expects the local remote control port 8060 and explains that channel servers often show up as unexpected destinations.
- An Ecowitt weather station profile for gateways such as the GW1100 and GW2000. It expects uploads to ecowitt.net, Weather Underground, Weathercloud and Met Office WOW, and its notes explain why a Weather Underground upload over plain HTTP is reported as credentials sent unencrypted.
- The device-type guess has a new type, thermostat, weather station or sensor, for ecobee, tado, Ecowitt, Ambient Weather, Davis WeatherLink, Netatmo and Withings devices. Before, these devices usually had no type at all.
- Comparing audits with diff or --compare now shows the capture warnings saved in the earlier and later audit, without changing the exit code.
- --summary-json and export (JSON, CSV and Markdown) now include capture warnings, also when an empty capture graded no device. Redacted exports hide addresses in these warnings.

### Fixed

- redact now refuses a JSON file that has no device list, or a device that is not an object, with a short reason. Before, any JSON object was written out as a redacted copy and reported as a success. report now words this error the same way as export and diff.
- analyze, auto mode, the web upload and the MCP server now explain in plain words when a capture file is empty or is not a pcap or pcapng file, instead of showing an internal error such as "No data could be read!" or "Scapy_Exception".
- Audits of several devices now count IPv6 traffic and unencrypted logins on the receiving device when the sending device is audited too.

## [0.1.59] - 2027-01-01

### Added

- iotaudit report AUDIT.json --out REPORT.html writes a normal HTML report, without redacting it, from a saved JSON audit.

### Fixed

- analyze and capture now stop before doing any work if an output would overwrite the earlier audit given with --compare, or if the HTML, JSON and PDF outputs would overwrite each other.
- A PDF export that fails or is interrupted now keeps the previous PDF, including a read-only one, and removes only its own partial file.
- Saved JSON audits now keep capture warnings, so HTML and PDF reports made later from that JSON, including redacted ones, still show them.
- Reports from auto mode, web uploads and the MCP server now show the same kinds of warnings about empty, incomplete or unmatched captures as the analyze command. MCP results include these warnings as capture_warnings on each returned device.
- Audits of several devices now count the data each device receives from other audited devices on the local network, and flag unencrypted logins that the receiving device got from them.
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.
- Comparing two audits now matches each device separately when several devices share a MAC address, using the IP address first and then a unique hostname.

## [0.1.58] - 2026-12-31

### Added

- A custom profile passed with --profiles replaces the bundled profile that has the same id, and profile domains ignore surrounding spaces and a final dot.
- HTML reports with several devices start with an overview that lists the worst grades first, counts high severity findings, and links to each device.

### Changed

- HTML reports list the most serious findings first, show data amounts in readable units (KB, MB, GB), and show known names of local devices.
- The traffic chart now keeps silent intervals, shows elapsed time and readable sizes, and says that it only counts data sent to internet destinations. A long list of burst labels is replaced by one summary sentence.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- Home Assistant and exported summaries now give each device its own comparison status when several devices share a MAC address, and never assign a disappeared device's status to a current device.
- Redacted audits now hide local addresses in URL-encoded text and IPv6 addresses next to labels or punctuation, such as ip:fd00::1 and fd00::1:.
- export --redact now hides hostnames, MAC addresses and IP addresses inside device names, and replaces personal SSDP names, HTTP page titles and Tuya gateway identifiers.
- export, profile export and analyze now refuse to write their output over an input audit or capture file. report and redact also recognise a hard link to the input file.

## [0.1.57] - 2026-12-30

### Added

- Plaintext HTTP login bodies sent with Content-Encoding gzip or deflate are now decompressed before the password field check, so compressed form, JSON and XML logins are flagged. Only the first part, up to the existing body size limit, is decompressed.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- Redacted audits now hide local IP and MAC addresses that stand next to underscores, and hide a device's MAC address when it is written without separators or in dotted form, as in some hardware default names.
- Redacted audits now hide .local and home.arpa names of neighbouring devices found in DNS queries and destination domains, keeping only the type of a DNS service.
- Redacted audits now hide both forms of a device name, for example kitchen-cam and kitchen-cam.local, under the same label.
- Redacted audits now hide a local hostname whatever capital letters it is written with, and use one label for all spellings of the same name.
- Redacted audits now also hide local IP addresses written as reverse DNS names (in-addr.arpa and ip6.arpa), using the same label as the address itself.
- A web --port outside 1 to 65535, a port that is already in use, or a --reports-dir that cannot be created now gives a short error instead of a traceback.
- A upnp --timeout of 0 or less, or one that is not a finite number or is too large, now gives a short error instead of a traceback.
- A capture --duration below 1 second is now rejected with a short error before the consent prompt.
- A saved audit whose device has a field of the wrong type, for example findings as a number or ipv6 as null, now gives a short error in report, export, diff and profile export instead of a traceback.

## [0.1.56] - 2026-12-28

### Added

- A --geoip file that does not exist or is not a readable country database is now reported with a warning, on stderr and in the report.

- IRC SASL PLAIN logins on TCP port 6667 are now flagged as plaintext logins, including exchanges whose AUTHENTICATE response is split across TCP segments or sent in several 400-byte chunks.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- Findings now name ports in plain words, for example "(port 80)" or "(ports 80 and 443)", instead of a Python list such as "(ports [80])".
- Findings, summaries, the HTML report and cut-off capture warnings now use singular words for a count of one, for example "1 destination" instead of "1 destination(s)".
- A --profiles directory that does not exist, or an extra profile file that is not valid YAML or does not have the profile format, now gives a short error instead of being ignored or ending in a traceback.
- Output paths that cannot be written by report, redact, export, profile export or PDF export now give a short error instead of a traceback.
- export no longer crashes on a saved audit whose device has no grade.
- NATS CONNECT frames on TCP port 4222 whose JSON keys use a different case, such as "Pass" or "AUTH_TOKEN", are now flagged as plaintext logins. When keys differ only by case, the last one is used, as the NATS server does.
- The analyze and auto summary lines and the Markdown export now use singular words for a count of one, for example "1 destination, 1 finding" instead of "1 destinations, 1 findings".

## [0.1.55] - 2026-12-27

### Added

- IMAP LOGIN commands on TCP port 143 that send the user name or password as a literal are now flagged, including literals that continue on later lines.
- IMAP AUTHENTICATE LOGIN exchanges on TCP port 143 are now flagged as plaintext logins, including commands split across TCP segments.
- POP3 AUTH PLAIN and AUTH LOGIN commands on TCP port 110 are now flagged as plaintext logins, including commands split across TCP segments or sent after CAPA.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- Plaintext credential findings no longer repeat a word, so the report says "HTTP query credentials" instead of "HTTP query credentials credentials" and "FTP password" instead of "FTP password credentials".
- Plaintext credential findings list only the ports on which the credentials were seen, not every port used with the same address.
- The limited visibility note no longer says "no DNS/SNI seen" when the device did send DNS queries; it now says the destinations could not be matched to names and lists the queried names.
- An output path that cannot be written (a missing folder or a directory) now gives a short error instead of a traceback.
- A --device value that is not an IP address is now rejected with a short error instead of a warning that no traffic was found.

## [0.1.54] - 2026-12-26

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- FTP PASS commands on TCP ports 21 and 2121, POP3 PASS commands on TCP port 110, IMAP LOGIN and AUTHENTICATE PLAIN commands on TCP port 143, and SMTP AUTH PLAIN and AUTH LOGIN commands on TCP ports 25, 587 and 2525 are now reassembled across split TCP segments before checking for plaintext credentials, including logins sent to a server on the device.
- IRC logins on TCP port 6667 split after earlier registration lines such as CAP, NICK or USER are now detected, and IRCv3 message tags and source prefixes before the command are skipped.
- NNTP logins on TCP port 119 split after AUTHINFO USER or other earlier commands are now detected, and a two-step AUTHINFO SASL PLAIN exchange with the base64 response on the next client line is now checked.
- XMPP SASL PLAIN logins on TCP port 5222 pipelined after the opening stream header, and namespace-prefixed <sasl:auth> stanzas, are now detected.

## [0.1.53] - 2026-12-25

### Added

- Plaintext NATS CONNECT frames carrying non-empty auth_token, pass or jwt fields on TCP port 4222 (including split TCP segments) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing credentials.
- Plaintext XMPP SASL PLAIN <auth> stanzas on TCP port 5222 (including split TCP segments) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing credentials; SCRAM, EXTERNAL and empty passwords are ignored.
- Plaintext IRC PASS, OPER and NickServ IDENTIFY logins on TCP port 6667 (including split TCP segments) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing credentials.
- Plaintext NNTP AUTHINFO PASS and AUTHINFO SASL PLAIN logins on TCP port 119 (including split TCP segments) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing credentials.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- SOCKS5 RFC 1929 username/password logins split across TCP segments, Redis AUTH commands after pipelined commands or inside HELLO AUTH, and HTTP/RTSP plaintext token and hyphenated credential field names are now detected.
- Port 6667 IRC registrations combining PASS and USER commands are no longer mislabeled as FTP password logins.

## [0.1.52] - 2026-12-24

### Added

- Plaintext PostgreSQL cleartext PasswordMessage frames on TCP port 5432 (including split TCP segments) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing passwords; MD5 hashes, SCRAM exchanges and empty passwords are ignored.
- Plaintext SOCKS5 RFC 1929 username/password logins on TCP port 1080 are now flagged as high-severity credential findings over IPv4 and IPv6 without storing usernames or passwords.
- Plaintext STOMP CONNECT and STOMP frames carrying a non-empty passcode header on TCP port 61613 (including split TCP segments) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing credentials.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- SIP over TCP, AMQP 0-9-1 Start-Ok frames (including frames after the 8-byte AMQP protocol header), LDAP simple binds, Redis AUTH commands and HTTP Set-Cookie response headers are now reassembled across split TCP segments before checking for plaintext credentials.

## [0.1.51] - 2026-12-23

### Added

- Plaintext LDAPv2/v3 simple bind requests on TCP port 389 carrying a non-empty password (printers, scanners, NAS boxes and smart-home servers) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing bind DNs or passwords; anonymous and SASL binds are ignored.
- Plaintext AMQP 0-9-1 Connection.Start-Ok frames on TCP port 5672 carrying PLAIN or AMQPLAIN credentials (smart-home hubs and local automation bridges) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing usernames or passwords.
- Plaintext HTTP/1.0 and HTTP/1.1 responses setting non-empty session or auth cookies via Set-Cookie headers (home cameras, NVRs and smart-home hubs) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing cookie values; logout and clearing headers are ignored.

## [0.1.50] - 2026-12-21

### Added

- Plaintext HTTP requests carrying non-empty session or auth cookies (such as PHPSESSID, JSESSIONID, WebSession, sessionid or auth_token) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing cookie values.
- Plaintext SIP requests over UDP and TCP carrying Authorization or Proxy-Authorization headers (smart doorbells, intercoms and VoIP phones) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing usernames, nonces or response hashes.
- Plaintext Redis AUTH commands on TCP port 6379 (RESP array and inline forms, including Redis 6 ACL user/password logins) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing secret values.
- Plaintext credentials that other hosts send to the device itself are now flagged as well.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- Chunked HTTP request bodies are now decoded before checking form fields for plaintext passwords.
- Plaintext POP3 logins on port 110 are no longer misreported as FTP passwords.

## [0.1.49] - 2026-12-20

### Added

- Plaintext HTTP POST, PUT and PATCH bodies (URL-encoded forms, multipart forms, JSON, and XML or SOAP/ONVIF payloads) are now checked for non-empty password, token and API key fields, including split TCP segments, without storing secret values (WS-Security PasswordDigest elements are skipped).
- Plaintext HTTP and RTSP API key and token headers (X-API-Key, Api-Key, X-Auth-Token, X-Access-Token, X-Token) are now flagged as high-severity credential findings over IPv4 and IPv6 without storing values.
- Telnet login and password prompts sent by a device's own Telnet server (ports 23 and 2323, after stripping IAC option negotiation) are now flagged as a high-severity finding over IPv4 and IPv6.
- SNMPv1 and SNMPv2c cleartext community strings on UDP ports 161 and 162 (requests, replies and traps) are now flagged as a high-severity finding without storing community bytes (SNMPv3 is not flagged).
- Plaintext POP3 PASS (port 110) and IMAP LOGIN or AUTHENTICATE PLAIN (port 143) logins are now flagged as high-severity credential findings over IPv4 and IPv6 without storing values.

## [0.1.48] - 2026-12-19

### Added

- Plaintext credentials sent to hubs, brokers and cameras on the local network (including over IPv6 link-local) are now flagged as high-severity credential findings without storing secret values.
- Plaintext RTSP logins (Authorization headers, user:password@ URLs, and RTSP/2.0), HTTP/RTSP query-string password and token parameters, FTP PASS logins, and SMTP AUTH PLAIN/LOGIN are detected without storing any secret values.
- MQTT CONNECT packets split across TCP segments are reassembled before checking username and password flags.
- `iotaudit diff` now tracks newly added and resolved plaintext credential exposures as security-relevant changes.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- `iotaudit redact` now redacts CGNAT addresses (100.64.0.0/10), strips IPv6 zone IDs (such as `%wlan0`), normalizes IPv6 address spellings to one placeholder, and replaces longer local hostnames before shorter prefixes.

## [0.1.47] - 2026-12-18

### Added

- IPv6 connections of a device are now listed as its internet destinations and LAN peers (matched by MAC address), with TLS server names, HTTP Host headers, ECH flags and encryption verdicts read the same way as IPv4.
- Fragmented IPv4 and IPv6 datagrams are reassembled before inspection, so split ClientHellos, HTTP requests and DNS answers are no longer lost.
- UDP port 853 is now reported as DNS-over-QUIC (RFC 9250) instead of DNS-over-TLS, with its own finding and bypass table entry.
- Credentials sent unencrypted over HTTP (Authorization and Proxy-Authorization headers, including split requests) or MQTT (CONNECT username and password flags) are flagged as a high-severity credential finding without storing any secret values.
- DNS HTTPS (type 65) and SVCB (type 64) answers now contribute their ipv4hint and ipv6hint addresses to destination domain mapping, following CNAME aliases.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- Offline ASN lookups now keep IPv4 and IPv6 tables separate (preventing low-32-bit IPv6 addresses from matching IPv4 cloud ranges) and cache the bisect index at load time.

## [0.1.46] - 2026-12-17

### Added

- Encrypted Client Hello (ECH, RFC 9849) is detected in TLS ClientHellos, including ones split over two TCP segments, and in QUIC Initial packets. With ECH the visible server name is only the provider's public name, so the report no longer presents it as the real destination: the destination gets an "ECH" tag and a short note, and the JSON has an `ech` object (`outer_names`, `public_names`, `note`). A known public name (`cloudflare-ech.com`) is called the provider's shared public name and is left out of the device profile check. Other names are hedged, because clients also send the extension as a placeholder when a site has no ECH key. ECH is not counted against the device.
- More DNS-over-HTTPS names: Cisco Umbrella, OpenDNS FamilyShield, CIRA Canadian Shield, Wikimedia DNS, Xfinity, Apple, TWNIC, 360 and Yandex, from the curl project's public DoH list.
- DNS sent to the resolver over IPv6 (UDP and TCP port 53) is now read, so names are no longer missing when a capture has no IPv4 DNS.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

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
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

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
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- The default-login check no longer reports a web page that opens without any login as an accepted default login. It first asks for the page without credentials, and a page that answers anything other than 401 or 403 is reported as having no login to test. Devices that use Digest authentication are skipped with a reason, and a login that passes to a missing page now counts as accepted. FTP server errors such as "421 too many connections" and malformed HTTP replies are reported as "could not run" instead of ending the run with an exception.
- LAN-only fetches (the UPnP router audit, the SSDP device description and the web page title probe) no longer follow a redirect to an address outside the home network, no longer go through an HTTP proxy set in the environment, and the SSDP description is only fetched from a private http address.
- Silent 10 second buckets are now counted as idle. A gap between two bursts is no longer folded into the burst, and the "uploads while idle" verdict compares bursts against the quiet time in between, so a device that sends in short bursts with silence between them is no longer judged as always sending at the burst rate.

## [0.1.42] - 2026-12-11

### Added

- Device profiles for Nanoleaf light panels, shapes and bulbs (the daemon, collector, health, apollo, iaso and firmware hosts under nanoleaf.me, with the local OpenAPI port 16021) and Rachio sprinkler controllers (rach.io, with secure MQTT on 8883 plus HTTPS, HTTP and NTP). A visit to the www.nanoleaf.me shop or the rachio.com website attaches neither. The device-type guess treats Nanoleaf hosts and the _nanoleafapi._tcp and _nanoleafms._tcp mDNS services as plug/bulb evidence.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- Host headers in plaintext HTTP are read more carefully. An IPv6 literal such as `[2001:db8::1]:8080` became the bogus domain "[2001", and an IP-only Host was listed as a domain; neither is listed now. A trailing dot and the port are dropped, so `api.example.com.` and `api.example.com:8080` show as `api.example.com`. Requests from firmware that ends header lines with a bare LF now yield their Host too, and a "Host:" line in the request body is no longer read as a header. TLS SNI names get the same cleanup.
- Any IPv4 address ending in .255 was treated as a subnet broadcast, so traffic to a cloud server on such an address (cloud providers hand them out from larger blocks) was filed under LAN broadcasts and left out of the internet destinations and the grade. The .255 rule now applies only inside the home LAN ranges 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16; 255.255.255.255, 0.0.0.0 and multicast are still broadcasts everywhere.

## [0.1.41] - 2026-12-10

### Added

- Device profiles for Netatmo weather stations, thermostats and cameras (netatmo.net, with the documented UDP 500 and 4500 and the relay port 25050), ecobee thermostats (ecobee.com, with the documented TLS port 8089 and port 8190 used by newer firmware) and tado thermostats and internet bridges (tado.com over HTTPS). A visit to the netatmo.com website alone does not attach the Netatmo profile, and plain NTP or cloud provider traffic attaches none of them.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- A port scan that nmap could not finish was read as a device with no open ports. A UDP scan without root, an nmap error exit, a timeout or cut-off XML output now counts as a failed scan: `iotaudit scan` prints the reason (with a hint to use sudo when nmap asks for root), and `capture`, `analyze` and `auto` note the skipped scan in the report instead of showing an empty port list. A failed second pass over the IoT ports still keeps the main scan result.
- LAN discovery and ARP mode crashed on systems without the `ip`, `arp`, `ping` or `sysctl` tools (minimal installs and containers), even after the ARP sweep had found devices. A missing tool is now skipped: on Linux the neighbour cache, default gateway and interface are read from /proc/net/arp and /proc/net/route, and IP forwarding falls back to /proc/sys/net/ipv4/ip_forward.

## [0.1.40] - 2026-12-09

### Added

- The device-type guess now uses the mDNS service types a device advertises in PTR and SRV records (for example _googlecast._tcp, _hap._tcp or _ipp._tcp), attributed to the device by the sender MAC. They are listed as `mdns_services` in the JSON audit and appear in the reason line of the guess, such as "mDNS _googlecast -> tv". Only multicast DNS on UDP 5353 counts, so a unicast DNS or LLMNR reply from a resolver or another host cannot label a device, and the DNS-SD meta-query name is ignored.
- Device profiles for Home Assistant hubs (home-assistant.io, also expecting nabucasa.com, github.com, ghcr.io and githubusercontent.com) and Aqara hubs and cameras (aqara.com, aqara.cn and lumiunited.com). GitHub or Nabu Casa traffic alone does not attach the Home Assistant profile, and mi.com traffic alone keeps the Xiaomi profile. The device-type guess also treats home-assistant.io as a hub signal.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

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
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- NTP time sync on UDP 123 was judged by payload entropy, so a device that only asked an NTP server for the time got a high severity "Unencrypted traffic to the internet" finding, a plaintext clause in its verdict and a telemetry pattern guess. Traffic on port 123 whose packets are all NTP headers is now shown as NTP time sync, unencrypted by design, with no plaintext finding and no pattern guess. Like plain DNS it never relabels a destination that also has TLS or other traffic, and `iotaudit diff` no longer lists it as newly unencrypted. Other bytes on port 123 are still judged as plaintext or custom encryption.
- The default port scan used nmap's top 200 TCP ports, which leave out ONVIF 8899, Tuya local 6668 and ADB 5555, so their risk notes never showed up on a normal run. A short second nmap pass now checks every port in the risk table and merges what it finds. If that pass fails, the main scan result is kept.

## [0.1.37] - 2026-12-05

### Added

- Device profiles for WiZ lights (wiz.world and wizconnected.com, including MQTT on 8883 and the local UDP control ports) and Sonos speakers (sonos.com, including the well-known LAN control port 1400). Each attaches only on the vendor cloud domain, so plain NTP, Amazon or Spotify traffic does not pick one up. The device type guess also knows wiz.world.
- The HTML report now lists the DNS names a device asked a resolver for (up to 40, with a count of any further names). A name that never appears as a destination is still useful: the device looked it up even if no later traffic to it was captured.
- `iotaudit analyze` now reads a device hostname from the capture when one is advertised. An mDNS A or AAAA record such as feeder.local, or a DHCP hostname (option 12) on a request or ACK, is shown on the device in the report. A name supplied by `iotaudit auto` or a known-device list is kept. Service names such as _http._tcp.local are ignored.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- A gzip compressed capture (`.pcap.gz` or `.pcapng.gz`) that was cut off produced a normal looking report with no warning, because the cut-off check only walked uncompressed files. `iotaudit analyze` now decompresses the file and checks the record headers the same way, and also reports a gzip member that ends early (for example a copy that lost its trailer).

## [0.1.36] - 2026-12-05

### Added

- Device profiles for Blink cameras and Sync Modules, Google Nest cameras, doorbells and thermostats, Arlo cameras and base stations, and Govee lights. Each attaches only on the vendor's cloud domain (immedia-semi.com, blinkforhome.com or blink.com; nest.com or dropcam.com; arlo.com or arlo.netgear.com; govee.com), so plain Amazon, Google or AWS IoT traffic does not pick one up, and destinations outside the vendor's usual cloud are flagged as unexpected. The device type guess also knows these domains.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- The device type guess matched destination hints as plain substrings. Traffic to monitoring.com counted as Ring and made a device look like a camera, honest.com counted as Nest, and canonical.com (Ubuntu updates) made a computer look like a printer. A hint that names a domain now only matches that domain and its subdomains.
- Short hostname hints matched inside other words, so a hostname such as jonas-laptop was guessed as a NAS. The hints nas, echo, ipad, imac and roku now have to start a word of the hostname (nas01 and ds-nas still match).
- The WiZ bulb domain hint never matched wizconnected.com and now does.

## [0.1.35] - 2026-12-04

### Added

- RTP media streams are now recognised. When at least 8 UDP payload samples to a destination carry RTP or RTCP headers (version 2, valid payload type), the destination gets the protocol label "RTP". If the rate and packet size look like video (sustained, large packets) the traffic pattern says video; small steady packets say audio; otherwise it says a media stream, audio or video. STUN, QUIC and DTLS do not match, and the wording stays an indicator, not proof.
- The organisation column now names the operator of well-known public DNS resolvers (Quad9, Cisco OpenDNS, AdGuard DNS, Google Public DNS, Cloudflare) when nothing else identified it. The bundled ASN table has no entry for several anycast resolver ranges, so for example 9.9.9.9 was shown with an empty organisation.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- The HTML report showed an empty "Internet destinations" table (headers only) for a device that only talked to the local network. It now says that no internet destinations were observed in this capture, and that this does not prove the device never contacts the internet.
- A public DNS resolver that a device reached both with plain DNS (port 53) and over DoH or DoT (443 or 853) was labelled plaintext as a whole, because plain DNS is unencrypted and the worst encryption result won. The report then showed a high "Unencrypted traffic to the internet" finding and could lower the grade. Plain DNS on port 53 is now applied after the other traffic to the same destination, so it only labels a destination that has no other traffic. A destination with plaintext on another port (for example HTTP on port 80) is still reported as unencrypted, and the separate "Hardcoded public DNS" finding is unchanged.
- A capture file that ended in the middle of a packet (the capture was stopped while writing, the disk filled up, or the file was copied incompletely) still produced a normal looking report. Scapy only logs "packet has been truncated", and when the cut falls between records it says nothing. `iotaudit analyze` now checks the record headers of pcap and pcapng files and prints a warning that says how the file ends, and the HTML report shows the same note under "Check the capture." Gzip compressed captures are not checked.

## [0.1.34] - 2026-12-04

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- Profile matching depended on file order when two profiles scored the same. A plain Tuya device with only Tuya cloud traffic could be labelled as an IMIPAW pet feeder, depending on how the file system listed the profile files. Profiles now load in a fixed order, and on a tie a brand profile wins only with evidence of its own (for example smart321.com for the IMIPAW feeder). Otherwise the generic profile (tuya-generic, generic-ip-camera) wins, then the lowest profile id.

## [0.1.33] - 2026-12-04

### Added

- Device profiles for Meross plugs and switches, Roborock robot vacuums, Ecovacs Deebot robot vacuums, and Reolink cameras and NVRs. Each attaches only on the vendor's cloud domain (meross.com, roborock.com, ecouser.net or ecovacs.com, reolink.com), so plain Amazon or NTP traffic does not pick one up, and an older Roborock on the Xiaomi cloud keeps the Xiaomi profile.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.

- A Deebot that only talks to ecouser.net hosts is now guessed as a robot vacuum. The device type guess only knew the ecovacs name.

## [0.1.32] - 2026-12-03

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.
- `iotaudit analyze` and `iotaudit capture` wrote an empty report that only said "No devices observed" when the capture had no packets, no IP traffic, or no traffic from the `--device` address (for example after the router gave the device a new address). They now print a warning with the reason and list the local addresses that did send traffic, and the HTML report shows the same note at the top. A requested device that is missing next to others that were found gets its own warning.
- `--fail-under` passed when no device was graded, so a script could treat an empty capture as a clean result. It now exits 1 with "no device was graded".

## [0.1.31] - 2026-12-02

### Added

- Device profiles for TP-Link Kasa and Tapo plugs, bulbs and cameras, Wyze cameras, and eufy Security cameras. Each attaches on the vendor's cloud domain (Wyze also on a hostname containing "wyze"), so a TP-Link router or plain Amazon traffic does not pick up a camera profile, and destinations outside the vendor's usual cloud are flagged as unexpected.

## [0.1.30] - 2026-12-01

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.
- Domains learned from DNS answers ignored CNAME records. When a device asked for a name that pointed to a CDN (for example an analytics host served through CloudFront), the address was labelled only with the CDN name. Tracker checks and the organisation column then missed the service the device actually contacted. The address is now listed under every name in the CNAME chain of that answer, so trackers behind a CDN alias are reported.
- When a destination matches both a service and a hosting network (for example a Tuya name on an AWS address), the organisation column now shows the service instead of picking one at random.

## [0.1.29] - 2026-11-30

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.
- `iotaudit analyze` and `iotaudit capture` with `--device` stopped with "error: nmap not found" and wrote no report when nmap was not installed, because the port scan is on by default. After a live capture this threw the capture away. A failed scan (nmap missing, timeout, unreachable device, cut-off output) is now skipped with a message, the HTML and JSON reports are still written, and the report header says "port scan: skipped for" the device.
- `iotaudit auto` no longer stops when an nmap scan times out or returns cut-off output. It skips the scan for that device like other scan errors.

## [0.1.28] - 2026-11-29

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.
- A destination with no TLS handshake and no payload to inspect was shown as "TLS/encrypted" in the HTML report and as `"encrypted": true` in the JSON. It now shows "unknown (not verified)", and `encrypted` is `null`.
- The one-line verdict no longer says "encrypted cloud traffic" when some cloud traffic could not be checked. It says "TLS cloud traffic; some traffic with encryption not verified" instead.

### Added
- An info finding, "Encryption not verified", lists the destinations iotaudit could not check. It does not change the score.

### Changed
- In the JSON, `encrypted` is `true` only for TLS and `false` for plaintext. Custom-protocol, STUN and unchecked traffic are `null`. `encryption_kind` still has the detail.

## [0.1.27] - 2026-11-28

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.
- The official MCP Registry entry started the server with `uvx iotaudit mcp`, which does not install the optional `mcp` package, so the server crashed on start with `ModuleNotFoundError`. The entry now adds `--with mcp>=1.2`.
- `iotaudit-mcp` and `iotaudit mcp` without the `mcp` package now print the install commands and exit with code 2 instead of a traceback.

### Changed
- The package metadata and the MCP Registry entry point to the project site, https://emirmrkaljevic.github.io/iotaudit/ . The GitHub repository is listed under Repository.

## [0.1.26] - 2026-11-24

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.
- `iotaudit analyze` (and the `analyze_pcap` MCP tool) on a fresh install read Ethernet captures as raw bytes, printed `unknown LL type [1]` and wrote a report with no devices. The capture reader now loads Scapy's Ethernet, IP and DNS dissectors before opening the file. Thanks to carlosferreyra for the report.

## [0.1.25] - 2026-11-18

### Added
- `iotaudit geoip` shows which country database is in use. `iotaudit geoip update` downloads the latest monthly DB-IP Lite file from db-ip.com into `~/iotaudit`, so reports can pick up new country data without waiting for a new iotaudit release. A copy already ships with the package; the downloaded file is preferred when present.

## [0.1.24] - 2026-11-16

### Added
- `--summary-json` on `iotaudit auto`, `capture` and `analyze` prints a compact grade summary as JSON on stdout (the same shape as `iotaudit export`). Human status lines go to stderr so a script can pipe the JSON. `--fail-under B` exits 1 when the worst device grade is worse than B (A is best). `iotaudit export` accepts `--fail-under` too.

## [0.1.23] - 2026-11-14

### Added
- `iotaudit profile export AUDIT.json DEVICE` writes a draft device-profile YAML from a saved audit. It redacts the audit first (same as `iotaudit redact`) and keeps only vendor, model, public domains, destination ports and destination countries. Use it to submit a profile; see CONTRIBUTING.md and the Device profile issue template.

## [0.1.22] - 2026-11-12

### Added
- Bundled device profiles for Ring doorbells and cameras, Philips Hue bridges, Shelly devices, and Sonoff / eWeLink switches. Once a profile matches, destinations outside its usual cloud are flagged. Profiles can also match a device hostname, so a Shelly with cloud disabled is still recognised. Saved audits and the HTML report include the hostname when it is known; `--redact` still replaces it.

## [0.1.21] - 2026-11-11

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.
- `--redact` now drops capture metadata (`source`, `iface`, `interface`, `ssid`, `path`, `pcap`) on nested `meta` objects as well as the top-level one, and drops `iface`, `interface`, `ssid` and `pcap` keys wherever they appear. Hint sources and HTTP paths are kept.

## [0.1.20] - 2026-11-10

### Added
- `iotaudit export` and `iotaudit auto` can publish the Home Assistant grade
  summary to an MQTT broker (`--ha-mqtt HOST[:PORT]`, or an `mqtt://` /
  `mqtts://` URL). Messages are retained under the `iotaudit` topic prefix.
  Home Assistant MQTT discovery is on by default so sensors appear without
  YAML; use `--no-ha-mqtt-discovery` to send only the raw topics. Username:
  `--ha-mqtt-user`. Password: `IOTAUDIT_MQTT_PASSWORD`. No extra Python
  package is required.

## [0.1.19] - 2026-11-10

### Added
- Findings for DNS-over-TLS (port 853) and DNS-over-HTTPS (known DoH hostnames,
  or HTTPS to a known public resolver). These join the existing hardcoded public
  DNS finding, now including IPv6 resolvers, and show up in the one-line verdict.

## [0.1.18] - 2026-11-06

### Added
- `iotaudit report AUDIT.json --redact` writes a shareable HTML report with local
  IPs, MACs and hostnames replaced (same labels as `iotaudit redact`). Combine with
  `--pdf` for a redacted PDF. HTML inputs still cannot be redacted in place.

## [0.1.17] - 2026-11-05

### Added
- `iotaudit redact AUDIT.json [--out PATH]` writes a copy of a saved audit with
  private and link-local IPs, MAC addresses, local hostnames and capture source
  details replaced by stable labels (`lan-1`, `host-1`, `02:00:00:00:00:01`).
  Public cloud destinations stay. Use it before sharing a full report.

## [0.1.16] - 2026-11-04

### Added
- `iotaudit export --redact` leaves IP addresses out of the summary (JSON, CSV
  or Markdown), so it is safe to post in an issue or forum. Devices named only
  by their IP become "device 1", "device 2", and so on.

## [0.1.15] - 2026-11-03

### Added
- `iotaudit export AUDIT.json --format md` prints the per-device summary as a
  Markdown table, ready to paste into an issue or forum post.

## [0.1.14] - 2026-11-02

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.
- `iotaudit analyze` on a missing or unreadable file now prints a one-line
  error and exits 1 instead of a Python traceback.

## [0.1.13] - 2026-11-01

### Added
- **CSV export.** `iotaudit export AUDIT.json --format csv [--compare PREV.json]
  [--out PATH]` writes one row per device (name, IP, grade, finding count,
  changed, status) for a spreadsheet.

## [0.1.12] - 2026-10-30

### Added
- **Home Assistant summary.** `iotaudit auto --ha-json PATH` and
  `iotaudit export AUDIT.json [--compare PREV.json] [--out PATH]` write a
  compact JSON file: per device name, IP, grade, finding count, and whether it
  changed since the previous audit, plus totals and the worst grade. A
  `command_line` sensor can read it. Example YAML in the docs:
  https://emirmrkaljevic.github.io/iotaudit/home-assistant.html

## [0.1.11] - 2026-10-27

### Added
- **`iotaudit auto`.** One command for a network you own. It asks for the
  ownership phrase (or accepts the existing `--i-own-this-network` flag),
  picks the interface that has the default route, discovers devices, identifies
  them, scans ports with nmap, lists UPnP forwards (read-only), and captures
  passively for 60 seconds with a progress line. It writes HTML and JSON in
  `~/iotaudit/YYYY-MM-DD/`, plus a PDF when `iotaudit[pdf]` is installed.
  If that folder already has a JSON audit, the new run is compared with the
  latest one and the exit code matches `iotaudit diff`. Each device is printed
  on one line, then the report path.
- Missing `nmap` or `tcpdump` stops the command with the install line for this
  computer: `brew install ...` on macOS, `sudo apt install ...` on Debian and
  Ubuntu, and `dnf`, `pacman`, or `zypper` when that is the package manager.

### Notes
- `--yes` stays only on `iotaudit credcheck`. `auto` does not add another way
  to skip a confirmation, and it does not try default passwords.
- Passive capture does not ARP-spoof and does not start a hotspot. On a normal
  Wi-Fi network, traffic between two other devices may never reach this
  computer. Use `iotaudit capture --mode arp` when you need that.
- The first run in a dated folder has nothing to compare. A later run the same
  day compares with the latest JSON already in that folder, not with yesterday.
- The gateway is included in discovery and in the port scan. This computer is not.

## [0.1.10] - 2026-10-26

### Added
- **Offline known-issue hints.** A small curated catalog shipped in the package
  maps banners iotaudit already observed (nmap product and version, HTTP
  `Server`, UPnP and SSDP headers, and an RTSP response that did not ask for
  authentication) to a public NVD CVE page. Each hint says it is possible,
  based on the version string, and that the firmware still has to be checked.
  There is no network lookup and no update command. The list is whatever
  shipped with this release.
- Hints are on each device as `known_issue_hints` in the JSON report, in the
  HTML report (and therefore the PDF), and in the MCP `analyze_pcap` result.

### Grade rule
- A hint does not change the A-F grade unless both are true: the observed
  version string equals a version the entry lists exactly, and the entry
  severity is critical. That case subtracts 25 points, the same as one high
  finding, after the limited-data cap. A version range, an open service with
  no matching version, or any severity other than critical leaves the score
  unchanged.

## [0.1.9] - 2026-10-25

### Added
- **`iotaudit diff OLD.json NEW.json`.** Compares two saved JSON audits. Devices
  match by MAC, then by IP. The report lists new and gone destination domains
  and IPs, new countries, new open ports, grade changes, verdict changes,
  newly seen unencrypted traffic, and new UPnP forwards when the JSON includes
  them. Plain text by default. `--json` prints the same result for scripts.
  Exit code 1 when something security-relevant appeared, and 0 otherwise, so
  cron can alert. Missing or unreadable input exits 2.
- **`--compare PREV.json`** on `capture` and `analyze`. After the HTML and JSON
  report, print that diff against an earlier audit and use the same exit code.
- MCP tool `diff_results` with the same comparison.

### Notes
- A change is security-relevant when a device, destination domain, destination
  IP, country, open port, worse grade, unencrypted flow, or UPnP forward
  appeared. Something that only went away, or a grade that improved, is
  reported and does not by itself exit 1. A verdict change is reported and
  does not by itself exit 1.

## [0.1.8] - 2026-10-24

### Added
- **PDF export.** `iotaudit analyze` and `iotaudit capture` take `--pdf` and write a PDF
  next to the HTML report. `iotaudit report --pdf <json-or-html>` converts a saved JSON
  or HTML report. Install the optional extra with `pip install "iotaudit[pdf]"` (xhtml2pdf,
  pure Python, no Cairo or Pango). If that extra is missing, the command prints one install
  line instead of crashing. Analyze and capture still write the HTML.
- Print styles so each device starts with its grade and verdict, table rows stay on one
  page, and the destination table header repeats. The on-screen traffic chart is omitted
  from print and PDF.
- MCP `analyze_pcap` accepts `pdf=true`. With `report_path` set, it writes the PDF beside
  the HTML.

## [0.1.7] - 2026-10-23

### Changed
- Use synthetic MAC, CGNAT, and LAN addresses across all sample reports and test
  fixtures.

## [0.1.6] - 2026-10-23

### Added
- **Per-device safety verdict.** Each device now has a `verdict` string in the JSON
  report and a one-line verdict beside the grade in the HTML report. The longer
  `summary` paragraph is unchanged. Observed facts (risky open ports, hardcoded
  public DNS, TLS versus plaintext, destination countries from the local GeoIP
  lookup) are stated plainly. Traffic patterns stay indicators: a match carries
  a confidence and is not a claim about what was sent, and the line does not
  accuse a vendor.

## [0.1.5] - 2026-10-22

### Added
- **Per-device destination countries** in the HTML report and in the device JSON
  (`destination_countries`). Each country is an observed fact: a local lookup of an IP
  the device contacted, with destination and byte counts. Confidence is certain.
- **Traffic-pattern confidence** for video, audio, telemetry, and unknown. The report,
  the plain-English findings, and `traffic_patterns` in the device JSON word each match
  as an indicator with low, medium, or high confidence. A pattern match is not proof of
  what was sent.

### Changed
- User-facing sentences (findings, report text, and related detail) no longer use em dashes.
  They use commas, periods, or parentheses.

## [0.1.4] - 2026-10-21

### Added
- **`iotaudit credcheck`**: opt-in default-credential check for one device you own. Gated behind
  a typed per-IP confirmation, it tries only a short list of documented vendor default logins
  (telnet/http/ftp), never a wordlist; it is rate-limited, stops at the first accepted login, and
  reports only "default login accepted" (high) or "not accepted" (info). LAN addresses only. Also
  exposed as the MCP tool `default_credential_check`.

## [0.1.3] - 2026-10-20

### Added
- **`iotaudit upnp`**: read-only UPnP IGD audit listing the port forwards your router opened and
  the device each one points to. Runs after `capture` by default (`--no-upnp` to skip; opt-in
  with `--upnp` for `analyze`) and adds a finding for forwards to the audited device. Only
  `GetExternalIPAddress` / `GetGenericPortMappingEntry` are sent, only to private/loopback router
  URLs. Also available as the MCP tool `upnp_port_mappings`.

### Fixed
- Home Assistant MQTT exports now publish separate topics and sensors for devices whose names produce the same identifier, as happens in redacted summaries.
- The HTML report is now always escaped. Autoescaping did not apply to `report.html.j2`, so
  names taken from the network (SNI, DNS, hostnames) were inserted unescaped; a crafted name
  could inject markup into a report opened from disk. Reports served by `iotaudit web` were
  already protected by a no-script CSP.

## [0.1.2] - 2026-10-19

### Added
- **`iotaudit web`**: a local web UI to view reports, upload a pcap (PCAPdroid supported) and
  run a one-click LAN scan + capture. Binds to `127.0.0.1` by default; `--lan` opts in to phone
  access on the same Wi-Fi. Always token-protected, with Host/Origin checks, private-range
  clients only in LAN mode, and an explicit consent box before capturing.
- `docs/phones.md`: what works on Android (PCAPdroid) and the honest limits on iPhone.

## [0.1.1] - 2026-10-18

### Added
- **Evidence-based device-type identification** (camera, plug/bulb, TV, speaker, robot vacuum,
  printer, NAS, hub, phone, computer). Each signal names its source (open ports, mDNS, SSDP,
  OUI, hostname, and the cloud domains/SNI the device talked to); confidence is "high" only
  when independent sources agree or one is near-conclusive, otherwise "medium"/"low". Shown in
  the report and summary, and attached to each device as `device_type`.
- **PCAPdroid import** for an Android path: `from_pcap` auto-detects PCAPdroid captures, strips
  the bogus Ethernet header + per-packet trailer (so no fake MAC is learned), and records the
  originating app names in `collector.apps`.
- `publish.yml` now also lists the server on the official MCP registry (OIDC) after PyPI.

### Changed
- Shortened `server.json` description to satisfy the MCP registry (<=100 chars).

## [0.1.0] - 2026-10-17

First tagged release. iotaudit audits **your own** smart-home devices: it watches what each one
does on the network and gives it an A-F grade with a one-page HTML report.

### Added
- **Capture modes**: hotspot (Linux/NetworkManager), ARP mode (macOS + Linux, spoofs one owned
  device and restores ARP tables + IP-forwarding on exit), and offline pcap analysis.
- **`--watch-lan`**: also watch device ↔ LAN-peer unicast so phone P2P video is visible.
- **IPv6 / NDP**: capture filter now covers the device's IPv6 and ICMPv6 neighbor discovery;
  IPv6 flows, link-local bytes and NDP messages are counted and shown in the report.
  Experimental `--ipv6-ndp` additionally NDP-spoofs IPv6 link-local pairs.
- **Honest "media not observed" note**: when a device sets up a P2P session (STUN/TURN) but no
  sustained media stream is captured on the LAN, over IPv6 or to the cloud, the report says so
  plainly: the video most likely went straight to your phone over Wi-Fi and was not observed.
- **Special-use / bogon peers**: addresses like `192.0.0.0/24` are no longer mistaken for real
  Wi-Fi devices; they are flagged as placeholder / DS-Lite / P2P-signalling artifacts.
- **Analysis**: per-destination org/country (bundled DB-IP + ip2asn-lite, offline), plaintext
  vs TLS vs custom-encryption (entropy) vs STUN, trackers, device profiles (YAML), time-series
  with burst detection, idle-upload check, `nmap` open-port scan with risk notes.
- **MCP server** (`iotaudit-mcp`) and a consent gate (own-network only).
- `iotaudit.review.review_report()` to re-check a saved JSON report for the not-observed verdict.

### Notes
- Two Wi-Fi clients can exchange media without it passing through your computer (client
  isolation), so "not observed" never means "did not happen". Capture at the router for ground
  truth. iotaudit reports indicators from observed traffic, not proof of vendor wrongdoing.
- A saved audit whose device has a field of the wrong type, for example findings as a number or ipv6 as null, now gives a short error in report, export, diff and profile export instead of a traceback.
