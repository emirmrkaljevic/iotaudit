---
title: DNS that bypasses your resolver
---
# DNS that bypasses your resolver

For a short start, see the [README](https://github.com/emirmrkaljevic/iotaudit#readme).

Since 0.1.19, iotaudit flags devices that send DNS around your router, not only classic hardcoded public DNS (for example 8.8.8.8 or 1.1.1.1, including IPv6). It also reports:

- DNS-over-TLS, when the device talks TCP on port 853
- DNS-over-QUIC, when the device talks UDP on port 853 (RFC 9250)
- DNS-over-HTTPS, when it sends HTTPS (port 443) to a known DoH hostname or to a known public resolver address. A DoH name on its own is not enough: the same names also serve DNS-over-TLS on 853 (Android Private DNS looks up dns.google and then uses 853), so since 0.1.46 that case is reported as DNS-over-TLS only.

These show up as findings and in the one-line verdict, next to the grade. The check is local: it looks at the capture, not at a cloud service.

This is a common surprise if you run a local DNS filter. The verdict treats hardcoded public DNS, DoT, and DoH as observed facts.

## Which resolvers are known

The list covers Google Public DNS, Cloudflare, Quad9, Cisco OpenDNS, AdGuard DNS, NextDNS and other common DoH names, and since 0.1.44 also the resolvers that a lot of cheap smart devices hardcode: 114DNS, AliDNS, DNSPod, Baidu DNS, Level 3 (4.2.2.1 to 4.2.2.6) and Yandex DNS. Since 0.1.46 the DoH names also include Cisco Umbrella and OpenDNS FamilyShield, CIRA Canadian Shield, Wikimedia DNS, Comcast Xfinity, Apple, TWNIC, 360 and Yandex, taken from the curl project's public DoH list. The finding names the operator next to the address.

## Blocking it

Since 0.1.44 each device in the HTML report has a "DNS that skips your router" table (and a `dns_bypass` list in the JSON output) with the resolver address, its operator, the method seen and the ports. That is the list a firewall rule has to cover. Keep in mind:

- Redirecting or blocking port 53 does nothing against DNS-over-TLS (TCP 853), DNS-over-QUIC (UDP 853) or DNS-over-HTTPS (443).
- Blocking 443 to a resolver address only stops DNS-over-HTTPS to that one resolver.
- A device that runs DNS-over-HTTPS against its own vendor domain looks like normal HTTPS and is not caught by this check.
