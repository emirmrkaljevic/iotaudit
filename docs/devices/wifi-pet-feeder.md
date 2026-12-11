---
title: "What does a Wi-Fi pet feeder send?"
---
# What does a Wi-Fi pet feeder send?

For a short start, see the [README](https://github.com/emirmrkaljevic/iotaudit#readme).

Many Wi-Fi feeders (for example IMIPAW models using the PETTECH app) are built on Tuya Wi-Fi/BT modules. Expect:

- HTTPS (443) and MQTT over TLS (8883) to the Tuya region cloud (tuyaeu.com, tuyaus.com, tuyacn.com) and smart321.com.
- NTP (123), sometimes aliyuncs.com.
- Tuya LAN control on 6668. 2.4 GHz only.

Some camera feeders instead talk to *.iotbing.com (HTTPS, MQTT over TLS, STUN 3478 for video). Two other brands behave differently, according to published community reverse engineering. A PETKIT feeder polls api.eu-pet.com over plain HTTP (port 80) and keeps an MQTT session on port 443 to an Alibaba Cloud IoT host. A PETLIBRO feeder uses plain MQTT (TCP 1883, no TLS) to mqtt.us.petlibro.com. Both have bundled profiles that record this, so a plaintext result on those hosts matches what is documented for that model.

Domains vary by region and account, so confirm on your own capture. iotaudit does that and writes a report.


## Check your own devices

Install and run a passive audit on your own network:

```
pip install iotaudit
sudo iotaudit auto
```

Full install instructions: [README](https://github.com/emirmrkaljevic/iotaudit#readme). Only audit networks and devices you own. All data stays local, no telemetry.

[All device pages](README.md)
