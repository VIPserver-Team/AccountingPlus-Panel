<p align="center"><img src="frontend/public/brand/emblem-280.png" width="160" alt="AccountingPlus"></p>
<h1 align="center">AccountingPlus</h1>
<p align="center"><b>ISP accounting, RADIUS and VPN service management</b><br>Created by <b>VIPServer Team</b></p>
<p align="center"><a href="README.fa.md">فارسی</a> · <a href="#install">Install</a> · <a href="#the-vip-menu">vip menu</a> · <a href="../../releases">Releases</a> · <a href="docs/releases">Changelog</a></p>

---

AccountingPlus is a self-hosted accounting panel for VPN and ISP operators: customers, groups, agents and sub-agents, quotas, expiry and
traffic limits, with its own native RADIUS server and direct management of MikroTik, WireGuard, Sanaei (3x-ui) and Shahan servers.
One server holds the panel, the database and the RADIUS service; customers connect through your existing routers and servers.

> **Status: release candidate.** v1.1.0 is published as a pre-release until it has passed real acceptance on a production server.

## Install

On a fresh **Ubuntu 24.04 LTS (amd64)** server, as root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/VIPserver-Team/AccountingPlus-Panel/main/install.sh)
```

A specific version:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/VIPserver-Team/AccountingPlus-Panel/main/install.sh) v1.1.0-rc.1
```

The installer asks four things: the administrator username (default `admin`), the password (hidden; press Enter to generate a strong one),
the panel domain (DNS is checked; press Enter to use the server IP without SSL) and an optional backup domain and Let's Encrypt email.
Everything else is automatic: PostgreSQL, native FreeRADIUS, Nginx, the backend and web panel, the workers, migrations, systemd services and the
SSL certificate with automatic renewal. Every download is checked against GitHub's SHA-256 and the release's `SHA256SUMS`; nothing is installed
when a check fails. The full log is in `/var/log/accountingplus-install.log`. At the end the panel address and the administrator sign-in are shown;
a generated password is shown once and never stored.

**Requirements:** Ubuntu 24.04 LTS amd64 with systemd (a VPS or VM, not a container), root, 1 GB RAM (2 GB or more recommended), 4 GB free disk,
TCP 80 and 443 reachable from the Internet for SSL, and a domain whose A record points to the server.

## The `vip` menu

After installation, type `vip` in SSH:

| Group | Operations |
|---|---|
| Panel | update to the newest release, install a specific version, check for updates, start / stop / restart, service status, reset the administrator password |
| Domain & SSL | change the primary domain (the old one can stay as backup), set or remove a backup domain, install SSL, renew SSL, SSL status and days left, turn automatic renewal on or off |
| Backup | create a verified backup, restore one (this is also how to go back to an earlier version), list backups |
| Services | start / stop / restart / status / logs for the API, RADIUS agent, FreeRADIUS, Nginx, PostgreSQL, backup timer and Telegram worker |
| System | system information, logs, health check, web port, repair installation, uninstall (the database and backups are deleted only after a separate confirmation) |

Every update takes a verified backup first and rehearses the database migration on a copy before switching.
Automatic software updates are off; automatic SSL renewal is on (certbot timer, Nginx reloads after a renewal).

## Features

* **Customers and groups:** expiry (fixed, after first use, monthly), traffic and time quotas, simultaneous-connection limits, lock and unlock, renewals, bulk creation, personal links and QR codes.
* **One service family at a time:** Classic VPN, WireGuard and Proxy are never in use together for one customer (optional).
* **Agents and sub-agents:** every agent sees only his own branch; quota and wallet per agent; agent prices; Telegram sales bot per agent.
* **Native RADIUS:** FreeRADIUS reads the PostgreSQL database directly (PAP, CHAP, MS-CHAPv2), accounting, interim updates, disconnects.
* **MikroTik:** RADIUS clients, online users and disconnects, WireGuard peers through the RouterOS API.
* **Sanaei (3x-ui) and Shahan:** customers are created, locked, renewed and removed on the panels automatically.
* **IBSng import:** users, groups, ISPs and passwords from an IBSng backup (rehearsed before it is applied).
* **Android app:** sign-in with the panel account, the customer's services and usage, one-tap connection. Download: [Releases of the Android app](https://github.com/VIPserver-Team/vipserver-android/releases) (the panel also serves the newest APK at `/api/download/android/latest`).
* **Telegram bots:** central bot, agent sales bots, renewals, receipts, tickets.
* **Backups:** encrypted scheduled backups in the panel, plus full server backups from `vip`.

| Protocol | Through |
|---|---|
| L2TP/IPsec, SSTP, OpenVPN, IKEv2 | MikroTik + native RADIUS |
| WireGuard | MikroTik (RouterOS 7) peers |
| VLESS, VMess, Trojan, Shadowsocks | Sanaei / 3x-ui panels |
| SSH | Shahan panels |

## Documentation

[Installation](docs/installer/ONE-LINE.md) · [Management](docs/installer/MANAGEMENT.md) · [SSL](docs/installer/SSL.md) · [Recovery](docs/installer/RECOVERY.md) · [Native RADIUS](docs/radius/NATIVE-RADIUS.md) · [Changelog](docs/releases)

**Troubleshooting:** `vip` > 29 runs every health check; `vip` > 7 shows the services; the installer log is `/var/log/accountingplus-install.log`.
An SSL failure is nearly always DNS (the A record, or a CDN proxy in front of the name) or a closed TCP 80.

---
<p align="center">© VIPServer Team</p>
