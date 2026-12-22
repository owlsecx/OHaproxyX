<h1 align="center">🦉 OHaproxyX</h1>

<p align="center"><b>HAProxy Load-Balancer Configuration Auditor</b><br/>
haproxy.cfg · conf.d · crt / crt-list · map / acl · stats · runtime socket · TLS · Data Plane API</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ONet"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **OFFLINE & READ-ONLY.** OHaproxyX parses configuration and certificate
> metadata and reports — it never connects to HAProxy, the runtime socket or
> the Data Plane API and never changes anything. Secrets are masked in all
> output.

## 📌 Overview

OHaproxyX is an **offline HAProxy hardening auditor**. Its stdlib parser handles
**`haproxy.cfg` and `conf.d`** across all sections (named defaults included),
plus **crt / crt-list / map / acl** files and the **Data Plane API** config. It
audits the **stats page**, **runtime socket**, **frontend / backend TLS and
certificate verification**, **request smuggling** and **slowloris timeouts**,
**maxconn**, **dropped privileges**, **userlists**, **peers TLS**, **PEM /
crt-list / map / acl file permissions**, and **Data Plane API exposure &
credentials**. It flags **EOL version branches**, masks secrets everywhere, and
exports reports in **TXT / Markdown / JSON / CSV / SARIF 2.1.0** with CWE +
MITRE references.

## 💭 Why I built this

HAProxy sits at the front of everything, and its config packs a lot of risk into
a few lines: a stats page with default creds, an admin-level runtime socket, a
backend with `ssl verify none`, timeouts left open to slowloris, a process that
never drops root. Those directives are easy to skim past, and the cert, map and
acl files beside them have their own permission traps. I wanted one offline
auditor that parses the whole config and its referenced files, reads the
directives the way an attacker would, masks the secrets, and hands back a graded
fix list with a hardened template — without ever touching the running proxy.

## ✨ Features

- **Exposure** — stats page auth / bind scope, runtime socket level & mode, Data Plane API exposure & credentials
- **TLS** — frontend ciphers / versions, backend `verify`, crt-list, peers TLS
- **Hardening** — request smuggling, slowloris timeouts, maxconn, dropped privileges, userlists
- **Files** — PEM / crt-list / map / acl permissions, referenced-file resolution, config secrets
- **Parser** — all sections + named defaults, conf.d, offline `--root` trees
- **Mapping** — CWE + MITRE, severity, remediation, EOL version branches; hardened templates; secrets masked
- **Export** — TXT / Markdown / JSON / CSV / SARIF 2.1.0
- Self-test `--demo`, CI gates (`--fail-on` / `--min-severity`) and an interactive TUI

## 📥 Install

```bash
git clone https://github.com/owlsecx/OHaproxyX.git
cd OHaproxyX
pip install .           # installs the `OHaproxyX` command
# or: python3 -m ohaproxyx
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OHaproxyX                                       # interactive TUI
OHaproxyX -c /etc/haproxy/haproxy.cfg           # audit a config (file or directory)
OHaproxyX -c /etc/haproxy/conf.d                # audit a conf.d directory
OHaproxyX --dataplane dataplaneapi.yml          # audit the Data Plane API config
OHaproxyX -r /mnt/root --scan                   # discover configs under an offline root
OHaproxyX -c haproxy.cfg --haproxy-version 2.8  # EOL branch matching
OHaproxyX -c haproxy.cfg --format sarif -o ohx.sarif
OHaproxyX -c haproxy.cfg --fail-on high          # CI gate (exit 2)
OHaproxyX --explain OHX-001                       # explain a rule
OHaproxyX --template haproxy                       # print a hardened template
OHaproxyX --demo                                  # built-in self-test
```

## 🗂️ Project layout

A Python package (`ohaproxyx/`): `colours`, `ui`, `config`, `severity`,
`rules_catalog`, `finding`, `haproxy_data`, `context`, `helpers`, `model`,
`doc`, `checks_base`, `checks_net`, `checks_files`, `dataplane`, `grade`,
`audit`, `render`, `exporters`, `save_export`, `templates`, `demo`, `modules`,
`menu`, `cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OHaproxyX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
