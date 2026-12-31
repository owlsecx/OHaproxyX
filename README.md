<h1 align="center">🦉 OHaproxyX</h1>

<p align="center"><b>HAProxy Load-Balancer Configuration Auditor</b><br/>
haproxy.cfg · conf.d · crt / crt-list · map / acl · stats · runtime socket · TLS · Data Plane API</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OHaproxyX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **OFFLINE & READ-ONLY.** OHaproxyX parses configuration and certificate
> metadata and reports — it never connects to HAProxy, the runtime socket or
> the Data Plane API and never changes anything. Secrets are masked in all
> output.

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems and data you own or have
> explicit written permission to assess. Unauthorised use is illegal.

## 📌 Overview

OHaproxyX is an **offline HAProxy hardening auditor**. Its stdlib parser handles
**`haproxy.cfg` and `conf.d`** across all sections (named defaults included),
plus **crt / crt-list / map / acl** files and the **Data Plane API** config. It
audits the **stats page**, **runtime socket**, **frontend / backend TLS and
certificate verification**, **request smuggling** and **slowloris timeouts**,
**maxconn**, **dropped privileges**, **userlists**, **peers TLS**, **PEM /
crt-list / map / acl file permissions**, and **Data Plane API exposure &
credentials**. It flags **EOL version branches**, masks secrets everywhere, and
exports reports in **HTML / TXT / Markdown / JSON / CSV / SARIF 2.1.0** with CWE +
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
- **Export** — HTML / TXT / Markdown / JSON / CSV / SARIF 2.1.0
- Self-test `--demo`, CI gates (`--fail-on` / `--min-severity`) and an interactive TUI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any HAProxy setting is refused instead of graded

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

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
OHaproxyX --root ./image -o report.html            # the file name decides the format
OHaproxyX --root ./image --accept accepted.json    # known exceptions, see below
OHaproxyX --root ./image --baseline old.json       # new and resolved findings
OHaproxyX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a HAProxy configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OHX-034", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`ohaproxyx/`): `colours`, `ui`, `config`, `severity`,
`rules_catalog`, `finding`, `haproxy_data`, `context`, `helpers`, `model`,
`doc`, `checks_base`, `checks_net`, `checks_files`, `dataplane`, `grade`,
`audit`, `render`, `exporters`, `save_export`, `templates`, `demo`, `modules`,
`menu`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `presence`, `recognise`, `cli` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OHaproxyX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
