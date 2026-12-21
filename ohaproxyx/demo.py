from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit import audit_targets
from .config import CONFIG
from .context import Ctx
from .exporters import EXPORTERS
from .helpers import mask_secret
from .render import render_result
from .rules_catalog import RULES
from .templates import _TPL_DATAPLANE, _TPL_HAPROXY
from .ui import err, ok, print_header, section

_DEMO_SECRETS: List[str] = ["Pl41nT3xtUs3rPwd2024", "dpS3cr3tPlainPw99", "MIIEdemoKEYmaterialDONOTUSE"]

_DEMO_PEM = ("-----BEGIN CERTIFICATE-----\nMIIBdemoCERTIFICATEonly\n-----END CERTIFICATE-----\n"
             "-----BEGIN PRIVATE KEY-----\nMIIEdemoKEYmaterialDONOTUSE\n-----END PRIVATE KEY-----\n")
_DEMO_CERT_ONLY = "-----BEGIN CERTIFICATE-----\nMIIBdemoCAcertificate\n-----END CERTIFICATE-----\n"

_DEMO_WEAK_MAIN = """# HAProxy 2.4 — edge load balancer (OHaproxyX DEMO: deliberately insecure)
global
    daemon
    user root
    group root
    stats socket /tmp/haproxy.sock mode 666 level admin
    stats socket ipv4@0.0.0.0:9999 level admin
    ssl-default-bind-options no-sslv3
    ssl-default-bind-ciphers ALL:RC4-SHA:DES-CBC3-SHA:EXP-RC4-MD5
    ssl-server-verify none
    tune.ssl.default-dh-param 1024
    external-check
    insecure-fork-wanted
    insecure-setuid-wanted
    crt-base @D@/certs
    lua-load @D@/lua/hooks.lua

defaults
    mode http
    stats enable
    option http-server-close
    option accept-invalid-http-request
    option forwardfor if-none
    timeout connect 5000

frontend fe_web
    bind :443 ssl crt site.pem ssl-min-ver TLSv1.0
    bind :80
    capture request header Authorization len 128
    capture request header Cookie len 256
    use_backend %[req.hdr(host),map(@D@/maps/hosts.map)]
    acl blocked src -f @D@/maps/blocklist.acl
    http-request deny if blocked
    default_backend be_app

frontend fe_admin
    bind 0.0.0.0:8080
    timeout client 30s
    http-request auth realm admin unless { http_auth(admins) }
    default_backend be_app

backend be_app
    server app1 10.0.1.11:8443 ssl verify none
    server app2 10.0.1.12:8443 ssl verify required ca-file @D@/missing-ca.pem
    server app3 10.0.1.13:80

userlist admins
    user admin insecure-password Pl41nT3xtUs3rPwd2024
    user guest insecure-password guest
    user ops password $1$abc$xyzxyzxyzxyzxyzxyzxy01

peers lbpeers
    peer lb1 10.0.0.1:10000
    peer lb2 10.0.0.2:10000

resolvers pubdns
    nameserver g 8.8.8.8:53
"""

_DEMO_WEAK_STATS = """# conf.d fragment — stats listener
listen stats
    bind *:8404
    stats enable
    stats uri /haproxy?stats
    stats auth admin:admin
    stats admin if TRUE
    stats show-legends
    timeout client 2h
    timeout server 2h
"""

_DEMO_WEAK_API = """# conf.d fragment — Data Plane API as a master-worker program
program api
    command dataplaneapi --host 0.0.0.0 --port 5555 --haproxy-bin /usr/sbin/haproxy --config-file /etc/haproxy/haproxy.cfg
    no option start-on-reload
"""

_DEMO_WEAK_LEGACY = """glbal
# haproxy-version: 1.8
global
    daemon
    chroot /
    log 192.0.2.10:514 local0
    maxconn 5000000
defaults
    mode http
    log global
    option httplog
    no option http-use-htx
    timeout client 30s
    timeout server 30s
    timeout connect 5s
    timeout http-request 10s
    timeout http-keep-alive 2s
    timeout queue 10s
frontend legacy
    bind 127.0.0.1:8080
    reqadd X-Legacy:\\ 1
    capture request header X-Api-Key len 64
    default_backend legacy_be
backend legacy_be
    server s1 127.0.0.1:9000
frontend legacy
    bind 127.0.0.1:8081
"""

_DEMO_WEAK_DP = """# Data Plane API — DEMO deliberately insecure
dataplaneapi:
  host: 0.0.0.0
  port: 5555
  transaction:
    transaction_dir: @D@/dp-tx
  user:
    - name: admin
      insecure: true
      password: dpS3cr3tPlainPw99
    - name: ops
      insecure: true
      password: ops12
haproxy:
  config_file: /etc/haproxy/haproxy.cfg
"""

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    "weak-haproxy": [
        ("OHX-001", "stats inherited from defaults without auth"), ("OHX-002", "stats auth admin:admin"),
        ("OHX-003", "stats bound to *:8404"), ("OHX-004", "stats admin if TRUE"),
        ("OHX-005", "stats over plain HTTP"), ("OHX-006", "stats show-legends"), ("OHX-007", "default stats URI"),
        ("OHX-008", "stats enable in defaults"), ("OHX-009", "no hide-version"), ("OHX-010", "socket mode 666"),
        ("OHX-012", "TCP admin socket on 0.0.0.0"), ("OHX-015", "socket in /tmp"),
        ("OHX-020", "legacy TLS not disabled"), ("OHX-021", "bind ssl-min-ver TLSv1.0"),
        ("OHX-022", "weak cipher list"), ("OHX-025", "1024-bit DH"), ("OHX-026", "443 without alpn"),
        ("OHX-027", "no HSTS"), ("OHX-030", "port 80 without redirect"), ("OHX-031", "verify none"),
        ("OHX-032", "ssl-server-verify none"), ("OHX-033", "verify without verifyhost"),
        ("OHX-034", "cleartext backend"), ("OHX-036", "TLS tickets"), ("OHX-040", "no http-restrict-req-hdr-names"),
        ("OHX-042", "Server header kept"), ("OHX-043", "Authorization captured"), ("OHX-044", "Cookie captured"),
        ("OHX-045", "accept-invalid-http-request"), ("OHX-047", "http-server-close info"),
        ("OHX-049", "forwardfor if-none"), ("OHX-050", "no body size limit"),
        ("OHX-051", "basic auth on plain HTTP"), ("OHX-055", "timeout client missing"),
        ("OHX-056", "timeout server missing"), ("OHX-057", "timeout http-request missing"),
        ("OHX-060", "2h timeouts"), ("OHX-065", "no global maxconn"), ("OHX-066", "frontend w/o maxconn"),
        ("OHX-067", "no stick-table"), ("OHX-070", "no log"), ("OHX-071", "no httplog"),
        ("OHX-072", "no log global"), ("OHX-075", "user root"), ("OHX-077", "no chroot"),
        ("OHX-079", "external-check + fork"), ("OHX-080", "insecure-setuid-wanted"), ("OHX-081", "writable Lua"),
        ("OHX-085", "insecure-password"), ("OHX-086", "MD5-crypt"), ("OHX-087", "secrets world-readable"),
        ("OHX-088", "weak userlist password"), ("OHX-090", "world-readable PEM key"),
        ("OHX-092", "world-writable map"), ("OHX-093", "group-writable ACL file"), ("OHX-094", "missing ca-file"),
        ("OHX-095", "world-writable conf.d fragment"), ("OHX-100", "program api --host 0.0.0.0"),
        ("OHX-102", "program api without TLS"), ("OHX-110", "peers without TLS"), ("OHX-111", "resolvers info"),
        ("OHX-112", "public resolver"), ("OHX-115", "HAProxy 2.4 EOL"),
    ],
    "weak-legacy": [
        ("OHX-048", "no option http-use-htx"), ("OHX-044", "X-Api-Key captured"), ("OHX-068", "maxconn 5,000,000"),
        ("OHX-073", "UDP syslog"), ("OHX-076", "daemon w/o user"), ("OHX-078", "chroot /"), ("OHX-115", "1.8 EOL"),
        ("OHX-116", "reqadd"), ("OHX-120", "duplicate frontend"), ("OHX-122", "glbal typo"),
    ],
    "weak-dataplane": [
        ("OHX-100", "host 0.0.0.0"), ("OHX-101", "insecure: true"), ("OHX-102", "no TLS"),
        ("OHX-103", "weak password"), ("OHX-104", "world-readable yml"), ("OHX-105", "world-writable tx dir"),
    ],
}

_DEMO_EXPECT_PASS: Dict[str, List[str]] = {"haproxy": ["OHX-123", "OHX-124", "OHX-125", "OHX-126"],
                                           "dataplane": []}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def _demo_build(tmp: Path) -> Dict[str, Path]:
    w, h = tmp / "weak", tmp / "hard"
    D = str(w)
    _demo_write(w / "haproxy" / "haproxy.cfg", _DEMO_WEAK_MAIN.replace("@D@", D), 0o644)
    _demo_write(w / "haproxy" / "conf.d" / "10-stats.cfg", _DEMO_WEAK_STATS, 0o644)
    os.chmod(w / "haproxy" / "conf.d" / "10-stats.cfg", 0o666)
    _demo_write(w / "haproxy" / "conf.d" / "20-api.cfg", _DEMO_WEAK_API, 0o640)
    _demo_write(w / "certs" / "site.pem", _DEMO_PEM, 0o644)
    _demo_write(w / "maps" / "hosts.map", "www.example.org be_app\n", 0o666)
    _demo_write(w / "maps" / "blocklist.acl", "203.0.113.0/24\n", 0o664)
    _demo_write(w / "lua" / "hooks.lua", "core.Info('demo')\n", 0o666)
    _demo_write(w / "legacy" / "haproxy-legacy.cfg", _DEMO_WEAK_LEGACY, 0o640)
    _demo_write(w / "dataplaneapi.yml", _DEMO_WEAK_DP.replace("@D@", D), 0o644)
    (w / "dp-tx").mkdir(exist_ok=True)
    os.chmod(w / "dp-tx", 0o777)
    H = str(h)
    _demo_write(h / "haproxy.cfg", _TPL_HAPROXY.replace("/etc/haproxy", H), 0o640)
    _demo_write(h / "certs" / "site.pem", _DEMO_PEM, 0o600)
    _demo_write(h / "certs" / "mgmt.pem", _DEMO_PEM, 0o600)
    _demo_write(h / "ca" / "internal-ca.pem", _DEMO_CERT_ONLY, 0o644)
    _demo_write(h / "maps" / "hosts.map", "www.example.org be_app\n", 0o644)
    _demo_write(h / "dataplaneapi.yml", _TPL_DATAPLANE.replace("/etc/haproxy", H), 0o600)
    return {"weak-haproxy": w / "haproxy", "weak-legacy": w / "legacy" / "haproxy-legacy.cfg",
            "weak-dataplane": w / "dataplaneapi.yml", "hard-haproxy": h / "haproxy.cfg",
            "hard-dataplane": h / "dataplaneapi.yml"}

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ohaproxyx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        b = _demo_build(tmp)
        ctx = Ctx(None)
        res_w = audit_targets({"haproxy": [b["weak-haproxy"], b["weak-legacy"]],
                               "dataplane": [b["weak-dataplane"]]}, ctx)
        res_h = audit_targets({"haproxy": [b["hard-haproxy"]], "dataplane": [b["hard-dataplane"]]}, ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        reps = res_w["reports"]
        by = {"weak-haproxy": reps[0] if len(reps) > 0 else None,
              "weak-legacy": reps[1] if len(reps) > 1 else None,
              "weak-dataplane": reps[2] if len(reps) > 2 else None}
        for key, exp in _DEMO_EXPECT.items():
            section(key)
            _demo_check(by.get(key), exp, missed)
        r0 = by.get("weak-haproxy")
        if r0 and r0["score"]["grade"] not in ("E", "F"):
            err("weak haproxy graded " + r0["score"]["grade"] + " (expected E/F)")
            missed.append("grade-weak")
        section("hardened set (haproxy.cfg + dataplaneapi.yml)")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + r["kind"])
            else:
                ok("hardened " + r["kind"].ljust(9) + " no medium/high/critical findings (grade " +
                   r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS.get(r["kind"], []):
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, secrets masked")
        section("rule catalogue")
        bad_rules = [k for k, v in RULES.items() if not v["remediation"] or not v["severity"]]
        if len(RULES) >= 70 and not bad_rules:
            ok(str(len(RULES)) + " rules, all with severity + remediation")
        else:
            err("rule catalogue incomplete: " + ", ".join(bad_rules[:5]))
            missed.append("catalogue")
        print()
        total = sum(len(v) for v in _DEMO_EXPECT.values())
        if missed:
            err("SELF-TEST FAILED — " + str(len(missed)) + " problem(s): " + ", ".join(missed[:12]))
            rc = 3
        else:
            ok("SELF-TEST PASSED — " + str(total) + " expected detections, hardened set clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return rc
