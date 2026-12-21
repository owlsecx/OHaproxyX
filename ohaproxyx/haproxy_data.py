from __future__ import annotations

import re
from typing import Dict, Set

SECTION_KEYWORDS: Set[str] = {
    "global", "defaults", "frontend", "backend", "listen", "userlist", "peers", "resolvers",
    "cache", "program", "http-errors", "ring", "mailers", "crt-store", "log-forward", "traces",
    "acme", "fcgi-app", "dynamic-update",
}
PROXY_KINDS: Set[str] = {"frontend", "backend", "listen"}

_WEAK_CREDS: Set[str] = {
    "admin", "password", "passw0rd", "haproxy", "stats", "statistics", "changeme", "secret", "123456",
    "12345678", "letmein", "root", "toor", "test", "demo", "default", "adminpwd", "admin123", "pass",
    "qwerty", "monitor", "haproxy123", "P@ssw0rd", "mypassword", "guest",
}

_DEFAULT_STATS_URIS: Set[str] = {"", "/haproxy?stats", "/stats", "/haproxy-status", "/haproxy_stats",
                                 "/haproxy", "/lb-stats", "/status", "/admin?stats", "/stat"}

_WEAK_CIPHER_RE = re.compile(
    r"(^|[:+ ,])(!?)(NULL|eNULL|aNULL|EXPORT|EXP-|EXP1024|ADH|AECDH|RC4|RC2|DES-CBC|DES-CBC3|3DES|"
    r"IDEA|SEED|MD5|PSK|SRP|ALL|DEFAULT|LOW|MEDIUM|COMPLEMENTOFALL)", re.I)

_TLS_ORDER: Dict[str, int] = {"sslv3": 0, "tlsv1.0": 1, "tlsv10": 1, "tlsv1.1": 2, "tlsv11": 2,
                              "tlsv1.2": 3, "tlsv12": 3, "tlsv1.3": 4, "tlsv13": 4}

_BROAD_GROUPS: Set[str] = {"users", "staff", "adm", "wheel", "www-data", "nogroup", "nobody", "sudo",
                           "everyone", "apache", "nginx", "docker"}

_PUBLIC_DNS: Set[str] = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
                         "208.67.222.222", "208.67.220.220", "4.2.2.1", "4.2.2.2", "2001:4860:4860::8888",
                         "2606:4700:4700::1111", "64.6.64.6", "94.140.14.14", "76.76.2.0"}

_DEPRECATED_KW: Set[str] = {
    "reqadd", "reqrep", "reqirep", "reqdel", "reqidel", "reqdeny", "reqideny", "reqallow", "reqiallow",
    "reqpass", "reqipass", "reqtarpit", "reqitarpit", "rspadd", "rsprep", "rspirep", "rspdel", "rspidel",
    "rspdeny", "rspideny", "block", "redisp", "monitor-net", "nbproc", "cpu-map-legacy",
}

# HAProxy community branches past end of life (as of 2026-10). LTS 2.6 / 2.8 / 3.0 / 3.2 and
# current stable 3.3+ are treated as supported.
_EOL_BRANCHES: Set[str] = {"1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2.0", "2.1", "2.2", "2.3",
                           "2.4", "2.5", "2.7", "2.9", "3.1"}

_SECRET_CAPTURE_HIGH: Set[str] = {"authorization", "proxy-authorization"}
_SECRET_CAPTURE_MED: Set[str] = {"cookie", "set-cookie", "x-api-key", "x-auth-token", "api-key", "x-csrf-token",
                                 "x-amz-security-token", "private-token", "x-vault-token"}
