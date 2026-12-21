from __future__ import annotations

import ipaddress
import re
from typing import Any, List, Optional, Tuple

from .config import CONFIG
from .haproxy_data import _TLS_ORDER, _WEAK_CIPHER_RE, _WEAK_CREDS

def mask_secret(s: Any) -> str:
    s = str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "<empty>"
    if s.startswith("${") or s.startswith("$ENV") or re.fullmatch(r"\$\{?[A-Z_][A-Z0-9_]*\}?", s):
        return s
    keep = 2 if len(s) >= 8 else 1
    return s[:keep] + "*" * 6 + " (" + str(len(s)) + " chars)"

def is_env_ref(v: str) -> bool:
    return bool(re.search(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", v or ""))

def weak_password(user: str, pw: str) -> Optional[str]:
    """Return a reason string if the password is weak, else None."""
    if is_env_ref(pw):
        return None
    low = pw.lower()
    if low in {w.lower() for w in _WEAK_CREDS}:
        return "well-known default"
    if user and low == user.lower():
        return "password equals username"
    if len(pw) < int(CONFIG.get("min_password_len", 12)):
        return "shorter than " + str(CONFIG.get("min_password_len", 12)) + " chars"
    if len(set(pw)) <= 3:
        return "low character diversity"
    return None

def parse_duration_ms(v: str) -> Optional[int]:
    """HAProxy time format: default unit ms; us, ms, s, m, h, d suffixes."""
    m = re.fullmatch(r"\s*(\d+)\s*(us|ms|s|m|h|d)?\s*", v or "")
    if not m:
        return None
    n = int(m.group(1))
    mult = {"us": 0.001, "ms": 1, None: 1, "s": 1000, "m": 60000, "h": 3600000, "d": 86400000}
    return int(n * mult[m.group(2)])

def human_ms(ms: int) -> str:
    for unit, div in (("d", 86400000), ("h", 3600000), ("m", 60000), ("s", 1000)):
        if ms >= div:
            return str(round(ms / div, 1)) + unit
    return str(ms) + "ms"

def tls_rank(v: str) -> Optional[int]:
    return _TLS_ORDER.get((v or "").strip().lower())

def weak_cipher_tokens(v: str) -> List[str]:
    out: List[str] = []
    for m in _WEAK_CIPHER_RE.finditer(v or ""):
        if m.group(2) == "!":
            continue
        tok = m.group(3)
        # "DEFAULT" / "ALL" are only weak when not followed by exclusions of the weak families
        if tok.upper() in ("ALL", "DEFAULT"):
            if re.search(r"!(aNULL|NULL|eNULL)", v, re.I) and re.search(r"!(RC4|MD5|3DES|DES)", v, re.I):
                continue
        if tok not in out:
            out.append(tok)
    return out

def parse_addr(a: str) -> Tuple[str, str, Optional[int]]:
    """Return (family, host, port) for a HAProxy address token. family: unix|tcp|fd."""
    a = (a or "").strip()
    low = a.lower()
    um = re.match(r"(unix|abnsz?|uxst|uxdg)@", low)
    if um or a.startswith("/") or a.startswith("./"):
        return "unix", a[um.end():] if um else a, None
    if re.match(r"(fd|sockpair)@", low):
        return "fd", a, None
    a = re.sub(r"^(ipv[46]|tcp[46]?|udp[46]?|quic[46]|rhttp)@", "", a, flags=re.I)
    if a.startswith("["):
        host, _, rest = a[1:].partition("]")
        port = rest.lstrip(":")
    elif a.count(":") > 1 and not re.search(r":\d+(-\d+)?$", a):
        host, port = a, ""
    else:
        host, _, port = a.rpartition(":")
        if not _:
            host, port = a, ""
    pm = re.match(r"(\d+)", port or "")
    return "tcp", host, int(pm.group(1)) if pm else None

def host_is_wildcard(h: str) -> bool:
    return h in ("", "*", "0.0.0.0", "::", "[::]", "0", "::0", "0:0:0:0:0:0:0:0")

def host_is_loopback(h: str) -> bool:
    h = h.strip("[]")
    if h in ("localhost", "ip6-localhost"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False

def opt_value(args: List[str], name: str) -> Optional[str]:
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            return args[i + 1]
    return None

def has_flag(args: List[str], name: str) -> bool:
    return name in args
