from __future__ import annotations

import re
from typing import Dict, List, Optional, Set, Tuple

from .checks_base import F, Findings, bind_hosts, bind_is_ssl, bind_is_wildcard, bind_ports, ssl_bind_sections
from .config import CONFIG
from .finding import finding
from .haproxy_data import PROXY_KINDS, SECTION_KEYWORDS, _BROAD_GROUPS, _DEFAULT_STATS_URIS, _DEPRECATED_KW, _EOL_BRANCHES, _PUBLIC_DNS, _SECRET_CAPTURE_HIGH, _SECRET_CAPTURE_MED
from .helpers import has_flag, host_is_loopback, host_is_wildcard, human_ms, is_env_ref, mask_secret, opt_value, parse_addr, parse_duration_ms, tls_rank, weak_cipher_tokens, weak_password
from .model import Directive, Model, Section

def stats_sections(m: Model) -> List[Section]:
    out = []
    for s in m.proxies():
        own = s.find("stats", "enable") or s.find("stats", "uri") or s.find("stats", "realm")
        inh = [x for x in s.chain()[1:] if x.find("stats", "enable")]
        if (own or inh) and not s.find("stats", "disable"):
            out.append(s)
    return out

def check_stats(m: Model) -> Findings:
    ff: Findings = []
    for dsec in m.of("defaults"):
        d = dsec.first("stats", "enable")
        if d is not None:
            ff.append(F("OHX-008", d, "stats enable in defaults", dsec))
    for s in stats_sections(m):
        anchor = s.first("stats", "enable") or s.first("stats", "uri")
        auths = s.eff("stats", "auth")
        has_auth = any("auth" in [a.lower() for a in d.args] for d in s.eff("stats", "http-request")) or \
            any(d.starts("http-request", "auth") for d in s.dirs)
        if not auths and not has_auth:
            ff.append(F("OHX-001", anchor, "stats page has no stats auth", s))
        for d in auths:
            if len(d.args) >= 3:
                user, _, pw = d.args[2].partition(":")
                why = weak_password(user, pw)
                if why:
                    ff.append(F("OHX-002", d, "stats auth " + user + ":" + mask_secret(pw) + " — " + why, s))
        if s.kind in ("frontend", "listen"):
            binds = s.binds()
            for b in binds:
                if bind_is_wildcard(b):
                    ff.append(F("OHX-003", b, "bind " + b.args[1], s))
            if binds and not any(bind_is_ssl(b) for b in binds):
                loop = all(all(f != "tcp" or host_is_loopback(h) for f, h, _p in bind_hosts(b)) for b in binds)
                ff.append(F("OHX-005", binds[0], "bind " + binds[0].args[1] + " without ssl", s,
                            severity="low" if loop else None))
        for d in s.eff("stats", "admin"):
            cond = " ".join(d.args[2:]).strip()
            if not cond or re.fullmatch(r"(if|unless)\s+(TRUE|\{\s*always_true\s*\})", cond, re.I) or \
                    re.fullmatch(r"unless\s+FALSE", cond, re.I):
                ff.append(F("OHX-004", d, d.text(), s))
        for word in ("show-legends", "show-node", "show-desc"):
            for d in s.eff("stats", word):
                ff.append(F("OHX-006", d, d.text(), s))
        uri = s.eff("stats", "uri")
        uv = uri[-1].args[2] if uri and len(uri[-1].args) > 2 else ""
        if uv in _DEFAULT_STATS_URIS:
            ff.append(F("OHX-007", uri[-1] if uri else anchor, "stats uri " + (uv or "(default /haproxy?stats)"), s))
        if not s.eff("stats", "hide-version"):
            ff.append(F("OHX-009", anchor, "no stats hide-version", s))
    return ff

# ── Runtime API socket ──────────────────────────────────────────

def check_socket(m: Model) -> Findings:
    ff: Findings = []
    g = m.glob
    good = 0
    socks = g.find("stats", "socket")
    for d in socks:
        if len(d.args) < 3:
            continue
        addr = d.args[2]
        fam, host, port = parse_addr(addr)
        a = d.args[3:]
        level = (opt_value(a, "level") or "").lower()
        level_eff = level or "admin"
        if fam == "tcp":
            if host_is_wildcard(host) and level_eff == "admin":
                ff.append(F("OHX-012", d, "stats socket " + addr + " level " + level_eff +
                            ("" if level else " (implicit)"), g))
            elif not host_is_loopback(host):
                ff.append(F("OHX-011", d, "stats socket " + addr + " level " + level_eff, g))
            else:
                ff.append(F("OHX-011", d, "stats socket " + addr + " (loopback) level " + level_eff, g,
                            severity="low"))
            continue
        if fam != "unix":
            continue
        mode_s = opt_value(a, "mode")
        mode_v: Optional[int] = None
        if mode_s:
            try:
                mode_v = int(mode_s, 8)
            except ValueError:
                mode_v = None
        if mode_v is not None and mode_v & 0o002:
            ff.append(F("OHX-010", d, "stats socket " + host + " mode " + mode_s + " level " + level_eff, g,
                        severity="critical" if level_eff == "admin" else "high"))
        elif mode_v is not None and mode_v & 0o020 and level_eff == "admin":
            grp = (opt_value(a, "group") or opt_value(a, "gid") or "").lower()
            if grp in _BROAD_GROUPS or not grp:
                ff.append(F("OHX-016", d, "mode " + mode_s + " group " + (grp or "(process group)"), g))
            else:
                good += 1
        elif mode_v is None and level_eff == "admin":
            ff.append(F("OHX-013", d, "stats socket " + host + " level admin, no mode", g))
        else:
            good += 1
        if re.match(r"^/(tmp|var/tmp|dev/shm)(/|$)", host):
            ff.append(F("OHX-015", d, "socket path " + host, g))
        if has_flag(a, "expose-fd"):
            ff.append(F("OHX-014", d, "expose-fd " + (opt_value(a, "expose-fd") or ""), g))
    if socks and good == len(socks) and not ff:
        ff.append(F("OHX-124", socks[0], str(len(socks)) + " socket(s) restricted", g))
    return ff

# ── TLS (frontends) ─────────────────────────────────────────────

def check_tls(m: Model) -> Findings:
    ff: Findings = []
    g = m.glob
    sslb = ssl_bind_sections(m)
    bo_d = g.first("ssl-default-bind-options")
    bo = [x.lower() for x in (bo_d.args[1:] if bo_d else [])]
    minv = opt_value(bo, "ssl-min-ver")
    rank = tls_rank(minv or "")
    trio = {"no-sslv3", "no-tlsv10", "no-tlsv11"}.issubset(set(bo))
    own_min = [tls_rank(opt_value([x.lower() for x in d.args[2:]], "ssl-min-ver") or "") for _s, d in sslb]
    legacy_off = (rank is not None and rank >= 3) or trio or (
        bool(own_min) and all(v is not None and v >= 3 for v in own_min))
    weak_min = rank is not None and rank < 3
    if sslb or bo_d:
        if weak_min:
            ff.append(F("OHX-021", bo_d, "ssl-default-bind-options ssl-min-ver " + str(minv), g))
        elif not legacy_off:
            ev = "ssl-default-bind-options " + (" ".join(bo) if bo else "(absent)")
            # HAProxy 2.2 and later start at TLSv1.2 on their own
            old = version_branch(m.version_hint)
            ff.append(F("OHX-020", bo_d or (sslb[0][1] if sslb else None), ev, g,
                        severity=None if old and old < (2, 2) else "low"))
        for f in ("force-sslv3", "force-tlsv10", "force-tlsv11"):
            if f in bo:
                ff.append(F("OHX-021", bo_d, "ssl-default-bind-options " + f, g))
        if "no-tls-tickets" not in bo and sslb:
            ff.append(F("OHX-036", bo_d or sslb[0][1], "no-tls-tickets not set", g))
    gc = g.first("ssl-default-bind-ciphers")
    gc_weak: List[str] = []
    if gc is not None and len(gc.args) > 1:
        gc_weak = weak_cipher_tokens(gc.args[1])
        if gc_weak:
            ff.append(F("OHX-022", gc, "ssl-default-bind-ciphers enables " + ", ".join(gc_weak), g))
    dh = g.first("tune.ssl.default-dh-param")
    if dh is not None and len(dh.args) > 1 and dh.args[1].isdigit() and int(dh.args[1]) < 2048:
        ff.append(F("OHX-025", dh, "tune.ssl.default-dh-param " + dh.args[1], g))
    no_cipher_binds = 0
    for s, d in sslb:
        a = [x for x in d.args[2:]]
        al = [x.lower() for x in a]
        mv = opt_value(al, "ssl-min-ver")
        if mv and (tls_rank(mv) if tls_rank(mv) is not None else 9) < 3:
            ff.append(F("OHX-021", d, "bind ssl-min-ver " + mv, s))
        for f in ("force-sslv3", "force-tlsv10", "force-tlsv11"):
            if f in al:
                ff.append(F("OHX-021", d, "bind " + f, s))
        xv = opt_value(al, "ssl-max-ver")
        if xv and (tls_rank(xv) if tls_rank(xv) is not None else 9) < 3:
            ff.append(F("OHX-024", d, "bind ssl-max-ver " + xv, s))
        cv = opt_value(a, "ciphers")
        if cv:
            wk = weak_cipher_tokens(cv)
            if wk:
                ff.append(F("OHX-022", d, "bind ciphers enable " + ", ".join(wk), s))
        elif gc is None:
            no_cipher_binds += 1
        for ig in ("crt-ignore-err", "ca-ignore-err"):
            v = opt_value(al, ig)
            if v == "all":
                ff.append(F("OHX-035", d, ig + " all", s))
        if opt_value(al, "verify") == "optional":
            if not any("ssl_c_verify" in x.raw for x in s.dirs):
                ff.append(F("OHX-035", d, "verify optional without ssl_c_verify check", s, severity="medium"))
        if s.mode() == "http" and 443 in bind_ports(d) and "alpn" not in al:
            ff.append(F("OHX-026", d, "bind " + d.args[1] + " ssl without alpn", s))
    if no_cipher_binds:
        ff.append(F("OHX-023", sslb[0][1], str(no_cipher_binds) + " TLS bind(s) rely on library default ciphers", g))
    # HSTS
    min_age = int(CONFIG.get("hsts_min_age", 15552000))
    seen_fe: Set[int] = set()
    for s, d in sslb:
        if id(s) in seen_fe or s.mode() != "http":
            continue
        seen_fe.add(id(s))
        pool = [s] + s.chain()[1:] + m.backends_of(s)
        hsts = [x for p in pool for x in p.dirs
                if x.kw == "http-response" and "strict-transport-security" in x.raw.lower()]
        hsts += [x for p in pool for x in p.dirs
                 if x.kw == "http-after-response" and "strict-transport-security" in x.raw.lower()]
        if not hsts:
            ff.append(F("OHX-027", d, "no Strict-Transport-Security header", s))
        else:
            am = re.search(r"max-age\s*=\s*(\d+)", hsts[0].raw, re.I)
            if am and int(am.group(1)) < min_age:
                ff.append(F("OHX-028", hsts[0], "max-age=" + am.group(1), s))
    # Plain HTTP without redirect
    if sslb:
        for s in m.of("frontend", "listen"):
            if s.mode() != "http":
                continue
            plain80 = [b for b in s.binds() if not bind_is_ssl(b) and 80 in bind_ports(b)]
            if not plain80:
                continue
            redir = any((x.kw == "redirect" and "https" in x.raw.lower()) or
                        (x.kw == "http-request" and "redirect" in x.raw.lower() and "https" in x.raw.lower())
                        for x in s.dirs)
            if not redir:
                ff.append(F("OHX-030", plain80[0], "bind " + plain80[0].args[1] + " without https redirect", s))
    if sslb and legacy_off and not gc_weak and gc is not None and not any(
            f["rule"] in ("OHX-021", "OHX-022", "OHX-024") for f in ff):
        ff.append(F("OHX-123", gc, "min TLSv1.2 + pinned ciphers", g))
    return ff

# ── TLS (backends) ──────────────────────────────────────────────

def check_backend_tls(m: Model) -> Findings:
    ff: Findings = []
    g = m.glob
    v = g.first("ssl-server-verify")
    if v is not None and len(v.args) > 1 and v.args[1].lower() == "none":
        ff.append(F("OHX-032", v, "ssl-server-verify none", g))
    so = g.first("ssl-default-server-options")
    if so is not None:
        al = [x.lower() for x in so.args[1:]]
        mv = opt_value(al, "ssl-min-ver")
        if mv and (tls_rank(mv) if tls_rank(mv) is not None else 9) < 3:
            ff.append(F("OHX-029", so, "ssl-default-server-options ssl-min-ver " + mv, g))
        for f in ("force-sslv3", "force-tlsv10", "force-tlsv11"):
            if f in al:
                ff.append(F("OHX-029", so, "ssl-default-server-options " + f, g))
    sc = g.first("ssl-default-server-ciphers")
    if sc is not None and len(sc.args) > 1:
        wk = weak_cipher_tokens(sc.args[1])
        if wk:
            ff.append(F("OHX-029", sc, "ssl-default-server-ciphers enables " + ", ".join(wk), g))
    for s in m.of("backend", "listen"):
        ds = s.eff("default-server")
        dargs = [x.lower() for d in ds for x in d.args[1:]]
        cleartext_reported = False
        for d in s.find("server"):
            al = [x.lower() for x in d.args[3:]] if len(d.args) > 3 else []
            ssl_on = "ssl" in al or ("ssl" in dargs and "no-ssl" not in al)
            addr = d.args[2] if len(d.args) > 2 else ""
            fam, host, _port = parse_addr(addr)
            if ssl_on:
                ver = opt_value(al, "verify") or opt_value(dargs, "verify")
                if ver == "none":
                    ff.append(F("OHX-031", d, "server " + d.args[1] + " " + addr + " ssl verify none", s))
                elif not (opt_value(al, "verifyhost") or opt_value(al, "sni") or
                          opt_value(dargs, "verifyhost") or opt_value(dargs, "sni")):
                    if ver == "required" or opt_value(al, "ca-file") or opt_value(dargs, "ca-file"):
                        ff.append(F("OHX-033", d, "server " + d.args[1] + " verify without verifyhost/sni", s))
                mv = opt_value(al, "ssl-min-ver")
                if mv and (tls_rank(mv) if tls_rank(mv) is not None else 9) < 3:
                    ff.append(F("OHX-029", d, "server " + d.args[1] + " ssl-min-ver " + mv, s))
                cv = opt_value(d.args, "ciphers")
                if cv and weak_cipher_tokens(cv):
                    ff.append(F("OHX-029", d, "server " + d.args[1] + " weak ciphers", s))
            elif fam == "tcp" and host and not host_is_loopback(host) and not cleartext_reported \
                    and s.mode() == "http":
                cleartext_reported = True
                ff.append(F("OHX-034", d, "server " + d.args[1] + " " + addr + " (no ssl)", s))
    return ff

# ── HTTP hardening ──────────────────────────────────────────────

def _restrict_state(s: Section) -> Optional[str]:
    for x in s.chain():
        for d in reversed(x.dirs):
            if d.starts("option", "http-restrict-req-hdr-names"):
                return d.args[2].lower() if len(d.args) > 2 else "preserve"
            if d.starts("no", "option", "http-restrict-req-hdr-names"):
                return "preserve"
    return None

def check_http(m: Model) -> Findings:
    ff: Findings = []
    http_fe = [s for s in m.of("frontend", "listen") if s.mode() == "http"]
    restrict_ok = 0
    for s in http_fe:
        st = _restrict_state(s)
        if st in ("reject", "delete"):
            restrict_ok += 1
        else:
            ff.append(F("OHX-040", s.binds()[0] if s.binds() else None,
                        "http-restrict-req-hdr-names " + (st or "not set"), s))
        fwd = s.eff_option("forwardfor")
        if not fwd and not any(b.eff_option("forwardfor") for b in m.backends_of(s)):
            ff.append(F("OHX-041", None, "no option forwardfor", s))
        if s.find("http-request", "auth") or any(d.starts("http-request", "auth") for d in s.dirs):
            if s.binds() and not any(bind_is_ssl(b) for b in s.binds()):
                ff.append(F("OHX-051", s.first("http-request", "auth"), "http-request auth on plain bind", s))
    if http_fe and restrict_ok == len(http_fe):
        ff.append(F("OHX-125", None, str(restrict_ok) + " HTTP proxy(ies) reject/delete invalid header names",
                    http_fe[0]))
    if http_fe:
        del_server = any(d.kw in ("http-response", "http-after-response") and
                         re.search(r"del-header\s+server\b", d.raw, re.I) for _s, d in m.all_dirs())
        if not del_server:
            ff.append(F("OHX-042", None, "no http-response del-header Server", http_fe[0]))
        body = any("req.body_size" in d.raw or "req_body_size" in d.raw for _s, d in m.all_dirs())
        if not body:
            ff.append(F("OHX-050", None, "no req.body_size limit", http_fe[0]))
    for s, d in m.all_dirs():
        low = [a.lower() for a in d.args]
        if d.starts("capture", "request", "header") or d.starts("capture", "response", "header"):
            hn = low[3] if len(low) > 3 else ""
            if hn in _SECRET_CAPTURE_HIGH:
                ff.append(F("OHX-043", d, d.text(), s))
            elif hn in _SECRET_CAPTURE_MED:
                ff.append(F("OHX-044", d, d.text(), s))
        elif d.kw in ("http-request", "http-response") and "capture" in low:
            hm = re.search(r"(?:req|res)\.(?:f?hdr|cook)\(\s*([A-Za-z0-9_-]*)", d.raw)
            hn = hm.group(1).lower() if hm else ""
            if re.search(r"\b(req|res)\.cook\b", d.raw) and not hn:
                hn = "cookie"
            if hn in _SECRET_CAPTURE_HIGH and "length" not in d.raw:
                ff.append(F("OHX-043", d, d.text(), s))
            elif hn in _SECRET_CAPTURE_MED and "length" not in d.raw:
                ff.append(F("OHX-044", d, d.text(), s))
        elif d.starts("option", "accept-invalid-http-request") or \
                d.starts("option", "accept-unsafe-violations-in-http-request"):
            ff.append(F("OHX-045", d, d.text(), s))
        elif d.starts("option", "accept-invalid-http-response") or \
                d.starts("option", "accept-unsafe-violations-in-http-response"):
            ff.append(F("OHX-046", d, d.text(), s))
        elif d.starts("option", "http-server-close"):
            ff.append(F("OHX-047", d, d.text(), s))
        elif d.starts("no", "option", "http-use-htx"):
            ff.append(F("OHX-048", d, d.text(), s))
        elif d.starts("option", "forwardfor") and "if-none" in low:
            ff.append(F("OHX-049", d, d.text(), s))
    return ff

# ── Timeouts ────────────────────────────────────────────────────

def _timeout(s: Section, name: str) -> Optional[Directive]:
    t = s.eff("timeout", name)
    if not t and name == "client":
        t = s.eff("clitimeout")
    if not t and name == "server":
        t = s.eff("srvtimeout")
    if not t and name == "connect":
        t = s.eff("contimeout")
    return t[-1] if t else None

def check_timeouts(m: Model) -> Findings:
    ff: Findings = []
    maxms = int(CONFIG.get("max_timeout_s", 3600)) * 1000
    queue_missing = False
    for s in m.proxies():
        fe = s.kind in ("frontend", "listen")
        be = s.kind in ("backend", "listen")
        need: List[Tuple[str, str]] = []
        if fe:
            need.append(("client", "OHX-055"))
            if s.mode() == "http":
                need += [("http-request", "OHX-057"), ("http-keep-alive", "OHX-059")]
        if be:
            need += [("server", "OHX-056"), ("connect", "OHX-058")]
            if not _timeout(s, "queue"):
                queue_missing = True
        for name, rid in need:
            d = _timeout(s, name)
            if d is None:
                if name == "http-request" and _timeout(s, "client") is not None:
                    cm = parse_duration_ms(_timeout(s, "client").args[-1]) or 0
                    if cm and cm <= 10000:
                        continue
                ff.append(F(rid, None, "timeout " + name + " not set", s))
    for s in m.proxies() + m.of("defaults"):
        for name in ("client", "server", "http-request", "connect", "http-keep-alive"):
            for d in s.find("timeout", name):
                ms = parse_duration_ms(d.args[2] if len(d.args) > 2 else "")
                if ms is not None and ms > maxms:
                    ff.append(F("OHX-060", d, "timeout " + name + " " + human_ms(ms), s))
    if queue_missing:
        ff.append(finding("OHX-061", evidence="one or more backends without timeout queue"))
    return ff

# ── Limits & abuse protection ───────────────────────────────────

def check_limits(m: Model) -> Findings:
    ff: Findings = []
    g = m.glob
    mc = g.first("maxconn")
    if not m.proxies():
        return ff
    if mc is None:
        ff.append(F("OHX-065", None, "global maxconn not set", g))
    elif len(mc.args) > 1 and mc.args[1].isdigit() and int(mc.args[1]) > 1000000:
        ff.append(F("OHX-068", mc, "maxconn " + mc.args[1], g))
    for s in m.of("frontend", "listen"):
        if not s.eff("maxconn") and any(bind_is_wildcard(b) for b in s.binds()):
            ff.append(F("OHX-066", None, "no maxconn", s))
    abuse = any(d.kw in ("stick-table", "rate-limit", "stick") or "track-sc" in d.raw or
                re.search(r"\bsc\d?_(http_req_rate|conn_rate|http_err_rate|conn_cur|gpc)", d.raw) or
                "sc_http_req_rate" in d.raw or "src_conn_rate" in d.raw or "src_http_req_rate" in d.raw or
                d.starts("table") for _s, d in m.all_dirs())
    if not abuse and m.of("frontend", "listen"):
        ff.append(finding("OHX-067", evidence="no stick-table / track-sc / rate-limit anywhere",
                          file=g.file, line=0))
    return ff

# ── Logging ─────────────────────────────────────────────────────

def check_logging(m: Model) -> Findings:
    ff: Findings = []
    g = m.glob
    glogs = [d for d in g.find("log") if len(d.args) > 1 and d.args[1].lower() != "global"]
    if not glogs and m.proxies():
        if not any(d.kw == "log" and len(d.args) > 1 and d.args[1].lower() != "global"
                   for s in m.proxies() for d in s.dirs):
            ff.append(F("OHX-070", None, "no log directive in global", g))
    for d in glogs:
        tgt = d.args[1]
        fam, host, _p = parse_addr(tgt)
        if fam == "tcp" and host and not host_is_loopback(host) and not tgt.lower().startswith("tcp@") \
                and not tgt.lower().startswith("ring@"):
            ff.append(F("OHX-073", d, "log " + tgt, g))
    for s in m.of("frontend", "listen"):
        logs = s.eff("log")
        if not logs:
            ff.append(F("OHX-072", None, "no log / log global", s))
        fmt = (s.eff_option("httplog") or s.eff_option("tcplog") or s.eff("log-format") or
               s.eff("error-log-format") or s.eff_option("httpslog"))
        if not fmt and not s.eff("no", "log"):
            ff.append(F("OHX-071", None, "no option httplog/tcplog/log-format", s))
    return ff

# ── Privileges ──────────────────────────────────────────────────

def check_privilege(m: Model) -> Findings:
    ff: Findings = []
    g = m.glob
    if not m.of("global"):
        return ff
    user = g.first("user") or g.first("uid")
    group = g.first("group") or g.first("gid")
    root_user = user is not None and len(user.args) > 1 and user.args[1] in ("root", "0")
    root_group = group is not None and len(group.args) > 1 and group.args[1] in ("root", "0", "wheel")
    if root_user:
        ff.append(F("OHX-075", user, user.text(), g))
    elif root_group:
        ff.append(F("OHX-075", group, group.text(), g, severity="medium"))
    daemon = g.first("daemon") or g.first("master-worker")
    if user is None:
        if daemon is not None:
            ff.append(F("OHX-076", daemon, daemon.text() + " without user/group", g))
        else:
            ff.append(F("OHX-076", None, "no user/uid in global", g, severity="medium"))
    ch = g.first("chroot")
    if ch is None:
        ff.append(F("OHX-077", None, "no chroot", g))
    elif len(ch.args) > 1 and (ch.args[1].rstrip("/") == "" or
                               re.match(r"^/(tmp|var/tmp|dev/shm)(/|$)", ch.args[1])):
        ff.append(F("OHX-078", ch, ch.text(), g))
    ext = [d for _s, d in m.all_dirs() if d.starts("external-check") or d.starts("option", "external-check")]
    fork = g.first("insecure-fork-wanted")
    if ext and (fork is not None or g.first("external-check") is not None):
        ff.append(F("OHX-079", ext[0], ext[0].text() + (" + insecure-fork-wanted" if fork else ""), g))
    elif fork is not None:
        ff.append(F("OHX-079", fork, "insecure-fork-wanted", g, severity="medium"))
    su = g.first("insecure-setuid-wanted")
    if su is not None:
        ff.append(F("OHX-080", su, su.text(), g))
    if ch is not None and not root_user and not root_group and user is not None and \
            not any(f["rule"] in ("OHX-078", "OHX-079", "OHX-080") for f in ff):
        ff.append(F("OHX-126", ch, "chroot " + (ch.args[1] if len(ch.args) > 1 else "") + ", user " +
                    (user.args[1] if len(user.args) > 1 else "?"), g))
    return ff

# ── Userlists ───────────────────────────────────────────────────

def check_userlists(m: Model) -> Findings:
    ff: Findings = []
    for s in m.of("userlist"):
        for d in s.find("user"):
            if len(d.args) < 2:
                continue
            name = d.args[1]
            ip = opt_value(d.args, "insecure-password")
            hp = opt_value(d.args, "password")
            if ip is not None:
                ff.append(F("OHX-085", d, "user " + name + " insecure-password " + mask_secret(ip), s))
                why = weak_password(name, ip)
                if why:
                    ff.append(F("OHX-088", d, "user " + name + " — " + why, s))
            elif hp is not None:
                if hp.startswith("$1$") or re.fullmatch(r"[./0-9A-Za-z]{13}", hp):
                    ff.append(F("OHX-086", d, "user " + name + " hash " + ("MD5-crypt" if hp.startswith("$1$")
                                                                           else "DES-crypt"), s))
                elif not hp.startswith("$") and not is_env_ref(hp):
                    ff.append(F("OHX-086", d, "user " + name + " password is not a crypt(3) hash", s,
                                severity="high", title="Userlist password stored unhashed"))
    return ff

# ── Peers & resolvers ───────────────────────────────────────────

def check_peers(m: Model) -> Findings:
    ff: Findings = []
    for s in m.of("peers"):
        lines = s.find("peer") + s.find("bind") + s.find("server") + s.find("default-server")
        if not lines:
            continue
        remote = [d for d in s.find("peer") + s.find("server") if len(d.args) > 2]
        if remote and not any("ssl" in [a.lower() for a in d.args[2:]] for d in lines):
            ff.append(F("OHX-110", remote[0], str(len(remote)) + " peer(s) without ssl", s))
        for d in s.find("bind"):
            if bind_is_wildcard(d):
                ff.append(F("OHX-113", d, "bind " + d.args[1], s))
    for s in m.of("resolvers"):
        ns = s.find("nameserver")
        ff.append(F("OHX-111", None, str(len(ns)) + " nameserver(s)", s))
        for d in ns:
            if len(d.args) > 2:
                _f, host, _p = parse_addr(d.args[2])
                if host.strip("[]") in _PUBLIC_DNS:
                    ff.append(F("OHX-112", d, "nameserver " + d.args[2], s))
    return ff

# ── Version / deprecated ────────────────────────────────────────

def version_branch(v: str) -> Optional[Tuple[int, int]]:
    mm = re.match(r"(\d+)\.(\d+)", v or "")
    return (int(mm.group(1)), int(mm.group(2))) if mm else None

def check_version(m: Model, override: str = "") -> Findings:
    ff: Findings = []
    dep = [(s, d) for s, d in m.all_dirs() if d.kw in _DEPRECATED_KW]
    seen: Set[str] = set()
    for s, d in dep:
        if d.kw in seen:
            continue
        seen.add(d.kw)
        ff.append(F("OHX-116", d, d.kw, s))
    ver = override or m.version_hint
    br = version_branch(ver)
    if br:
        key = str(br[0]) + "." + str(br[1])
        if key in _EOL_BRANCHES or br < (1, 3):
            ff.append(finding("OHX-115", evidence="HAProxy " + ver + " (branch " + key + " is end-of-life)"))
    elif dep:
        ff.append(finding("OHX-115", evidence="removed directives (" + ", ".join(sorted(seen)) +
                                              ") imply HAProxy < 2.1"))
    return ff

# ── Hygiene ─────────────────────────────────────────────────────

def check_hygiene(m: Model) -> Findings:
    ff: Findings = []
    names: Dict[Tuple[str, str], Section] = {}
    for s in m.of("frontend", "backend", "listen", "userlist", "peers", "resolvers", "cache", "ring"):
        k = ("proxy" if s.kind in PROXY_KINDS else s.kind, s.name)
        if s.name and k in names:
            ff.append(F("OHX-120", None, s.label() + " also defined at " + names[k].file + ":" +
                        str(names[k].line), s))
        else:
            names[k] = s
    import difflib
    for d in m.orphans:
        close = difflib.get_close_matches(d.kw, sorted(SECTION_KEYWORDS), n=1, cutoff=0.75)
        if close:
            ff.append(finding("OHX-122", evidence=d.kw + " (did you mean '" + close[0] + "'?)",
                              file=d.file, line=d.line))
        else:
            ff.append(finding("OHX-121", evidence=d.text()[:60], file=d.file, line=d.line))
    return ff
