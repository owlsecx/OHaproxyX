from __future__ import annotations

from .presence import path_exists
import re
from typing import Any, Dict, Optional

from .checks_base import Findings
from .config import CONFIG
from .context import is_world_readable, is_world_writable, mode_str
from .doc import Doc
from .finding import finding
from .helpers import host_is_loopback, host_is_wildcard, mask_secret, weak_password

_DP_KV_RE = re.compile(r"^(\s*)(-\s+)?([A-Za-z0-9_.-]+)\s*:\s*(.*?)\s*$")

def _yaml_val(v: str) -> str:
    v = v.strip()
    if v and v[0] in "'\"":
        q = v[0]
        end = v.find(q, 1)
        return v[1:end] if end > 0 else v[1:]
    v = re.sub(r"\s+#.*$", "", v)
    return v.strip()

def parse_dataplane(text: str) -> Dict[str, Any]:
    cfg: Dict[str, Any] = {"users": [], "scheme": [], "lines": {}}
    cur_user: Optional[Dict[str, Any]] = None
    last_key = ""
    user_indent = -1
    for ln, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        li = re.match(r"^\s*-\s*([A-Za-z]+)\s*$", raw)
        if li and last_key == "scheme":
            cfg["scheme"].append(li.group(1).lower())
            continue
        m = _DP_KV_RE.match(raw)
        if not m:
            continue
        indent = len(m.group(1)) + (len(m.group(2)) if m.group(2) else 0)
        key = m.group(3).lower().replace("-", "_")
        val = _yaml_val(m.group(4))
        last_key = key
        if m.group(2) and key == "name":
            cur_user = {"name": val, "line": ln, "password": None, "insecure": False}
            cfg["users"].append(cur_user)
            user_indent = indent
            continue
        if cur_user is not None and indent >= user_indent and key in ("password", "insecure"):
            if key == "password":
                cur_user["password"] = val
                cur_user["pline"] = ln
            else:
                cur_user["insecure"] = val.lower() in ("true", "yes", "1", "on")
            continue
        if indent < user_indent:
            cur_user = None
        if key == "scheme" and val:
            cfg["scheme"].extend(x.strip().lower() for x in val.strip("[]").split(",") if x.strip())
            continue
        if key in ("host", "port", "tls_certificate", "tls_key", "tls_host", "tls_port", "transaction_dir",
                   "backups_dir", "config_file", "userlist", "userlist_file", "maps_dir", "ssl_certs_dir",
                   "spoe_dir", "reload_cmd", "restart_cmd", "haproxy_bin", "username", "password"):
            if key not in cfg:
                cfg[key] = val
                cfg["lines"][key] = ln
    if cfg.get("username") and cfg.get("password"):
        cfg["users"].append({"name": cfg["username"], "password": cfg["password"], "insecure": True,
                             "line": cfg["lines"].get("username", 0)})
    return cfg

def audit_dataplane(doc: Doc) -> Findings:
    ff: Findings = []
    if not doc.texts:
        return ff
    disp, text = doc.texts[0]
    c = parse_dataplane(text)
    L = c["lines"]
    host = str(c.get("host", ""))
    if host and host_is_wildcard(host):
        ff.append(finding("OHX-100", evidence="host: " + host, file=disp, line=L.get("host", 0)))
    has_tls = bool(c.get("tls_certificate") and c.get("tls_key")) or "https" in c["scheme"]
    if not has_tls:
        loop = bool(host) and host_is_loopback(host)
        ff.append(finding("OHX-102", evidence="no tls_certificate/tls_key, scheme " +
                                              (",".join(c["scheme"]) or "http (default)"),
                          file=disp, line=L.get("host", 0), severity="low" if loop else None))
    for u in c["users"]:
        pw = u.get("password") or ""
        line = u.get("pline", u.get("line", 0))
        hashed = pw.startswith("$") and not u.get("insecure")
        if u.get("insecure") or (pw and not pw.startswith("$")):
            ff.append(finding("OHX-101", evidence="user " + u["name"] + " password " + mask_secret(pw) +
                              (" (insecure: true)" if u.get("insecure") else ""), file=disp, line=line))
        if pw and not hashed:
            why = weak_password(u["name"], pw)
            if why:
                ff.append(finding("OHX-103", evidence="user " + u["name"] + " — " + why, file=disp, line=line))
    p = doc.paths[0]
    if CONFIG.get("check_perms", True):
        if c["users"] and is_world_readable(p):
            ff.append(finding("OHX-104", evidence=disp + " mode " + mode_str(p), file=disp))
        if is_world_writable(p):
            ff.append(finding("OHX-095", evidence=disp + " mode " + mode_str(p), file=disp))
        for k in ("transaction_dir", "backups_dir", "maps_dir", "ssl_certs_dir", "spoe_dir"):
            v = c.get(k)
            if v:
                rp = doc.ctx.real(v, p.parent)
                if path_exists(rp) and is_world_writable(rp):
                    ff.append(finding("OHX-105", evidence=k + " " + v + " mode " + mode_str(rp),
                                      file=disp, line=L.get(k, 0)))
    return ff

def dataplane_summary(doc: Doc) -> Dict[str, Any]:
    c = parse_dataplane(doc.texts[0][1]) if doc.texts else {"users": [], "scheme": []}
    return {"role": "Data Plane API", "host": c.get("host", "(default localhost)"),
            "port": c.get("port", "5555"), "tls": "yes" if c.get("tls_certificate") else "no",
            "users": len(c["users"]), "config_file": c.get("config_file", "-")}
