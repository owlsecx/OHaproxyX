from __future__ import annotations

from .presence import path_entries, path_exists, path_is_dir, path_is_file
import re
from pathlib import Path
from typing import List, Optional, Set, Tuple

from .checks_base import F, Findings
from .config import CONFIG
from .context import is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .doc import Doc
from .finding import finding
from .helpers import host_is_loopback, host_is_wildcard, opt_value
from .model import Directive, Model, Section, tokenize_line

_MAP_RE = re.compile(r"\bmap(?:_[a-z0-9]+)*\(\s*([^,\s)]+)")
_ACLF_RE = re.compile(r"(?:^|\s)-f\s+(\S+)")
_ACTMAP_RE = re.compile(r"\b(?:set-map|del-map|add-acl|del-acl)\(\s*([^)\s]+)\s*\)")

def _base_dir(m: Model, key: str) -> str:
    d = m.glob.first(key)
    return d.args[1] if d is not None and len(d.args) > 1 else ""

def collect_refs(m: Model) -> List[Tuple[str, str, Directive, Section]]:
    """(kind, path-as-written, directive, section) for every file the config references."""
    refs: List[Tuple[str, str, Directive, Section]] = []
    for s, d in m.all_dirs():
        a = d.args
        if d.kw in ("bind", "server", "default-server", "peer") or d.starts("ssl-default-bind-options"):
            for i, w in enumerate(a[:-1]):
                lw = w.lower()
                if lw == "crt":
                    refs.append(("crt", a[i + 1], d, s))
                elif lw == "crt-list":
                    refs.append(("crtlist", a[i + 1], d, s))
                elif lw in ("ca-file", "crl-file", "ca-verify-file", "ca-sign-file"):
                    refs.append(("ca", a[i + 1], d, s))
        if d.kw in ("lua-load", "lua-load-per-thread") and len(a) > 1:
            refs.append(("lua", a[1], d, s))
        if d.kw == "ssl-dh-param-file" and len(a) > 1:
            refs.append(("ca", a[1], d, s))
        if d.kw in ("acl", "use_backend", "http-request", "http-response", "tcp-request", "use-server",
                    "redirect", "default_backend", "stats", "http-after-response", "tcp-response"):
            for mm in _ACLF_RE.finditer(d.raw):
                refs.append(("map", mm.group(1), d, s))
        for mm in _MAP_RE.finditer(d.raw):
            refs.append(("map", mm.group(1), d, s))
        for mm in _ACTMAP_RE.finditer(d.raw):
            refs.append(("map", mm.group(1), d, s))
    return refs

def _resolve_ref(doc: Doc, kind: str, raw: str) -> Path:
    m = doc.model
    raw = raw.strip().strip("'\"")
    base = ""
    if kind in ("crt", "crtlist"):
        base = _base_dir(m, "crt-base")
    elif kind == "ca":
        base = _base_dir(m, "ca-base")
    if not raw.startswith("/") and base:
        raw = base.rstrip("/") + "/" + raw
    cfg_dir = doc.paths[0].parent if doc.paths else Path.cwd()
    return doc.ctx.real(raw, cfg_dir)

def _pem_has_key(p: Path) -> Optional[bool]:
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            txt = f.read(2 * 1024 * 1024)
    except OSError:
        return None
    return "PRIVATE KEY-----" in txt

def check_pem(doc: Doc, p: Path, d: Directive, s: Section, ff: Findings) -> None:
    disp = doc.ctx.display(p)
    if is_world_writable(p):
        ff.append(F("OHX-092", d, disp + " mode " + mode_str(p), s))
    key = _pem_has_key(p)
    target = p
    if key is False:
        side = [Path(str(p) + ".key"), p.with_suffix(".key")]
        found = [x for x in side if path_is_file(x)]
        if not found:
            ff.append(F("OHX-096", d, disp + " has no private key and no .key sidecar", s))
            return
        target = found[0]
        key = True
    if key:
        tdisp = doc.ctx.display(target)
        if is_world_readable(target):
            ff.append(F("OHX-090", d, tdisp + " mode " + mode_str(target), s))
        elif is_group_readable(target):
            ff.append(F("OHX-091", d, tdisp + " mode " + mode_str(target), s))
        if target != p and is_world_writable(target):
            ff.append(F("OHX-092", d, tdisp + " mode " + mode_str(target), s))

def _crtlist_entries(p: Path) -> List[str]:
    out: List[str] = []
    try:
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            w = tokenize_line(ln)
            if w:
                out.append(w[0])
    except OSError:
        pass
    return out

def check_files(doc: Doc) -> Findings:
    ff: Findings = []
    if not CONFIG.get("check_perms", True) or not CONFIG.get("follow_refs", True):
        return ff
    m = doc.model
    seen: Set[str] = set()
    limit = int(CONFIG.get("max_files", 400))
    for kind, raw, d, s in collect_refs(m):
        if len(seen) >= limit:
            break
        p = _resolve_ref(doc, kind, raw)
        key = kind + ":" + str(p)
        if key in seen:
            continue
        seen.add(key)
        if not path_exists(p):
            ff.append(F("OHX-094", d, kind + " " + raw, s))
            continue
        disp = doc.ctx.display(p)
        if kind == "crt":
            if path_is_dir(p):
                if is_world_writable(p):
                    ff.append(F("OHX-097", d, disp + "/ mode " + mode_str(p), s))
                n = 0
                for c in sorted(path_entries(p)):
                    if n >= 200:
                        break
                    if path_is_file(c) and c.suffix.lower() not in (".ocsp", ".issuer", ".sctl", ".key"):
                        n += 1
                        check_pem(doc, c, d, s, ff)
            else:
                check_pem(doc, p, d, s, ff)
        elif kind == "crtlist":
            if is_world_writable(p):
                ff.append(F("OHX-092", d, disp + " mode " + mode_str(p), s))
            for e in _crtlist_entries(p)[:200]:
                cp = _resolve_ref(doc, "crt", e)
                if not path_exists(cp):
                    ff.append(F("OHX-094", d, "crt-list entry " + e, s))
                elif path_is_file(cp):
                    check_pem(doc, cp, d, s, ff)
        elif kind == "ca":
            if is_world_writable(p):
                ff.append(F("OHX-092", d, disp + " mode " + mode_str(p), s))
        elif kind == "map":
            if is_world_writable(p):
                ff.append(F("OHX-092", d, disp + " mode " + mode_str(p), s))
            elif is_group_writable(p):
                ff.append(F("OHX-093", d, disp + " mode " + mode_str(p), s))
        elif kind == "lua":
            if is_world_writable(p) or is_group_writable(p):
                ff.append(F("OHX-081", d, disp + " mode " + mode_str(p), s))
    return ff

def config_has_secrets(m: Model) -> bool:
    for _s, d in m.all_dirs():
        if d.starts("stats", "auth") or "insecure-password" in d.args:
            return True
        if d.kw == "user" and "password" in d.args:
            return True
        if d.kw == "command" and "--password" in d.raw:
            return True
    return False

def check_cfg_perms(doc: Doc) -> Findings:
    ff: Findings = []
    if not CONFIG.get("check_perms", True):
        return ff
    secrets = doc.product == "haproxy" and config_has_secrets(doc.model)
    for p in doc.paths:
        disp = doc.ctx.display(p)
        if is_world_writable(p):
            ff.append(finding("OHX-095", evidence=disp + " mode " + mode_str(p), file=disp))
        if doc.product == "haproxy" and secrets and is_world_readable(p):
            ff.append(finding("OHX-087", evidence=disp + " mode " + mode_str(p), file=disp))
    return ff

def check_program_api(m: Model) -> Findings:
    """Data Plane API launched from a 'program' section inside haproxy.cfg."""
    ff: Findings = []
    for s in m.of("program"):
        for d in s.find("command"):
            if "dataplaneapi" not in d.raw:
                continue
            h = opt_value(d.args, "--host")
            if h is None:
                for a in d.args:
                    if a.startswith("--host="):
                        h = a.split("=", 1)[1]
            if h is not None and host_is_wildcard(h):
                ff.append(F("OHX-100", d, "dataplaneapi --host " + h, s))
            if not any(a.startswith("--tls-certificate") or a == "--scheme=https" for a in d.args) and \
                    not (h is not None and host_is_loopback(h)):
                ff.append(F("OHX-102", d, "dataplaneapi started without --tls-certificate", s))
    return ff
