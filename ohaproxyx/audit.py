from __future__ import annotations

from .presence import path_is_dir, path_is_file
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .checks_base import Findings, ssl_bind_sections
from .checks_files import check_cfg_perms, check_files, check_program_api
from .checks_net import check_backend_tls, check_http, check_hygiene, check_limits, check_logging, check_peers, check_privilege, check_socket, check_stats, check_timeouts, check_tls, check_userlists, check_version, stats_sections
from .config import CONFIG
from .context import Ctx
from .dataplane import audit_dataplane, dataplane_summary
from .doc import Doc
from .finding import finding
from .grade import _safe_run, compute_score, dedupe, sort_findings
from .meta import __version__
from .severity import PRODUCTS, _SEV_RANK, sev_at_least
from .ui import stamp

def haproxy_summary(doc: Doc) -> Dict[str, Any]:
    m = doc.model
    g = m.glob
    def gv(k: str) -> str:
        d = g.first(k)
        return " ".join(d.args[1:]) if d is not None else "-"
    socks = g.find("stats", "socket")
    return {
        "role": "HAProxy" + (" " + m.version_hint if m.version_hint else ""),
        "files": len(doc.paths),
        "frontends": len(m.of("frontend")), "backends": len(m.of("backend")), "listen": len(m.of("listen")),
        "tls binds": len(ssl_bind_sections(m)),
        "stats pages": len(stats_sections(m)),
        "stats socket": ", ".join(d.args[2] for d in socks if len(d.args) > 2) or "-",
        "user": gv("user"), "chroot": gv("chroot"), "maxconn": gv("maxconn"),
        "bind options": gv("ssl-default-bind-options"),
    }

def audit_haproxy(doc: Doc) -> Findings:
    m = doc.model
    if doc.version_override:
        m.version_hint = doc.version_override
    ff: Findings = []
    for fn in (check_stats, check_socket, check_tls, check_backend_tls, check_http, check_timeouts,
               check_limits, check_logging, check_privilege, check_userlists, check_peers, check_hygiene,
               check_program_api):
        _safe_run(ff, (lambda f=fn: f(m)), doc.display)
    _safe_run(ff, lambda: check_version(m, doc.version_override), doc.display)
    _safe_run(ff, lambda: check_files(doc), doc.display)
    return ff
def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    if not d.texts and not d.read_errors:
        d.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in d.read_errors:
        ff.append(finding("OHX-902", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    role = PRODUCTS.get(d.product, d.product)
    if d.texts:
        if d.product == "dataplane":
            _safe_run(ff, lambda: audit_dataplane(d), d.display)
            sfn: Any = dataplane_summary
        else:
            ff.extend(audit_haproxy(d))
            _safe_run(ff, lambda: check_cfg_perms(d), d.display)
            sfn = haproxy_summary
        try:
            summary = sfn(d)
            role = summary.get("role", role)
        except Exception as e:
            ff.append(finding("OHX-901", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
        if d.product == "haproxy":
            m = d.model
            ff.append(finding("OHX-900", file=d.display,
                              evidence=role + ", " + str(len(m.sections)) + " section(s), " +
                              str(len(m.proxies())) + " prox(ies), " + str(len(d.paths)) + " file(s)"))
        else:
            ff.append(finding("OHX-900", file=d.display, evidence=role))
    ff = sort_findings(dedupe(ff))
    return {
        "target": d.display, "path": str(d.paths[0]) if len(d.paths) == 1 else str(d.paths[0].parent),
        "kind": d.product, "role": role, "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def expand_input(p: Path) -> List[Path]:
    """A directory becomes haproxy.cfg (if present) followed by conf.d/*.cfg, else all *.cfg sorted."""
    if not path_is_dir(p):
        return [p]
    out: List[Path] = []
    main = p / "haproxy.cfg"
    if path_is_file(main):
        out.append(main)
    for sub in (p / "conf.d", p):
        if path_is_dir(sub):
            for c in sorted(sub.glob("*.cfg")):
                if path_is_file(c) and c not in out:
                    out.append(c)
    return out

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx, version: str = "") -> Dict[str, Any]:
    """targets: 'haproxy' → list of instances (file or dir, each an instance; extra files merged with
    --conf), 'dataplane' → list of dataplaneapi.yml files."""
    reports: List[Dict[str, Any]] = []
    for p in targets.get("haproxy", []):
        files = expand_input(p)
        if not files:
            continue
        disp = ctx.display(p) + ("/" if path_is_dir(p) else "")
        doc = Doc("haproxy", files, ctx, disp)
        doc.version_override = version
        reports.append(audit_doc(doc.load()))
    extra = targets.get("haproxy+", [])
    if extra and reports:
        # merge additional fragments into the first instance (haproxy -f a -f b)
        first = targets["haproxy"][0]
        files = expand_input(first) + [x for e in extra for x in expand_input(e)]
        doc = Doc("haproxy", files, ctx, ctx.display(first) + " (+" + str(len(extra)) + ")")
        doc.version_override = version
        reports[0] = audit_doc(doc.load())
    for p in targets.get("dataplane", []):
        reports.append(audit_doc(Doc("dataplane", [p], ctx, ctx.display(p)).load()))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OHaproxyX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

_HAPROXY_DIRS: Tuple[str, ...] = ("etc/haproxy", "usr/local/etc/haproxy", "opt/haproxy/etc", "opt/haproxy",
                                  "etc/hapee-2.8", "etc/hapee-3.0", "etc/hapee-3.2", "etc/dataplaneapi",
                                  "usr/local/etc/dataplaneapi")
_DP_NAME_RE = re.compile(r"^dataplaneapi.*\.ya?ml$", re.I)

def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    """Find HAProxy instances and Data Plane API configs under an (offline) root. Read-only."""
    limit = limit or int(CONFIG.get("max_files", 400))
    found: Dict[str, List[Path]] = {"haproxy": [], "dataplane": []}
    seen: Set[str] = set()
    for rel in _HAPROXY_DIRS:
        d = root / rel
        if not path_is_dir(d):
            continue
        if path_is_file(d / "haproxy.cfg") or list(d.glob("*.cfg")) or path_is_dir(d / "conf.d"):
            if expand_input(d):
                found["haproxy"].append(d)
                seen.add(str(d.resolve()))
        for y in sorted(d.glob("*.y*ml")):
            if _DP_NAME_RE.match(y.name) or "dataplaneapi" in rel:
                found["dataplane"].append(y)
                seen.add(str(y.resolve()))
    # stray haproxy*.cfg in containers / vendor trees (/opt, /srv)
    for pat in ("opt/*/haproxy*.cfg", "opt/*/*/haproxy*.cfg", "srv/*/haproxy*.cfg", "srv/*/*/haproxy*.cfg",
                "opt/*/dataplaneapi*.y*ml", "srv/*/dataplaneapi*.y*ml"):
        for p in sorted(root.glob(pat))[:limit]:
            rp = str(p.resolve())
            if any(rp == s or rp.startswith(s + "/") for s in seen):
                continue
            found["dataplane" if _DP_NAME_RE.match(p.name) else "haproxy"].append(p)
            seen.add(rp)
    return found

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
