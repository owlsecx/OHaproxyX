from __future__ import annotations

from .presence import denied_notes
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .accepted import apply_accepted, load_accepted
from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import audit_targets, discover, filter_min
from .colours import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .context import Ctx
from .demo import run_demo
from .meta import __author__, __edition__, __license__, __website__
from .render import render_findings, render_result, top_actions
from .rules_catalog import RULES
from .save_export import _safe_name, offer_export, offer_save
from .severity import CATEGORIES, SEVERITIES, _SEV_COLOR, _SEV_PENALTY, sev_label
from .templates import HARDENED_TEMPLATES, explain_rule
from .ui import ask, confirm, err, hint, info, ok, print_header, progress_bar, section, spinner_run, table, warn

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not path_is_dir(p):
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (path_is_file(p) or (allow_dir and path_is_dir(p))):
        err("Not found: " + str(p))
        return None
    return p

def _run_and_show(targets: Dict[str, List[Path]], ctx: Ctx, label: str = "") -> None:
    allp = [p for v in targets.values() for p in v]
    if not allp:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = _without_accepted(res)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def module_audit_haproxy() -> None:
    print_header("Audit HAProxy configuration")
    info("haproxy.cfg, a conf.d fragment, or a directory (haproxy.cfg + conf.d/*.cfg are merged).")
    info("Referenced crt / crt-list / ca-file / map / ACL / Lua files are permission-checked.")
    info("A dataplaneapi.yml path is audited as Data Plane API configuration.")
    p = _ask_path("Path to haproxy.cfg, config directory or dataplaneapi.yml", allow_dir=True)
    if p is None:
        return
    if path_is_file(p) and p.suffix.lower() in (".yml", ".yaml"):
        _run_and_show({"haproxy": [], "dataplane": [p]}, Ctx(None), _safe_name(str(p)))
        return
    targets: Dict[str, List[Path]] = {"haproxy": [p], "dataplane": []}
    dp = p / "dataplaneapi.yml" if path_is_dir(p) else p.parent / "dataplaneapi.yml"
    if path_is_file(dp) and confirm("Also audit " + str(dp) + "?", True):
        targets["dataplane"].append(dp)
    _run_and_show(targets, Ctx(None), _safe_name(str(p)))

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    found = spinner_run(lambda: discover(base), "discovering")
    n = sum(len(v) for v in found.values())
    if not n:
        warn("No HAProxy / Data Plane API configuration found under " + str(base))
        return
    section("Discovered")
    for k, v in found.items():
        for p in v:
            print("  │ " + color(k.ljust(10), C.CYAN) + ctx.display(p))
    _run_and_show(found, ctx, label)

def module_audit_root() -> None:
    print_header("Audit an offline filesystem root")
    info("Mounted image, container rootfs or backup tree; absolute paths in the config resolve inside it.")
    p = _ask_path("Root directory", must_dir=True)
    if p is None:
        return
    _discover_and_run(p, Ctx(str(p)), _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host (read-only)")
    _discover_and_run(Path("/"), Ctx(None), "localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Category view")
    keys = list(CATEGORIES)
    for i, k in enumerate(keys, 1):
        n = sum(1 for r in res["reports"] for f in r["findings"] if f["category"] == k)
        if n:
            print(f"  {color('[' + str(i) + ']', C.GREEN)}  {CATEGORIES[k]:<40} {color(str(n), C.CYAN)}")
    ch = ask("Category number")
    if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
        err("Invalid choice.")
        return
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[keys[int(ch) - 1]])

def module_rules() -> None:
    print_header("Rule catalogue (" + str(len(RULES)) + " rules)")
    rows = []
    for k in sorted(RULES):
        r = RULES[k]
        rows.append([r["id"], color(r["severity"], _SEV_COLOR.get(r["severity"], C.WHITE)), r["category"],
                     r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=52)

def module_explain() -> None:
    print_header("Explain rule")
    rid = ask("Rule ID (e.g. OHX-010 or 10)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule.")
        return
    print()
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show full weak/hardened reports?", False))
    if rc:
        warn("Exit code would be " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened templates")
    keys = list(HARDENED_TEMPLATES)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {HARDENED_TEMPLATES[k][0]}")
    ch = ask("Template", "1")
    try:
        k = keys[int(ch) - 1]
    except (ValueError, IndexError):
        err("Invalid choice.")
        return
    txt = HARDENED_TEMPLATES[k][1]
    print()
    print(color(txt, C.GREEN))
    offer_save(txt, "haproxy-hardened.cfg" if k == "haproxy" else "dataplaneapi-hardened.yml")

def _without_accepted(res: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            res = apply_accepted(res, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(res, notes=(res.get("notes") or []) + denied_notes())


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OHaproxyX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(load_report(old), load_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "ohaproxyx-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 1000000000:
                        raise ValueError("value must be 1–1000000000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OHaproxyX")
    print()
    info(f"Version : {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print("  │ grades A+ ≥95 · A ≥85 · B ≥75 · C ≥60 · D ≥45 · E ≥30 · F; any critical caps at E")
    print()
    hint("Offline by design: files are only read — never modified, no network connections.")
    hint("Scope: HAProxy + Data Plane API only (Apache/nginx → OHttpdX, Traefik → OTraefikX, Squid → OSquidX).")
    hint("Secrets (stats auth, insecure-password, Data Plane passwords) are masked unless show_secrets is on.")
    hint("Audit only systems you own or are authorised to assess.")
