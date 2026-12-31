from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .finding import finding
from .helpers import host_is_wildcard, parse_addr
from .model import Directive, Model, Section

Findings = List[Dict[str, Any]]

def F(rule: str, d: Optional[Directive] = None, evidence: str = "", sec: Optional[Section] = None,
      severity: Optional[str] = None, title: Optional[str] = None) -> Dict[str, Any]:
    """Finding anchored on a directive (or section header)."""
    file, line = "", 0
    if d is not None:
        file, line = d.file, d.line
    elif sec is not None:
        file, line = sec.file, sec.line
    if sec is not None and evidence and not evidence.startswith("["):
        evidence = "[" + sec.label() + "] " + evidence
    elif sec is not None and not evidence:
        evidence = "[" + sec.label() + "]"
    return finding(rule, evidence=evidence, file=file, line=line, severity=severity, title=title)

def bind_hosts(d: Directive) -> List[Tuple[str, str, Optional[int]]]:
    if len(d.args) < 2:
        return []
    return [parse_addr(a) for a in d.args[1].split(",") if a]

def bind_is_ssl(d: Directive) -> bool:
    return "ssl" in [a.lower() for a in d.args[2:]] or d.args[1].lower().startswith("quic")

def bind_ports(d: Directive) -> List[int]:
    return [p for _f, _h, p in bind_hosts(d) if p is not None]

def bind_is_wildcard(d: Directive) -> bool:
    return any(f == "tcp" and host_is_wildcard(h) for f, h, _p in bind_hosts(d))

def ssl_bind_sections(m: Model) -> List[Tuple[Section, Directive]]:
    return [(s, d) for s in m.of("frontend", "listen") for d in s.binds() if bind_is_ssl(d)]
