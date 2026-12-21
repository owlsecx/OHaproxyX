from __future__ import annotations

from typing import Dict, List

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "stats":     "Stats Page",
    "socket":    "Runtime API / Stats Socket",
    "tls":       "TLS — Frontend (bind)",
    "backend":   "TLS — Backend Servers",
    "http":      "HTTP Hardening & Smuggling",
    "timeouts":  "Timeouts (Slowloris)",
    "limits":    "Connection Limits & Abuse Protection",
    "logging":   "Logging & Secret Capture",
    "privilege": "Process Privileges & Isolation",
    "auth":      "Userlists & Authentication",
    "files":     "PEM / crt-list / Map / ACL Files",
    "dataplane": "Data Plane API",
    "peers":     "Peers & Resolvers",
    "version":   "Version & Deprecated Syntax",
    "parser":    "Configuration Hygiene",
}

PRODUCTS: Dict[str, str] = {"haproxy": "HAProxy", "dataplane": "HAProxy Data Plane API"}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
