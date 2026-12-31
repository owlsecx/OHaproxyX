from __future__ import annotations

from .presence import path_exists
import json
from pathlib import Path
from typing import Any, Dict

from .ui import err

_APP_DIR      = Path.home() / "OHaproxyX"
_CONFIG_FILE  = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "accept_file":       "",
    "min_severity":      "info",
    "fail_on":           "none",
    "max_depth":         8,
    "max_files":         400,
    "check_perms":       True,
    "follow_refs":       True,
    "min_password_len":  12,
    "max_timeout_s":     3600,
    "hsts_min_age":      15552000,
    "show_secrets":      False,
    "save_dir":          str(_APP_DIR),
    "clipboard":         True,
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if path_exists(_CONFIG_FILE):
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
