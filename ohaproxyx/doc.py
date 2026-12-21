from __future__ import annotations

from pathlib import Path
from typing import List, Tuple

from .context import Ctx
from .model import Model, parse_haproxy

class Doc:
    def __init__(self, product: str, paths: List[Path], ctx: Ctx, display: str) -> None:
        self.product = product
        self.paths = paths
        self.ctx = ctx
        self.display = display
        self.texts: List[Tuple[str, str]] = []
        self.read_errors: List[Tuple[str, str]] = []
        self.model: Model = Model()
        self.errors: List[str] = []
        self.version_override: str = ""

    def load(self) -> "Doc":
        for p in self.paths:
            disp = self.ctx.display(p)
            try:
                self.texts.append((disp, p.read_text(encoding="utf-8", errors="replace")))
            except OSError as e:
                self.read_errors.append((disp, str(e)))
        if self.product == "haproxy":
            self.model = parse_haproxy(self.texts)
        return self
