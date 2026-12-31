from __future__ import annotations

import re
from typing import Dict, List, Optional, Set, Tuple

from .haproxy_data import PROXY_KINDS, SECTION_KEYWORDS

def tokenize_line(line: str) -> List[str]:
    """Split one HAProxy config line into words, honouring quotes, backslash escapes and #."""
    out: List[str] = []
    cur: List[str] = []
    in_word = False
    quote = ""
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n:
                cur.append(line[i + 1]); i += 2; continue
            if ch == quote:
                quote = ""; i += 1; continue
            cur.append(ch); i += 1; continue
        if ch == "\\" and i + 1 < n:
            cur.append(line[i + 1]); in_word = True; i += 2; continue
        if ch in ("'", '"'):
            quote = ch; in_word = True; i += 1; continue
        if ch == "#":
            break
        if ch in (" ", "\t"):
            if in_word:
                out.append("".join(cur)); cur = []; in_word = False
            i += 1; continue
        cur.append(ch); in_word = True; i += 1
    if in_word:
        out.append("".join(cur))
    return out

class Directive:
    __slots__ = ("kw", "args", "line", "file", "raw")

    def __init__(self, words: List[str], line: int, file: str, raw: str) -> None:
        self.kw = words[0].lower() if words else ""
        self.args = words
        self.line = line
        self.file = file
        self.raw = raw.strip()

    def starts(self, *words: str) -> bool:
        if len(self.args) < len(words):
            return False
        return all(self.args[i].lower() == w for i, w in enumerate(words))

    def text(self) -> str:
        return " ".join(self.args)

class Section:
    def __init__(self, kind: str, name: str, line: int, file: str, from_defaults: str = "") -> None:
        self.kind = kind
        self.name = name
        self.line = line
        self.file = file
        self.dirs: List[Directive] = []
        self.from_defaults = from_defaults
        self.defaults: Optional["Section"] = None

    def label(self) -> str:
        return self.kind + (" " + self.name if self.name else "")

    def find(self, *words: str) -> List[Directive]:
        return [d for d in self.dirs if d.starts(*words)]

    def first(self, *words: str) -> Optional[Directive]:
        f = self.find(*words)
        return f[-1] if f else None

    def chain(self) -> List["Section"]:
        out: List[Section] = [self]
        d = self.defaults
        seen: Set[int] = {id(self)}
        while d is not None and id(d) not in seen:
            out.append(d)
            seen.add(id(d))
            d = d.defaults
        return out

    def eff(self, *words: str) -> List[Directive]:
        """Effective directives: own first, falling back to inherited defaults."""
        for s in self.chain():
            f = s.find(*words)
            if f:
                return f
        return []

    def eff_option(self, name: str) -> Optional[bool]:
        """Effective state of 'option NAME' honouring 'no option NAME' overrides."""
        for s in self.chain():
            for d in reversed(s.dirs):
                if d.starts("option", name):
                    return True
                if d.starts("no", "option", name):
                    return False
        return None

    def mode(self) -> str:
        m = self.eff("mode")
        if m and len(m[-1].args) > 1:
            return m[-1].args[1].lower()
        return "tcp" if self.kind in PROXY_KINDS else ""

    def binds(self) -> List[Directive]:
        return self.find("bind")

class Model:
    """Parsed HAProxy configuration made of one or more files (haproxy -f a -f dir/)."""

    def __init__(self) -> None:
        self.sections: List[Section] = []
        self.orphans: List[Directive] = []
        self.version_hint: str = ""

    def of(self, *kinds: str) -> List[Section]:
        return [s for s in self.sections if s.kind in kinds]

    @property
    def glob(self) -> Section:
        g = self.of("global")
        if not g:
            return Section("global", "", 0, "")
        merged = Section("global", "", g[0].line, g[0].file)
        for s in g:
            merged.dirs.extend(s.dirs)
        return merged

    def proxies(self) -> List[Section]:
        return self.of(*PROXY_KINDS)

    def proxy(self, name: str) -> Optional[Section]:
        for s in self.proxies():
            if s.name == name and s.kind in ("backend", "listen"):
                return s
        return None

    def backends_of(self, fe: Section) -> List[Section]:
        names: List[str] = []
        for d in fe.eff("default_backend"):
            if len(d.args) > 1:
                names.append(d.args[1])
        for d in fe.find("use_backend"):
            if len(d.args) > 1:
                names.append(d.args[1])
        out: List[Section] = []
        for n in names:
            b = self.proxy(n)
            if b is not None and b not in out:
                out.append(b)
        return out

    def all_dirs(self) -> List[Tuple[Section, Directive]]:
        return [(s, d) for s in self.sections for d in s.dirs]

_VERSION_HINT_RE = re.compile(r"haproxy[\s_-]*(?:version)?[\s:=v]*([0-9]\.[0-9]{1,2})(?:\.[0-9]+)?", re.I)

def parse_haproxy(files: List[Tuple[str, str]]) -> Model:
    """files: list of (display_name, text) in load order."""
    m = Model()
    named_defaults: Dict[str, Section] = {}
    last_defaults: Optional[Section] = None
    for disp, text in files:
        cur: Optional[Section] = None
        for ln, raw in enumerate(text.splitlines(), 1):
            stripped = raw.strip()
            if stripped.startswith("#"):
                if not m.version_hint:
                    vm = _VERSION_HINT_RE.search(stripped)
                    if vm:
                        m.version_hint = vm.group(1)
                continue
            if not stripped:
                continue
            words = tokenize_line(raw)
            if not words:
                continue
            kw = words[0].lower()
            if kw in SECTION_KEYWORDS:
                name = words[1] if len(words) > 1 and words[1] != "from" else ""
                frm = ""
                if "from" in words:
                    i = words.index("from")
                    if i + 1 < len(words):
                        frm = words[i + 1]
                cur = Section(kw, name, ln, disp, frm)
                if kw == "defaults":
                    if frm and frm in named_defaults:
                        cur.defaults = named_defaults[frm]
                    if name:
                        named_defaults[name] = cur
                    last_defaults = cur
                elif kw in PROXY_KINDS:
                    if frm and frm in named_defaults:
                        cur.defaults = named_defaults[frm]
                    else:
                        cur.defaults = last_defaults
                m.sections.append(cur)
                continue
            d = Directive(words, ln, disp, raw)
            if cur is None:
                m.orphans.append(d)
            else:
                cur.dirs.append(d)
    return m
