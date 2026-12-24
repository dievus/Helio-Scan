#!/usr/bin/env python3
"""
apk_unmangler.py - build a *pseudo-mapping* for an obfuscated Android app.

The original ProGuard/R8 mapping is lost information: it cannot be recovered
exactly. This tool instead reads JADX-decompiled Java source and proposes
semantic names for obfuscated classes, methods and fields using static
heuristics: Android/Java API calls, annotations, overridden callbacks,
resource references, string constants, field types and (lightly) the call graph.

That means suggestions are *educated guesses*, not the developer's original
names. Treat them as a review aid / navigation map. Every suggestion carries a
confidence and the evidence that produced it.

Typical usage through xapk_tool.py (recommended when this file sits next to it):
    python3 xapk_tool.py decompile app.xapk --jadx
    python3 xapk_tool.py unmangle work/                 # reads work/jadx/
    python3 xapk_tool.py unmangle app.apk -o report/    # runs jadx automatically

Standalone usage:
    jadx -d out app.apk
    python3 apk_unmangler.py out -o unmangled_report

Or, if `jadx` is on PATH (or passed with --jadx):
    python3 apk_unmangler.py app.apk -o unmangled_report

Outputs:
    pseudo_mapping.json   machine-readable mapping + evidence
    pseudo_mapping.csv    spreadsheet-friendly mapping
    report.md             human-readable review report
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime as _dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Basic constants
# ---------------------------------------------------------------------------

JAVA_KEYWORDS = {
    "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char",
    "class", "const", "continue", "default", "do", "double", "else", "enum",
    "extends", "final", "finally", "float", "for", "goto", "if", "implements",
    "import", "instanceof", "int", "interface", "long", "native", "new",
    "package", "private", "protected", "public", "return", "short", "static",
    "strictfp", "super", "switch", "synchronized", "this", "throw", "throws",
    "transient", "try", "void", "volatile", "while", "true", "false", "null",
    "var", "record", "sealed", "permits", "yield",
}
MODIFIERS = {
    "public", "private", "protected", "static", "final", "abstract", "native",
    "synchronized", "transient", "volatile", "strictfp", "default",
    "synthetic", "bridge",
}
PRIMITIVES = {"void", "boolean", "byte", "char", "short", "int", "long", "float", "double"}
TYPE_KEYWORDS = {"class", "interface", "enum", "record"}
CONTROL_WORDS = {
    "if", "else", "for", "while", "do", "switch", "case", "default", "try",
    "catch", "finally", "synchronized", "return", "throw", "new", "assert",
    "break", "continue", "instanceof", "super", "this", "yield",
    "true", "false", "null",
}
SKIP_METHODS = {"<init>", "<clinit>"}

# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------


@dataclass
class Token:
    kind: str       # id, str, char, num, sym
    value: str
    line: int


def _read_escape(src: str, i: int) -> Tuple[str, int]:
    """src[i] is a backslash. Return (decoded_text, next_index)."""
    n = len(src)
    if i + 1 >= n:
        return "\\", i + 1
    c = src[i + 1]
    simple = {
        "n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f",
        "\\": "\\", '"': '"', "'": "'", "s": " ",
    }
    if c in simple:
        return simple[c], i + 2
    if c == "u":
        j = i + 1
        while j < n and src[j] == "u":
            j += 1
        hexs = src[j:j + 4]
        if len(hexs) == 4 and all(h in "0123456789abcdefABCDEF" for h in hexs):
            return chr(int(hexs, 16)), j + 4
        return "u", i + 2
    if c in "01234567":
        j = i + 1
        octs = ""
        while j < n and len(octs) < 3 and src[j] in "01234567":
            octs += src[j]
            j += 1
        try:
            return chr(int(octs, 8)), j
        except ValueError:
            return c, i + 2
    if c == "\n":
        return "", i + 2
    return c, i + 2


_NUM_RE = re.compile(
    r"(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|(?:\d[\d_]*)(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?[fFdDlL]?)"
)
_MULTI_SYMS = ("...", "::", "->")


def tokenize(src: str) -> List[Token]:
    tokens: List[Token] = []
    i = 0
    line = 1
    n = len(src)
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c.isspace():
            i += 1
            continue
        # comments
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    line += 1
                i += 1
            i += 2
            continue
        # text block
        if src.startswith('"""', i):
            start_line = line
            i += 3
            buf: List[str] = []
            while i < n and not src.startswith('"""', i):
                if src[i] == "\\":
                    text, i = _read_escape(src, i)
                    buf.append(text)
                else:
                    if src[i] == "\n":
                        line += 1
                    buf.append(src[i])
                    i += 1
            i += 3 if src.startswith('"""', i) else 0
            tokens.append(Token("str", "".join(buf), start_line))
            continue
        # string literal
        if c == '"':
            start_line = line
            i += 1
            buf = []
            while i < n:
                ch = src[i]
                if ch == "\\":
                    text, i = _read_escape(src, i)
                    buf.append(text)
                elif ch == '"':
                    i += 1
                    break
                else:
                    if ch == "\n":
                        line += 1
                    buf.append(ch)
                    i += 1
            tokens.append(Token("str", "".join(buf), start_line))
            continue
        # char literal
        if c == "'":
            i += 1
            buf = []
            while i < n:
                ch = src[i]
                if ch == "\\":
                    text, i = _read_escape(src, i)
                    buf.append(text)
                elif ch == "'":
                    i += 1
                    break
                else:
                    if ch == "\n":
                        line += 1
                    buf.append(ch)
                    i += 1
            tokens.append(Token("char", "".join(buf), line))
            continue
        # identifier
        if c.isalpha() or c in "_$":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in "_$"):
                j += 1
            tokens.append(Token("id", src[i:j], line))
            i = j
            continue
        # number
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            m = _NUM_RE.match(src, i)
            if m:
                tokens.append(Token("num", m.group(0), line))
                i = m.end()
            else:
                tokens.append(Token("num", c, line))
                i += 1
            continue
        # multi-character symbols that matter to the parser
        matched = False
        for op in _MULTI_SYMS:
            if src.startswith(op, i):
                tokens.append(Token("sym", op, line))
                i += len(op)
                matched = True
                break
        if matched:
            continue
        tokens.append(Token("sym", c, line))
        i += 1
    return tokens


def build_pair_map(tokens: Sequence[Token]) -> Dict[int, int]:
    """Map every bracket index to its matching bracket index."""
    pairs: Dict[int, int] = {}
    stacks: Dict[str, List[int]] = {"(": [], "[": [], "{": []}
    close_to_open = {")": "(", "]": "[", "}": "{"}
    for idx, tok in enumerate(tokens):
        v = tok.value
        if v in stacks:
            stacks[v].append(idx)
        elif v in close_to_open:
            op = close_to_open[v]
            if stacks[op]:
                o = stacks[op].pop()
                pairs[o] = idx
                pairs[idx] = o
    return pairs


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Annotation:
    name: str
    args: List[Token] = field(default_factory=list)
    strings: List[str] = field(default_factory=list)


@dataclass
class Suggestion:
    suggested: str
    confidence: float
    evidence: List[str] = field(default_factory=list)
    category: str = ""


@dataclass
class Call:
    name: str
    qualifiers: List[str]
    arg_strings: List[str]
    arg_ids: List[str]
    line: int
    text: str
    arg_nums: List[str] = field(default_factory=list)
    owner_type: str = ""


@dataclass
class FieldInfo:
    name: str
    type_name: str
    modifiers: Set[str]
    annotations: List[Annotation]
    strings: List[str]
    r_refs: Set[Tuple[str, str]]
    init_r_id: str = ""
    line: int = 0
    owner: Optional["ClassInfo"] = None
    suggestion: Optional[Suggestion] = None

    @property
    def simple_type(self) -> str:
        return simple_name(self.type_name)


@dataclass
class MethodInfo:
    name: str
    return_type: str
    params: List[Tuple[str, str]]
    modifiers: Set[str]
    annotations: List[Annotation]
    is_ctor: bool
    is_override: bool
    line: int
    owner: Optional["ClassInfo"] = None
    calls: List[Call] = field(default_factory=list)
    strings: List[str] = field(default_factory=list)
    r_refs: Set[Tuple[str, str]] = field(default_factory=set)
    new_types: Set[str] = field(default_factory=set)
    local_types: Dict[str, str] = field(default_factory=dict)
    field_refs: Set[str] = field(default_factory=set)
    field_writes: Set[str] = field(default_factory=set)
    field_resource_ids: Dict[str, str] = field(default_factory=dict)
    simple_get_field: Optional[str] = None
    simple_set_field: Optional[str] = None
    rule_candidates: List[Tuple[str, float, str, str]] = field(default_factory=list)  # label, conf, category, evidence
    suggestion: Optional[Suggestion] = None

    @property
    def param_types(self) -> List[str]:
        return [t for t, _ in self.params]


@dataclass
class ClassInfo:
    name: str
    kind: str
    package: str
    outer: Optional["ClassInfo"]
    file: "FileContext"
    line: int
    modifiers: Set[str]
    annotations: List[Annotation]
    extends_raw: str = ""
    implements_raw: str = ""
    fields: List[FieldInfo] = field(default_factory=list)
    methods: List[MethodInfo] = field(default_factory=list)
    nested: List["ClassInfo"] = field(default_factory=list)
    r_refs: Set[Tuple[str, str]] = field(default_factory=set)
    strings: List[str] = field(default_factory=list)
    role: str = ""
    role_reason: str = ""
    domain: str = ""
    domain_evidence: List[str] = field(default_factory=list)
    suggestion: Optional[Suggestion] = None

    @property
    def binary_name(self) -> str:
        chain: List[str] = []
        cur: Optional[ClassInfo] = self
        while cur is not None:
            chain.append(cur.name)
            cur = cur.outer
        chain.reverse()
        joined = "$".join(chain)
        return f"{self.package}.{joined}" if self.package else joined

    @property
    def dotted_name(self) -> str:
        chain: List[str] = []
        cur: Optional[ClassInfo] = self
        while cur is not None:
            chain.append(cur.name)
            cur = cur.outer
        chain.reverse()
        return ".".join(chain)

    @property
    def suggested_simple(self) -> str:
        return self.suggestion.suggested if self.suggestion else self.name

    @property
    def supertypes(self) -> List[str]:
        names: List[str] = []
        for raw in (self.extends_raw, self.implements_raw):
            for part in split_top_level(raw, ","):
                s = part.strip()
                if s:
                    names.append(s)
        return names


@dataclass
class FileContext:
    path: Path
    display_path: str
    package: str = ""
    imports: List[str] = field(default_factory=list)
    imports_map: Dict[str, str] = field(default_factory=dict)
    classes: List[ClassInfo] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Naming / text helpers
# ---------------------------------------------------------------------------


def strip_generics(s: str) -> str:
    out: List[str] = []
    depth = 0
    for ch in s:
        if ch == "<":
            depth += 1
        elif ch == ">":
            if depth > 0:
                depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out).strip()


def split_top_level(s: str, sep: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    angle = paren = bracket = 0
    for ch in s:
        if ch == "<":
            angle += 1
        elif ch == ">":
            angle = max(0, angle - 1)
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        if ch == sep and angle == 0 and paren == 0 and bracket == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def simple_name(type_str: str) -> str:
    s = strip_generics(type_str)
    s = s.replace("[]", "").replace("...", "").strip()
    ids = re.findall(r"[A-Za-z_$][\w$]*", s)
    return ids[-1] if ids else ""


def generic_args(type_str: str) -> List[str]:
    m = re.search(r"<(.*)>", type_str)
    if not m:
        return []
    return [p.strip() for p in split_top_level(m.group(1), ",") if p.strip()]


def type_parts(type_str: str) -> List[str]:
    s = strip_generics(type_str).replace("[]", "")
    return [p for p in re.split(r"[.$]", s) if p]


def join_tokens(tokens: Sequence[Token]) -> str:
    return "".join(t.value for t in tokens)


def split_words(identifier: str) -> List[str]:
    s = identifier.replace("$", "_")
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    s = re.sub(r"[^A-Za-z0-9]+", " ", s)
    return [p for p in s.split() if p]


def pascal_case(identifier: str) -> str:
    words = split_words(identifier)
    if not words:
        return ""
    out = []
    for w in words:
        if not w:
            continue
        out.append(w[0].upper() + w[1:].lower() if not w.isupper() or len(w) <= 2 else w[0].upper() + w[1:].lower())
    return "".join(out)


def camel_case(identifier: str) -> str:
    p = pascal_case(identifier)
    if not p:
        return ""
    # lower the leading acronym better: URL -> url, HttpURL -> httpUrl is handled by pascal
    return p[0].lower() + p[1:]


def upper_snake(identifier: str) -> str:
    words = split_words(identifier)
    return "_".join(w.upper() for w in words) if words else ""


def sanitize_java_identifier(name: str) -> str:
    name = re.sub(r"[^A-Za-z0-9_$]", "", name)
    if not name:
        return ""
    if name[0].isdigit():
        name = "_" + name
    if name in JAVA_KEYWORDS:
        name += "_"
    return name


def singularize(word: str) -> str:
    w = word.lower()
    if len(w) > 4 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) > 4 and (w.endswith("ses") or w.endswith("xes") or w.endswith("zes") or w.endswith("ches") or w.endswith("shes")):
        return w[:-2]
    if len(w) > 3 and w.endswith("s") and not w.endswith("ss") and not w.endswith("us"):
        return w[:-1]
    return w


def is_constant_name(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Z][A-Z0-9_]*", name)) and len(name) > 1


def unique_name(base: str, used: Set[str], constant_style: bool = False) -> str:
    candidate = base
    n = 2
    while candidate in used:
        candidate = f"{base}_{n}" if constant_style else f"{base}{n}"
        n += 1
    used.add(candidate)
    return candidate


# ---------------------------------------------------------------------------
# Parser: annotations, classes, methods, fields
# ---------------------------------------------------------------------------


def _skip_annotation(tokens: Sequence[Token], i: int, pairs: Dict[int, int]) -> int:
    """i points at '@'. Return index after the annotation (including args)."""
    n = len(tokens)
    j = i + 1
    if j >= n or tokens[j].kind != "id":
        return i + 1
    j += 1
    while j + 1 < n and tokens[j].value == "." and tokens[j + 1].kind == "id":
        j += 2
    if j < n and tokens[j].value == "(":
        close = pairs.get(j)
        return close + 1 if close is not None and close + 1 <= n else j + 1
    return j


def strip_annotations(tokens: Sequence[Token]) -> Tuple[List[Token], List[Annotation]]:
    out: List[Token] = []
    annotations: List[Annotation] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok.value == "@" and i + 1 < n and tokens[i + 1].kind == "id" and tokens[i + 1].value != "interface":
            j = i + 1
            parts = [tokens[j].value]
            j += 1
            while j + 1 < n and tokens[j].value == "." and tokens[j + 1].kind == "id":
                parts.append(tokens[j + 1].value)
                j += 2
            args: List[Token] = []
            if j < n and tokens[j].value == "(":
                depth = 0
                k = j
                while k < n:
                    if tokens[k].value == "(":
                        depth += 1
                    elif tokens[k].value == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    k += 1
                args = list(tokens[j + 1:k]) if k < n else list(tokens[j + 1:])
                j = k + 1 if k < n else n
            annotations.append(Annotation(
                name=".".join(parts),
                args=args,
                strings=[t.value for t in args if t.kind == "str"],
            ))
            i = j
        else:
            out.append(tok)
            i += 1
    return out, annotations


def annotation_simple(ann: Annotation) -> str:
    return ann.name.split(".")[-1]


def find_matching_local(tokens: Sequence[Token], open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for k in range(open_idx, len(tokens)):
        if tokens[k].value == open_ch:
            depth += 1
        elif tokens[k].value == close_ch:
            depth -= 1
            if depth == 0:
                return k
    return len(tokens) - 1


def parse_package_and_imports(tokens: Sequence[Token], file_ctx: FileContext) -> None:
    n = len(tokens)
    i = 0
    while i < n:
        if tokens[i].value == "package":
            j = i + 1
            parts: List[str] = []
            while j < n and tokens[j].value != ";":
                if tokens[j].kind == "id":
                    parts.append(tokens[j].value)
                j += 1
            file_ctx.package = ".".join(parts)
            i = j + 1
            continue
        if tokens[i].value == "import":
            j = i + 1
            if j < n and tokens[j].value == "static":
                j += 1
            parts: List[str] = []
            while j < n and tokens[j].value != ";":
                if tokens[j].kind == "id" or tokens[j].value in (".", "*"):
                    parts.append(tokens[j].value)
                j += 1
            imp = "".join(parts)
            if imp:
                file_ctx.imports.append(imp)
                simple = imp.split(".")[-1]
                if simple != "*":
                    file_ctx.imports_map[simple] = imp
            i = j + 1
            continue
        # stop scanning after the first real type declaration; avoids looking in bodies
        if tokens[i].value in TYPE_KEYWORDS and (i == 0 or tokens[i - 1].value not in (".", "@")):
            break
        if tokens[i].value in ("{", "}"):
            # annotations with array args can contain braces; skip ahead of annotation is done by caller
            pass
        i += 1


def split_type_list(segment: Sequence[Token]) -> List[str]:
    if not segment:
        return []
    # split by top-level commas
    parts: List[List[Token]] = [[]]
    angle = 0
    for tok in segment:
        if tok.value == "<":
            angle += 1
        elif tok.value == ">":
            angle = max(0, angle - 1)
        if tok.value == "," and angle == 0:
            parts.append([])
        else:
            parts[-1].append(tok)
    out = []
    for p in parts:
        s = join_tokens(p).strip()
        if s:
            out.append(s)
    return out


def parse_extends_implements(header: Sequence[Token], kind: str) -> Tuple[str, str]:
    """header is the token list after the class name up to '{'."""
    h = list(header)
    # skip leading type parameters <T extends Foo>
    if h and h[0].value == "<":
        depth = 0
        for idx, tok in enumerate(h):
            if tok.value == "<":
                depth += 1
            elif tok.value == ">":
                depth -= 1
                if depth == 0:
                    h = h[idx + 1:]
                    break
    positions: List[Tuple[int, str]] = []
    angle = 0
    for idx, tok in enumerate(h):
        if tok.value == "<":
            angle += 1
        elif tok.value == ">":
            angle = max(0, angle - 1)
        elif angle == 0 and tok.value in ("extends", "implements"):
            positions.append((idx, tok.value))
    if not positions:
        return "", ""
    ext_parts: List[str] = []
    impl_parts: List[str] = []
    for p_idx, (idx, kw) in enumerate(positions):
        end = positions[p_idx + 1][0] if p_idx + 1 < len(positions) else len(h)
        types = split_type_list(h[idx + 1:end])
        if kw == "extends":
            ext_parts.extend(types)
        else:
            impl_parts.extend(types)
    return ", ".join(ext_parts), ", ".join(impl_parts)


def find_type_keyword(header: Sequence[Token]) -> Optional[int]:
    for idx, tok in enumerate(header):
        if tok.value in TYPE_KEYWORDS:
            if idx > 0 and header[idx - 1].value in (".", "@"):
                continue
            return idx
    return None


def parse_type(tokens: Sequence[Token], pairs: Dict[int, int], kw_idx: int,
               file_ctx: FileContext, outer: Optional[ClassInfo],
               leading: Sequence[Token]) -> Tuple[Optional[ClassInfo], int]:
    n = len(tokens)
    kind = tokens[kw_idx].value
    if kw_idx + 1 >= n or tokens[kw_idx + 1].kind != "id":
        return None, kw_idx + 1
    name = tokens[kw_idx + 1].value
    # find the opening brace of the type body, skipping annotation args if any
    j = kw_idx + 2
    brace = -1
    while j < n:
        v = tokens[j].value
        if v == "(":
            close = pairs.get(j)
            j = close + 1 if close is not None else j + 1
            continue
        if v == "{":
            brace = j
            break
        if v == ";":
            return None, j + 1
        j += 1
    if brace < 0:
        return None, n
    close = pairs.get(brace, n - 1)
    header = tokens[kw_idx + 2:brace]
    extends_raw, implements_raw = parse_extends_implements(header, kind)
    clean_leading, annotations = strip_annotations(leading)
    modifiers = {t.value for t in clean_leading if t.kind == "id" and t.value in MODIFIERS}
    ci = ClassInfo(
        name=name,
        kind=kind,
        package=file_ctx.package,
        outer=outer,
        file=file_ctx,
        line=tokens[kw_idx].line,
        modifiers=modifiers,
        annotations=annotations,
        extends_raw=extends_raw,
        implements_raw=implements_raw,
    )
    file_ctx.classes.append(ci)
    parse_members(ci, tokens, pairs, brace + 1, close, file_ctx)
    return ci, close + 1


def is_method_header(header: Sequence[Token]) -> bool:
    clean, _ = strip_annotations(header)
    if not clean:
        return False
    # @interface declarations are not methods
    if len(header) >= 2 and header[0].value == "@" and header[1].value == "interface":
        return False
    open_idx = -1
    for idx, tok in enumerate(clean):
        if tok.value == "(":
            open_idx = idx
            break
    if open_idx <= 0:
        return False
    # field initializer or lambda in a field header
    if any(t.value in ("=", "->", "new") for t in clean[:open_idx]):
        return False
    name_tok = clean[open_idx - 1]
    if name_tok.kind != "id" or name_tok.value in JAVA_KEYWORDS or name_tok.value in CONTROL_WORDS:
        return False
    # a method header cannot contain a top-level ';'
    if any(t.value == ";" for t in clean[:open_idx]):
        return False
    return True


def is_initializer_header(header: Sequence[Token]) -> bool:
    clean, _ = strip_annotations(header)
    return all(t.value in MODIFIERS for t in clean)


def parse_members(ci: ClassInfo, tokens: Sequence[Token], pairs: Dict[int, int],
                  start: int, end: int, file_ctx: FileContext) -> None:
    i = start
    stmt_start = start
    enum_constants = ci.kind == "enum"
    n = len(tokens)
    while i < end:
        tok = tokens[i]
        # Skip annotations in the class body header scan so that annotation array
        # braces `@Ann({...})` are not mistaken for class/method braces.
        if tok.value == "@" and i + 1 < end and tokens[i + 1].value != "interface":
            i = min(_skip_annotation(tokens, i, pairs), end)
            continue
        if tok.value == ";":
            header = tokens[stmt_start:i]
            if enum_constants:
                enum_constants = False
            else:
                process_member(ci, header, None, file_ctx)
            i += 1
            stmt_start = i
            continue
        if tok.value == "{":
            close = pairs.get(i, end - 1)
            header = tokens[stmt_start:i]
            kwpos = find_type_keyword(header)
            if kwpos is not None:
                nested, _ = parse_type(tokens, pairs, stmt_start + kwpos, file_ctx, ci, header[:kwpos])
                if nested is not None:
                    ci.nested.append(nested)
                i = close + 1
                stmt_start = i
                continue
            if enum_constants:
                # enum constant with a class body: skip the body, keep accumulating
                i = close + 1
                continue
            if is_method_header(header):
                process_member(ci, header, tokens[i + 1:close], file_ctx)
                i = close + 1
                stmt_start = i
                continue
            if is_initializer_header(header):
                # static { ... } / instance initializer block: skip it
                i = close + 1
                stmt_start = i
                continue
            # @interface body or other unsupported declaration
            if header and header[0].value == "@":
                i = close + 1
                stmt_start = i
                continue
            # field initializer with an anonymous class/array initializer/lambda:
            # skip the block but keep the statement start so the trailing ';' sees
            # the complete field declaration.
            i = close + 1
            continue
        i += 1


def process_member(ci: ClassInfo, header: Sequence[Token], body: Optional[Sequence[Token]],
                   file_ctx: FileContext) -> None:
    if not header:
        return
    if len(header) >= 2 and header[0].value == "@" and header[1].value == "interface":
        return
    if is_method_header(header):
        method = parse_method(ci, header, body)
        if method is not None:
            ci.methods.append(method)
    else:
        fields = parse_fields(ci, header)
        ci.fields.extend(fields)
        for f in fields:
            f.owner = ci


def parse_method(ci: ClassInfo, header: Sequence[Token], body: Optional[Sequence[Token]]) -> Optional[MethodInfo]:
    clean, annotations = strip_annotations(header)
    if not clean:
        return None
    open_idx = next((idx for idx, t in enumerate(clean) if t.value == "("), -1)
    if open_idx <= 0:
        return None
    name_idx = open_idx - 1
    name = clean[name_idx].value
    if name in JAVA_KEYWORDS:
        return None
    close_idx = find_matching_local(clean, open_idx, "(", ")")
    params_tokens = clean[open_idx + 1:close_idx] if close_idx > open_idx else []
    # prefix = tokens before the method name: modifiers + optional type params + return type
    prefix = list(clean[:name_idx])
    modifiers: Set[str] = set()
    while prefix and prefix[0].value in MODIFIERS:
        modifiers.add(prefix[0].value)
        prefix.pop(0)
    # remove method type parameters <T extends Foo>
    if prefix and prefix[0].value == "<":
        depth = 0
        for idx, tok in enumerate(prefix):
            if tok.value == "<":
                depth += 1
            elif tok.value == ">":
                depth -= 1
                if depth == 0:
                    prefix = prefix[idx + 1:]
                    break
    return_type = join_tokens(prefix).strip()
    is_ctor = (not return_type) and name == ci.name
    if is_ctor:
        return_type = "void"
    elif not return_type:
        # method with missing return type (should not happen in valid Java)
        return_type = "void"

    params: List[Tuple[str, str]] = []
    if params_tokens:
        for raw_param in split_param_tokens(params_tokens):
            p_clean, _ = strip_annotations(raw_param)
            while p_clean and p_clean[0].value == "final":
                p_clean.pop(0)
            if not p_clean:
                continue
            name_tok = p_clean[-1]
            if name_tok.kind != "id":
                continue
            pname = name_tok.value
            ptype = join_tokens(p_clean[:-1]).strip()
            if ptype:
                params.append((ptype, pname))
    is_override = any(annotation_simple(a) == "Override" for a in annotations)
    method = MethodInfo(
        name=name,
        return_type=return_type,
        params=params,
        modifiers=modifiers,
        annotations=annotations,
        is_ctor=is_ctor,
        is_override=is_override,
        line=clean[0].line if clean else header[0].line,
        owner=ci,
    )
    if body is not None:
        extract_method_features(method, body)
    return method


def split_param_tokens(tokens: Sequence[Token]) -> List[List[Token]]:
    parts: List[List[Token]] = [[]]
    angle = paren = bracket = 0
    for tok in tokens:
        v = tok.value
        if v == "<":
            angle += 1
        elif v == ">":
            angle = max(0, angle - 1)
        elif v == "(":
            paren += 1
        elif v == ")":
            paren = max(0, paren - 1)
        elif v == "[":
            bracket += 1
        elif v == "]":
            bracket = max(0, bracket - 1)
        if v == "," and angle == 0 and paren == 0 and bracket == 0:
            parts.append([])
        else:
            parts[-1].append(tok)
    return parts


def parse_fields(ci: ClassInfo, header: Sequence[Token]) -> List[FieldInfo]:
    clean, annotations = strip_annotations(header)
    if not clean:
        return []
    # remove leading modifiers
    idx = 0
    modifiers: Set[str] = set()
    while idx < len(clean) and clean[idx].value in MODIFIERS:
        modifiers.add(clean[idx].value)
        idx += 1
    decl_start = idx
    if decl_start >= len(clean):
        return []
    # If the header still contains '(' or '=' it is probably not a field (e.g. @interface element).
    # A field header can contain '=' (initializer), so only reject if the first top-level
    # token before '=' is a '('.
    body_tokens = list(clean[decl_start:])

    # Split into declarators. Commas inside parens/brackets/braces never split.
    # A top-level comma splits only when the next tokens look like another declarator
    # (`name =`, `name ,`, `name ;`, `name [`), which avoids splitting generic type arguments
    # such as HashMap<String, Integer>.
    raw_segments: List[List[Token]] = [[]]
    paren = bracket = brace = 0
    for pos, tok in enumerate(body_tokens):
        v = tok.value
        if v == "(":
            paren += 1
        elif v == ")":
            paren = max(0, paren - 1)
        elif v == "[":
            bracket += 1
        elif v == "]":
            bracket = max(0, bracket - 1)
        elif v == "{":
            brace += 1
        elif v == "}":
            brace = max(0, brace - 1)
        if v == "," and paren == 0 and bracket == 0 and brace == 0:
            # lookahead to the next non-comma token
            look = pos + 1
            if look < len(body_tokens) and body_tokens[look].kind == "id":
                after = body_tokens[look + 1].value if look + 1 < len(body_tokens) else ""
                if after in ("=", ",", ";", "[", ""):
                    raw_segments.append([])
                    continue
        raw_segments[-1].append(tok)

    fields: List[FieldInfo] = []
    common_type = ""
    for seg_idx, seg in enumerate(raw_segments):
        if not seg:
            continue
        eq_idx = -1
        paren = bracket = brace = 0
        for k, tok in enumerate(seg):
            v = tok.value
            if v == "(":
                paren += 1
            elif v == ")":
                paren = max(0, paren - 1)
            elif v == "[":
                bracket += 1
            elif v == "]":
                bracket = max(0, bracket - 1)
            elif v == "{":
                brace += 1
            elif v == "}":
                brace = max(0, brace - 1)
            elif v == "=" and paren == 0 and bracket == 0 and brace == 0:
                eq_idx = k
                break
        decl_part = seg[:eq_idx] if eq_idx >= 0 else seg
        init_part = seg[eq_idx + 1:] if eq_idx >= 0 else []
        id_positions = [k for k, t in enumerate(decl_part) if t.kind == "id" and t.value not in MODIFIERS]
        if not id_positions:
            continue
        if seg_idx == 0:
            name_pos = id_positions[-1]
            name = decl_part[name_pos].value
            type_tokens = decl_part[:name_pos]
            if not type_tokens:
                continue
            type_str = join_tokens(type_tokens)
            # array brackets after name: String a[]
            suffix = "".join(t.value for t in decl_part[name_pos + 1:] if t.value in ("[", "]"))
            if suffix:
                type_str += suffix
            common_type = type_str
        else:
            name_pos = id_positions[0]
            # For later declarators, leading tokens are array brackets or nothing.
            name = decl_part[name_pos].value
            type_str = common_type
            suffix = "".join(t.value for t in decl_part[name_pos + 1:] if t.value in ("[", "]"))
            if suffix and not type_str.endswith(suffix):
                type_str += suffix
        if not type_str or name in JAVA_KEYWORDS:
            continue
        strings = [t.value for t in init_part if t.kind == "str"]
        rrefs: Set[Tuple[str, str]] = set()
        init_r_id = ""
        for k in range(len(init_part) - 4):
            if (init_part[k].value == "R" and init_part[k + 1].value == "."
                    and init_part[k + 2].kind == "id" and init_part[k + 3].value == "."
                    and init_part[k + 4].kind == "id"):
                rtype, rname = init_part[k + 2].value, init_part[k + 4].value
                rrefs.add((rtype, rname))
                if rtype == "id" and any(t.value in ("findViewById", "requireViewById") for t in init_part):
                    init_r_id = rname
        fields.append(FieldInfo(
            name=name,
            type_name=type_str,
            modifiers=modifiers,
            annotations=annotations,
            strings=strings,
            r_refs=rrefs,
            init_r_id=init_r_id,
            line=decl_part[name_pos].line if name_pos < len(decl_part) else header[0].line,
            owner=ci,
        ))
    return fields


# ---------------------------------------------------------------------------
# Method body feature extraction
# ---------------------------------------------------------------------------


def extract_qualifiers(tokens: Sequence[Token], name_idx: int, pairs: Dict[int, int]) -> List[str]:
    """Walk backwards from a method name and collect receiver/qualifier tokens."""
    quals: List[str] = []
    n = len(tokens)
    j = name_idx - 1
    while j >= 0 and tokens[j].value == ".":
        j -= 1
        if j < 0:
            break
        tok = tokens[j]
        if tok.kind == "id" or tok.value in ("this", "super"):
            if tok.value in CONTROL_WORDS and tok.value not in ("this", "super"):
                break
            quals.insert(0, tok.value)
            j -= 1
            continue
        if tok.value == ")" and j in pairs:
            open_idx = pairs[j]
            if open_idx > 0 and tokens[open_idx - 1].kind == "id" and tokens[open_idx - 1].value not in CONTROL_WORDS:
                quals.insert(0, tokens[open_idx - 1].value)
                j = open_idx - 2
                continue
            # JADX often emits casts around a call result:
            #   ((TelephonyManager) getSystemService("phone")).getDeviceId()
            #   ((TextView) findViewById(R.id.title)).setText(...)
            # Recognize the cast type as the receiver when possible.
            if open_idx + 1 < n and tokens[open_idx + 1].value == "(":
                inner_close = pairs.get(open_idx + 1)
                if inner_close is not None:
                    cast_tokens = tokens[open_idx + 2:inner_close]
                    if cast_tokens and all(
                        t.kind == "id" or t.value in (".", "<", ">", ",", "[", "]", "?")
                        for t in cast_tokens
                    ):
                        cast_simple = simple_name(join_tokens(cast_tokens))
                        if cast_simple:
                            quals.insert(0, cast_simple)
            break
        if tok.value == "]" and j in pairs:
            open_idx = pairs[j]
            if open_idx > 0 and tokens[open_idx - 1].kind == "id":
                # array variable: include the variable name and stop there
                quals.insert(0, tokens[open_idx - 1].value)
            break
        break
    return quals


def parse_type_forward(tokens: Sequence[Token], i: int) -> Optional[Tuple[int, str]]:
    """Parse a type starting at tokens[i]. Returns (end_index, type_text)."""
    n = len(tokens)
    if i >= n or tokens[i].kind != "id":
        return None
    start = i
    j = i
    while j < n and tokens[j].kind == "id":
        j += 1
        while j + 1 < n and tokens[j].value == "." and tokens[j + 1].kind == "id":
            j += 2
        # generic arguments
        if j < n and tokens[j].value == "<":
            depth = 0
            k = j
            while k < n:
                if tokens[k].value == "<":
                    depth += 1
                elif tokens[k].value == ">":
                    depth -= 1
                    if depth == 0:
                        k += 1
                        break
                elif tokens[k].value == ";":
                    return None
                k += 1
            if depth != 0:
                return None
            j = k
        # array brackets
        while j + 1 < n and tokens[j].value == "[" and tokens[j + 1].value == "]":
            j += 2
        if j < n and tokens[j].value == "...":
            j += 1
        break
    return j, join_tokens(tokens[start:j])


def extract_method_features(method: MethodInfo, body: Sequence[Token]) -> None:
    pairs = build_pair_map(body)
    n = len(body)
    for idx, tok in enumerate(body):
        if tok.kind == "str":
            method.strings.append(tok.value)
        elif tok.value == "new" and idx + 1 < n and body[idx + 1].kind == "id":
            # capture the simple type after new (skip package-qualified prefix if any)
            method.new_types.add(body[idx + 1].value)
        elif tok.kind == "id" and tok.value == "R" and idx + 4 < n:
            if (body[idx + 1].value == "." and body[idx + 2].kind == "id"
                    and body[idx + 3].value == "." and body[idx + 4].kind == "id"):
                method.r_refs.add((body[idx + 2].value, body[idx + 4].value))
        if tok.kind == "id" or tok.value in ("this", "super"):
            if tok.kind == "id" and tok.value not in CONTROL_WORDS and idx + 1 < n and body[idx + 1].value == "(":
                if idx > 0 and body[idx - 1].value == "new":
                    continue  # constructor call
                close = pairs.get(idx + 1, n)
                args = body[idx + 2:close] if close > idx + 1 else []
                quals = extract_qualifiers(body, idx, pairs)
                text = ".".join(quals + [tok.value]) + "(...)"
                method.calls.append(Call(
                    name=tok.value,
                    qualifiers=quals,
                    arg_strings=[t.value for t in args if t.kind == "str"],
                    arg_ids=[t.value for t in args if t.kind == "id"],
                    line=tok.line,
                    text=text,
                    arg_nums=[t.value for t in args if t.kind == "num"],
                ))
                # findViewById result assigned to a field? collect R.id and LHS field name
                if tok.value in ("findViewById", "requireViewById"):
                    rtype = ""
                    rid = ""
                    for a_idx in range(len(args) - 4):
                        if (args[a_idx].value == "R" and args[a_idx + 1].value == "."
                                and args[a_idx + 2].kind == "id" and args[a_idx + 3].value == "."
                                and args[a_idx + 4].kind == "id"):
                            rtype = args[a_idx + 2].value
                            rid = args[a_idx + 4].value
                            break
                    if rid:
                        # look back to the statement start
                        seg_start = idx
                        while seg_start > 0 and body[seg_start - 1].value not in (";", "{", "}"):
                            seg_start -= 1
                        seg = body[seg_start:idx]
                        # find last top-level-ish '=' in seg
                        eq_pos = -1
                        pd = bd = 0
                        for k, t in enumerate(seg):
                            if t.value == "(":
                                pd += 1
                            elif t.value == ")":
                                pd = max(0, pd - 1)
                            elif t.value == "[":
                                bd += 1
                            elif t.value == "]":
                                bd = max(0, bd - 1)
                            elif t.value == "=" and pd == 0 and bd == 0:
                                eq_pos = k
                        if eq_pos > 0:
                            lhs = seg[:eq_pos]
                            # Only trust explicit field writes (`this.field = findViewById(...)`).
                            # A plain identifier on the LHS is usually a local variable and can
                            # collide with a field name by accident.
                            field_candidate = ""
                            for lk in range(len(lhs) - 2):
                                if (lhs[lk].value == "this" and lhs[lk + 1].value == "."
                                        and lhs[lk + 2].kind == "id"):
                                    field_candidate = lhs[lk + 2].value
                            if field_candidate:
                                method.field_resource_ids[field_candidate] = rid
            if tok.value == "::" and 0 < idx < n - 1 and body[idx - 1].kind == "id" and body[idx + 1].kind == "id":
                method.calls.append(Call(
                    name=body[idx + 1].value,
                    qualifiers=[body[idx - 1].value],
                    arg_strings=[],
                    arg_ids=[],
                    line=tok.line,
                    text=f"{body[idx - 1].value}::{body[idx + 1].value}",
                ))
        # this.<field> accesses/writes
        if tok.value == "this" and idx + 2 < n and body[idx + 1].value == "." and body[idx + 2].kind == "id":
            fname = body[idx + 2].value
            if not (idx + 3 < n and body[idx + 3].value == "("):
                method.field_refs.add(fname)
                if idx + 3 < n and body[idx + 3].value == "=":
                    method.field_writes.add(fname)

    # local variable types, e.g. `SharedPreferences prefs = ...;` or `for (int i = 0; ...`
    i = 0
    while i < n - 1:
        tok = body[i]
        if tok.kind == "id" and (tok.value[0].isupper() or tok.value in PRIMITIVES) \
                and tok.value not in CONTROL_WORDS and tok.value not in ("new", "return", "throw", "else", "case"):
            parsed = parse_type_forward(body, i)
            if parsed:
                j, typ = parsed
                if (j + 1 < n and body[j].kind == "id" and body[j + 1].value in ("=", ";", ",", ")")
                        and not (i > 0 and body[i - 1].value in ("new", "return", "throw"))):
                    # avoid treating a method-call chain like Foo.bar(...) as a declaration
                    if body[j + 1].value != "(":
                        method.local_types[body[j].value] = type_parts(typ)[-1] if type_parts(typ) else simple_name(typ)
                        i = j + 2
                        continue
        i += 1

    # simple getter / setter bodies
    vals = [t.value for t in body]
    if len(vals) == 5 and vals[0] == "return" and vals[1] == "this" and vals[2] == "." and vals[4] == ";" and body[3].kind == "id":
        method.simple_get_field = vals[3]
    elif len(vals) == 3 and vals[0] == "return" and vals[2] == ";" and body[1].kind == "id":
        method.simple_get_field = vals[1]

    # setter: `[this .] f = <expr> ;` optionally `return this ;`
    def _setter_shape(vs: List[str]) -> Optional[str]:
        # strip optional trailing `return this ;`
        if len(vs) >= 3 and vs[-3:] == ["return", "this", ";"]:
            vs = vs[:-3]
        if not vs or vs[-1] != ";":
            return None
        # find top-level-ish '=' in prefix before the first ';'
        first_semi = vs.index(";")
        lhs = vs[:first_semi]
        if "=" not in lhs:
            return None
        eq = lhs.index("=")
        left = lhs[:eq]
        if len(left) == 3 and left[0] == "this" and left[1] == "." and re.fullmatch(r"[A-Za-z_$][\w$]*", left[2]):
            return left[2]
        if len(left) == 1 and re.fullmatch(r"[A-Za-z_$][\w$]*", left[0]):
            return left[0]
        return None

    sf = _setter_shape(vals)
    if sf is not None and not method.simple_get_field:
        method.simple_set_field = sf


# ---------------------------------------------------------------------------
# Naming heuristics: domains, roles, fields
# ---------------------------------------------------------------------------

GENERIC_RESOURCE_WORDS = {
    "activity", "fragment", "layout", "view", "button", "btn", "text", "txt",
    "edit", "edt", "input", "image", "img", "icon", "id", "title", "content",
    "main", "screen", "root", "container", "item", "list", "recycler", "toolbar",
    "menu", "string", "drawable", "mipmap", "color", "dimen", "style", "xml",
    "raw", "array", "anim", "animator", "font", "plurals", "navigation", "app",
    "widget", "layout", "row", "cell", "holder", "page", "tab", "dialog",
    "bottom", "sheet", "top", "bar", "label", "value", "field", "form", "box",
    "panel", "section", "group", "entry", "line", "divider", "spacer", "logo",
    "background", "foreground", "selector", "shape", "state", "default", "custom",
    "first", "second", "third", "left", "right", "center", "start", "end",
    "small", "large", "big", "medium", "normal", "primary", "secondary",
    "accent", "light", "dark", "white", "black", "red", "green", "blue",
}

DOMAIN_WORD_MAP = {
    "login": "Login", "signin": "Login", "sign_in": "Login", "auth": "Auth",
    "authenticate": "Auth", "authentication": "Auth", "register": "Register",
    "registration": "Register", "signup": "Register", "sign_up": "Register",
    "settings": "Settings", "setting": "Settings", "preferences": "Preferences",
    "preference": "Preferences", "prefs": "Preferences", "pref": "Preferences",
    "profile": "Profile", "account": "Account", "accounts": "Account",
    "user": "User", "users": "User", "username": "User", "member": "Member",
    "payment": "Payment", "pay": "Payment", "checkout": "Payment", "billing": "Payment",
    "chat": "Chat", "message": "Message", "messages": "Message", "conversation": "Chat",
    "sms": "Sms", "mms": "Sms", "contact": "Contacts", "contacts": "Contacts",
    "camera": "Camera", "photo": "Photo", "photos": "Photo", "gallery": "Gallery",
    "location": "Location", "map": "Map", "maps": "Map", "gps": "Location",
    "file": "File", "files": "File", "download": "Download", "downloads": "Download",
    "upload": "Upload", "network": "Network", "http": "Http", "api": "Api",
    "crypto": "Crypto", "encrypt": "Crypto", "decrypt": "Crypto", "cipher": "Crypto",
    "encryption": "Crypto", "decryption": "Crypto", "crypt": "Crypto",
    "database": "Database", "db": "Database", "sqlite": "Database", "room": "Database",
    "webview": "WebView", "web": "Web", "browser": "Web", "notification": "Notification",
    "notifications": "Notification", "accessibility": "Accessibility",
    "admin": "DeviceAdmin", "device": "Device", "deviceinfo": "DeviceInfo",
    "clipboard": "Clipboard", "sensor": "Sensor", "sensors": "Sensor",
    "bluetooth": "Bluetooth", "bt": "Bluetooth", "wifi": "Wifi",
    "telephony": "DeviceInfo", "shell": "Shell", "exec": "Shell", "command": "Shell",
    "reflect": "Reflection", "reflection": "Reflection", "json": "Json",
    "xml": "Xml", "sync": "Sync", "splash": "Splash", "onboarding": "Onboarding",
    "welcome": "Welcome", "intro": "Intro", "search": "Search", "detail": "Detail",
    "details": "Detail", "about": "About", "help": "Help", "support": "Support",
    "debug": "Debug", "home": "Home", "dashboard": "Dashboard", "main": "Main",
    "feed": "Feed", "news": "News", "shop": "Shop", "store": "Store", "cart": "Cart",
    "order": "Order", "orders": "Order", "product": "Product", "products": "Product",
    "token": "Token", "session": "Session", "biometric": "Biometric",
    "fingerprint": "Biometric", "backup": "Backup", "restore": "Restore",
    "update": "Update", "updater": "Update", "install": "Install", "installer": "Install",
    "package": "Package", "packages": "Package", "root": "Root", "security": "Security",
    "secure": "Security", "media": "Media", "video": "Video", "audio": "Audio",
    "record": "Record", "recorder": "Record", "calendar": "Calendar", "event": "Event",
    "events": "Event", "note": "Note", "notes": "Note", "task": "Task", "tasks": "Task",
    "todo": "Todo", "weather": "Weather", "news": "News", "bookmark": "Bookmark",
    "favorite": "Favorite", "favorites": "Favorite", "share": "Share", "invite": "Invite",
    "referral": "Referral", "coupon": "Coupon", "promo": "Promo", "offer": "Offer",
    "subscription": "Subscription", "premium": "Premium", "ads": "Ads", "ad": "Ads",
    "analytics": "Analytics", "tracking": "Tracking", "tracker": "Tracker",
    "crash": "Crash", "report": "Report", "logger": "Log", "log": "Log",
    "cache": "Cache", "storage": "Storage", "provider": "Provider", "repository": "Repository",
    "repo": "Repository", "service": "Service", "client": "Client", "server": "Server",
    "manager": "Manager", "helper": "Helper", "util": "Util", "utils": "Util",
    "core": "Core", "common": "Common", "base": "Base", "model": "Model",
    "entity": "Entity", "response": "Response", "request": "Request",
}

CATEGORY_DOMAIN = {
    "network": "Network", "tls": "Tls", "crypto": "Crypto", "prefs": "Preferences",
    "database": "Database", "sms": "Sms", "device": "DeviceInfo",
    "location": "Location", "files": "File", "shell": "Shell",
    "reflection": "Reflection", "dynamic": "Loader", "json": "Json", "xml": "Xml",
    "webview": "WebView", "accessibility": "Accessibility", "admin": "DeviceAdmin",
    "clipboard": "Clipboard", "notification": "Notification", "camera": "Camera",
    "media": "Media", "connectivity": "Network", "wifi": "Wifi",
    "bluetooth": "Bluetooth", "sensor": "Sensor", "biometric": "Biometric",
    "work": "Work", "packages": "Package", "account": "Account",
    "contacts": "Contacts", "calendar": "Calendar", "encoding": "Encoding",
    "text": "Text", "date": "Date", "concurrency": "Concurrency", "ui": "Ui",
    "intent": "Intent",
}

ROLE_BY_CATEGORY = {
    "network": "HttpClient", "tls": "TlsHelper", "crypto": "CryptoHelper",
    "prefs": "PreferencesStore", "database": "DatabaseManager", "sms": "SmsHelper",
    "device": "DeviceInfoProvider", "location": "LocationHelper", "files": "FileManager",
    "shell": "ShellRunner", "reflection": "ReflectionHelper", "dynamic": "DynamicLoader",
    "json": "JsonHelper", "xml": "XmlParser", "webview": "WebViewHelper",
    "accessibility": "AccessibilityHelper", "admin": "DeviceAdminHelper",
    "clipboard": "ClipboardHelper", "notification": "NotificationHelper",
    "camera": "CameraHelper", "media": "MediaHelper", "connectivity": "NetworkMonitor",
    "wifi": "WifiHelper", "bluetooth": "BluetoothHelper", "sensor": "SensorHelper",
    "biometric": "BiometricHelper", "packages": "PackageInfoProvider",
    "account": "AccountHelper", "contacts": "ContactsHelper", "calendar": "CalendarHelper",
    "work": "WorkHelper",
}

# categories that are too generic to define what a whole class is for
ROLE_CATEGORY_IGNORE = {
    "ui", "intent", "text", "encoding", "date", "concurrency", "system", "di",
    "call", "generic", "work",
}

FIELD_TYPE_NAMES = {
    "TextView": "textView", "EditText": "inputField", "TextInputEditText": "inputField",
    "Button": "button", "ImageButton": "imageButton", "ImageView": "imageView",
    "RecyclerView": "recyclerView", "ListView": "listView", "GridView": "gridView",
    "ViewPager": "viewPager", "ViewPager2": "viewPager", "Toolbar": "toolbar",
    "ProgressBar": "progressBar", "CheckBox": "checkBox", "RadioButton": "radioButton",
    "Switch": "switchView", "SwitchCompat": "switchView", "Spinner": "spinner",
    "WebView": "webView", "ScrollView": "scrollView", "NestedScrollView": "scrollView",
    "ConstraintLayout": "rootLayout", "LinearLayout": "linearLayout", "FrameLayout": "frameLayout",
    "RelativeLayout": "relativeLayout", "View": "view", "ViewGroup": "viewGroup",
    "Dialog": "dialog", "AlertDialog": "dialog", "Fragment": "fragment",
    "Activity": "activity", "AppCompatActivity": "activity", "Context": "context",
    "Intent": "intent", "Bundle": "bundle", "Uri": "uri", "File": "file",
    "URL": "url", "SharedPreferences": "preferences",
    "Editor": "preferencesEditor", "SQLiteDatabase": "database",
    "SQLiteOpenHelper": "databaseHelper", "RoomDatabase": "database",
    "Cursor": "cursor", "ContentResolver": "contentResolver",
    "HttpURLConnection": "connection", "HttpsURLConnection": "connection",
    "OkHttpClient": "httpClient", "Retrofit": "retrofit", "Gson": "gson",
    "Cipher": "cipher", "MessageDigest": "messageDigest", "Mac": "mac",
    "SecretKey": "secretKey", "SecretKeySpec": "secretKey", "KeyStore": "keyStore",
    "TelephonyManager": "telephonyManager", "LocationManager": "locationManager",
    "SmsManager": "smsManager", "PackageManager": "packageManager",
    "ConnectivityManager": "connectivityManager", "WifiManager": "wifiManager",
    "BluetoothAdapter": "bluetoothAdapter", "NotificationManager": "notificationManager",
    "AlarmManager": "alarmManager", "ClipboardManager": "clipboardManager",
    "AudioManager": "audioManager", "SensorManager": "sensorManager",
    "Camera": "camera", "CameraManager": "cameraManager", "MediaRecorder": "mediaRecorder",
    "MediaPlayer": "mediaPlayer", "Vibrator": "vibrator", "Handler": "handler",
    "HandlerThread": "handlerThread", "Executor": "executor",
    "ExecutorService": "executor", "ScheduledExecutorService": "scheduler",
    "Thread": "thread", "Timer": "timer", "JSONObject": "jsonObject",
    "JSONArray": "jsonArray", "JSONTokener": "jsonTokener",
    "XmlPullParser": "xmlParser", "DocumentBuilder": "documentBuilder",
    "AssetManager": "assetManager", "ClassLoader": "classLoader",
    "DexClassLoader": "classLoader", "Method": "reflectedMethod", "Field": "reflectedField",
    "View.OnClickListener": "clickListener", "OnClickListener": "clickListener",
    "PackageInfo": "packageInfo", "ApplicationInfo": "applicationInfo",
    "AccountManager": "accountManager", "DevicePolicyManager": "devicePolicyManager",
    "BiometricPrompt": "biometricPrompt", "PendingIntent": "pendingIntent",
    "NotificationCompat.Builder": "notificationBuilder", "Notification.Builder": "notificationBuilder",
    "LayoutInflater": "inflater", "Resources": "resources",
    "Drawable": "drawable", "Bitmap": "bitmap", "Typeface": "typeface",
    "Window": "window", "WindowManager": "windowManager", "Display": "display",
    "ArrayAdapter": "adapter", "BaseAdapter": "adapter", "RecyclerView.Adapter": "adapter",
}

FIELD_SUFFIX_BY_TYPE = {
    "Button": "Button", "ImageButton": "ImageButton", "TextView": "Text",
    "EditText": "Input", "TextInputEditText": "Input", "ImageView": "Image",
    "RecyclerView": "RecyclerView", "ListView": "ListView", "CheckBox": "CheckBox",
    "RadioButton": "RadioButton", "Switch": "Switch", "SwitchCompat": "Switch",
    "Spinner": "Spinner", "WebView": "WebView", "ProgressBar": "ProgressBar",
    "Toolbar": "Toolbar", "ViewPager": "ViewPager", "ViewPager2": "ViewPager",
}

RESOURCE_ABBREV = {
    "btn": "Button", "button": "Button", "et": "Input", "edit": "Input",
    "input": "Input", "tv": "Text", "txt": "Text", "text": "Text",
    "iv": "Image", "img": "Image", "image": "Image", "rv": "RecyclerView",
    "recycler": "RecyclerView", "cb": "CheckBox", "sw": "Switch", "sp": "Spinner",
}

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)

# ---------------------------------------------------------------------------
# API / behavior rule catalogue
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    owners: Optional[frozenset]
    names: frozenset
    label: str
    category: str
    confidence: float
    order: int


API_RULES: List[Rule] = []
_rule_counter = 0


def add_rule(owners: Optional[str], names: str, label: str, category: str,
             confidence: float) -> None:
    global _rule_counter
    owner_set = None
    if owners is not None:
        owner_set = frozenset(x.lower() for x in owners.replace(",", " ").split() if x)
    name_set = frozenset(names.replace(",", " ").split())
    API_RULES.append(Rule(owner_set, name_set, label, category, confidence, _rule_counter))
    _rule_counter += 1


# --- UI / views / intents ---------------------------------------------------
add_rule(None, "setContentView", "setContentView", "ui", 0.82)
add_rule(None, "findViewById requireViewById", "findView", "ui", 0.80)
add_rule(None, "startActivity startActivities", "launchActivity", "intent", 0.88)
add_rule(None, "startService startForegroundService", "startService", "intent", 0.88)
add_rule(None, "bindService", "bindService", "intent", 0.82)
add_rule(None, "sendBroadcast sendOrderedBroadcast", "sendBroadcast", "intent", 0.85)
add_rule(None, "registerReceiver", "registerReceiver", "intent", 0.80)
add_rule(None, "finish finishAffinity", "finishActivity", "ui", 0.80)
add_rule(None, "runOnUiThread", "runOnUiThread", "ui", 0.80)
add_rule("Activity ActivityCompat Fragment", "requestPermissions", "requestPermissions", "ui", 0.82)
add_rule(None, "shouldShowRequestPermissionRationale", "shouldShowPermissionRationale", "ui", 0.80)
add_rule("EditText TextInputEditText", "getText", "readInput", "ui", 0.86)
add_rule("TextView EditText TextInputEditText", "setText", "setText", "ui", 0.82)
add_rule("TextView", "getText", "readText", "ui", 0.82)
add_rule("TextView EditText TextInputEditText", "setHint", "setHint", "ui", 0.78)
add_rule("View", "setOnClickListener", "setClickListener", "ui", 0.82)
add_rule("View", "setOnLongClickListener", "setLongClickListener", "ui", 0.82)
add_rule("View", "setVisibility", "setVisibility", "ui", 0.78)
add_rule("View", "setEnabled", "setEnabled", "ui", 0.78)
add_rule("View", "setBackgroundColor", "setBackgroundColor", "ui", 0.76)
add_rule("View", "invalidate", "refreshView", "ui", 0.74)
add_rule("Toast", "show", "showToast", "ui", 0.86)
add_rule("Toast", "makeText", "createToast", "ui", 0.82)
add_rule("Snackbar", "show", "showSnackbar", "ui", 0.84)
add_rule("AlertDialog.Builder MaterialAlertDialogBuilder", "show", "showDialog", "ui", 0.84)
add_rule("AlertDialog.Builder MaterialAlertDialogBuilder", "create", "createDialog", "ui", 0.78)
add_rule("Dialog", "show", "showDialog", "ui", 0.82)
add_rule("Dialog", "dismiss cancel", "dismissDialog", "ui", 0.80)
add_rule("LayoutInflater getLayoutInflater", "inflate", "inflateLayout", "ui", 0.84)
add_rule("FragmentManager FragmentTransaction", "commit commitNow commitNowAllowingStateLoss commitAllowingStateLoss", "commitFragmentTransaction", "ui", 0.82)
add_rule("FragmentManager FragmentTransaction", "add replace remove", "updateFragment", "ui", 0.78)
add_rule("RecyclerView", "setLayoutManager setAdapter addItemDecoration", "configureRecyclerView", "ui", 0.82)
add_rule("RecyclerView.Adapter Adapter ArrayAdapter BaseAdapter", "notifyDataSetChanged notifyItemChanged notifyItemInserted notifyItemRemoved notifyItemRangeChanged", "refreshAdapter", "ui", 0.82)
add_rule("ListView GridView", "setAdapter setOnItemClickListener", "configureListView", "ui", 0.82)
add_rule("Animation Animator AnimatorSet ObjectAnimator", "start", "startAnimation", "ui", 0.82)
add_rule("View", "startAnimation", "startViewAnimation", "ui", 0.80)
add_rule("Activity", "setResult", "setActivityResult", "intent", 0.82)
add_rule("Resources", "getString getText getStringArray", "readResource", "ui", 0.78)

# WebView
add_rule("WebView", "loadUrl", "loadUrl", "webview", 0.88)
add_rule("WebView", "loadData loadDataWithBaseURL", "loadWebContent", "webview", 0.85)
add_rule("WebView", "addJavascriptInterface", "addJsBridge", "webview", 0.90)
add_rule("WebView", "evaluateJavascript", "runJavaScript", "webview", 0.85)
add_rule("WebView", "setWebViewClient setWebChromeClient", "configureWebView", "webview", 0.80)
add_rule("WebView", "getSettings", "getWebSettings", "webview", 0.80)
add_rule("WebSettings", "setJavaScriptEnabled", "enableJavaScript", "webview", 0.86)
add_rule("WebSettings", "setAllowFileAccess setAllowContentAccess setDomStorageEnabled setAllowFileAccessFromFileURLs setAllowUniversalAccessFromFileURLs setJavaScriptCanOpenWindowsAutomatically", "configureWebSettings", "webview", 0.76)

# Intent / Bundle
add_rule("Intent Bundle", "putExtra putExtras", "putIntentExtra", "intent", 0.82)
add_rule("Intent", "getStringExtra getIntExtra getBooleanExtra getLongExtra getDoubleExtra getFloatExtra getParcelableExtra getSerializableExtra getExtras getData getAction", "readIntentExtra", "intent", 0.82)
add_rule("Bundle", "getString getInt getBoolean getLong getDouble getFloat getParcelable getSerializable", "readBundleValue", "intent", 0.78)

# SharedPreferences
add_rule(None, "getSharedPreferences", "getSharedPreferences", "prefs", 0.86)
add_rule("SharedPreferences", "getString getInt getBoolean getLong getFloat getStringSet", "readPreference", "prefs", 0.86)
add_rule("SharedPreferences", "contains", "hasPreference", "prefs", 0.80)
add_rule("SharedPreferences", "getAll", "getAllPreferences", "prefs", 0.82)
add_rule("SharedPreferences", "edit", "editPreferences", "prefs", 0.82)
add_rule("Editor SharedPreferences getSharedPreferences edit", "putString putInt putBoolean putLong putFloat putStringSet", "writePreference", "prefs", 0.86)
add_rule("Editor SharedPreferences getSharedPreferences edit", "remove", "removePreference", "prefs", 0.80)
add_rule("Editor SharedPreferences getSharedPreferences edit", "clear", "clearPreferences", "prefs", 0.80)
add_rule("Editor SharedPreferences getSharedPreferences edit", "apply commit", "commitPreferences", "prefs", 0.82)

# SQLite / Room / ContentResolver / Uri
add_rule("SQLiteDatabase", "rawQuery query queryWithFactory rawQueryWithFactory", "queryDatabase", "database", 0.88)
add_rule("SQLiteDatabase", "insert insertOrThrow insertWithOnConflict", "insertDatabase", "database", 0.86)
add_rule("SQLiteDatabase", "update", "updateDatabase", "database", 0.86)
add_rule("SQLiteDatabase", "delete", "deleteDatabase", "database", 0.86)
add_rule("SQLiteDatabase", "execSQL execSQLBatch", "executeSql", "database", 0.86)
add_rule("SQLiteDatabase", "beginTransaction beginTransactionNonExclusive", "beginTransaction", "database", 0.80)
add_rule("SQLiteDatabase", "setTransactionSuccessful", "markTransactionSuccessful", "database", 0.80)
add_rule("SQLiteDatabase", "endTransaction", "endTransaction", "database", 0.80)
add_rule("SQLiteOpenHelper", "getWritableDatabase getReadableDatabase", "openDatabase", "database", 0.86)
add_rule("SQLiteOpenHelper", "close", "closeDatabase", "database", 0.78)
add_rule("Cursor", "moveToFirst moveToNext moveToPosition move", "moveCursor", "database", 0.75)
add_rule("Cursor", "getString getInt getLong getBlob getDouble getFloat", "readCursorValue", "database", 0.80)
add_rule("Cursor", "getColumnIndex getColumnIndexOrThrow", "findColumnIndex", "database", 0.80)
add_rule("Cursor", "close", "closeCursor", "database", 0.78)
add_rule("Room RoomDatabase", "databaseBuilder inMemoryDatabaseBuilder", "buildDatabase", "database", 0.86)
add_rule("SupportSQLiteDatabase", "query", "queryDatabase", "database", 0.86)
add_rule("SupportSQLiteDatabase", "execSQL", "executeSql", "database", 0.86)
add_rule("SupportSQLiteDatabase", "insert update delete", "modifyDatabase", "database", 0.82)
add_rule("ContentResolver", "query", "queryContentProvider", "database", 0.82)
add_rule("ContentResolver", "insert", "insertContent", "database", 0.82)
add_rule("ContentResolver", "delete", "deleteContent", "database", 0.82)
add_rule("ContentResolver", "update", "updateContent", "database", 0.82)
add_rule("ContentResolver", "openInputStream openAssetFileDescriptor openFileDescriptor", "openContentStream", "files", 0.82)
add_rule("ContentResolver", "openOutputStream", "openContentOutput", "files", 0.82)
add_rule("ContentResolver", "getType", "getContentType", "database", 0.78)
add_rule("Uri", "parse", "parseUri", "intent", 0.82)
add_rule("Uri", "getQueryParameter getQueryParameters", "readUriParameter", "intent", 0.80)
add_rule("Uri", "fromFile", "uriFromFile", "files", 0.80)

# Networking
add_rule("HttpURLConnection HttpsURLConnection URLConnection", "getInputStream", "readHttpResponse", "network", 0.88)
add_rule("HttpURLConnection HttpsURLConnection URLConnection", "getOutputStream", "writeHttpBody", "network", 0.86)
add_rule("HttpURLConnection URLConnection", "connect", "connectHttp", "network", 0.84)
add_rule("HttpURLConnection", "setRequestMethod", "setHttpMethod", "network", 0.84)
add_rule("HttpURLConnection URLConnection", "setRequestProperty addRequestProperty", "setHttpHeader", "network", 0.82)
add_rule("HttpURLConnection", "getResponseCode getResponseMessage", "readHttpStatus", "network", 0.84)
add_rule("HttpURLConnection", "getErrorStream", "readHttpError", "network", 0.82)
add_rule("HttpURLConnection", "disconnect", "closeHttpConnection", "network", 0.80)
add_rule("HttpURLConnection", "setDoOutput setDoInput setConnectTimeout setReadTimeout setUseCaches setInstanceFollowRedirects setFixedLengthStreamingMode setChunkedStreamingMode", "configureHttpConnection", "network", 0.76)
add_rule("URL", "openConnection", "openHttpConnection", "network", 0.88)
add_rule("URL", "openStream", "downloadStream", "network", 0.86)
add_rule("URL", "getContent", "downloadContent", "network", 0.82)
add_rule("OkHttpClient", "newCall", "createHttpCall", "network", 0.86)
add_rule("Call OkHttpClient newCall", "execute", "executeHttpRequest", "network", 0.86)
add_rule("Call OkHttpClient newCall", "enqueue", "enqueueHttpRequest", "network", 0.86)
add_rule("Request.Builder Request", "url", "setRequestUrl", "network", 0.82)
add_rule("Request.Builder Request", "addHeader header", "addHttpHeader", "network", 0.78)
add_rule("Request.Builder Request", "post put delete patch get", "buildHttpRequest", "network", 0.80)
add_rule("Request.Builder", "build", "buildHttpRequest", "network", 0.82)
add_rule("OkHttpClient.Builder", "addInterceptor addNetworkInterceptor", "addHttpInterceptor", "network", 0.82)
add_rule("OkHttpClient.Builder", "connectTimeout readTimeout writeTimeout callTimeout", "configureHttpTimeouts", "network", 0.80)
add_rule("Response ResponseBody Call", "body string bytes", "readHttpBody", "network", 0.82)
add_rule("Response", "isSuccessful code message", "readHttpStatus", "network", 0.82)
add_rule("Retrofit.Builder", "baseUrl", "setBaseUrl", "network", 0.86)
add_rule("Retrofit.Builder", "build", "buildRetrofit", "network", 0.84)
add_rule("Retrofit", "create", "createApiService", "network", 0.88)
add_rule("Socket", "connect", "connectSocket", "network", 0.84)
add_rule("Socket", "getInputStream getOutputStream", "getSocketStream", "network", 0.82)
add_rule("DatagramSocket DatagramPacket", "send receive", "exchangeDatagram", "network", 0.82)
add_rule("WebSocket WebSocketClient", "send", "sendWebSocket", "network", 0.84)
add_rule("WebSocket WebSocketClient", "connect", "connectWebSocket", "network", 0.84)
add_rule("SSLSocketFactory", "createSocket", "createTlsSocket", "tls", 0.84)
add_rule("SSLContext", "getInstance init getSocketFactory", "configureTls", "tls", 0.82)
add_rule("X509TrustManager TrustManager", "checkServerTrusted checkClientTrusted", "checkTlsCertificate", "tls", 0.84)
add_rule("HostnameVerifier", "verify", "verifyHostname", "tls", 0.84)
add_rule("CertificateFactory X509Certificate", "generateCertificate getInstance", "loadCertificate", "tls", 0.80)

# Crypto
add_rule("Cipher", "getInstance", "createCipher", "crypto", 0.88)
add_rule("Cipher", "init", "initCipher", "crypto", 0.86)
add_rule("Cipher", "doFinal", "cryptoTransform", "crypto", 0.86)
add_rule("Cipher", "update", "updateCipher", "crypto", 0.82)
add_rule("MessageDigest", "getInstance", "createDigest", "crypto", 0.86)
add_rule("MessageDigest", "digest", "hashData", "crypto", 0.86)
add_rule("MessageDigest", "update", "updateDigest", "crypto", 0.80)
add_rule("Mac", "getInstance", "createMac", "crypto", 0.86)
add_rule("Mac", "init", "initMac", "crypto", 0.84)
add_rule("Mac", "doFinal", "computeMac", "crypto", 0.86)
add_rule("KeyGenerator", "getInstance", "createKeyGenerator", "crypto", 0.86)
add_rule("KeyGenerator", "generateKey", "generateKey", "crypto", 0.86)
add_rule("KeyPairGenerator", "getInstance initialize generateKeyPair", "generateKeyPair", "crypto", 0.84)
add_rule("KeyStore", "getInstance load getKey getCertificate", "loadKeyStore", "crypto", 0.84)
add_rule("SecretKeySpec SecretKey", "getEncoded getAlgorithm", "readKeyMaterial", "crypto", 0.80)
add_rule("Base64", "encodeToString encode", "base64Encode", "crypto", 0.86)
add_rule("Base64", "decode", "base64Decode", "crypto", 0.86)
add_rule("SecureRandom", "nextBytes", "generateRandomBytes", "crypto", 0.84)
add_rule("SecureRandom", "setSeed", "seedRandom", "crypto", 0.80)

# Text / encoding / date
add_rule("URLEncoder", "encode", "urlEncode", "encoding", 0.86)
add_rule("URLDecoder", "decode", "urlDecode", "encoding", 0.86)
add_rule("Pattern", "compile", "compileRegex", "text", 0.86)
add_rule("Pattern", "matches", "matchesRegex", "text", 0.82)
add_rule("Matcher", "find matches group replaceAll replaceFirst", "matchRegex", "text", 0.82)
add_rule("TextUtils", "isEmpty", "isTextEmpty", "text", 0.80)
add_rule("TextUtils", "join", "joinText", "text", 0.80)
add_rule("String", "format", "formatText", "text", 0.75)
add_rule("StringBuilder StringBuffer", "append", "appendText", "text", 0.60)
add_rule("SimpleDateFormat DateFormat", "format", "formatDate", "date", 0.82)
add_rule("SimpleDateFormat DateFormat", "parse", "parseDate", "date", 0.82)
add_rule("Objects", "requireNonNull", "requireNonNull", "generic", 0.55)

# Device / privacy / telephony / location
add_rule("TelephonyManager", "getDeviceId getImei getMeid", "getImei", "device", 0.90)
add_rule("TelephonyManager", "getSubscriberId", "getSubscriberId", "device", 0.90)
add_rule("TelephonyManager", "getSimSerialNumber", "getSimSerialNumber", "device", 0.90)
add_rule("TelephonyManager", "getLine1Number", "getPhoneNumber", "device", 0.86)
add_rule("TelephonyManager", "getNetworkOperator getNetworkOperatorName getSimOperator getSimOperatorName", "getNetworkOperator", "device", 0.82)
add_rule("TelephonyManager", "getSimCountryIso getNetworkCountryIso", "getNetworkCountry", "device", 0.82)
add_rule("TelephonyManager", "getAllCellInfo getCellLocation", "getCellInfo", "device", 0.86)
add_rule("TelephonyManager", "getPhoneType getDataState getNetworkType", "getTelephonyState", "device", 0.78)
add_rule("settings.secure Secure SettingsSecure", "getString getInt getLong getFloat", "readSecureSetting", "device", 0.82)
add_rule("settings.global Global SettingsGlobal", "getString getInt getLong getFloat", "readGlobalSetting", "device", 0.78)
add_rule("settings.system System SettingsSystem", "getString getInt getLong getFloat", "readSystemSetting", "device", 0.76)
add_rule("LocationManager", "getLastKnownLocation", "getLastKnownLocation", "location", 0.88)
add_rule("LocationManager", "requestLocationUpdates requestSingleUpdate", "requestLocationUpdates", "location", 0.86)
add_rule("LocationManager", "getBestProvider getAllProviders getProviders", "getLocationProvider", "location", 0.82)
add_rule("LocationManager", "isProviderEnabled", "isLocationEnabled", "location", 0.82)
add_rule("Location", "getLatitude getLongitude getAltitude getSpeed getBearing getAccuracy", "readLocation", "location", 0.80)
add_rule("SmsManager", "sendTextMessage", "sendSms", "sms", 0.90)
add_rule("SmsManager", "sendMultipartTextMessage", "sendMultipartSms", "sms", 0.90)
add_rule("SmsManager", "getDefault getSmsManager", "getSmsManager", "sms", 0.80)
add_rule("ClipboardManager", "getPrimaryClip getPrimaryClipDescription", "readClipboard", "clipboard", 0.88)
add_rule("ClipboardManager", "setPrimaryClip", "writeClipboard", "clipboard", 0.88)
add_rule("PackageManager", "getPackageInfo", "getPackageInfo", "packages", 0.84)
add_rule("PackageManager", "getInstalledPackages getInstalledApplications", "listInstalledPackages", "packages", 0.86)
add_rule("PackageManager", "queryIntentActivities queryIntentServices resolveActivity", "findIntentHandlers", "packages", 0.82)
add_rule("PackageManager", "checkPermission checkSignatures", "checkPermission", "packages", 0.80)
add_rule("PackageManager", "getApplicationInfo getApplicationLabel getApplicationIcon", "readApplicationInfo", "packages", 0.82)
add_rule("AccountManager", "getAccounts getAccountsByType", "listAccounts", "account", 0.86)
add_rule("AccountManager", "getAuthToken", "getAuthToken", "account", 0.84)
add_rule("DevicePolicyManager", "lockNow", "lockDevice", "admin", 0.90)
add_rule("DevicePolicyManager", "wipeData", "wipeDevice", "admin", 0.90)
add_rule("DevicePolicyManager", "resetPassword", "resetDevicePassword", "admin", 0.88)
add_rule("DevicePolicyManager", "setCameraDisabled", "setCameraDisabled", "admin", 0.84)
add_rule("DevicePolicyManager", "isAdminActive", "isDeviceAdminActive", "admin", 0.82)
add_rule("AccessibilityService", "performGlobalAction", "performAccessibilityAction", "accessibility", 0.86)
add_rule("AccessibilityService", "getRootInActiveWindow", "getAccessibilityRoot", "accessibility", 0.86)
add_rule("AccessibilityNodeInfo", "findAccessibilityNodeInfosByText findAccessibilityNodeInfosByViewId", "findAccessibilityNodes", "accessibility", 0.86)
add_rule("AccessibilityNodeInfo", "performAction", "performAccessibilityNodeAction", "accessibility", 0.84)
add_rule("AccessibilityNodeInfo", "getText getContentDescription", "readAccessibilityNodeText", "accessibility", 0.80)
add_rule("ConnectivityManager", "getActiveNetworkInfo", "getActiveNetworkInfo", "connectivity", 0.84)
add_rule("ConnectivityManager", "getNetworkCapabilities", "getNetworkCapabilities", "connectivity", 0.84)
add_rule("ConnectivityManager", "isActiveNetworkMetered", "isNetworkMetered", "connectivity", 0.80)
add_rule("ConnectivityManager", "registerDefaultNetworkCallback registerNetworkCallback", "monitorNetwork", "connectivity", 0.84)
add_rule("WifiManager", "getConnectionInfo", "getWifiInfo", "wifi", 0.86)
add_rule("WifiManager", "getScanResults startScan", "scanWifiNetworks", "wifi", 0.86)
add_rule("WifiManager", "isWifiEnabled setWifiEnabled", "setWifiEnabled", "wifi", 0.82)
add_rule("WifiInfo", "getSSID getBSSID getMacAddress getIpAddress", "readWifiInfo", "wifi", 0.86)
add_rule("BluetoothAdapter", "getDefaultAdapter", "getBluetoothAdapter", "bluetooth", 0.86)
add_rule("BluetoothAdapter", "startDiscovery startLeScan startScan", "scanBluetoothDevices", "bluetooth", 0.86)
add_rule("BluetoothAdapter", "getBondedDevices", "listPairedBluetoothDevices", "bluetooth", 0.84)
add_rule("BluetoothDevice", "getName getAddress getBondState", "readBluetoothDevice", "bluetooth", 0.80)
add_rule("BluetoothSocket", "connect getInputStream getOutputStream", "connectBluetoothSocket", "bluetooth", 0.84)
add_rule("SensorManager", "getDefaultSensor getSensorList", "getSensor", "sensor", 0.82)
add_rule("SensorManager", "registerListener unregisterListener", "listenSensors", "sensor", 0.84)
add_rule("Camera", "open", "openCamera", "camera", 0.86)
add_rule("Camera", "takePicture", "takePhoto", "camera", 0.86)
add_rule("Camera", "release", "releaseCamera", "camera", 0.80)
add_rule("CameraManager", "openCamera", "openCamera", "camera", 0.88)
add_rule("CameraDevice", "createCaptureSession", "createCameraSession", "camera", 0.84)
add_rule("CameraCaptureSession", "capture", "capturePhoto", "camera", 0.84)
add_rule("ImageReader", "acquireLatestImage acquireNextImage", "readCameraImage", "camera", 0.84)
add_rule("MediaRecorder", "start", "startRecording", "media", 0.86)
add_rule("MediaRecorder", "stop", "stopRecording", "media", 0.82)
add_rule("MediaRecorder", "setAudioSource setVideoSource setOutputFormat setOutputFile setAudioEncoder setVideoEncoder prepare", "configureRecorder", "media", 0.74)
add_rule("MediaPlayer", "start", "playMedia", "media", 0.82)
add_rule("MediaPlayer", "setDataSource prepare prepareAsync", "loadMedia", "media", 0.82)
add_rule("AudioRecord", "startRecording read", "recordAudio", "media", 0.82)
add_rule("AudioTrack", "write play", "playAudio", "media", 0.80)
add_rule("Vibrator", "vibrate", "vibrateDevice", "device", 0.86)
add_rule("BiometricPrompt", "authenticate", "authenticateBiometric", "biometric", 0.88)
add_rule("BiometricManager", "canAuthenticate", "canAuthenticateBiometric", "biometric", 0.82)
add_rule("FingerprintManager", "authenticate", "authenticateFingerprint", "biometric", 0.84)
add_rule("KeyguardManager", "isDeviceSecure isKeyguardSecure", "isDeviceLocked", "device", 0.80)
add_rule("NotificationManager NotificationManagerCompat", "notify", "showNotification", "notification", 0.82)
add_rule("NotificationManager NotificationManagerCompat", "cancel cancelAll", "cancelNotification", "notification", 0.80)
add_rule("NotificationCompat.Builder Notification.Builder", "build", "buildNotification", "notification", 0.82)
add_rule("AlarmManager", "set setExact setRepeating setInexactRepeating setWindow", "scheduleAlarm", "work", 0.86)
add_rule("AlarmManager", "cancel", "cancelAlarm", "work", 0.82)
add_rule("PendingIntent", "getActivity getService getBroadcast getForegroundService", "createPendingIntent", "work", 0.84)
add_rule("WorkManager", "enqueue enqueueUniqueWork enqueueUniquePeriodicWork", "enqueueWork", "work", 0.86)
add_rule("OneTimeWorkRequest.Builder PeriodicWorkRequest.Builder", "build setInputData addTag setInitialDelay setConstraints", "buildWorkRequest", "work", 0.76)
add_rule("Handler", "post postDelayed postAtTime", "postTask", "concurrency", 0.80)
add_rule("Handler", "removeCallbacks removeCallbacksAndMessages", "cancelTask", "concurrency", 0.78)
add_rule("Looper", "getMainLooper prepare getLooper", "getLooper", "concurrency", 0.76)
add_rule("Executor ExecutorService ScheduledExecutorService", "execute submit schedule", "runTask", "concurrency", 0.80)
add_rule("AsyncTask", "execute executeOnExecutor", "runAsyncTask", "concurrency", 0.82)
add_rule("Timer", "schedule scheduleAtFixedRate", "scheduleTask", "concurrency", 0.80)

# Files / shell
add_rule("Runtime", "exec", "runShellCommand", "shell", 0.90)
add_rule("Runtime", "load loadLibrary", "loadNativeLibrary", "dynamic", 0.86)
add_rule("System", "load loadLibrary", "loadNativeLibrary", "dynamic", 0.84)
add_rule("ProcessBuilder", "start", "runProcess", "shell", 0.88)
add_rule("ProcessBuilder", "command", "setProcessCommand", "shell", 0.80)
add_rule("File", "delete", "deleteFile", "files", 0.84)
add_rule("File", "exists", "fileExists", "files", 0.78)
add_rule("File", "mkdir mkdirs", "createDirectory", "files", 0.84)
add_rule("File", "listFiles list", "listFiles", "files", 0.82)
add_rule("File", "getAbsolutePath getPath getCanonicalPath", "getFilePath", "files", 0.80)
add_rule("File", "createNewFile", "createFile", "files", 0.84)
add_rule("File", "renameTo", "renameFile", "files", 0.82)
add_rule("File", "length lastModified", "readFileMetadata", "files", 0.76)
add_rule("FileOutputStream OutputStream FileWriter", "write", "writeFile", "files", 0.84)
add_rule("FileOutputStream FileWriter", "flush close", "closeFileOutput", "files", 0.76)
add_rule("FileInputStream InputStream FileReader", "read", "readFile", "files", 0.84)
add_rule("FileInputStream FileReader", "close", "closeFileInput", "files", 0.74)
add_rule("Files", "readAllBytes readAllLines", "readFileContent", "files", 0.84)
add_rule("Files", "write", "writeFileContent", "files", 0.84)
add_rule("Environment", "getExternalStorageDirectory getExternalStoragePublicDirectory getDataDirectory getDownloadCacheDirectory", "getStorageDirectory", "files", 0.84)
add_rule("AssetManager", "open", "openAsset", "files", 0.86)
add_rule("AssetManager", "list", "listAssets", "files", 0.80)
add_rule("ZipInputStream ZipFile", "getNextEntry getInputStream", "readZipEntry", "files", 0.82)
add_rule("ZipOutputStream ZipWriter", "putNextEntry write closeEntry", "writeZipEntry", "files", 0.82)
add_rule("Properties", "load loadFromXML", "loadProperties", "files", 0.82)
add_rule("Properties", "getProperty", "readProperty", "files", 0.82)
add_rule("Properties", "setProperty store", "writeProperty", "files", 0.80)

# Reflection / dynamic loading
add_rule("Class", "forName", "loadClassByName", "reflection", 0.88)
add_rule("ClassLoader DexClassLoader PathClassLoader InMemoryDexClassLoader", "loadClass", "loadClass", "dynamic", 0.88)
add_rule("Class", "getMethod getDeclaredMethod", "findMethod", "reflection", 0.86)
add_rule("Class", "getField getDeclaredField", "findField", "reflection", 0.84)
add_rule("Class", "getMethods getDeclaredMethods", "listMethods", "reflection", 0.82)
add_rule("Class", "getFields getDeclaredFields", "listFields", "reflection", 0.82)
add_rule("Class", "newInstance getDeclaredConstructor getConstructor", "instantiateClass", "reflection", 0.84)
add_rule("Method", "invoke", "invokeMethod", "reflection", 0.88)
add_rule("Method Field Constructor AccessibleObject", "setAccessible", "makeAccessible", "reflection", 0.80)
add_rule("Field", "get", "readFieldValue", "reflection", 0.82)
add_rule("Field", "set", "writeFieldValue", "reflection", 0.82)
add_rule("Constructor", "newInstance", "instantiateObject", "reflection", 0.86)
add_rule("DexFile DexClassLoader PathClassLoader InMemoryDexClassLoader", "loadDex loadClass", "loadDexCode", "dynamic", 0.86)

# JSON / XML
add_rule("JSONObject", "getString optString", "readJsonString", "json", 0.84)
add_rule("JSONObject", "getInt optInt", "readJsonInt", "json", 0.84)
add_rule("JSONObject", "getLong optLong", "readJsonLong", "json", 0.84)
add_rule("JSONObject", "getBoolean optBoolean", "readJsonBoolean", "json", 0.84)
add_rule("JSONObject", "getDouble optDouble", "readJsonDouble", "json", 0.84)
add_rule("JSONObject", "getJSONObject optJSONObject", "readJsonObject", "json", 0.84)
add_rule("JSONObject", "getJSONArray optJSONArray", "readJsonArray", "json", 0.84)
add_rule("JSONObject", "has", "hasJsonKey", "json", 0.80)
add_rule("JSONObject", "put", "putJsonValue", "json", 0.82)
add_rule("JSONObject", "keys names", "listJsonKeys", "json", 0.78)
add_rule("JSONObject", "toString", "toJsonString", "json", 0.76)
add_rule("JSONArray", "getJSONObject optJSONObject", "readJsonObjectAt", "json", 0.82)
add_rule("JSONArray", "getJSONArray optJSONArray", "readJsonArrayAt", "json", 0.82)
add_rule("JSONArray", "getString optString", "readJsonStringAt", "json", 0.82)
add_rule("JSONArray", "getInt optInt getLong getDouble getBoolean", "readJsonValueAt", "json", 0.80)
add_rule("JSONArray", "length", "getJsonArrayLength", "json", 0.78)
add_rule("JSONArray", "put", "appendJsonValue", "json", 0.82)
add_rule("JSONTokener", "nextValue more", "parseJson", "json", 0.86)
add_rule("Gson", "fromJson", "parseJson", "json", 0.88)
add_rule("Gson", "toJson", "serializeJson", "json", 0.86)
add_rule("XmlPullParser", "next nextTag", "advanceXml", "xml", 0.80)
add_rule("XmlPullParser", "getAttributeValue getAttributeName getAttributeCount", "readXmlAttribute", "xml", 0.82)
add_rule("XmlPullParser", "getName", "readXmlTagName", "xml", 0.80)
add_rule("XmlPullParser", "getText nextText", "readXmlText", "xml", 0.82)
add_rule("XmlPullParserFactory", "newInstance newPullParser", "createXmlParser", "xml", 0.84)
add_rule("DocumentBuilder", "parse newDocumentBuilder", "parseXml", "xml", 0.84)
add_rule("DocumentBuilderFactory", "newInstance newDocumentBuilder", "createXmlParser", "xml", 0.82)
add_rule("SAXParser", "parse", "parseXml", "xml", 0.84)
add_rule("SAXParserFactory", "newInstance newSAXParser", "createXmlParser", "xml", 0.82)
add_rule("Document Element Node", "getElementsByTagName getDocumentElement getTextContent getAttribute", "readXmlNode", "xml", 0.76)

# System services / resources
add_rule("Context Activity Service Fragment View", "getSystemService", "getSystemService", "system", 0.72)
add_rule("Context Activity", "openFileInput openFileOutput deleteFile getFilesDir getCacheDir getExternalFilesDir getDir", "accessAppFiles", "files", 0.80)
add_rule("Context Activity", "getPackageManager", "getPackageManager", "packages", 0.76)
add_rule("Context Activity", "getPackageName", "getPackageName", "packages", 0.76)
add_rule("Context Activity", "getApplicationContext", "getApplicationContext", "system", 0.68)
add_rule("Context Activity", "getResources", "getResources", "system", 0.65)

RULES_BY_NAME: Dict[str, List[Rule]] = defaultdict(list)
for _r in API_RULES:
    for _n in _r.names:
        RULES_BY_NAME[_n].append(_r)


# ---------------------------------------------------------------------------
# Obfuscation detection
# ---------------------------------------------------------------------------


def is_obfuscated_name(name: str, aggressive: bool = False) -> bool:
    if not name or name in JAVA_KEYWORDS:
        return False
    if name.startswith(("lambda$", "access$", "$")):
        return False
    if re.fullmatch(r"\$\d+", name) or re.fullmatch(r"\d+", name):
        return False
    # JADX names decompiler-generated classes C0000, C00091, ... (e.g. synthetic
    # continuations / lambdas inside library classes). They are not obfuscated names.
    if re.fullmatch(r"C\d+", name):
        return False
    base = re.sub(r"\d+$", "", name)
    if not base:
        return False
    # R8/ProGuard defaults: a, b, ..., z, aa, ab, ... and a0, b1 etc.
    if len(base) <= 2 and re.fullmatch(r"[A-Za-z_$]+", base):
        return True
    if re.fullmatch(r"[a-z]{1,3}\d*", name):
        # 3-letter single-token lowercase names are usually generated too (aab, ccc).
        if len(base) <= 2:
            return True
        if aggressive and not re.search(r"[aeiouy]", base):
            return True
        if aggressive and len(set(base)) == 1:
            return True
    if aggressive and re.fullmatch(r"[a-z]{1,4}\d*", name) and not re.search(r"[aeiouy]", base):
        return True
    return False


# ---------------------------------------------------------------------------
# Inference engine
# ---------------------------------------------------------------------------

ROLE_SUFFIX_BUILDERS = {
    "Activity": ("Activity", "AppActivity"),
    "Fragment": ("Fragment", "AppFragment"),
    "DialogFragment": ("DialogFragment", "AppDialogFragment"),
    "Service": ("Service", "AppService"),
    "Receiver": ("Receiver", "AppReceiver"),
    "ContentProvider": ("Provider", "AppProvider"),
    "Application": ("Application", "AppApplication"),
    "Adapter": ("Adapter", "AppAdapter"),
    "ViewModel": ("ViewModel", "AppViewModel"),
    "Worker": ("Worker", "AppWorker"),
    "Module": ("Module", "AppModule"),
    "Controller": ("Controller", "AppController"),
    "Model": ("Model", "DataModel"),
    "Listener": ("Listener", "EventListener"),
    "Contract": ("Contract", "AppContract"),
    "CustomView": ("View", "CustomView"),
    "Dialog": ("Dialog", "AppDialog"),
    "EnumType": ("Enum", "AppEnum"),
    "ThreadTask": ("Task", "BackgroundTask"),
    "DatabaseRequired": ("Database", "AppDatabase"),
}


def compose_class_name(role: str, domain: str) -> Optional[str]:
    d = sanitize_java_identifier(domain or "")
    dl = d.lower()
    if not role:
        return f"{d}Component" if d else None

    def simple(role_name: str, suffix: str, fallback: str) -> str:
        if not d or dl == role_name.lower() or dl == suffix.lower():
            return fallback if role_name.lower().startswith(dl) and dl else (f"{d}{suffix}" if d else fallback)
        # avoid AccessibilityAccessibilityService / LoginLogin etc.
        if dl in role_name.lower():
            return role_name
        return f"{d}{suffix}"

    if role in ("Activity", "Fragment", "DialogFragment", "Service", "Receiver",
                "ContentProvider", "Application", "Adapter", "ViewModel", "Worker",
                "Module", "Controller", "Model", "Listener", "Contract",
                "CustomView", "Dialog", "ThreadTask"):
        suffix, fallback = ROLE_SUFFIX_BUILDERS[role]
        if not d or dl == suffix.lower():
            return fallback
        if role in ("Application",) and dl in ("app", "application"):
            return "AppApplication"
        if dl in role.lower():
            return role
        return f"{d}{suffix}"
    if role == "EnumType":
        return f"{d}Enum" if d and dl not in ("enum", "type") else "AppEnum"
    if role == "DatabaseHelper":
        return f"{d}DatabaseHelper" if d and dl not in ("database", "db", "app") else "AppDatabaseHelper"
    if role == "RoomDatabase":
        return f"{d}Database" if d and dl not in ("database", "db", "room", "app") else "AppDatabase"
    if role == "Dao":
        return f"{d}Dao" if d and dl != "dao" else "AppDao"
    if role == "Entity":
        return f"{d}Entity" if d and dl != "entity" else "AppEntity"
    if role == "ApiService":
        return f"{d}ApiService" if d and dl not in ("api", "service", "network", "http", "remote") else "ApiService"
    if role == "AccessibilityService":
        if not d:
            return "AppAccessibilityService"
        if dl in "accessibilityservice":
            return "AccessibilityService"
        return f"{d}AccessibilityService"
    if role == "NotificationListenerService":
        if not d:
            return "AppNotificationListenerService"
        if dl in "notificationlistenerservice":
            return "NotificationListenerService"
        return f"{d}NotificationListenerService"
    if role == "DeviceAdminReceiver":
        if not d:
            return "AppDeviceAdminReceiver"
        if dl in "deviceadminreceiver":
            return "DeviceAdminReceiver"
        return f"{d}DeviceAdminReceiver"
    # category-derived helper roles
    category_roles = {
        "HttpClient": ("HttpClient", "HttpClient"),
        "CryptoHelper": ("CryptoHelper", "CryptoHelper"),
        "PreferencesStore": ("PreferencesStore", "PreferencesStore"),
        "DatabaseManager": ("DatabaseManager", "DatabaseManager"),
        "SmsHelper": ("SmsHelper", "SmsHelper"),
        "DeviceInfoProvider": ("DeviceInfoProvider", "DeviceInfoProvider"),
        "LocationHelper": ("LocationHelper", "LocationHelper"),
        "FileManager": ("FileManager", "FileManager"),
        "ShellRunner": ("ShellRunner", "ShellRunner"),
        "ReflectionHelper": ("ReflectionHelper", "ReflectionHelper"),
        "DynamicLoader": ("DynamicLoader", "Loader"),
        "JsonHelper": ("JsonHelper", "JsonHelper"),
        "XmlParser": ("XmlParser", "XmlParser"),
        "WebViewHelper": ("WebViewHelper", "WebViewHelper"),
        "AccessibilityHelper": ("AccessibilityHelper", "AccessibilityHelper"),
        "DeviceAdminHelper": ("DeviceAdminHelper", "DeviceAdminHelper"),
        "ClipboardHelper": ("ClipboardHelper", "ClipboardHelper"),
        "NotificationHelper": ("NotificationHelper", "NotificationHelper"),
        "CameraHelper": ("CameraHelper", "CameraHelper"),
        "MediaHelper": ("MediaHelper", "MediaHelper"),
        "NetworkMonitor": ("NetworkMonitor", "NetworkMonitor"),
        "WifiHelper": ("WifiHelper", "WifiHelper"),
        "BluetoothHelper": ("BluetoothHelper", "BluetoothHelper"),
        "SensorHelper": ("SensorHelper", "SensorHelper"),
        "BiometricHelper": ("BiometricHelper", "BiometricHelper"),
        "PackageInfoProvider": ("PackageInfoProvider", "PackageInfoProvider"),
        "AccountHelper": ("AccountHelper", "AccountHelper"),
        "ContactsHelper": ("ContactsHelper", "ContactsHelper"),
        "CalendarHelper": ("CalendarHelper", "CalendarHelper"),
        "TlsHelper": ("TlsHelper", "TlsHelper"),
        "WorkHelper": ("WorkHelper", "WorkHelper"),
    }
    if role in category_roles:
        full, suffix = category_roles[role]
        if not d:
            return full
        generic_domains = {"network": "httpclient", "http": "httpclient", "api": "httpclient",
                           "crypto": "cryptohelper", "security": "cryptohelper",
                           "preferences": "preferencesstore", "prefs": "preferencesstore",
                           "settings": "preferencesstore", "database": "databasemanager",
                           "db": "databasemanager", "sms": "smshelper", "device": "deviceinfoprovider",
                           "deviceinfo": "deviceinfoprovider", "location": "locationhelper",
                           "file": "filemanager", "files": "filemanager", "shell": "shellrunner",
                           "reflection": "reflectionhelper", "loader": "dynamicloader",
                           "json": "jsonhelper", "xml": "xmlparser", "webview": "webviewhelper",
                           "accessibility": "accessibilityhelper", "admin": "deviceadminhelper",
                           "clipboard": "clipboardhelper", "notification": "notificationhelper",
                           "camera": "camerahelper", "media": "mediahelper",
                           "connectivity": "networkmonitor", "wifi": "wifihelper",
                           "bluetooth": "bluetoothhelper", "sensor": "sensorhelper",
                           "biometric": "biometrichelper", "packages": "packageinfoprovider",
                           "account": "accounthelper", "contacts": "contactshelper",
                           "calendar": "calendarhelper", "tls": "tlshelper"}
        if dl in generic_domains and generic_domains[dl] == full.lower():
            return full
        if dl in full.lower():
            return full
        return f"{d}{suffix}"
    return f"{d}Component" if d else None


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------


class Analyzer:
    def __init__(self, root: Path, input_label: str, aggressive: bool = False,
                 exclude_packages: Sequence[str] = ()) -> None:
        self.root = root
        self.input_label = input_label
        self.aggressive = aggressive
        self.exclude_packages = tuple(exclude_packages)
        self.files: List[FileContext] = []
        self.classes: List[ClassInfo] = []
        self.by_fqn: Dict[str, ClassInfo] = {}
        self.by_simple: Dict[str, List[ClassInfo]] = defaultdict(list)
        self.field_used_names: Dict[int, Set[str]] = {}
        self.method_used_names: Dict[int, Set[str]] = {}
        self.class_scope_used: Dict[str, Set[str]] = {}
        self.errors: List[str] = []

    # -- loading/parsing ----------------------------------------------------
    def load(self) -> None:
        java_files = sorted(self.root.rglob("*.java"))
        excludes = [pkg.strip(".").replace(".", "/") + "/" for pkg in self.exclude_packages if pkg.strip(".")]
        for path in java_files:
            rel = str(path.relative_to(self.root))
            if path.name in ("R.java", "BuildConfig.java"):
                continue
            # Work-dir JADX trees look like `<split>/sources/<package>/...`, so match the
            # package path anywhere inside the relative path, not only at its start.
            norm = "/" + rel.replace(os.sep, "/")
            if any(norm.startswith("/" + p) or ("/" + p) in norm for p in excludes):
                continue
            try:
                src = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                self.errors.append(f"{rel}: {exc}")
                continue
            tokens = tokenize(src)
            if not tokens:
                continue
            pairs = build_pair_map(tokens)
            fctx = FileContext(path=path, display_path=rel)
            parse_package_and_imports(tokens, fctx)
            self._parse_top_level(tokens, pairs, fctx)
            if fctx.classes:
                self.files.append(fctx)
                self.classes.extend(fctx.classes)

    def _parse_top_level(self, tokens: Sequence[Token], pairs: Dict[int, int], fctx: FileContext) -> None:
        n = len(tokens)
        i = 0
        boundary = 0
        while i < n:
            tok = tokens[i]
            if tok.value == "@" and i + 1 < n and tokens[i + 1].value != "interface":
                i = min(_skip_annotation(tokens, i, pairs), n)
                continue
            if tok.value in (";", "}"):
                boundary = i + 1
                i += 1
                continue
            if tok.value in TYPE_KEYWORDS and (i == 0 or tokens[i - 1].value not in (".", "@")):
                ci, next_i = parse_type(tokens, pairs, i, fctx, None, tokens[boundary:i])
                if ci is not None:
                    # nested classes are appended to fctx.classes while parsing; collect them recursively
                    pass
                i = next_i
                boundary = next_i
                continue
            if tok.value == "{":
                # skip unknown top-level blocks
                close = pairs.get(i)
                i = (close + 1) if close is not None else i + 1
                continue
            i += 1

    def register_classes(self) -> None:
        # fctx.classes includes nested classes too (they were appended during parsing).
        for fctx in self.files:
            for ci in fctx.classes:
                self.by_fqn[ci.binary_name] = ci
                self.by_simple[ci.name].append(ci)
        # Attach owner links / imports are already on fctx.
        for ci in self.classes:
            for f in ci.fields:
                f.owner = ci
            for m in ci.methods:
                m.owner = ci

    # -- analysis -----------------------------------------------------------
    def analyze(self) -> None:
        self.load()
        self.register_classes()
        self._aggregate_class_features()
        self._postprocess_call_owners()
        self._match_rules_all_methods()
        self._suggest_class_names()
        self._suggest_fields_all()
        self._suggest_methods_direct_all()
        self._propagate_calls()
        # recompute class names if new evidence appeared? class names were chosen from
        # all direct rule matches already; propagation rarely changes class domain.

    def _aggregate_class_features(self) -> None:
        """Roll method/field strings and resource references up to their class."""
        for ci in self.classes:
            for m in ci.methods:
                ci.strings.extend(m.strings)
                ci.r_refs.update(m.r_refs)
                for ann in m.annotations:
                    ci.strings.extend(ann.strings)
            for f in ci.fields:
                ci.strings.extend(f.strings)
                ci.r_refs.update(f.r_refs)
            for ann in ci.annotations:
                ci.strings.extend(ann.strings)

    def _postprocess_call_owners(self) -> None:
        for ci in self.classes:
            fields_by_name = {f.name: f for f in ci.fields}
            for m in ci.methods:
                var_types: Dict[str, str] = dict(m.local_types)
                for ptype, pname in m.params:
                    var_types[pname] = ptype
                for call in m.calls:
                    call.owner_type = ""
                    qs = list(call.qualifiers)
                    # Inside an anonymous inner class JADX writes `Outer.this.field.method()`;
                    # drop the synthetic `Outer.this` prefix so `field` can be resolved.
                    if len(qs) >= 2 and qs[0] == ci.name and qs[1] == "this":
                        qs = qs[2:]
                    elif len(qs) >= 2 and qs[0] == "this" and qs[1] == "this":
                        qs = qs[2:]
                    qs = [q for q in qs if q not in ("this", "super", "new")]
                    if not qs:
                        continue
                    first = qs[0]
                    if first in fields_by_name:
                        call.owner_type = fields_by_name[first].type_name
                    elif first in var_types:
                        call.owner_type = var_types[first]
                    elif first in ci.file.imports_map:
                        call.owner_type = first
                    else:
                        call.owner_type = first

    def _call_context(self, call: Call) -> Set[str]:
        ctx: Set[str] = set()
        raw: List[str] = []
        for q in call.qualifiers:
            if q in ("this", "super", "new"):
                continue
            raw.append(q)
            ctx.add(q.lower())
            for part in re.split(r"[.$]", strip_generics(q)):
                if part:
                    ctx.add(part.lower())
        if raw:
            ctx.add(".".join(raw).lower())
        if call.owner_type:
            for part in type_parts(call.owner_type):
                ctx.add(part.lower())
            ctx.add(simple_name(call.owner_type).lower())
        return ctx

    def _match_rules_all_methods(self) -> None:
        for ci in self.classes:
            ci_is_obf = is_obfuscated_name(ci.name, self.aggressive)
            for m in ci.methods:
                m.rule_candidates = []
                if m.is_ctor:
                    continue
                # Nothing in a fully readable class/method needs auto-naming; skipping these
                # keeps large dependency trees fast.
                if not ci_is_obf and not is_obfuscated_name(m.name, self.aggressive):
                    continue
                best_by_label: Dict[str, Tuple[float, str, List[str], int]] = {}
                for call in m.calls:
                    ctx = self._call_context(call)
                    for rule in RULES_BY_NAME.get(call.name, ()):
                        if rule.owners is not None and not (rule.owners & ctx):
                            continue
                        label = rule.label
                        conf = rule.confidence
                        category = rule.category
                        evidence = f"{call.text} [{rule.owners and ' / '.join(sorted(rule.owners)) or 'call'}]"
                        # Special-case Settings.Secure android_id for a much better name.
                        if label == "readSecureSetting" and "android_id" in call.arg_strings:
                            label = "getAndroidId"
                            evidence = f"{call.text} with argument \"android_id\""
                            conf = 0.90
                        # Preference calls with a literal key can be named after that key:
                        # getBoolean("logged_in", false) -> isLoggedIn, putString("token", v) -> setToken.
                        if (label in ("readPreference", "writePreference", "removePreference")
                                and call.arg_strings):
                            key = call.arg_strings[0].strip()
                            if re.fullmatch(r"[A-Za-z][A-Za-z0-9_. -]{0,38}", key):
                                base = pascal_case(key)
                                if base:
                                    if call.name in ("getBoolean", "optBoolean") or call.name in ("putBoolean",):
                                        label = ("is" if call.name.startswith(("get", "opt")) else "set") + base
                                    elif label == "readPreference":
                                        label = "get" + base
                                    elif label == "writePreference":
                                        label = "set" + base
                                    else:
                                        label = "remove" + base
                                    evidence = f"{call.text} with key \"{key}\""
                                    conf = max(conf, 0.87)
                        prev = best_by_label.get(label)
                        if prev is None:
                            best_by_label[label] = (conf, category, [evidence], rule.order)
                        else:
                            pconf, pcat, pev, porder = prev
                            if len(pev) < 3 and evidence not in pev:
                                pev.append(evidence)
                            best_by_label[label] = (max(pconf, conf), pcat, pev, min(porder, rule.order))
                # order candidates: confidence desc, then rule order
                ordered = sorted(best_by_label.items(), key=lambda kv: (-kv[1][0], kv[1][3]))
                for label, (conf, category, evs, order) in ordered:
                    m.rule_candidates.append((label, conf, category, "; ".join(evs[:3])))

    # -- class role / domain ------------------------------------------------
    def _project_supertype_closure(self, ci: ClassInfo) -> List[str]:
        seen: Set[str] = set()
        out: List[str] = []
        stack = list(ci.supertypes)
        while stack:
            s = stack.pop()
            if not s or s in seen:
                continue
            seen.add(s)
            out.append(s)
            # resolve project superclass (import-aware if possible, else unique simple name)
            target = self._resolve_type_to_project(ci, s)
            if target is not None:
                for sup in target.supertypes:
                    if sup not in seen:
                        stack.append(sup)
        return out

    def _resolve_type_to_project(self, ci: ClassInfo, type_str: str) -> Optional[ClassInfo]:
        s = simple_name(type_str)
        if not s:
            return None
        fqn = ci.file.imports_map.get(s, "")
        if fqn and fqn in self.by_fqn:
            return self.by_fqn[fqn]
        cands = self.by_simple.get(s, [])
        if not cands:
            return None
        if len(cands) == 1:
            return cands[0]
        for c in cands:
            if c.package == ci.package:
                return c
        return cands[0]

    def _role_from_annotations(self, ci: ClassInfo) -> Optional[Tuple[str, str]]:
        ann_names = {annotation_simple(a) for a in ci.annotations}
        if "Dao" in ann_names:
            return "Dao", "@Dao"
        if "Entity" in ann_names:
            return "Entity", "@Entity"
        if "Database" in ann_names:
            return "RoomDatabase", "@Database"
        if "Module" in ann_names:
            return "Module", "@Module"
        if "HiltAndroidApp" in ann_names:
            return "Application", "@HiltAndroidApp"
        if "RestController" in ann_names or "Controller" in ann_names:
            return "Controller", "Spring @Controller"
        if "Parcelable" in ann_names:
            return None
        return None

    def _infer_role(self, ci: ClassInfo, category_weights: Dict[str, float]) -> Tuple[str, str]:
        ann_role = self._role_from_annotations(ci)
        if ann_role:
            return ann_role
        supers = self._project_supertype_closure(ci)
        super_simples = {simple_name(s) for s in supers}
        supers_lower = {s.lower() for s in super_simples}
        super_raw_lower = [s.lower() for s in supers]

        # Interfaces: Retrofit / Room / callback/contract
        if ci.kind == "interface":
            method_anns = {annotation_simple(a) for m in ci.methods for a in m.annotations}
            if method_anns & {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "HTTP"}:
                return "ApiService", "Retrofit-style HTTP annotations on interface"
            if method_anns & {"Query", "Insert", "Update", "Delete", "Transaction", "RawQuery"}:
                return "Dao", "Room-style database annotations on interface"
            if any(m.return_type.strip() == "void" for m in ci.methods) and len(ci.methods) <= 4:
                return "Listener", "callback-style interface (void methods)"
            return "Contract", "interface"

        if ci.kind == "enum":
            return "EnumType", "enum"
        if ci.kind == "record":
            return "Model", "record data type"

        # well-known superclasses/interfaces
        def has(suffix: str) -> bool:
            return any(s == suffix or s.endswith(suffix) for s in supers_lower)

        if has("activity"):
            return "Activity", "extends an Activity type"
        if has("dialogfragment"):
            return "DialogFragment", "extends a DialogFragment type"
        if has("fragment"):
            return "Fragment", "extends a Fragment type"
        if has("accessibilityservice"):
            return "AccessibilityService", "extends AccessibilityService"
        if has("notificationlistenerservice"):
            return "NotificationListenerService", "extends NotificationListenerService"
        if has("deviceadminreceiver"):
            return "DeviceAdminReceiver", "extends DeviceAdminReceiver"
        if has("service"):
            return "Service", "extends a Service type"
        if has("receiver") or has("appwidgetprovider"):
            return "Receiver", "extends a BroadcastReceiver/AppWidgetProvider"
        if has("contentprovider"):
            return "ContentProvider", "extends ContentProvider"
        if has("application"):
            return "Application", "extends Application"
        if has("sqliteopenhelper"):
            return "DatabaseHelper", "extends SQLiteOpenHelper"
        if has("roomdatabase"):
            return "RoomDatabase", "extends RoomDatabase"
        if has("viewmodel"):
            return "ViewModel", "extends ViewModel"
        if has("worker"):
            return "Worker", "extends Worker"
        if has("adapter") or has("listadapter"):
            return "Adapter", "extends an Adapter"
        if any(s == "view" or s.endswith(".view") for s in supers_lower):
            # Avoid classifying a plain Activity/Fragment; those were handled above.
            return "CustomView", "extends View"
        if any(s == "dialog" or s.endswith("dialog") for s in supers_lower):
            return "Dialog", "extends Dialog"
        if "runnable" in supers_lower or "callable" in supers_lower:
            return "ThreadTask", "implements Runnable/Callable"
        if "serializable" in supers_lower or "parcelable" in supers_lower:
            return "Model", "serializable data class"

        # Data-holder heuristic: fields + simple getters/setters, no strong API category.
        non_ignore = {k: v for k, v in category_weights.items() if k not in ROLE_CATEGORY_IGNORE and v > 0}
        if ci.kind == "class" and ci.fields and not non_ignore:
            accessors = sum(1 for m in ci.methods if m.simple_get_field or m.simple_set_field)
            if accessors >= 1 and accessors * 2 >= len(ci.fields):
                return "Model", "data holder (fields/accessors)"

        if non_ignore:
            top_cat = max(non_ignore.items(), key=lambda kv: kv[1])[0]
            role = ROLE_BY_CATEGORY.get(top_cat)
            if role:
                return role, f"uses mostly {top_cat} APIs"
            # APIs that imply a more specific role
            all_anns = [a for m in ci.methods for a in m.annotations]
            if any(annotation_simple(a) in ("GET", "POST", "PUT", "DELETE", "PATCH") for a in all_anns):
                return "ApiService", "has Retrofit-style HTTP method annotations"

        # superclass named something readable and useful
        for s in super_simples:
            if s and s not in ("Object",) and not is_obfuscated_name(s, self.aggressive):
                if s.endswith("Preference") or s.endswith("Preferences"):
                    return "PreferencesStore", f"extends {s}"
        return "", "no strong role clue"

    def _infer_domain(self, ci: ClassInfo, rule_matches: List[Tuple[str, float, str, str]]) -> Tuple[str, List[str]]:
        scores: Dict[str, float] = defaultdict(float)
        evidence: Dict[str, List[str]] = defaultdict(list)
        seen_ev: Dict[str, Set[str]] = defaultdict(set)

        def add(dom: str, score: float, ev: str) -> None:
            if not dom:
                return
            dom = pascal_case(dom) if dom.islower() or "_" in dom else dom
            scores[dom] += score
            if ev not in seen_ev[dom] and len(evidence[dom]) < 8:
                evidence[dom].append(ev)
                seen_ev[dom].add(ev)

        # 1) Resource references
        resource_priority = {"layout": 0, "menu": 1, "navigation": 2, "xml": 3, "id": 4,
                             "string": 5, "drawable": 6, "mipmap": 7}
        for rtype, rname in sorted(ci.r_refs, key=lambda x: (resource_priority.get(x[0], 9), x[1])):
            if rtype in ("layout", "menu", "navigation", "xml"):
                base = 5.0
            elif rtype == "id":
                base = 2.2
            elif rtype == "string":
                base = 1.2
            elif rtype in ("drawable", "mipmap"):
                base = 1.0
            else:
                continue
            words = split_words(rname)
            non_generic = [w for w in words if w.lower() not in GENERIC_RESOURCE_WORDS and not w.isdigit()]
            for pos, w in enumerate(non_generic):
                wl = w.lower()
                mapped = DOMAIN_WORD_MAP.get(wl)
                dom = mapped or (pascal_case(w) if len(w) >= 4 else "")
                if not dom:
                    continue
                score = base + (1.8 if mapped else 0.0) + (0.6 if pos == 0 else 0.0)
                add(dom, score, f"resource R.{rtype}.{rname}")

        # 2) String literals
        for s in ci.strings:
            if not s or len(s) > 200:
                continue
            if URL_RE.search(s):
                # endpoint path words can hint (e.g. /login, /api/users)
                cleaned = re.sub(r"https?://[^\s/]+", "", s, flags=re.I)
                path_words = [w.lower() for w in re.findall(r"[A-Za-z]{3,}", cleaned)]
                for w in path_words[:6]:
                    if w in DOMAIN_WORD_MAP:
                        add(DOMAIN_WORD_MAP[w], 0.25, f"URL string {s[:60]}")
                continue
            words = re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", s)
            if not words:
                continue
            # tag-like single identifier string: "LoginActivity", "PaymentRepository".
            # Require camelCase or a component suffix so ordinary single-word literals
            # ("token", "login", "users") do not masquerade as class-name tags.
            is_tag_like = (
                len(words) == 1 and " " not in s and len(s) <= 50
                and (
                    re.search(r"[a-z][A-Z]", s)
                    or re.search(r"(?i)(activity|fragment|service|receiver|provider|adapter|repository|manager|helper|client|viewmodel|dao|entity|database|screen|dialog|application)$", s)
                )
            )
            if is_tag_like:
                tag_words = split_words(words[0])
                for tw in tag_words:
                    wl = tw.lower()
                    if wl in ("activity", "fragment", "service", "receiver", "provider", "adapter", "view", "manager", "helper", "client", "repository", "model", "entity", "dao", "database", "screen", "dialog"):
                        continue
                    if wl in DOMAIN_WORD_MAP:
                        add(DOMAIN_WORD_MAP[wl], 2.2, f"tag-like string \"{s}\"")
                continue
            # UI-like text / format strings
            if len(s) <= 100 and " " in s.strip() and not s.strip().startswith(("{", "[", "http")):
                found: Counter = Counter()
                for w in words:
                    wl = w.lower()
                    if wl in DOMAIN_WORD_MAP:
                        found[DOMAIN_WORD_MAP[wl]] += 1
                for dom, count in found.most_common(2):
                    add(dom, min(count, 2) * 0.30, f"string \"{s[:50]}\"")

        # 3) Annotation hints such as @Entity(tableName = "users") / @Query("... FROM users")
        for ann in ci.annotations:
            an = annotation_simple(ann)
            if an in ("Entity", "Table", "Database") and ann.strings:
                for val in ann.strings[:2]:
                    for w in split_words(val):
                        wl = w.lower()
                        dom = DOMAIN_WORD_MAP.get(wl) or DOMAIN_WORD_MAP.get(singularize(wl)) or ""
                        if dom:
                            add(dom, 2.5, f"@{an} name \"{val}\"")
        for m in ci.methods:
            for ann in m.annotations:
                an = annotation_simple(ann)
                if an in ("Query", "RawQuery") and ann.strings:
                    sql = ann.strings[0]
                    mt = re.search(
                        r"(?is)\b(?:FROM|INTO|UPDATE|TABLE(?:\s+IF\s+NOT\s+EXISTS)?)\s+[`\"']?([A-Za-z_][A-Za-z0-9_]*)",
                        sql,
                    )
                    if mt:
                        table = singularize(mt.group(1))
                        dom = DOMAIN_WORD_MAP.get(table) or pascal_case(table)
                        add(dom, 4.0, f"@Query table \"{mt.group(1)}\"")

        # 3b) For DAO / API / model roles, entity types in signatures are strong domain clues.
        if ci.role in ("Dao", "Entity", "ApiService", "Model", "RoomDatabase", "Worker"):
            ignore_type_words = {
                "call", "list", "set", "collection", "arraylist", "array", "map", "hashmap",
                "response", "body", "request", "observable", "flowable", "single", "maybe",
                "completable", "void", "boolean", "int", "long", "string", "object", "entity",
                "model", "data", "dto", "item", "result", "page", "class", "void", "byte",
                "short", "float", "double", "char", "integer", "boolean", "serializable",
                "parcelable", "callback", "listener", "adapter", "holder", "view", "activity",
            }
            type_domains: Counter = Counter()
            for m in ci.methods:
                type_strings = [m.return_type] + [pt for pt, _ in m.params]
                for ts in type_strings:
                    for ident in re.findall(r"[A-Za-z_$][\w$]*", strip_generics(ts) + " " + " ".join(generic_args(ts))):
                        for w in split_words(ident):
                            wl = w.lower()
                            if wl in ignore_type_words or wl.isdigit() or len(wl) < 3:
                                continue
                            dom = DOMAIN_WORD_MAP.get(wl) or DOMAIN_WORD_MAP.get(singularize(wl))
                            if dom is None and len(wl) >= 4:
                                dom = pascal_case(wl)
                            if dom:
                                type_domains[dom] += 1
            for dom, count in type_domains.most_common(2):
                # Avoid generic words like "Response" / "Request" becoming a class domain.
                if dom.lower() in ignore_type_words:
                    continue
                add(dom, min(count, 4) * 0.45, f"appears {count}x in method signatures")

        # 4) API categories
        cat_counts: Counter = Counter()
        for label, conf, cat, ev in rule_matches:
            if cat not in ROLE_CATEGORY_IGNORE:
                cat_counts[cat] += 1
        for cat, count in cat_counts.items():
            dom = CATEGORY_DOMAIN.get(cat)
            if dom:
                add(dom, min(count, 4) * 0.35, f"{count} {cat} API clue(s)")

        if not scores:
            return "", []
        # Rank: score, then stronger single evidence, then alphabetical for determinism.
        best = sorted(scores.items(), key=lambda kv: (-kv[1], -len(evidence[kv[0]]), kv[0]))[0][0]
        # If the strongest domain is a generic category domain and a second domain is a
        # concrete UI domain backed by layout/id, the score already reflects that.
        return best, evidence[best]

    def _class_confidence(self, ci: ClassInfo, role_reason: str, domain_ev: List[str]) -> float:
        conf = 0.45
        if role_reason and ("extends" in role_reason or "implements" in role_reason or role_reason.startswith("@")):
            conf += 0.12
        elif ci.role:
            conf += 0.05
        if domain_ev:
            conf += min(0.20, 0.035 * len(domain_ev))
        return round(min(0.90, conf), 2)

    def _suggest_class_names(self) -> None:
        # Class rules for category weights (direct API matches). Only obfuscated classes
        # need a new name; skipping readable/library classes saves a lot of work.
        for ci in self.classes:
            if not is_obfuscated_name(ci.name, self.aggressive):
                continue
            cat_weights: Dict[str, float] = defaultdict(float)
            all_matches: List[Tuple[str, float, str, str]] = []
            for m in ci.methods:
                for label, conf, cat, ev in m.rule_candidates:
                    cat_weights[cat] += conf
                    all_matches.append((label, conf, cat, ev))
            ci.role, ci.role_reason = self._infer_role(ci, cat_weights)
            ci.domain, ci.domain_evidence = self._infer_domain(ci, all_matches)
            # Nested classes inherit their outer class's domain if they have none of their own.
            if not ci.domain and ci.outer is not None and ci.outer.domain:
                ci.domain = ci.outer.domain
                ci.domain_evidence = [f"outer class domain {ci.outer.name} -> {ci.outer.domain}"]

        # Seed used names per scope with all readable class names.
        for ci in self.classes:
            scope = self._class_scope(ci)
            self.class_scope_used.setdefault(scope, set())
            if not is_obfuscated_name(ci.name, self.aggressive):
                self.class_scope_used[scope].add(ci.name)
        # Top-level first, then nested, so outer suggestions are known when composing nested ones.
        ordered = sorted(self.classes, key=lambda c: (0 if c.outer is None else 1, c.line))
        for ci in ordered:
            if not is_obfuscated_name(ci.name, self.aggressive):
                continue
            candidate = compose_class_name(ci.role, ci.domain)
            if not candidate:
                continue
            candidate = sanitize_java_identifier(candidate)
            if not candidate:
                continue
            scope = self._class_scope(ci)
            used = self.class_scope_used.setdefault(scope, set())
            suggested = unique_name(candidate, used)
            if suggested == ci.name:
                continue
            ev: List[str] = []
            if ci.role_reason:
                ev.append(f"role: {ci.role} ({ci.role_reason})")
            if ci.domain_evidence:
                ev.append("domain: " + "; ".join(ci.domain_evidence[:4]))
            conf = self._class_confidence(ci, ci.role_reason, ci.domain_evidence)
            ci.suggestion = Suggestion(suggested, conf, ev, ci.role)

    def _class_scope(self, ci: ClassInfo) -> str:
        if ci.outer is None:
            return f"pkg:{ci.package}"
        return f"outer:{ci.outer.binary_name}"

    def _project_class_suggested_simple(self, type_name: str, context: ClassInfo) -> str:
        ci = self._resolve_type_to_project(context, type_name)
        if ci is not None and ci.suggestion:
            return ci.suggestion.suggested
        return ""

    # -- fields -------------------------------------------------------------
    def _field_from_resource_id(self, rid: str, f: FieldInfo) -> str:
        words = split_words(rid)
        # Strip common prefixes that merely describe the resource kind.
        while words and words[0].lower() in ("view", "id", "widget"):
            words.pop(0)
        ftype = f.simple_type
        suffix = FIELD_SUFFIX_BY_TYPE.get(ftype, "")
        first_is_abbrev = bool(words) and words[0].lower() in RESOURCE_ABBREV
        # expand known abbreviations
        expanded: List[str] = []
        for w in words:
            wl = w.lower()
            if wl in RESOURCE_ABBREV:
                expanded.append(RESOURCE_ABBREV[wl])
            else:
                expanded.append(w)
        # `et_username` -> [Input, username] -> [username, Input] -> usernameInput
        if first_is_abbrev and len(expanded) > 1:
            expanded = expanded[1:] + [expanded[0]]
        words = expanded
        if not words:
            return camel_case(ftype) if ftype else ""
        # If the resource name already contains the type suffix (or a noun that makes a
        # suffix redundant, e.g. login_title + TextView), do not append the type again.
        lower_words = [w.lower() for w in words]
        has_suffix = bool(suffix) and suffix.lower() in lower_words
        redundant = bool(set(lower_words) & {"title", "label", "heading", "caption", "name",
                                             "description", "message", "content", "error",
                                             "status", "value", "hint"})
        if suffix and not has_suffix and not redundant:
            words.append(suffix)
        return camel_case("_".join(words))

    def _suggest_fields_all(self) -> None:
        for ci in self.classes:
            self._suggest_fields(ci)

    def _suggest_fields(self, ci: ClassInfo) -> None:
        # Build per-field resource ids from methods (the field may be assigned in onCreate/ctor).
        method_rids: Dict[str, str] = {}
        for m in ci.methods:
            for fname, rid in m.field_resource_ids.items():
                method_rids.setdefault(fname, rid)
        used = {f.name for f in ci.fields if not is_obfuscated_name(f.name, self.aggressive)}
        pending: List[Tuple[FieldInfo, str, float, List[str]]] = []
        for f in ci.fields:
            if not is_obfuscated_name(f.name, self.aggressive) or f.name in JAVA_KEYWORDS:
                continue
            cand = ""
            conf = 0.0
            ev: List[str] = []
            ftype = simple_name(f.type_name)
            const_style = "static" in f.modifiers and "final" in f.modifiers and ftype not in ("int", "long", "boolean", "float", "double", "short", "byte", "char")

            # 1) assigned from findViewById(R.id.foo) or initialized with it
            rid = method_rids.get(f.name) or f.init_r_id
            if rid:
                candidate = self._field_from_resource_id(rid, f)
                if candidate:
                    cand, conf, ev = candidate, 0.90, [f"assigned from R.id.{rid}"]
            if not cand and ftype == "String" and f.strings and not f.r_refs:
                val = f.strings[0].strip()
                # 2) string constants with obvious meaning
                if URL_RE.fullmatch(val):
                    if "api" in val.lower():
                        base = "API_URL"
                    elif val.rstrip("/").count("/") <= 2:
                        base = "BASE_URL"
                    else:
                        base = "ENDPOINT_URL"
                    cand = base if const_style else camel_case(base)
                    conf, ev = 0.88, [f"initialized with URL literal \"{val[:70]}\""]
                elif re.match(r"(?is)^\s*(select|insert|update|delete|create\s+table|drop\s+table|alter\s+table)\b", val):
                    word = val.split()[0].lower()
                    base = {"select": "QUERY_SQL", "insert": "INSERT_SQL", "update": "UPDATE_SQL",
                            "delete": "DELETE_SQL", "create": "CREATE_TABLE_SQL", "drop": "DROP_TABLE_SQL",
                            "alter": "ALTER_TABLE_SQL"}.get(word, "SQL_QUERY")
                    cand = base if const_style else camel_case(base)
                    conf, ev = 0.85, [f"initialized with SQL literal \"{val[:60]}\""]
                elif re.match(r"^android\.intent\.action\.[A-Z_0-9]+$", val):
                    action = val.rsplit(".", 1)[-1]
                    cand = f"ACTION_{action}" if const_style else camel_case("action_" + action)
                    conf, ev = 0.85, [f"Intent action constant \"{val}\""]
                elif val.startswith("vnd.") and "/" in val:
                    cand = "MIME_TYPE" if const_style else "mimeType"
                    conf, ev = 0.82, [f"MIME type constant \"{val}\""]
                elif const_style and val and len(val) <= 30 and re.fullmatch(r"[A-Za-z0-9_.:-]+", val) and val.upper() == val or re.fullmatch(r"[A-Z][A-Z0-9_]{3,}", val):
                    # e.g. TAG = "LoginActivity" is hard to distinguish from a generic constant.
                    if re.search(r"(activity|fragment|service|manager|helper|client|tag)$", val, re.I):
                        cand = "TAG"
                        conf, ev = 0.70, [f"tag-like constant \"{val}\""]

            # 3) string field used as a lookup key in prefs/JSON/bundle calls
            if not cand and ftype == "String" and f.strings:
                key_calls: List[str] = []
                key_names = {
                    "getString", "optString", "getInt", "optInt", "getBoolean", "optBoolean",
                    "getLong", "optLong", "get", "has", "putString", "putInt", "putBoolean",
                    "putLong", "put", "remove", "getStringExtra", "getIntExtra", "getBooleanExtra",
                }
                for m in ci.methods:
                    for call in m.calls:
                        if f.name in call.arg_ids and call.name in key_names:
                            key_calls.append(call.name)
                if key_calls and re.fullmatch(r"[A-Za-z][A-Za-z0-9_ .-]{1,40}", f.strings[0].strip()):
                    val = f.strings[0].strip()
                    base = upper_snake(val) + "_KEY" if const_style else camel_case(val) + "Key"
                    cand, conf, ev = base, 0.66, [f"used as key in {', '.join(sorted(set(key_calls))[:3])}; value \"{val}\""]

            # 4) field type mapping
            if not cand:
                tname = FIELD_TYPE_NAMES.get(ftype)
                if not tname:
                    # generic containers
                    if ftype in ("List", "ArrayList", "Set", "HashSet", "Collection", "Queue", "LinkedList") and "<" in f.type_name:
                        args = generic_args(f.type_name)
                        if args:
                            inner = simple_name(args[0])
                            inner_sugg = self._project_class_suggested_simple(args[0], ci)
                            base_inner = inner_sugg or ("" if is_obfuscated_name(inner, self.aggressive) else inner)
                            if base_inner:
                                tname = camel_case(base_inner) + "List"
                    elif ftype in ("Map", "HashMap", "LinkedHashMap", "ConcurrentHashMap") and "<" in f.type_name:
                        tname = "map"
                    elif ftype in ("Function", "Consumer", "Supplier", "Runnable", "Callable"):
                        tname = camel_case(ftype)
                generic_types = {
                    "String", "Object", "Integer", "Long", "Boolean", "Float", "Double",
                    "Short", "Byte", "Character", "CharSequence", "Number", "BigDecimal",
                    "BigInteger", "Date", "Throwable", "Exception", "Class", "Void",
                    "List", "ArrayList", "Map", "HashMap", "Set", "HashSet", "Collection",
                    "Queue", "Deque", "LinkedList", "Iterator", "Iterable",
                }
                if (not tname and ftype not in PRIMITIVES and ftype not in generic_types
                        and not is_obfuscated_name(ftype, self.aggressive)):
                    tname = camel_case(ftype)
                if not tname:
                    ps = self._project_class_suggested_simple(f.type_name, ci)
                    if ps:
                        tname = camel_case(ps)
                if tname:
                    cand, conf, ev = tname, 0.58, [f"field type {f.simple_type or f.type_name}"]

            if not cand:
                continue
            cand = sanitize_java_identifier(cand)
            if not cand or cand == f.name:
                continue
            pending.append((f, cand, conf, ev))

        for f, cand, conf, ev in pending:
            final = unique_name(cand, used, constant_style=is_constant_name(cand))
            if final == f.name:
                continue
            f.suggestion = Suggestion(final, conf, ev, "field")

    # -- methods ------------------------------------------------------------
    def _suggest_methods_direct_all(self) -> None:
        for ci in self.classes:
            self._suggest_methods_direct(ci)

    def _annotation_candidates(self, ci: ClassInfo, m: MethodInfo) -> List[Tuple[str, float, str, List[str]]]:
        out: List[Tuple[str, float, str, List[str]]] = []
        anns = [(annotation_simple(a), a) for a in m.annotations]
        for an, ann in anns:
            if an in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
                path = ann.strings[0] if ann.strings else ""
                endpoint = path.split("?")[0].strip("/")
                raw_parts = [p for p in endpoint.split("/") if p]
                # If the path ends in a placeholder (users/{id}), name the method after the
                # resource segment before it and singularize it (getUser, not getId).
                ends_in_placeholder = bool(raw_parts) and ("{" in raw_parts[-1] or "}" in raw_parts[-1])
                literal_parts = [p for p in raw_parts if "{" not in p and "}" not in p]
                last = literal_parts[-1] if literal_parts else "root"
                last = re.sub(r"[^A-Za-z0-9_]+", "_", last).strip("_") or "root"
                verb = an.lower()
                if ends_in_placeholder:
                    last = singularize(last)
                ep_pascal = pascal_case(last)
                if ep_pascal.lower().startswith(verb) and len(ep_pascal) > len(verb):
                    label = verb + ep_pascal
                elif ep_pascal.lower() == verb:
                    label = verb + "Endpoint"
                else:
                    label = verb + ep_pascal
                out.append((label, 0.90, "network", [f"@{an}(\"{path}\") endpoint annotation"]))
            elif an in ("Query", "RawQuery"):
                sql = ann.strings[0] if ann.strings else ""
                up = sql.upper().lstrip()
                verb = "query"
                if up.startswith("INSERT"):
                    verb = "insert"
                elif up.startswith("UPDATE"):
                    verb = "update"
                elif up.startswith("DELETE"):
                    verb = "delete"
                elif up.startswith("CREATE"):
                    verb = "create"
                table = ""
                mt = re.search(r"(?is)\b(?:FROM|INTO|UPDATE|TABLE(?:\s+IF\s+NOT\s+EXISTS)?)\s+[`\"']?([A-Za-z_][A-Za-z0-9_]*)", sql)
                if mt:
                    table = mt.group(1)
                entity = pascal_case(singularize(table)) if table else pascal_case(simple_name(m.return_type)) or "Entity"
                is_collection = any(x in m.return_type for x in ("List<", "Set<", "Collection<", "[]")) or m.return_type.strip().startswith("List")
                if table and verb == "query":
                    label = verb + pascal_case(table if is_collection else singularize(table))
                else:
                    label = verb + entity
                out.append((label, 0.92, "database", [f"@Query SQL \"{sql[:70]}\""]))
            elif an in ("Insert", "Update", "Delete", "Upsert"):
                entity = ""
                if m.params:
                    entity = pascal_case(simple_name(m.params[0][0]))
                    if any(x in m.params[0][0] for x in ("List<", "Collection<", "[]", "Set<")):
                        args = generic_args(m.params[0][0])
                        if args:
                            entity = pascal_case(simple_name(args[0])) + "List"
                if not entity:
                    entity = pascal_case(simple_name(m.return_type)) or "Entity"
                out.append((an.lower() + entity, 0.92, "database", [f"@{an} database annotation"]))
            elif an == "Transaction":
                out.append(("runTransaction", 0.74, "database", ["@Transaction database annotation"]))
            elif an == "Provides":
                rt = simple_name(m.return_type)
                if rt and rt not in ("void", "Object"):
                    out.append(("provide" + pascal_case(rt), 0.88, "di", [f"@Provides returns {rt}"]))
                else:
                    out.append(("provideDependency", 0.68, "di", ["@Provides annotation"]))
            elif an == "Binds":
                rt = simple_name(m.return_type)
                out.append(("bind" + (pascal_case(rt) if rt and rt not in ("void", "Object") else "Dependency"), 0.88, "di", ["@Binds annotation"]))
            elif an == "JavascriptInterface":
                out.append(("jsBridgeMethod", 0.90, "webview", ["@JavascriptInterface exposed method"]))
            elif an == "OnClick":
                rid = ""
                for k in range(len(ann.args) - 4):
                    if (ann.args[k].value == "R" and ann.args[k + 1].value == "."
                            and ann.args[k + 2].value == "id" and ann.args[k + 3].value == "."
                            and ann.args[k + 4].kind == "id"):
                        rid = ann.args[k + 4].value
                        break
                if rid:
                    out.append(("on" + pascal_case(rid) + "Click", 0.90, "ui", [f"@OnClick(R.id.{rid})"]))
                else:
                    out.append(("onClick", 0.86, "ui", ["@OnClick annotation"]))
            elif an == "Subscribe":
                out.append(("onEvent", 0.82, "generic", ["@Subscribe event callback"]))
            elif an == "Composable":
                out.append(("composableContent", 0.62, "ui", ["@Composable UI function"]))
        return out

    def _callback_candidate(self, ci: ClassInfo, m: MethodInfo) -> Optional[Tuple[str, float, str, str]]:
        # Framework interface methods must keep their names in valid Java. If an obfuscated
        # method exists, it can only be an override when the compiler/decompiler told us so
        # (@Override) or it explicitly calls super. Without that, a 1-arg void method in an
        # OnClickListener class is just an ordinary helper, not onClick().
        if not m.is_override and not any(
                c.qualifiers and c.qualifiers[0] == "super" for c in m.calls):
            return None
        supers = self._project_supertype_closure(ci)
        supers_lower = [s.lower() for s in supers]
        pcount = len(m.params)
        ret = m.return_type.strip().lower()

        def any_super(needle: str) -> bool:
            return any(needle in s for s in supers_lower)

        if any_super("onclicklistener") and pcount == 1 and ret == "void":
            return "onClick", 0.86, "ui", "implements View.OnClickListener"
        if any_super("onlongclicklistener") and pcount == 1 and ret == "void":
            return "onLongClick", 0.86, "ui", "implements View.OnLongClickListener"
        if any_super("ontouchlistener") and pcount == 2 and ret == "void":
            return "onTouch", 0.84, "ui", "implements View.OnTouchListener"
        if any_super("oncheckedchangelistener") and pcount == 2 and ret == "void":
            return "onCheckedChanged", 0.86, "ui", "implements CompoundButton.OnCheckedChangeListener"
        if any_super("onitemclicklistener") and pcount == 4 and ret == "void":
            return "onItemClick", 0.86, "ui", "implements AdapterView.OnItemClickListener"
        if any_super("textwatcher"):
            if pcount == 4:
                return "onTextChanged", 0.76, "ui", "implements TextWatcher (4-arg callback)"
            if pcount == 1:
                return "afterTextChanged", 0.80, "ui", "implements TextWatcher (1-arg callback)"
        if any_super("runnable") and pcount == 0 and ret == "void":
            return "run", 0.84, "concurrency", "implements Runnable"
        if any_super("callable") and pcount == 0:
            return "call", 0.82, "concurrency", "implements Callable"
        if any_super("comparator") and pcount == 2:
            return "compare", 0.82, "generic", "implements Comparator"
        if any_super("broadcastreceiver") and pcount == 2 and ret == "void":
            return "onReceive", 0.86, "intent", "extends BroadcastReceiver"
        if any_super("service") and any_super("accessibilityservice") and pcount == 1 and ret == "void":
            return "onAccessibilityEvent", 0.88, "accessibility", "extends AccessibilityService"
        if any_super("service") and any_super("notificationlistenerservice") and pcount == 2 and ret == "void":
            return "onNotificationPosted", 0.78, "notification", "extends NotificationListenerService"
        return None

    def _get_set_candidate(self, ci: ClassInfo, m: MethodInfo) -> Optional[Tuple[str, float, str, str]]:
        fields_by_name = {f.name: f for f in ci.fields}
        if m.simple_get_field and m.simple_get_field in fields_by_name and not m.params:
            f = fields_by_name[m.simple_get_field]
            fname = f.suggestion.suggested if f.suggestion else ("" if is_obfuscated_name(f.name, self.aggressive) else f.name)
            if fname:
                return "get" + pascal_case(fname), 0.72, "generic", f"returns field {f.name}" + (f" (suggested {fname})" if f.suggestion else "")
        if m.simple_set_field and m.simple_set_field in fields_by_name and m.params:
            f = fields_by_name[m.simple_set_field]
            fname = f.suggestion.suggested if f.suggestion else ("" if is_obfuscated_name(f.name, self.aggressive) else f.name)
            if fname:
                # builder-style setter that returns this
                if simple_name(m.return_type) == ci.name:
                    return "with" + pascal_case(fname), 0.68, "generic", f"sets field {f.name} and returns this"
                return "set" + pascal_case(fname), 0.72, "generic", f"sets field {f.name}" + (f" (suggested {fname})" if f.suggestion else "")
        return None

    def _string_behavior_candidate(self, ci: ClassInfo, m: MethodInfo) -> Optional[Tuple[str, float, str, str]]:
        for s in m.strings:
            if not s:
                continue
            if URL_RE.search(s):
                return "networkRequest", 0.56, "network", f"contains URL string \"{s[:70]}\""
            up = s.strip().upper()
            if re.match(r"^(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|CREATE\s+TABLE)\b", up):
                return "queryDatabase", 0.58, "database", f"contains SQL string \"{s[:60]}\""
            if s.strip() in ("su", "/system/bin/sh", "sh") or re.search(r"\b(sh\s+-c|chmod|chown|mount\s+-o|pm\s+install)\b", s):
                return "runShellCommand", 0.60, "shell", f"contains shell command fragment \"{s[:60]}\""
            if s.startswith("android.intent.action."):
                return "handleIntentAction", 0.55, "intent", f"contains Intent action \"{s}\""
        return None

    def _suggest_methods_direct(self, ci: ClassInfo) -> None:
        used = {m.name for m in ci.methods if not is_obfuscated_name(m.name, self.aggressive)}
        pending: List[Tuple[MethodInfo, str, float, List[str]]] = []
        for m in ci.methods:
            if m.is_ctor or m.name in SKIP_METHODS or m.name.startswith(("lambda$", "access$")):
                continue
            if not is_obfuscated_name(m.name, self.aggressive):
                continue
            cands: List[Tuple[str, float, str, List[str]]] = []
            # annotation candidates
            for label, conf, cat, ev in self._annotation_candidates(ci, m):
                if label == "jsBridgeMethod" and m.rule_candidates:
                    direct_label = m.rule_candidates[0][0]
                    label = "jsBridge" + pascal_case(direct_label)
                    ev = list(ev) + [f"body: {m.rule_candidates[0][3]}"]
                cands.append((label, conf, cat, ev))
            # Cipher.init(mode).doFinal(...) pattern: infer the direction from the mode argument.
            if any(c.name == "doFinal" and "cipher" in self._call_context(c) for c in m.calls):
                for c in m.calls:
                    if c.name != "init" or "cipher" not in self._call_context(c):
                        continue
                    mode_label = ""
                    if "ENCRYPT_MODE" in c.arg_ids or "1" in c.arg_nums:
                        mode_label = "encryptData"
                    elif "DECRYPT_MODE" in c.arg_ids or "2" in c.arg_nums:
                        mode_label = "decryptData"
                    if mode_label:
                        cands.append((mode_label, 0.90, "crypto",
                                      [f"Cipher.init({mode_label})+doFinal: {c.text}"]))
                        break
            # API call rule candidates
            for label, conf, cat, ev in m.rule_candidates:
                cands.append((label, conf, cat, [ev]))
            # callback signature
            cb = self._callback_candidate(ci, m)
            if cb:
                cands.append((cb[0], cb[1], cb[2], [cb[3]]))
            # getter/setter
            gs = self._get_set_candidate(ci, m)
            if gs:
                cands.append((gs[0], gs[1], gs[2], [gs[3]]))
            # string behavior
            sb = self._string_behavior_candidate(ci, m)
            if sb:
                cands.append((sb[0], sb[1], sb[2], [sb[3]]))
            if not cands:
                continue
            # If there are several distinct high-confidence semantic rules in one method,
            # it is likely a setup/initialization routine rather than just the top rule.
            top_label, top_conf, top_cat, top_ev = max(cands, key=lambda x: x[1])
            high_distinct = []
            seen_labels = set()
            for label, conf, cat, ev in sorted(cands, key=lambda x: -x[1]):
                if conf >= 0.74 and label not in seen_labels:
                    seen_labels.add(label)
                    high_distinct.append((label, conf, cat, ev))
            if len(high_distinct) >= 4 and ci.domain and all(c[2] in ("ui", "intent") for c in high_distinct[:4]):
                label = f"setup{ci.domain}Ui"
                conf = 0.64
                ev = [f"{len(high_distinct)} UI setup clues: " + ", ".join(c[0] for c in high_distinct[:4])]
                cat = "ui"
            else:
                label = top_label
                conf = top_conf
                # aggregate evidence from other candidates with the same label
                ev = []
                for l, c, cat_, e in cands:
                    if l == label:
                        for item in e:
                            if item not in ev:
                                ev.append(item)
                if len(ev) > 1:
                    conf = min(0.95, conf + 0.02 * min(2, len(ev) - 1))
                ev = ev[:4]
                cat = top_cat
            if not label or label == m.name:
                continue
            label = sanitize_java_identifier(label)
            pending.append((m, label, round(conf, 2), ev))

        for m, cand, conf, ev in pending:
            if cand in used:
                final = unique_name(cand, used)
            else:
                final = cand
                used.add(final)
            if final == m.name:
                continue
            m.suggestion = Suggestion(final, conf, ev, "")

    # -- call-graph propagation --------------------------------------------
    def _resolve_target_class(self, ci: ClassInfo, call: Call,
                              caller_method: Optional[MethodInfo] = None) -> Optional[ClassInfo]:
        qs = [q for q in call.qualifiers if q not in ("this", "new")]
        if not qs:
            return ci
        first = qs[0]
        if first == "super":
            sup = simple_name(ci.extends_raw)
            return self._resolve_type_to_project(ci, sup) if sup else None
        if first in ci.file.imports_map:
            fqn = ci.file.imports_map[first]
            if fqn in self.by_fqn:
                return self.by_fqn[fqn]
            return self._resolve_type_to_project(ci, first)
        # Resolve fields / local variables BEFORE global class names: an obfuscated field
        # named `a` very often collides with an obfuscated class named `a` elsewhere in the APK.
        fields = {f.name: f for f in ci.fields}
        if first in fields:
            target = self._resolve_type_to_project(ci, fields[first].type_name)
            if target is not None:
                return target
        if caller_method is not None:
            type_str = caller_method.local_types.get(first)
            if not type_str:
                for ptype, pname in caller_method.params:
                    if pname == first:
                        type_str = ptype
                        break
            if type_str:
                target = self._resolve_type_to_project(ci, type_str)
                if target is not None:
                    return target
        if first in self.by_simple:
            cands = self.by_simple[first]
            for c in cands:
                if c.package == ci.package:
                    return c
            return cands[0] if len(cands) == 1 else None
        return None

    def _target_methods(self, ci: ClassInfo, call: Call,
                        caller_method: Optional[MethodInfo] = None) -> List[MethodInfo]:
        target = self._resolve_target_class(ci, call, caller_method)
        if target is None:
            return []
        return [m for m in target.methods if m.name == call.name and not m.is_ctor]

    def _propagate_calls(self) -> None:
        # Iterate a few rounds: wrappers calling wrappers eventually get a name.
        for _round in range(4):
            changed = False
            for ci in self.classes:
                if not is_obfuscated_name(ci.name, self.aggressive) and not any(
                        is_obfuscated_name(m.name, self.aggressive) for m in ci.methods):
                    continue
                used = {m.name for m in ci.methods if not is_obfuscated_name(m.name, self.aggressive)}
                used.update(m.suggestion.suggested for m in ci.methods if m.suggestion)
                for m in ci.methods:
                    if m.is_ctor or m.suggestion or not is_obfuscated_name(m.name, self.aggressive):
                        continue
                    if m.name in SKIP_METHODS or m.name.startswith(("lambda$", "access$")):
                        continue
                    votes: Counter = Counter()
                    ev_by_label: Dict[str, List[str]] = defaultdict(list)
                    conf_by_label: Dict[str, float] = {}
                    total_calls = len([c for c in m.calls if c.name not in CONTROL_WORDS])
                    recognized = 0
                    for call in m.calls:
                        if call.name in CONTROL_WORDS:
                            continue
                        # do not propagate from super constructor/lifecycle calls
                        if call.qualifiers and call.qualifiers[0] == "super":
                            continue
                        targets = self._target_methods(ci, call, m)
                        for t in targets:
                            if t is m:
                                continue
                            label = ""
                            tconf = 0.0
                            if t.suggestion:
                                label = t.suggestion.suggested
                                tconf = t.suggestion.confidence
                            elif not is_obfuscated_name(t.name, self.aggressive) and len(split_words(t.name)) >= 2:
                                label = t.name
                                tconf = 0.62
                            if not label:
                                continue
                            if label.startswith("delegate"):
                                label = "delegate" + label[len("delegate"):]
                            else:
                                label = "delegate" + pascal_case(label)
                            votes[label] += 1
                            tclass = t.owner.binary_name if t.owner else "?"
                            if len(ev_by_label[label]) < 2:
                                ev_by_label[label].append(f"calls {tclass}#{t.name}" + (f" (suggested {t.suggestion.suggested})" if t.suggestion else ""))
                            conf_by_label[label] = max(conf_by_label.get(label, 0.0), tconf)
                            recognized += 1
                    if not votes or total_calls == 0:
                        continue
                    # Only propagate when delegating is a substantial part of the method.
                    if recognized < max(1, total_calls // 2):
                        continue
                    label, count = votes.most_common(1)[0]
                    conf = round(min(0.62, 0.48 + 0.04 * min(3, count - 1) + 0.06 * conf_by_label.get(label, 0.5)), 2)
                    final = unique_name(label, used)
                    m.suggestion = Suggestion(final, conf, ev_by_label[label][:3], "propagation")
                    changed = True
            if not changed:
                break

    # -- result assembly ----------------------------------------------------
    def preview_fqn(self, ci: ClassInfo) -> str:
        """Suggested binary name, taking renamed outer classes into account."""
        parts: List[str] = []
        cur: Optional[ClassInfo] = ci
        while cur is not None:
            parts.append(cur.suggested_simple)
            cur = cur.outer
        parts.reverse()
        joined = "$".join(parts)
        return f"{ci.package}.{joined}" if ci.package else joined

    def build_results(self) -> Dict[str, object]:
        class_rows: List[Dict[str, object]] = []
        method_rows: List[Dict[str, object]] = []
        field_rows: List[Dict[str, object]] = []
        for ci in sorted(self.classes, key=lambda c: c.binary_name):
            orig_class = ci.binary_name
            sugg_class = self.preview_fqn(ci)
            role = ci.role
            if ci.suggestion:
                class_rows.append({
                    "kind": "class",
                    "original": orig_class,
                    "original_name": ci.name,
                    "suggested": sugg_class,
                    "suggested_name": ci.suggestion.suggested,
                    "confidence": ci.suggestion.confidence,
                    "role": role,
                    "evidence": ci.suggestion.evidence,
                    "file": ci.file.display_path,
                    "line": ci.line,
                })
            for f in sorted(ci.fields, key=lambda x: (x.line, x.name)):
                if not f.suggestion:
                    continue
                field_rows.append({
                    "kind": "field",
                    "original": f"{orig_class}#{f.name}",
                    "owner_original": orig_class,
                    "original_name": f.name,
                    "suggested": f"{sugg_class}#{f.suggestion.suggested}",
                    "owner_suggested": sugg_class,
                    "suggested_name": f.suggestion.suggested,
                    "confidence": f.suggestion.confidence,
                    "evidence": f.suggestion.evidence,
                    "file": ci.file.display_path,
                    "line": f.line,
                })
            for m in sorted(ci.methods, key=lambda x: (x.line, x.name)):
                if m.is_ctor or not m.suggestion:
                    continue
                method_rows.append({
                    "kind": "method",
                    "original": f"{orig_class}#{m.name}",
                    "owner_original": orig_class,
                    "original_name": m.name,
                    "suggested": f"{sugg_class}#{m.suggestion.suggested}",
                    "owner_suggested": sugg_class,
                    "suggested_name": m.suggestion.suggested,
                    "confidence": m.suggestion.confidence,
                    "evidence": m.suggestion.evidence,
                    "file": ci.file.display_path,
                    "line": m.line,
                })

        class_rows.sort(key=lambda r: (-float(r["confidence"]), str(r["original"])))
        method_rows.sort(key=lambda r: (str(r["owner_original"]), -float(r["confidence"]), str(r["original"])))
        field_rows.sort(key=lambda r: (str(r["owner_original"]), -float(r["confidence"]), str(r["original"])))

        obf_classes = [ci for ci in self.classes if is_obfuscated_name(ci.name, self.aggressive)]
        obf_methods = [m for ci in self.classes for m in ci.methods
                       if not m.is_ctor and is_obfuscated_name(m.name, self.aggressive)]
        obf_fields = [f for ci in self.classes for f in ci.fields if is_obfuscated_name(f.name, self.aggressive)]
        return {
            "tool": "apk_unmangler",
            "version": 1,
            "input": self.input_label,
            "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "disclaimer": (
                "These names are inferred by static heuristics. They are NOT the original "
                "developer names and cannot replace a lost ProGuard/R8 mapping.txt. "
                "Use them as navigation hints and verify manually."
            ),
            "summary": {
                "files_analyzed": len(self.files),
                "classes_analyzed": len(self.classes),
                "methods_analyzed": sum(len(c.methods) for c in self.classes),
                "fields_analyzed": sum(len(c.fields) for c in self.classes),
                "obfuscated_classes": len(obf_classes),
                "obfuscated_methods": len(obf_methods),
                "obfuscated_fields": len(obf_fields),
                "class_suggestions": len(class_rows),
                "method_suggestions": len(method_rows),
                "field_suggestions": len(field_rows),
                "parse_errors": self.errors[:20],
            },
            "mappings": {
                "classes": class_rows,
                "methods": method_rows,
                "fields": field_rows,
            },
            "unresolved": {
                "classes": sorted(ci.binary_name for ci in obf_classes if not ci.suggestion),
                "methods": sorted(f"{ci.binary_name}#{m.name}" for ci in self.classes for m in ci.methods
                                  if not m.is_ctor and is_obfuscated_name(m.name, self.aggressive) and not m.suggestion),
                "fields": sorted(f"{ci.binary_name}#{f.name}" for ci in self.classes for f in ci.fields
                                 if is_obfuscated_name(f.name, self.aggressive) and not f.suggestion),
            },
        }


# ---------------------------------------------------------------------------
# Output writers / CLI
# ---------------------------------------------------------------------------


def analyze_and_write(src_root: Path | str, input_label: str, out_dir: Path | str,
                      aggressive: bool = False, min_confidence: float = 0.0,
                      exclude_packages: Sequence[str] = ()) -> Dict[str, object]:
    """Analyze a JADX source tree and write JSON/CSV/Markdown outputs.

    This is the programmatic entry point used by xapk_tool.py's `unmangle` command.
    Returns the result dict (with summary counts already updated for the confidence filter).
    """
    analyzer = Analyzer(Path(src_root), input_label, aggressive=aggressive,
                        exclude_packages=exclude_packages)
    analyzer.analyze()
    result = analyzer.build_results()
    write_outputs(result, Path(out_dir), min_confidence=min_confidence)
    return result


def write_outputs(result: Dict[str, object], out_dir: Path, min_confidence: float = 0.0) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    mappings = result["mappings"]  # type: ignore[index]
    for kind in ("classes", "methods", "fields"):
        mappings[kind] = [r for r in mappings[kind] if float(r["confidence"]) >= min_confidence]  # type: ignore[index]
    result["summary"]["class_suggestions"] = len(mappings["classes"])  # type: ignore[index]
    result["summary"]["method_suggestions"] = len(mappings["methods"])  # type: ignore[index]
    result["summary"]["field_suggestions"] = len(mappings["fields"])  # type: ignore[index]

    (out_dir / "pseudo_mapping.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    with (out_dir / "pseudo_mapping.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["kind", "original", "suggested", "confidence", "file", "line", "evidence"])
        for kind in ("classes", "methods", "fields"):
            for row in mappings[kind]:  # type: ignore[index]
                writer.writerow([
                    row["kind"], row["original"], row["suggested"], row["confidence"],
                    row["file"], row["line"], " | ".join(row["evidence"]),
                ])

    write_markdown_report(result, out_dir / "report.md")


def _md_escape(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def write_markdown_report(result: Dict[str, object], path: Path) -> None:
    s = result["summary"]  # type: ignore[index]
    mappings = result["mappings"]  # type: ignore[index]
    lines: List[str] = []
    lines.append("# APK pseudo-mapping report")
    lines.append("")
    lines.append(f"- Input: `{result['input']}`")
    lines.append(f"- Generated: {result['generated_at']}")
    lines.append(f"- Files analyzed: {s['files_analyzed']}")
    lines.append(f"- Classes / methods / fields analyzed: {s['classes_analyzed']} / {s['methods_analyzed']} / {s['fields_analyzed']}")
    lines.append(f"- Obfuscated classes / methods / fields: {s['obfuscated_classes']} / {s['obfuscated_methods']} / {s['obfuscated_fields']}")
    lines.append(f"- Suggestions produced: {len(mappings['classes'])} classes, {len(mappings['methods'])} methods, {len(mappings['fields'])} fields")
    lines.append("")
    lines.append(f"> **Important:** {result['disclaimer']}")
    lines.append("")
    lines.append("Confidence is a heuristic score, not a probability. `delegate...` names mean the method mainly")
    lines.append("forwards to another named method; `App...` names are low-confidence fallbacks where only the")
    lines.append("Android component type was clear.")
    lines.append("")
    lines.append("## Inferred classes")
    lines.append("")
    lines.append("| Original | Suggested | Conf. | Role | Evidence |")
    lines.append("|---|---|---:|---|---|")
    for row in mappings["classes"]:
        ev = "; ".join(row["evidence"])
        lines.append(f"| `{_md_escape(row['original'])}` | `{_md_escape(row['suggested'])}` | {row['confidence']:.2f} | {_md_escape(row['role'])} | {_md_escape(ev)[:260]} |")
    lines.append("")

    # group methods and fields by owner original
    by_owner_methods: Dict[str, List[Dict[str, object]]] = defaultdict(list)
    for row in mappings["methods"]:
        by_owner_methods[str(row["owner_original"])].append(row)
    by_owner_fields: Dict[str, List[Dict[str, object]]] = defaultdict(list)
    for row in mappings["fields"]:
        by_owner_fields[str(row["owner_original"])].append(row)

    class_map = {str(r["original"]): r for r in mappings["classes"]}
    owners = sorted(set(by_owner_methods) | set(by_owner_fields))
    lines.append("## Inferred methods and fields")
    lines.append("")
    if not owners:
        lines.append("_No method or field suggestions above the threshold._")
        lines.append("")
    for owner in owners:
        cls_row = class_map.get(owner)
        title = f"### `{owner}`"
        if cls_row:
            title += f"  →  `{cls_row['suggested']}`"
        lines.append(title)
        lines.append("")
        if cls_row:
            lines.append(f"_Class confidence {cls_row['confidence']:.2f}: {'; '.join(cls_row['evidence'])[:300]}_")
            lines.append("")
        mrows = by_owner_methods.get(owner, [])
        if mrows:
            lines.append("| Method | Suggested | Conf. | Evidence |")
            lines.append("|---|---|---:|---|")
            for row in mrows:
                ev = "; ".join(row["evidence"])
                lines.append(f"| `{_md_escape(row['original_name'])}` | `{_md_escape(row['suggested_name'])}` | {row['confidence']:.2f} | {_md_escape(ev)[:260]} |")
            lines.append("")
        frows = by_owner_fields.get(owner, [])
        if frows:
            lines.append("| Field | Suggested | Conf. | Evidence |")
            lines.append("|---|---|---:|---|")
            for row in frows:
                ev = "; ".join(row["evidence"])
                lines.append(f"| `{_md_escape(row['original_name'])}` | `{_md_escape(row['suggested_name'])}` | {row['confidence']:.2f} | {_md_escape(ev)[:260]} |")
            lines.append("")

    unresolved = result.get("unresolved", {})  # type: ignore[assignment]
    lines.append("## What could not be inferred")
    lines.append("")
    lines.append(f"- Classes: {len(unresolved.get('classes', []))}")
    lines.append(f"- Methods: {len(unresolved.get('methods', []))}")
    lines.append(f"- Fields: {len(unresolved.get('fields', []))}")
    lines.append("")
    lines.append("Unresolved identifiers either had no distinctive behavior or their behavior only")
    lines.append("delegates to code the script could not resolve. Review them manually, or combine this")
    lines.append("output with dynamic analysis (Frida/logcat/network traces) for stronger naming.")
    lines.append("")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def find_jadx(explicit: Optional[str]) -> Optional[str]:
    if explicit:
        return explicit if (Path(explicit).exists() or shutil.which(explicit)) else None
    return shutil.which("jadx")


def decompile_with_jadx(input_path: Path, jadx_bin: str) -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="apk_unmangler_jadx_"))
    cmd = [jadx_bin, "-d", str(tmp), "--show-bad-code", "--no-res", str(input_path)]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=1800)
    except (OSError, subprocess.TimeoutExpired) as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError(f"failed to run jadx: {exc}")
    if proc.returncode != 0 and not any(tmp.rglob("*.java")):
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError("jadx failed:\n" + proc.stdout[-3000:])
    return tmp


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Infer semantic pseudo-names for obfuscated classes/methods/fields from JADX-decompiled Java or an APK.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  jadx -d out app.apk && python3 apk_unmangler.py out -o report\n"
            "  python3 apk_unmangler.py app.apk -o report --jadx /opt/jadx/bin/jadx\n"
        ),
    )
    parser.add_argument("input", help="JADX output directory, or an APK/DEX/JAR (requires jadx)")
    parser.add_argument("-o", "--out", default="unmangled_report", help="output directory (default: unmangled_report)")
    parser.add_argument("--jadx", help="path to jadx executable when INPUT is an APK/DEX/JAR")
    parser.add_argument("--aggressive", action="store_true", help="also treat 3-4 letter consonant-only names as obfuscated")
    parser.add_argument("--min-confidence", type=float, default=0.0, help="only write suggestions with at least this confidence (0-1)")
    parser.add_argument("--exclude-package", action="append", default=[], metavar="PREFIX", help="skip Java files under this package prefix (repeatable)")
    parser.add_argument("--quiet", action="store_true", help="suppress progress output")
    args = parser.parse_args(argv)

    input_path = Path(args.input).expanduser().resolve()
    if not input_path.exists():
        print(f"error: input not found: {input_path}", file=sys.stderr)
        return 2

    tmp_dir: Optional[Path] = None
    try:
        if input_path.is_dir():
            src_root = input_path
        else:
            jadx_bin = find_jadx(args.jadx)
            if not jadx_bin:
                print(
                    "error: input is not a directory. To analyze an APK directly, install jadx or pass --jadx, "
                    "or run `jadx -d out app.apk` yourself and pass `out` as the input directory.",
                    file=sys.stderr,
                )
                return 2
            if not args.quiet:
                print(f"[*] Decompiling {input_path.name} with jadx ...", file=sys.stderr)
            tmp_dir = decompile_with_jadx(input_path, jadx_bin)
            src_root = tmp_dir

        java_count = sum(1 for _ in src_root.rglob("*.java"))
        if java_count == 0:
            print(f"error: no .java files found under {src_root}. Is this a JADX decompiled output directory?", file=sys.stderr)
            return 2
        if not args.quiet:
            print(f"[*] Scanning {java_count} Java file(s) under {src_root} ...", file=sys.stderr)
        analyzer = Analyzer(src_root, str(input_path), aggressive=args.aggressive, exclude_packages=args.exclude_package)
        analyzer.analyze()
        result = analyzer.build_results()
        # capture all counts before threshold filtering for the console summary
        summaries = result["summary"]
        out_dir = Path(args.out).expanduser().resolve()
        write_outputs(result, out_dir, min_confidence=args.min_confidence)
        if not args.quiet:
            print(
                f"[+] Analyzed {summaries['files_analyzed']} file(s), {summaries['classes_analyzed']} class(es), "
                f"{summaries['methods_analyzed']} method(s), {summaries['fields_analyzed']} field(s).",
                file=sys.stderr,
            )
            print(
                f"[+] Obfuscated identifiers: {summaries['obfuscated_classes']} classes, "
                f"{summaries['obfuscated_methods']} methods, {summaries['obfuscated_fields']} fields.",
                file=sys.stderr,
            )
            print(
                f"[+] Suggestions written: {summaries['class_suggestions']} classes, "
                f"{summaries['method_suggestions']} methods, {summaries['field_suggestions']} fields.",
                file=sys.stderr,
            )
            print(f"[+] Output: {out_dir}", file=sys.stderr)
            print("    - pseudo_mapping.json", file=sys.stderr)
            print("    - pseudo_mapping.csv", file=sys.stderr)
            print("    - report.md", file=sys.stderr)
        return 0
    except Exception as exc:  # noqa: BLE001 - clean CLI error instead of a traceback for expected failures
        print(f"error: {exc}", file=sys.stderr)
        if os.environ.get("APK_UNMANGLER_DEBUG"):
            raise
        return 1
    finally:
        if tmp_dir is not None:
            shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
