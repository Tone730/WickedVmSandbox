"""yara_lite.py — A pure-Python YARA-rule subset evaluator.

Supports enough of YARA syntax for useful triage:

  rule MyRule : tag1 tag2 {
      meta:
          author = "dj"
          description = "catches X"
      strings:
          $s1 = "plain string"
          $s2 = "case insensitive" nocase
          $hex = { 48 65 6C ?? 6F }           // hex pattern, ?? wildcard
          $re = /regex.*pattern/i             // regex, /i = case insensitive
      condition:
          any of them
          // or: $s1 and ($s2 or $hex)
          // or: all of them
          // or: 2 of ($s*)
  }

Not supported (yet): imports, file-size conditions, modifiers like wide/
xor, filesize/entrypoint/file offset operators, loop expressions. That's
fine: this is for the 80% of rules that are just "match these strings".

No dependencies. Never raises from the public API (`scan_file`, `load_rules`):
parse errors become a ValueError the caller catches. Match errors become
empty match lists.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Tuple

MAX_BYTES = 64 * 1024 * 1024  # 64 MiB scan cap


# ---------- AST / dataclass-style structures ----------

class YaraRule:
    __slots__ = ("name", "tags", "meta", "strings", "condition_tokens")

    def __init__(self, name: str, tags: List[str], meta: Dict[str, str],
                 strings: List["YaraString"], condition_tokens: List[str]):
        self.name = name
        self.tags = tags
        self.meta = meta
        self.strings = strings
        self.condition_tokens = condition_tokens


class YaraString:
    __slots__ = ("identifier", "kind", "value", "nocase", "regex_flags")

    def __init__(self, identifier: str, kind: str, value: Any,
                 nocase: bool = False, regex_flags: int = 0):
        # kind in {"text", "hex", "regex"}
        self.identifier = identifier  # e.g. "$s1"
        self.kind = kind
        self.value = value  # str for text, list[Optional[int]] for hex, compiled re for regex
        self.nocase = nocase
        self.regex_flags = regex_flags


# ---------- Parser ----------

_RULE_RE = re.compile(
    r"rule\s+([A-Za-z_][A-Za-z_0-9]*)\s*(?::\s*([^\{]+?)\s*)?\{",
    re.MULTILINE,
)


def _strip_comments(text: str) -> str:
    # Remove // line comments and /* block */ comments, without touching string literals.
    out: List[str] = []
    i, n = 0, len(text)
    in_str = False
    in_line_c = False
    in_block_c = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line_c:
            if ch == "\n":
                in_line_c = False
                out.append(ch)
            i += 1
            continue
        if in_block_c:
            if ch == "*" and nxt == "/":
                in_block_c = False
                i += 2
            else:
                i += 1
            continue
        if in_str:
            if ch == "\\" and nxt:
                out.append(ch)
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            out.append(ch)
            i += 1
            continue
        # not in any of the above
        if ch == "/" and nxt == "/":
            in_line_c = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_c = True
            i += 2
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_matching_brace(text: str, start: int) -> int:
    """Given `text[start] == '{'`, find the index of the matching '}'."""
    depth = 0
    in_str = False
    in_regex = False
    i = start
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_str:
            if ch == "\\" and nxt:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if in_regex:
            if ch == "\\" and nxt:
                i += 2
                continue
            if ch == "/":
                in_regex = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "/" and nxt not in ("/", "*") and depth > 0:
            in_regex = True
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unterminated rule body (unmatched '{')")


def _parse_string_line(ident: str, rhs: str) -> YaraString:
    rhs = rhs.strip()
    # Detect trailing modifiers (nocase, etc.)
    nocase = False
    mod_match = re.search(r"\s+(nocase|ascii|wide|fullword)\b(?:\s+(nocase|ascii|wide|fullword)\b)*\s*$", rhs)
    if mod_match:
        mods = mod_match.group(0).split()
        nocase = "nocase" in mods
        rhs = rhs[: mod_match.start()].rstrip()

    if rhs.startswith('"'):
        # text string — find matching closing quote
        end = -1
        esc = False
        for i in range(1, len(rhs)):
            c = rhs[i]
            if esc:
                esc = False
                continue
            if c == "\\":
                esc = True
                continue
            if c == '"':
                end = i
                break
        if end < 0:
            raise ValueError(f"unterminated string literal for {ident}")
        raw = rhs[1:end]
        # Unescape basic sequences
        value = (raw.replace(r"\\", "\\")
                    .replace(r"\"", '"')
                    .replace(r"\n", "\n")
                    .replace(r"\r", "\r")
                    .replace(r"\t", "\t")
                    .replace(r"\0", "\x00"))
        return YaraString(ident, "text", value, nocase=nocase)

    if rhs.startswith("{") and rhs.rstrip().endswith("}"):
        # hex pattern
        body = rhs.strip()[1:-1]
        tokens: List[Optional[int]] = []
        for tok in body.split():
            if tok == "??":
                tokens.append(None)
            elif len(tok) == 2 and all(c in "0123456789abcdefABCDEF?" for c in tok):
                if "?" in tok:
                    # half-wildcard byte — treat as full wildcard (conservative)
                    tokens.append(None)
                else:
                    tokens.append(int(tok, 16))
            elif tok == "}":
                break
            else:
                raise ValueError(f"invalid hex token {tok!r} for {ident}")
        if not tokens:
            raise ValueError(f"empty hex pattern for {ident}")
        return YaraString(ident, "hex", tokens)

    if rhs.startswith("/"):
        # regex — find closing slash and optional flags
        end = -1
        esc = False
        for i in range(1, len(rhs)):
            c = rhs[i]
            if esc:
                esc = False
                continue
            if c == "\\":
                esc = True
                continue
            if c == "/":
                end = i
                break
        if end < 0:
            raise ValueError(f"unterminated regex for {ident}")
        pattern = rhs[1:end]
        flag_chars = rhs[end + 1:].strip()
        flags = 0
        if "i" in flag_chars or nocase:
            flags |= re.IGNORECASE
        if "s" in flag_chars:
            flags |= re.DOTALL
        try:
            compiled = re.compile(pattern.encode("utf-8", "replace"), flags)
        except re.error as e:
            raise ValueError(f"invalid regex for {ident}: {e}")
        return YaraString(ident, "regex", compiled, nocase=nocase, regex_flags=flags)

    raise ValueError(f"unknown string syntax for {ident}: {rhs[:40]!r}")


def _parse_rule_body(body: str, name: str) -> Tuple[Dict[str, str], List[YaraString], List[str]]:
    """Parse the text between the rule's braces. Returns (meta, strings, condition_tokens)."""
    meta: Dict[str, str] = {}
    strings: List[YaraString] = []
    condition_text = ""

    # Split the body into sections by finding the section keywords
    sections = {}  # name -> text
    section_order = ("meta", "strings", "condition")
    section_positions = []
    for sec in section_order:
        m = re.search(rf"\b{sec}\s*:", body)
        if m:
            section_positions.append((m.start(), m.end(), sec))
    section_positions.sort()
    for i, (start, content_start, sec) in enumerate(section_positions):
        end = section_positions[i + 1][0] if i + 1 < len(section_positions) else len(body)
        sections[sec] = body[content_start:end].strip()

    # meta section
    if "meta" in sections:
        for line in sections["meta"].splitlines():
            line = line.strip()
            if not line:
                continue
            m = re.match(r"([A-Za-z_][A-Za-z_0-9]*)\s*=\s*(.+)$", line)
            if m:
                key = m.group(1)
                raw = m.group(2).strip()
                if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
                    raw = raw[1:-1]
                elif raw in ("true", "false"):
                    pass
                meta[key] = raw

    # strings section — tricky because hex braces can contain newlines
    if "strings" in sections:
        text = sections["strings"]
        # Scan for `$ident = ...` entries. A string RHS continues until the next
        # `$ident =` or the end.
        entry_re = re.compile(r"(\$[A-Za-z_][A-Za-z_0-9]*)\s*=")
        positions = [(m.start(), m.group(1)) for m in entry_re.finditer(text)]
        for i, (pos, ident) in enumerate(positions):
            end = positions[i + 1][0] if i + 1 < len(positions) else len(text)
            rhs = text[pos + len(ident):end].strip()
            if rhs.startswith("="):
                rhs = rhs[1:].strip()
            strings.append(_parse_string_line(ident, rhs))

    # condition section
    if "condition" in sections:
        condition_text = sections["condition"].strip()
    else:
        raise ValueError(f"rule {name} has no condition")

    # Tokenize the condition — we keep it as a list of tokens for later evaluation
    condition_tokens = _tokenize_condition(condition_text)

    return meta, strings, condition_tokens


_COND_TOKEN = re.compile(
    r"\$[A-Za-z_][A-Za-z_0-9]*\*?|[A-Za-z_][A-Za-z_0-9]*|\d+|[(),]|\S"
)


def _tokenize_condition(text: str) -> List[str]:
    tokens: List[str] = []
    for m in _COND_TOKEN.finditer(text):
        tok = m.group(0)
        if tok.strip():
            tokens.append(tok)
    return tokens


def load_rules(text: str) -> List[YaraRule]:
    """Parse a YARA-rule text blob into a list of YaraRule. Raises ValueError on syntax errors."""
    text = _strip_comments(text)
    rules: List[YaraRule] = []
    i = 0
    while True:
        m = _RULE_RE.search(text, i)
        if not m:
            break
        name = m.group(1)
        tags_str = m.group(2) or ""
        tags = [t for t in tags_str.split() if t]
        brace_open = m.end() - 1  # position of '{'
        brace_close = _find_matching_brace(text, brace_open)
        body = text[brace_open + 1:brace_close]
        meta, strings, cond_tokens = _parse_rule_body(body, name)
        rules.append(YaraRule(name, tags, meta, strings, cond_tokens))
        i = brace_close + 1
    return rules


def load_rules_from_file(path: str) -> List[YaraRule]:
    with open(path, encoding="utf-8", errors="replace") as f:
        return load_rules(f.read())


# ---------- Matching ----------

def _match_text(data: bytes, value: str, nocase: bool) -> List[int]:
    needle = value.encode("utf-8", "replace")
    if not needle:
        return []
    offsets: List[int] = []
    if nocase:
        hay = data.lower()
        needle = needle.lower()
    else:
        hay = data
    i = 0
    while True:
        j = hay.find(needle, i)
        if j < 0:
            break
        offsets.append(j)
        i = j + 1
    return offsets


def _match_hex(data: bytes, pattern: List[Optional[int]]) -> List[int]:
    """Find offsets where the (possibly-wildcarded) hex pattern matches."""
    if not pattern:
        return []
    plen = len(pattern)
    dlen = len(data)
    if plen > dlen:
        return []
    offsets: List[int] = []
    # Find the first non-wildcard byte to anchor the scan
    anchor_idx = next((i for i, b in enumerate(pattern) if b is not None), -1)
    if anchor_idx < 0:
        # All wildcards — would match everywhere; treat as non-match (pointless pattern)
        return []
    anchor_byte = bytes([pattern[anchor_idx]])
    i = 0
    while i <= dlen - plen:
        j = data.find(anchor_byte, i + anchor_idx, dlen - (plen - anchor_idx - 1))
        if j < 0:
            break
        start = j - anchor_idx
        # Check the full pattern
        ok = True
        for k, want in enumerate(pattern):
            if want is None:
                continue
            if data[start + k] != want:
                ok = False
                break
        if ok:
            offsets.append(start)
        i = j + 1
    return offsets


def _match_regex(data: bytes, compiled) -> List[int]:
    return [m.start() for m in compiled.finditer(data)]


def _find_matches_for_string(data: bytes, ys: YaraString) -> List[int]:
    try:
        if ys.kind == "text":
            return _match_text(data, ys.value, ys.nocase)
        if ys.kind == "hex":
            return _match_hex(data, ys.value)
        if ys.kind == "regex":
            return _match_regex(data, ys.value)
    except Exception:
        return []
    return []


# ---------- Condition evaluator ----------

class _CondEval:
    """Evaluates a token stream like: any of them | $s1 and ($s2 or $s3) | 2 of ($s*)"""

    def __init__(self, tokens: List[str], match_map: Dict[str, List[int]],
                 all_idents: Optional[List[str]] = None):
        self.tokens = tokens
        self.pos = 0
        self.matches = match_map  # identifier (without $) -> list of offsets
        # Complete set of string identifiers declared in the rule (without $).
        # Used to resolve "them" in conditions like "all of them" correctly:
        # we need every declared string to have matched, not just every
        # already-matched string.
        self.all_idents = list(all_idents) if all_idents else list(match_map.keys())

    def _peek(self) -> Optional[str]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self) -> str:
        t = self.tokens[self.pos]
        self.pos += 1
        return t

    def _ident_has_match(self, ident: str) -> bool:
        """ident like 's1' (no $); wildcard 's*' matches any $s-prefixed identifier."""
        if ident.endswith("*"):
            prefix = ident[:-1]
            return any(k.startswith(prefix) and self.matches.get(k) for k in self.matches)
        return bool(self.matches.get(ident))

    def _ident_list_expansion(self, ident: str) -> List[str]:
        if ident.endswith("*"):
            prefix = ident[:-1]
            return [k for k in self.all_idents if k.startswith(prefix)]
        return [ident]

    def _parse_expr(self) -> bool:
        return self._parse_or()

    def _parse_or(self) -> bool:
        left = self._parse_and()
        while self._peek() == "or":
            self._consume()
            right = self._parse_and()
            left = left or right
        return left

    def _parse_and(self) -> bool:
        left = self._parse_not()
        while self._peek() == "and":
            self._consume()
            right = self._parse_not()
            left = left and right
        return left

    def _parse_not(self) -> bool:
        if self._peek() == "not":
            self._consume()
            return not self._parse_not()
        return self._parse_primary()

    def _parse_primary(self) -> bool:
        tok = self._peek()
        if tok is None:
            return False
        if tok == "(":
            self._consume()
            val = self._parse_expr()
            if self._peek() == ")":
                self._consume()
            return val
        if tok.startswith("$"):
            ident = self._consume()[1:]
            return self._ident_has_match(ident)
        # "any of them", "all of them", "N of them/($s*)"
        if tok == "any":
            self._consume()
            if self._peek() == "of":
                self._consume()
                return self._parse_set_ref(require=1)
            return False
        if tok == "all":
            self._consume()
            if self._peek() == "of":
                self._consume()
                return self._parse_set_ref(require="all")
            return False
        if tok.isdigit():
            n = int(self._consume())
            if self._peek() == "of":
                self._consume()
                return self._parse_set_ref(require=n)
            return n != 0
        # Unknown token — skip
        self._consume()
        return False

    def _parse_set_ref(self, require) -> bool:
        tok = self._peek()
        if tok is None:
            return False
        if tok == "them":
            self._consume()
            set_idents = list(self.all_idents)
        elif tok == "(":
            self._consume()
            set_idents: List[str] = []
            while self._peek() is not None and self._peek() != ")":
                t = self._consume()
                if t == ",":
                    continue
                if t.startswith("$"):
                    set_idents.extend(self._ident_list_expansion(t[1:]))
            if self._peek() == ")":
                self._consume()
        else:
            return False
        hits = sum(1 for ident in set_idents if self._ident_has_match(ident))
        if require == "all":
            return hits == len(set_idents) and hits > 0
        return hits >= int(require)

    def run(self) -> bool:
        try:
            return self._parse_expr()
        except Exception:
            return False


def scan_file(path: str, rules: List[YaraRule]) -> List[Dict[str, Any]]:
    """Return a list of {'rule': name, 'tags': [...], 'meta': {...}, 'string_matches': {id: [offsets...]}}."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            data = f.read(min(size, MAX_BYTES))
    except OSError:
        return []

    results: List[Dict[str, Any]] = []
    for rule in rules:
        match_map: Dict[str, List[int]] = {}
        for ys in rule.strings:
            ident = ys.identifier[1:]  # strip '$'
            offsets = _find_matches_for_string(data, ys)
            if offsets:
                match_map[ident] = offsets
        all_idents = [ys.identifier[1:] for ys in rule.strings]
        cond = _CondEval(list(rule.condition_tokens), match_map, all_idents)
        if cond.run():
            # Cap offsets shown per string for output sanity
            capped = {k: v[:20] for k, v in match_map.items()}
            results.append({
                "rule": rule.name,
                "tags": list(rule.tags),
                "meta": dict(rule.meta),
                "string_matches": capped,
            })
    return results


def render_scan_results(path: str, results: List[Dict[str, Any]]) -> str:
    """Format scan_file output as text."""
    lines: List[str] = [f"YARA-lite scan of {path}"]
    if not results:
        lines.append("  no rules matched")
        return "\n".join(lines)
    for r in results:
        tag_str = (" [" + ",".join(r["tags"]) + "]") if r["tags"] else ""
        lines.append("")
        lines.append(f"MATCH: {r['rule']}{tag_str}")
        for k, v in r["meta"].items():
            lines.append(f"  meta: {k} = {v}")
        for ident, offsets in r["string_matches"].items():
            off_str = ", ".join(f"0x{o:x}" for o in offsets[:5])
            more = "" if len(offsets) <= 5 else f" (+{len(offsets) - 5} more)"
            lines.append(f"  ${ident}: {len(offsets)} hits at {off_str}{more}")
    return "\n".join(lines)
