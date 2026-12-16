"""Pure-Python regex recursive-descent AST parser, ReDoS analyzer, rewrite advisor, and safe tester.

Stdlib-only (Python 3.10+): uses zero private stdlib internals and zero third-party packages.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_MAX_PATTERN_LEN = 2000
MAX_PARSE_DEPTH = 64
MAX_QUANTIFIER_VALUE = 1_000_000
MAX_QUANTIFIER_DIGITS = 9
EXCESSIVE_QUANTIFIER_MEDIUM = 1_000
EXCESSIVE_QUANTIFIER_HIGH = 10_000
MAX_NESTED_FIXED_EXPANSION = 100_000
MAX_FIXED_LENGTH_CAP = 10_000_000
SAFE_TEST_RISK_LIMIT = 70
MAX_TEST_INPUT_BYTES = 16 * 1024
MAX_TEST_SAMPLES = 50
MAX_MATCHES_PER_SAMPLE = 50
DEFAULT_TEST_TIMEOUT_MS = 1000
MIN_TEST_TIMEOUT_MS = 50
MAX_TEST_TIMEOUT_MS = 5000

_WORKER_PATH = Path(__file__).resolve().parent / "_regex_worker.py"
_WORKER_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
)

ALL_ASCII_MASK = (1 << 128) - 1


def _mask_from_chars(chars: str) -> int:
    mask = 0
    for ch in chars:
        code = ord(ch)
        if code < 128:
            mask |= 1 << code
    return mask


def _mask_from_range(start_code: int, end_code: int) -> int:
    lo = max(0, min(start_code, end_code))
    hi = min(127, max(start_code, end_code))
    if lo > hi:
        return 0
    return ((1 << (hi - lo + 1)) - 1) << lo


DIGIT_MASK = _mask_from_range(ord("0"), ord("9"))
LOWER_MASK = _mask_from_range(ord("a"), ord("z"))
UPPER_MASK = _mask_from_range(ord("A"), ord("Z"))
WORD_MASK = DIGIT_MASK | UPPER_MASK | LOWER_MASK | (1 << ord("_"))
SPACE_MASK = _mask_from_chars(" \t\n\r\f\v")
NEWLINE_MASK = 1 << ord("\n")


@dataclass(frozen=True)
class CharSet:
    """Compact ASCII bitmask + non-ASCII flag for O(1) character-set overlap checks."""

    ascii_mask: int
    non_ascii: bool = False

    def union(self, other: CharSet) -> CharSet:
        return CharSet(self.ascii_mask | other.ascii_mask, self.non_ascii or other.non_ascii)

    def overlaps(self, other: CharSet) -> bool:
        return bool(self.ascii_mask & other.ascii_mask) or (self.non_ascii and other.non_ascii)

    def is_subset_of(self, other: CharSet) -> bool:
        ascii_sub = (self.ascii_mask & ~other.ascii_mask) == 0
        non_ascii_sub = (not self.non_ascii) or other.non_ascii
        return ascii_sub and non_ascii_sub

    def inverted(self) -> CharSet:
        return CharSet((~self.ascii_mask) & ALL_ASCII_MASK, not self.non_ascii)

    def case_folded(self) -> CharSet:
        low = self.ascii_mask & LOWER_MASK
        up = self.ascii_mask & UPPER_MASK
        return CharSet(self.ascii_mask | (low >> 32) | (up << 32), self.non_ascii)

    def is_empty(self) -> bool:
        return self.ascii_mask == 0 and not self.non_ascii


EMPTY_CHARSET = CharSet(0, False)
DOT_CHARSET = CharSet(ALL_ASCII_MASK & ~NEWLINE_MASK, True)
DOTALL_CHARSET = CharSet(ALL_ASCII_MASK, True)
SHORTHAND_CHARSETS: dict[str, CharSet] = {
    "d": CharSet(DIGIT_MASK, False),
    "D": CharSet(ALL_ASCII_MASK & ~DIGIT_MASK, True),
    "w": CharSet(WORD_MASK, True),
    "W": CharSet(ALL_ASCII_MASK & ~WORD_MASK, True),
    "s": CharSet(SPACE_MASK, True),
    "S": CharSet(ALL_ASCII_MASK & ~SPACE_MASK, True),
}

CONTROL_ESCAPE_CHARS: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "f": "\f",
    "v": "\v",
    "a": "\a",
}


class RegexParseError(ValueError):
    """Raised when a regex pattern cannot be parsed structurally or exceeds resource limits."""

    def __init__(self, message: str, position: int = 0, code: str = "INVALID_REGEX") -> None:
        super().__init__(message)
        self.message = message
        self.position = position
        self.code = code


VALID_DIALECTS: tuple[str, ...] = ("python", "javascript", "pcre", "re2")

_BACKTRACKING_FINDING_CODES: frozenset[str] = frozenset(
    {
        "NESTED_QUANTIFIER",
        "OVERLAPPING_ALTERNATION",
        "ADJACENT_AMBIGUOUS_QUANTIFIERS",
        "QUANTIFIED_BACKREFERENCE",
        "MULTIPLE_UNBOUNDED_WILDCARDS",
    }
)


class InvalidFlagsError(ValueError):
    """Raised when an unsupported regex flag character is provided."""


class InvalidDialectError(ValueError):
    """Raised when an unsupported regex engine dialect is provided."""


@dataclass(frozen=True)
class ASTNode:
    start: int
    end: int


@dataclass(frozen=True)
class Alternation(ASTNode):
    branches: tuple[SequenceNode, ...]


@dataclass(frozen=True)
class SequenceNode(ASTNode):
    items: tuple[ASTNode, ...]


@dataclass(frozen=True)
class Group(ASTNode):
    body: ASTNode
    kind: str
    index: int | None
    name: str | None
    flags: str


@dataclass(frozen=True)
class Quantifier(ASTNode):
    child: ASTNode
    min_repeat: int
    max_repeat: int | None
    lazy: bool
    possessive: bool
    raw: str


@dataclass(frozen=True)
class CharClass(ASTNode):
    negated: bool
    charset: CharSet
    raw: str
    has_ranges: bool


@dataclass(frozen=True)
class Literal(ASTNode):
    value: str


@dataclass(frozen=True)
class Dot(ASTNode):
    pass


@dataclass(frozen=True)
class Escape(ASTNode):
    code: str
    kind: str
    raw: str
    target_group: int | str | None = None


@dataclass(frozen=True)
class Anchor(ASTNode):
    symbol: str


@dataclass(frozen=True)
class InlineFlags(ASTNode):
    flags: str
    raw: str


@dataclass(frozen=True)
class CommentNode(ASTNode):
    text: str


@dataclass(frozen=True)
class ParsedRegex:
    pattern: str
    root: ASTNode
    group_count: int
    named_groups: dict[str, int]
    group_nodes: dict[int, Group]
    max_nesting_depth: int


def _apply_inline_flag_delta(
    flags_spec: str,
    *,
    dotall: bool,
    ignorecase: bool,
    verbose: bool,
) -> tuple[bool, bool, bool]:
    """Apply an inline flags string such as ``'ix-s'`` to active flag booleans."""
    enabling = True
    for ch in flags_spec:
        if ch == "-":
            enabling = False
            continue
        if ch == "s":
            dotall = enabling
        elif ch == "i":
            ignorecase = enabling
        elif ch == "x":
            verbose = enabling
    return dotall, ignorecase, verbose


class RegexParser:
    """Zero-dependency recursive-descent parser for standard regex syntax."""

    def __init__(
        self,
        pattern: str,
        max_depth: int = MAX_PARSE_DEPTH,
        *,
        verbose: bool = False,
    ) -> None:
        self.pattern = pattern
        self.length = len(pattern)
        self.pos = 0
        self.max_depth = max_depth
        self.verbose = verbose
        self.depth = 0
        self.max_seen_depth = 0
        self.group_count = 0
        self.named_groups: dict[str, int] = {}
        self.group_nodes: dict[int, Group] = {}

    def _skip_verbose_trivia(self) -> None:
        """Skip unescaped whitespace and ``#...`` line comments when VERBOSE mode is active."""
        if not self.verbose:
            return
        while self.pos < self.length:
            ch = self.pattern[self.pos]
            if ch in " \t\n\r\f\v":
                self.pos += 1
                continue
            if ch == "#":
                nl = self.pattern.find("\n", self.pos + 1)
                self.pos = self.length if nl == -1 else nl + 1
                continue
            break

    def parse(self) -> ParsedRegex:
        root = self._parse_alternation(stop_char=None)
        self._skip_verbose_trivia()
        if self.pos < self.length:
            raise RegexParseError(
                f"Unexpected character {self.pattern[self.pos]!r} at position {self.pos}",
                self.pos,
            )
        return ParsedRegex(
            pattern=self.pattern,
            root=root,
            group_count=self.group_count,
            named_groups=dict(self.named_groups),
            group_nodes=dict(self.group_nodes),
            max_nesting_depth=self.max_seen_depth,
        )

    def _parse_alternation(self, stop_char: str | None) -> ASTNode:
        start = self.pos
        branches: list[SequenceNode] = [self._parse_sequence(stop_char)]
        while self.pos < self.length and self.pattern[self.pos] == "|":
            self.pos += 1
            branches.append(self._parse_sequence(stop_char))
        if len(branches) == 1:
            return branches[0]
        return Alternation(start=start, end=self.pos, branches=tuple(branches))

    def _parse_sequence(self, stop_char: str | None) -> SequenceNode:
        start = self.pos
        items: list[ASTNode] = []
        while self.pos < self.length:
            self._skip_verbose_trivia()
            if self.pos >= self.length:
                break
            ch = self.pattern[self.pos]
            if ch == "|" or (stop_char is not None and ch == stop_char):
                break
            if ch == ")" and stop_char is None:
                raise RegexParseError(f"Unmatched ')' at position {self.pos}", self.pos)
            atom = self._parse_atom()
            atom = self._maybe_parse_quantifier(atom)
            items.append(atom)
        return SequenceNode(start=start, end=self.pos, items=tuple(items))

    def _parse_atom(self) -> ASTNode:
        start = self.pos
        ch = self.pattern[self.pos]

        if ch in "*+?":
            raise RegexParseError(
                f"Nothing to repeat before quantifier {ch!r} at position {self.pos}",
                self.pos,
            )

        if ch == "(":
            return self._parse_group()
        if ch == "[":
            return self._parse_char_class()
        if ch == "\\":
            return self._parse_escape()
        if ch == ".":
            self.pos += 1
            return Dot(start=start, end=self.pos)
        if ch in ("^", "$"):
            self.pos += 1
            return Anchor(start=start, end=self.pos, symbol=ch)

        self.pos += 1
        return Literal(start=start, end=self.pos, value=ch)

    def _parse_group(self) -> ASTNode:
        start = self.pos
        self.depth += 1
        if self.depth > self.max_seen_depth:
            self.max_seen_depth = self.depth
        if self.depth > self.max_depth:
            raise RegexParseError(
                f"Group nesting exceeds maximum depth ({self.max_depth})",
                start,
                code="MAX_DEPTH_EXCEEDED",
            )
        prev_verbose = self.verbose
        restore_verbose = True
        try:
            self.pos += 1  # consume '('
            if self.pos >= self.length:
                raise RegexParseError(f"Unclosed '(' starting at position {start}", start)

            kind = "capturing"
            index: int | None = None
            name: str | None = None
            flags = ""

            if self.pattern[self.pos] == "?":
                self.pos += 1
                if self.pos >= self.length:
                    raise RegexParseError(f"Incomplete group extension at position {start}", start)
                ext = self.pattern[self.pos]

                if ext == ":":
                    kind = "non_capturing"
                    self.pos += 1
                elif ext == "=":
                    kind = "lookahead_pos"
                    self.pos += 1
                elif ext == "!":
                    kind = "lookahead_neg"
                    self.pos += 1
                elif ext == ">":
                    kind = "atomic"
                    self.pos += 1
                elif ext == "#":
                    self.pos += 1
                    close_idx = self.pattern.find(")", self.pos)
                    if close_idx == -1:
                        raise RegexParseError(f"Unclosed comment group at position {start}", start)
                    comment_text = self.pattern[self.pos : close_idx]
                    self.pos = close_idx + 1
                    return CommentNode(start=start, end=self.pos, text=comment_text)
                elif ext == "<":
                    if self.pos + 1 < self.length and self.pattern[self.pos + 1] in ("=", "!"):
                        kind = "lookbehind_pos" if self.pattern[self.pos + 1] == "=" else "lookbehind_neg"
                        self.pos += 2
                    else:
                        # JS/PCRE named capture (?<name>...)
                        self.pos += 1
                        gt_idx = self.pattern.find(">", self.pos)
                        if gt_idx == -1:
                            raise RegexParseError(f"Unclosed named group at position {start}", start)
                        name = self.pattern[self.pos : gt_idx]
                        if not name or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
                            raise RegexParseError(f"Invalid group name {name!r} at position {start}", start)
                        self.pos = gt_idx + 1
                        kind = "named_pcre"
                        self.group_count += 1
                        index = self.group_count
                        self.named_groups[name] = index
                elif ext == "P":
                    self.pos += 1
                    if self.pos >= self.length:
                        raise RegexParseError(f"Incomplete (?P...) extension at position {start}", start)
                    sub = self.pattern[self.pos]
                    if sub == "<":
                        self.pos += 1
                        gt_idx = self.pattern.find(">", self.pos)
                        if gt_idx == -1:
                            raise RegexParseError(f"Unclosed (?P<name>...) at position {start}", start)
                        name = self.pattern[self.pos : gt_idx]
                        if not name or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
                            raise RegexParseError(f"Invalid group name {name!r} at position {start}", start)
                        self.pos = gt_idx + 1
                        kind = "named"
                        self.group_count += 1
                        index = self.group_count
                        self.named_groups[name] = index
                    elif sub == "=":
                        self.pos += 1
                        close_idx = self.pattern.find(")", self.pos)
                        if close_idx == -1:
                            raise RegexParseError(f"Unclosed (?P=name) at position {start}", start)
                        ref_name = self.pattern[self.pos : close_idx]
                        if not ref_name or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", ref_name):
                            raise RegexParseError(f"Invalid backreference name {ref_name!r}", start)
                        self.pos = close_idx + 1
                        return Escape(
                            start=start,
                            end=self.pos,
                            code=ref_name,
                            kind="backref",
                            raw=self.pattern[start : self.pos],
                            target_group=ref_name,
                        )
                    else:
                        raise RegexParseError(
                            f"Unknown (?P{sub}...) extension at position {start}",
                            start,
                        )
                elif ext in "aiLmsux-":
                    flag_start = self.pos
                    while self.pos < self.length and self.pattern[self.pos] in "aiLmsux-":
                        self.pos += 1
                    flags = self.pattern[flag_start : self.pos]
                    if self.pos < self.length and self.pattern[self.pos] == ")":
                        self.pos += 1
                        _, _, new_verbose = _apply_inline_flag_delta(
                            flags, dotall=False, ignorecase=False, verbose=self.verbose
                        )
                        self.verbose = new_verbose
                        restore_verbose = False
                        return InlineFlags(
                            start=start,
                            end=self.pos,
                            flags=flags,
                            raw=self.pattern[start : self.pos],
                        )
                    if self.pos < self.length and self.pattern[self.pos] == ":":
                        self.pos += 1
                        kind = "inline_flags"
                        _, _, self.verbose = _apply_inline_flag_delta(
                            flags, dotall=False, ignorecase=False, verbose=self.verbose
                        )
                    else:
                        raise RegexParseError(
                            f"Malformed inline flags group at position {start}",
                            start,
                        )
                else:
                    raise RegexParseError(
                        f"Unsupported group extension '(?{ext}' at position {start}",
                        start,
                    )
            else:
                self.group_count += 1
                index = self.group_count

            body = self._parse_alternation(stop_char=")")
            if self.pos >= self.length or self.pattern[self.pos] != ")":
                raise RegexParseError(f"Unclosed '(' starting at position {start}", start)
            self.pos += 1
            node = Group(
                start=start,
                end=self.pos,
                body=body,
                kind=kind,
                index=index,
                name=name,
                flags=flags,
            )
            if index is not None:
                self.group_nodes[index] = node
            return node
        finally:
            if restore_verbose:
                self.verbose = prev_verbose
            self.depth -= 1

    def _parse_char_class(self) -> CharClass:
        start = self.pos
        self.pos += 1  # consume '['
        negated = False
        if self.pos < self.length and self.pattern[self.pos] == "^":
            negated = True
            self.pos += 1

        charset = EMPTY_CHARSET
        has_ranges = False
        first = True
        prev_code: int | None = None

        while self.pos < self.length:
            ch = self.pattern[self.pos]
            if ch == "]" and not first:
                self.pos += 1
                final_cs = charset.inverted() if negated else charset
                return CharClass(
                    start=start,
                    end=self.pos,
                    negated=negated,
                    charset=final_cs,
                    raw=self.pattern[start : self.pos],
                    has_ranges=has_ranges,
                )
            first = False

            # Range: prev_code '-' next_code
            if (
                ch == "-"
                and prev_code is not None
                and self.pos + 1 < self.length
                and self.pattern[self.pos + 1] != "]"
            ):
                self.pos += 1  # consume '-'
                end_code, end_cs = self._parse_char_class_atom()
                if end_code is not None:
                    if end_code < prev_code:
                        raise RegexParseError(
                            f"Invalid character range {chr(prev_code)!r}-{chr(end_code)!r} at position {start}",
                            start,
                        )
                    has_ranges = True
                    non_ascii = prev_code >= 128 or end_code >= 128
                    range_mask = _mask_from_range(prev_code, end_code)
                    charset = charset.union(CharSet(range_mask, non_ascii))
                    prev_code = None
                    continue
                charset = charset.union(CharSet(1 << ord("-"), False)).union(end_cs)
                prev_code = None
                continue

            code, atom_cs = self._parse_char_class_atom()
            charset = charset.union(atom_cs)
            prev_code = code

        raise RegexParseError(f"Unclosed character class '[' starting at position {start}", start)

    def _parse_char_class_atom(self) -> tuple[int | None, CharSet]:
        ch = self.pattern[self.pos]
        if ch != "\\":
            self.pos += 1
            code = ord(ch)
            return code, CharSet(1 << code if code < 128 else 0, code >= 128)

        self.pos += 1
        if self.pos >= self.length:
            raise RegexParseError("Trailing backslash inside character class", self.pos - 1)
        esc = self.pattern[self.pos]
        self.pos += 1

        if esc in SHORTHAND_CHARSETS:
            return None, SHORTHAND_CHARSETS[esc]
        if esc == "b":
            return 8, CharSet(1 << 8, False)
        if esc == "0":
            return 0, CharSet(1 << 0, False)
        if esc in CONTROL_ESCAPE_CHARS:
            code = ord(CONTROL_ESCAPE_CHARS[esc])
            return code, CharSet(1 << code, False)
        if esc == "x" and self.pos + 2 <= self.length:
            hex_part = self.pattern[self.pos : self.pos + 2]
            if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                self.pos += 2
                code = int(hex_part, 16)
                return code, CharSet(1 << code if code < 128 else 0, code >= 128)
        if esc == "u" and self.pos + 4 <= self.length:
            hex_part = self.pattern[self.pos : self.pos + 4]
            if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                self.pos += 4
                code = int(hex_part, 16)
                return code, CharSet(1 << code if code < 128 else 0, code >= 128)
        code = ord(esc)
        return code, CharSet(1 << code if code < 128 else 0, code >= 128)

    def _parse_escape(self) -> ASTNode:
        start = self.pos
        self.pos += 1  # consume '\'
        if self.pos >= self.length:
            raise RegexParseError("Trailing backslash at end of pattern", start)

        esc = self.pattern[self.pos]
        self.pos += 1

        if esc in ("b", "B", "A", "Z", "z"):
            return Anchor(start=start, end=self.pos, symbol="\\" + esc)

        if esc in SHORTHAND_CHARSETS:
            return Escape(start=start, end=self.pos, code=esc, kind="shorthand", raw="\\" + esc)

        if esc in "123456789":
            num_str = esc
            if self.pos < self.length and self.pattern[self.pos].isdigit():
                two = num_str + self.pattern[self.pos]
                if int(two) <= max(self.group_count, 9):
                    num_str = two
                    self.pos += 1
            return Escape(
                start=start,
                end=self.pos,
                code=num_str,
                kind="backref",
                raw=self.pattern[start : self.pos],
                target_group=int(num_str),
            )

        if esc == "k" and self.pos < self.length and self.pattern[self.pos] == "<":
            gt_idx = self.pattern.find(">", self.pos + 1)
            if gt_idx != -1:
                ref_name = self.pattern[self.pos + 1 : gt_idx]
                if ref_name and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", ref_name):
                    self.pos = gt_idx + 1
                    return Escape(
                        start=start,
                        end=self.pos,
                        code=ref_name,
                        kind="backref",
                        raw=self.pattern[start : self.pos],
                        target_group=ref_name,
                    )

        if esc == "0":
            return Escape(start=start, end=self.pos, code="0", kind="control", raw="\\0")

        if esc in CONTROL_ESCAPE_CHARS:
            return Escape(start=start, end=self.pos, code=esc, kind="control", raw="\\" + esc)

        if esc == "x" and self.pos + 2 <= self.length:
            hex_part = self.pattern[self.pos : self.pos + 2]
            if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                self.pos += 2
                return Escape(
                    start=start,
                    end=self.pos,
                    code="x" + hex_part,
                    kind="control",
                    raw=self.pattern[start : self.pos],
                )

        if esc == "u" and self.pos + 4 <= self.length:
            hex_part = self.pattern[self.pos : self.pos + 4]
            if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                self.pos += 4
                return Escape(
                    start=start,
                    end=self.pos,
                    code="u" + hex_part,
                    kind="unicode",
                    raw=self.pattern[start : self.pos],
                )

        if esc == "U" and self.pos + 8 <= self.length:
            hex_part = self.pattern[self.pos : self.pos + 8]
            if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                self.pos += 8
                return Escape(
                    start=start,
                    end=self.pos,
                    code="U" + hex_part,
                    kind="unicode",
                    raw=self.pattern[start : self.pos],
                )

        return Escape(start=start, end=self.pos, code=esc, kind="literal", raw=self.pattern[start : self.pos])

    def _peek_is_brace_quantifier(self) -> bool:
        """Check whether ``self.pattern[self.pos:]`` starts with a valid ``{m}`` / ``{m,n}`` quantifier."""
        if self.pos >= self.length or self.pattern[self.pos] != "{":
            return False
        saved = self.pos
        try:
            return self._try_parse_brace_quantifier() is not None
        except RegexParseError:
            return True
        finally:
            self.pos = saved

    def _maybe_parse_quantifier(self, atom: ASTNode) -> ASTNode:
        self._skip_verbose_trivia()
        if self.pos >= self.length:
            return atom
        if isinstance(atom, (Anchor, InlineFlags, CommentNode)):
            return atom

        q_start = self.pos
        ch = self.pattern[self.pos]
        min_rep: int
        max_rep: int | None

        if ch == "*":
            min_rep, max_rep = 0, None
            self.pos += 1
        elif ch == "+":
            min_rep, max_rep = 1, None
            self.pos += 1
        elif ch == "?":
            min_rep, max_rep = 0, 1
            self.pos += 1
        elif ch == "{":
            parsed_brace = self._try_parse_brace_quantifier()
            if parsed_brace is None:
                return atom
            min_rep, max_rep = parsed_brace
        else:
            return atom

        lazy = False
        possessive = False
        if self.pos < self.length:
            if self.pattern[self.pos] == "?":
                lazy = True
                self.pos += 1
            elif self.pattern[self.pos] == "+":
                possessive = True
                self.pos += 1

        q_end = self.pos
        raw_q = self.pattern[q_start:q_end]

        self._skip_verbose_trivia()
        if self.pos < self.length and (
            self.pattern[self.pos] in "*+?"
            or (self.pattern[self.pos] == "{" and self._peek_is_brace_quantifier())
        ):
            raise RegexParseError(
                f"Multiple repeat quantifier at position {self.pos}",
                self.pos,
            )

        return Quantifier(
            start=atom.start,
            end=q_end,
            child=atom,
            min_repeat=min_rep,
            max_repeat=max_rep,
            lazy=lazy,
            possessive=possessive,
            raw=raw_q,
        )

    def _parse_bounded_quantifier_int(self, num_str: str, pos: int) -> int:
        if len(num_str) > MAX_QUANTIFIER_DIGITS:
            raise RegexParseError(
                f"Quantifier repeat count exceeds maximum allowed ({MAX_QUANTIFIER_VALUE})",
                pos,
                code="QUANTIFIER_OVERFLOW",
            )
        val = int(num_str)
        if val > MAX_QUANTIFIER_VALUE:
            raise RegexParseError(
                f"Quantifier repeat count ({val}) exceeds maximum allowed ({MAX_QUANTIFIER_VALUE})",
                pos,
                code="QUANTIFIER_OVERFLOW",
            )
        return val

    def _try_parse_brace_quantifier(self) -> tuple[int, int | None] | None:
        saved = self.pos
        self.pos += 1  # consume '{'
        num1_start = self.pos
        while self.pos < self.length and self.pattern[self.pos].isdigit():
            self.pos += 1
        num1_str = self.pattern[num1_start : self.pos]

        if self.pos < self.length and self.pattern[self.pos] == "}":
            if not num1_str:
                self.pos = saved
                return None
            self.pos += 1
            val = self._parse_bounded_quantifier_int(num1_str, saved)
            return val, val

        if self.pos < self.length and self.pattern[self.pos] == ",":
            self.pos += 1
            num2_start = self.pos
            while self.pos < self.length and self.pattern[self.pos].isdigit():
                self.pos += 1
            num2_str = self.pattern[num2_start : self.pos]
            if self.pos < self.length and self.pattern[self.pos] == "}" and (num1_str or num2_str):
                self.pos += 1
                min_v = self._parse_bounded_quantifier_int(num1_str, saved) if num1_str else 0
                max_v = self._parse_bounded_quantifier_int(num2_str, saved) if num2_str else None
                if max_v is not None and max_v < min_v:
                    raise RegexParseError(
                        f"Invalid quantifier range {{{min_v},{max_v}}} at position {saved}",
                        saved,
                    )
                return min_v, max_v

        self.pos = saved
        return None


def parse_regex(
    pattern: str,
    max_length: int = DEFAULT_MAX_PATTERN_LEN,
    *,
    verbose: bool = False,
) -> ParsedRegex:
    """Parse a regex string into a structural AST."""
    if not isinstance(pattern, str):
        raise RegexParseError("Pattern must be a string", 0)
    if len(pattern) > max_length:
        raise RegexParseError(
            f"Pattern length ({len(pattern)}) exceeds maximum allowed ({max_length})",
            max_length,
            code="PATTERN_TOO_LONG",
        )
    return RegexParser(pattern, verbose=verbose).parse()


# ── AST Character-Set & Structural Properties ──────────────────────────────


def _is_zero_width(node: ASTNode) -> bool:
    if isinstance(node, (Anchor, InlineFlags, CommentNode)):
        return True
    if isinstance(node, Group) and node.kind in (
        "lookahead_pos",
        "lookahead_neg",
        "lookbehind_pos",
        "lookbehind_neg",
    ):
        return True
    return False


def can_match_empty(node: ASTNode) -> bool:
    if _is_zero_width(node):
        return True
    if isinstance(node, (Literal, Dot, CharClass)):
        return False
    if isinstance(node, Escape):
        return node.kind == "backref"
    if isinstance(node, Quantifier):
        return node.min_repeat == 0 or can_match_empty(node.child)
    if isinstance(node, Group):
        return can_match_empty(node.body)
    if isinstance(node, SequenceNode):
        return all(can_match_empty(item) for item in node.items)
    if isinstance(node, Alternation):
        return any(can_match_empty(branch) for branch in node.branches)
    return False


def _atom_charset(node: ASTNode, dotall: bool = False, ignorecase: bool = False) -> CharSet:
    cs = EMPTY_CHARSET
    if isinstance(node, Literal):
        code = ord(node.value)
        cs = CharSet(1 << code if code < 128 else 0, code >= 128)
    elif isinstance(node, Dot):
        cs = DOTALL_CHARSET if dotall else DOT_CHARSET
    elif isinstance(node, CharClass):
        cs = node.charset
    elif isinstance(node, Escape):
        if node.kind == "shorthand":
            cs = SHORTHAND_CHARSETS.get(node.code, DOTALL_CHARSET)
        elif node.kind == "control":
            if node.code == "0":
                cs = CharSet(1 << 0, False)
            elif node.code in CONTROL_ESCAPE_CHARS:
                code = ord(CONTROL_ESCAPE_CHARS[node.code])
                cs = CharSet(1 << code, False)
            elif node.code.startswith("x"):
                code = int(node.code[1:], 16)
                cs = CharSet(1 << code if code < 128 else 0, code >= 128)
            else:
                cs = DOTALL_CHARSET
        elif node.kind == "unicode":
            code = int(node.code[1:], 16)
            cs = CharSet(1 << code if code < 128 else 0, code >= 128)
        elif node.kind == "literal" and len(node.code) == 1:
            code = ord(node.code)
            cs = CharSet(1 << code if code < 128 else 0, code >= 128)
        elif node.kind == "backref":
            cs = DOTALL_CHARSET
    if ignorecase and not cs.is_empty():
        return cs.case_folded()
    return cs


def first_charset(node: ASTNode, dotall: bool = False, ignorecase: bool = False) -> CharSet:
    if _is_zero_width(node):
        return EMPTY_CHARSET
    if isinstance(node, (Literal, Dot, CharClass, Escape)):
        return _atom_charset(node, dotall=dotall, ignorecase=ignorecase)
    if isinstance(node, Quantifier):
        return first_charset(node.child, dotall=dotall, ignorecase=ignorecase)
    if isinstance(node, Group):
        d, i = dotall, ignorecase
        if node.kind == "inline_flags":
            d, i, _ = _apply_inline_flag_delta(node.flags, dotall=d, ignorecase=i, verbose=False)
        return first_charset(node.body, dotall=d, ignorecase=i)
    if isinstance(node, Alternation):
        acc = EMPTY_CHARSET
        for branch in node.branches:
            acc = acc.union(first_charset(branch, dotall=dotall, ignorecase=ignorecase))
        return acc
    if isinstance(node, SequenceNode):
        acc = EMPTY_CHARSET
        d, i = dotall, ignorecase
        for item in node.items:
            if isinstance(item, InlineFlags):
                d, i, _ = _apply_inline_flag_delta(item.flags, dotall=d, ignorecase=i, verbose=False)
                continue
            if _is_zero_width(item):
                continue
            acc = acc.union(first_charset(item, dotall=d, ignorecase=i))
            if not can_match_empty(item):
                break
        return acc
    return EMPTY_CHARSET


def last_charset(node: ASTNode, dotall: bool = False, ignorecase: bool = False) -> CharSet:
    if _is_zero_width(node):
        return EMPTY_CHARSET
    if isinstance(node, (Literal, Dot, CharClass, Escape)):
        return _atom_charset(node, dotall=dotall, ignorecase=ignorecase)
    if isinstance(node, Quantifier):
        return last_charset(node.child, dotall=dotall, ignorecase=ignorecase)
    if isinstance(node, Group):
        d, i = dotall, ignorecase
        if node.kind == "inline_flags":
            d, i, _ = _apply_inline_flag_delta(node.flags, dotall=d, ignorecase=i, verbose=False)
        return last_charset(node.body, dotall=d, ignorecase=i)
    if isinstance(node, Alternation):
        acc = EMPTY_CHARSET
        for branch in node.branches:
            acc = acc.union(last_charset(branch, dotall=dotall, ignorecase=ignorecase))
        return acc
    if isinstance(node, SequenceNode):
        acc = EMPTY_CHARSET
        for item in reversed(node.items):
            if _is_zero_width(item):
                continue
            acc = acc.union(last_charset(item, dotall=dotall, ignorecase=ignorecase))
            if not can_match_empty(item):
                break
        return acc
    return EMPTY_CHARSET


def all_charset(node: ASTNode, dotall: bool = False, ignorecase: bool = False) -> CharSet:
    """Return the union of all characters that any part of ``node`` can match."""
    if _is_zero_width(node):
        return EMPTY_CHARSET
    if isinstance(node, (Literal, Dot, CharClass, Escape)):
        return _atom_charset(node, dotall=dotall, ignorecase=ignorecase)
    if isinstance(node, Quantifier):
        return all_charset(node.child, dotall=dotall, ignorecase=ignorecase)
    if isinstance(node, Group):
        d, i = dotall, ignorecase
        if node.kind == "inline_flags":
            d, i, _ = _apply_inline_flag_delta(node.flags, dotall=d, ignorecase=i, verbose=False)
        return all_charset(node.body, dotall=d, ignorecase=i)
    if isinstance(node, Alternation):
        acc = EMPTY_CHARSET
        for branch in node.branches:
            acc = acc.union(all_charset(branch, dotall=dotall, ignorecase=ignorecase))
        return acc
    if isinstance(node, SequenceNode):
        acc = EMPTY_CHARSET
        d, i = dotall, ignorecase
        for item in node.items:
            if isinstance(item, InlineFlags):
                d, i, _ = _apply_inline_flag_delta(item.flags, dotall=d, ignorecase=i, verbose=False)
                continue
            if _is_zero_width(item):
                continue
            acc = acc.union(all_charset(item, dotall=d, ignorecase=i))
        return acc
    return EMPTY_CHARSET


def _mandatory_charsets(node: ASTNode, dotall: bool = False, ignorecase: bool = False) -> list[CharSet]:
    """Return charsets of mandatory non-empty elements that every match of ``node`` must consume."""
    if _is_zero_width(node) or can_match_empty(node):
        return []
    if isinstance(node, (Literal, Dot, CharClass, Escape)):
        return [_atom_charset(node, dotall=dotall, ignorecase=ignorecase)]
    if isinstance(node, Quantifier):
        if node.min_repeat >= 1:
            return _mandatory_charsets(node.child, dotall=dotall, ignorecase=ignorecase)
        return []
    if isinstance(node, Group):
        d, i = dotall, ignorecase
        if node.kind == "inline_flags":
            d, i, _ = _apply_inline_flag_delta(node.flags, dotall=d, ignorecase=i, verbose=False)
        return _mandatory_charsets(node.body, dotall=d, ignorecase=i)
    if isinstance(node, SequenceNode):
        out: list[CharSet] = []
        d, i = dotall, ignorecase
        for item in node.items:
            if isinstance(item, InlineFlags):
                d, i, _ = _apply_inline_flag_delta(item.flags, dotall=d, ignorecase=i, verbose=False)
                continue
            if _is_zero_width(item) or can_match_empty(item):
                continue
            out.extend(_mandatory_charsets(item, dotall=d, ignorecase=i))
        return out
    return []


def is_variable_length(node: ASTNode) -> bool:
    if _is_zero_width(node):
        return False
    if isinstance(node, (Literal, Dot, CharClass)):
        return False
    if isinstance(node, Escape):
        return node.kind == "backref"
    if isinstance(node, Quantifier):
        if node.max_repeat is None or node.max_repeat != node.min_repeat:
            return True
        return is_variable_length(node.child)
    if isinstance(node, Group):
        return is_variable_length(node.body)
    if isinstance(node, SequenceNode):
        return any(is_variable_length(item) for item in node.items)
    if isinstance(node, Alternation):
        if any(is_variable_length(b) for b in node.branches):
            return True
        lengths = {_fixed_length(b) for b in node.branches}
        return len(lengths) > 1 or None in lengths
    return False


def _fixed_length(node: ASTNode) -> int | None:
    if _is_zero_width(node):
        return 0
    if isinstance(node, (Literal, Dot, CharClass)):
        return 1
    if isinstance(node, Escape):
        return None if node.kind == "backref" else 1
    if isinstance(node, Quantifier):
        if node.max_repeat is None or node.max_repeat != node.min_repeat:
            return None
        child_len = _fixed_length(node.child)
        if child_len is None:
            return None
        if node.min_repeat == 0 or child_len == 0:
            return 0
        if child_len > MAX_FIXED_LENGTH_CAP // max(1, node.min_repeat):
            return None
        return child_len * node.min_repeat
    if isinstance(node, Group):
        return _fixed_length(node.body)
    if isinstance(node, SequenceNode):
        total = 0
        for item in node.items:
            item_len = _fixed_length(item)
            if item_len is None:
                return None
            total += item_len
        return total
    if isinstance(node, Alternation):
        lengths = {_fixed_length(b) for b in node.branches}
        if len(lengths) == 1:
            return next(iter(lengths))
        return None
    return None


def _extract_pure_literal(node: ASTNode) -> str | None:
    if isinstance(node, Literal):
        return node.value
    if isinstance(node, Escape) and node.kind == "literal":
        return node.code
    if isinstance(node, Escape) and node.kind == "control" and node.code in CONTROL_ESCAPE_CHARS:
        return CONTROL_ESCAPE_CHARS[node.code]
    if isinstance(node, Group) and not _is_zero_width(node):
        return _extract_pure_literal(node.body)
    if isinstance(node, SequenceNode):
        parts: list[str] = []
        for item in node.items:
            if _is_zero_width(item):
                continue
            part = _extract_pure_literal(item)
            if part is None:
                return None
            parts.append(part)
        return "".join(parts)
    return None


def _is_unbounded(q: Quantifier) -> bool:
    return q.max_repeat is None


def _is_variable_repeat(q: Quantifier) -> bool:
    return q.max_repeat is None or q.max_repeat > q.min_repeat


def _collect_inner_quantifiers(node: ASTNode) -> list[Quantifier]:
    found: list[Quantifier] = []
    if _is_zero_width(node):
        return found
    if isinstance(node, Quantifier):
        found.append(node)
        found.extend(_collect_inner_quantifiers(node.child))
    elif isinstance(node, Group):
        if node.kind != "atomic":
            found.extend(_collect_inner_quantifiers(node.body))
    elif isinstance(node, SequenceNode):
        for item in node.items:
            found.extend(_collect_inner_quantifiers(item))
    elif isinstance(node, Alternation):
        for branch in node.branches:
            found.extend(_collect_inner_quantifiers(branch))
    return found


def _branches_are_disjoint(
    b1: ASTNode,
    b2: ASTNode,
    dotall: bool = False,
    ignorecase: bool = False,
) -> bool:
    """Return True when two alternation branches provably cannot match the same string."""
    if can_match_empty(b1) or can_match_empty(b2):
        return False
    if not first_charset(b1, dotall=dotall, ignorecase=ignorecase).overlaps(
        first_charset(b2, dotall=dotall, ignorecase=ignorecase)
    ):
        return True
    if not last_charset(b1, dotall=dotall, ignorecase=ignorecase).overlaps(
        last_charset(b2, dotall=dotall, ignorecase=ignorecase)
    ):
        return True
    all1 = all_charset(b1, dotall=dotall, ignorecase=ignorecase)
    all2 = all_charset(b2, dotall=dotall, ignorecase=ignorecase)
    for m_cs in _mandatory_charsets(b1, dotall=dotall, ignorecase=ignorecase):
        if not m_cs.overlaps(all2):
            return True
    for m_cs in _mandatory_charsets(b2, dotall=dotall, ignorecase=ignorecase):
        if not m_cs.overlaps(all1):
            return True
    return False


def _is_locally_unambiguous(
    node: ASTNode,
    dotall: bool = False,
    ignorecase: bool = False,
) -> bool:
    """Return True if ``node`` has at most one parse per delimiter-bounded segment."""
    if _is_zero_width(node) or isinstance(node, (Literal, Dot, CharClass)):
        return True
    if isinstance(node, Escape):
        return node.kind != "backref"
    if isinstance(node, Group):
        if node.kind == "atomic":
            return True
        d, i = dotall, ignorecase
        if node.kind == "inline_flags":
            d, i, _ = _apply_inline_flag_delta(node.flags, dotall=d, ignorecase=i, verbose=False)
        return _is_locally_unambiguous(node.body, dotall=d, ignorecase=i)
    if isinstance(node, Quantifier):
        if node.possessive:
            return True
        if node.max_repeat is not None and node.max_repeat == node.min_repeat:
            return _is_locally_unambiguous(node.child, dotall=dotall, ignorecase=ignorecase)
        if node.min_repeat == 0 and node.max_repeat == 1:
            return _is_locally_unambiguous(node.child, dotall=dotall, ignorecase=ignorecase)
        # Repeating variable quantifier inside one segment is unambiguous only if its child
        # cannot match empty, contains no inner variable quantifiers, and is not an alternation.
        if can_match_empty(node.child):
            return False
        if any(_is_variable_repeat(q) for q in _collect_inner_quantifiers(node.child)):
            return False
        inner = node.child
        while isinstance(inner, Group) and inner.kind in (
            "capturing",
            "non_capturing",
            "named",
            "named_pcre",
            "inline_flags",
        ):
            inner = inner.body
        if isinstance(inner, Alternation):
            return False
        return _is_locally_unambiguous(node.child, dotall=dotall, ignorecase=ignorecase)
    if isinstance(node, Alternation):
        branches = node.branches
        for b in branches:
            if can_match_empty(b) or not _is_locally_unambiguous(b, dotall=dotall, ignorecase=ignorecase):
                return False
        for idx_a in range(len(branches)):
            for idx_b in range(idx_a + 1, len(branches)):
                if not _branches_are_disjoint(
                    branches[idx_a],
                    branches[idx_b],
                    dotall=dotall,
                    ignorecase=ignorecase,
                ):
                    return False
        return True
    if isinstance(node, SequenceNode):
        effective = [item for item in node.items if not _is_zero_width(item)]
        for item in effective:
            if not _is_locally_unambiguous(item, dotall=dotall, ignorecase=ignorecase):
                return False
        var_indices = [idx for idx, item in enumerate(effective) if is_variable_length(item)]
        if len(var_indices) <= 1:
            return True
        # Multiple variable-length items in one segment: every adjacent pair must be separated
        # by a mandatory separator whose charset cleanly pins at least one boundary.
        for pair_idx in range(len(var_indices) - 1):
            left_i = var_indices[pair_idx]
            right_i = var_indices[pair_idx + 1]
            left_last = last_charset(effective[left_i], dotall=dotall, ignorecase=ignorecase)
            right_first = first_charset(effective[right_i], dotall=dotall, ignorecase=ignorecase)
            pinned = False
            # Scan forward from left_i to find first mandatory separator before right_i
            left_clean = True
            for mid_i in range(left_i + 1, right_i):
                mid = effective[mid_i]
                if left_last.overlaps(first_charset(mid, dotall=dotall, ignorecase=ignorecase)):
                    left_clean = False
                    break
                if not can_match_empty(mid):
                    if left_clean:
                        pinned = True
                    break
            if not pinned:
                # Or scan backward from right_i to find first mandatory separator after left_i
                right_clean = True
                for mid_i in range(right_i - 1, left_i, -1):
                    mid = effective[mid_i]
                    if last_charset(mid, dotall=dotall, ignorecase=ignorecase).overlaps(right_first):
                        right_clean = False
                        break
                    if not can_match_empty(mid):
                        if right_clean:
                            pinned = True
                        break
            if not pinned:
                return False
        return True
    return False


def _is_simple_anchor_delimiter(node: ASTNode) -> bool:
    """Return True if ``node`` is a mandatory, fixed-length, non-branching delimiter token."""
    if can_match_empty(node):
        return False
    flen = _fixed_length(node)
    if flen is None or flen < 1:
        return False
    if _collect_inner_quantifiers(node):
        return False
    unwrapped = node
    while isinstance(unwrapped, Group) and unwrapped.kind in (
        "capturing",
        "non_capturing",
        "named",
        "named_pcre",
        "inline_flags",
    ):
        unwrapped = unwrapped.body
    if isinstance(unwrapped, Alternation):
        return False
    return True


def _has_safe_disjoint_delimiter(
    body: ASTNode,
    dotall: bool = False,
    ignorecase: bool = False,
) -> bool:
    """Return True if a repeated group body cleanly pins iteration boundaries with disjoint tokens.

    Examples that are strictly linear ``O(n)``:
    - ``(?:[a-z0-9-]+\\.)+`` (domain labels)
    - ``(?:\\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*`` (HTML5 email labels)
    - ``(?:\\.(?:0|[1-9]\\d*|\\d*[a-zA-Z-][0-9a-zA-Z-]*))*`` (SemVer pre-release identifiers)
    - ``(?:ba+)*`` and ``(?:a+b+)+``

    Examples that remain exponential ``O(2^n)`` and return False:
    - ``(a+)+``, ``(a+b?)+``, ``(a+.)+``, ``(a+b+a+)+``, ``(?:\\.(?:a+|a+))*``
    """
    unwrapped = body
    d, i = dotall, ignorecase
    while isinstance(unwrapped, Group) and unwrapped.kind in (
        "capturing",
        "non_capturing",
        "named",
        "named_pcre",
        "inline_flags",
    ):
        if unwrapped.kind == "inline_flags":
            d, i, _ = _apply_inline_flag_delta(unwrapped.flags, dotall=d, ignorecase=i, verbose=False)
        unwrapped = unwrapped.body
    if not isinstance(unwrapped, SequenceNode):
        return False
    effective = [item for item in unwrapped.items if not _is_zero_width(item)]
    if len(effective) < 2:
        return False
    if can_match_empty(unwrapped):
        return False

    # Proof 1: Mandatory prefix or suffix delimiter whose full charset never appears in the rest
    # of the iteration body, combined with a locally unambiguous interior.
    for delim_node, rest_items in (
        (effective[0], effective[1:]),
        (effective[-1], effective[:-1]),
    ):
        if not _is_simple_anchor_delimiter(delim_node):
            continue
        delim_cs = all_charset(delim_node, dotall=d, ignorecase=i)
        if delim_cs.is_empty():
            continue
        rest_seq = SequenceNode(
            start=rest_items[0].start,
            end=rest_items[-1].end,
            items=tuple(rest_items),
        )
        if delim_cs.overlaps(all_charset(rest_seq, dotall=d, ignorecase=i)):
            continue
        if _is_locally_unambiguous(rest_seq, dotall=d, ignorecase=i):
            return True

    # Proof 2: Cyclic adjacent-item disjointness (handles e.g. `(?:a+b+)+` where both sides loop).
    for item in effective:
        if isinstance(item, Quantifier):
            if _collect_inner_quantifiers(item.child):
                return False
            if isinstance(item.child, Group) and isinstance(item.child.body, Alternation):
                return False
        elif isinstance(item, Group) and isinstance(item.body, Alternation):
            return False

    n = len(effective)
    for idx, item in enumerate(effective):
        if not (isinstance(item, Quantifier) and _is_variable_repeat(item)):
            continue
        item_last = last_charset(item, dotall=d, ignorecase=i)
        item_first = first_charset(item, dotall=d, ignorecase=i)

        # Look forward (with wrap-around) until hitting a mandatory item.
        step = 1
        pinned_after = False
        while step < n:
            nxt = effective[(idx + step) % n]
            if item_last.overlaps(first_charset(nxt, dotall=d, ignorecase=i)):
                return False
            if not can_match_empty(nxt):
                pinned_after = True
                break
            step += 1

        # Look backward (with wrap-around) until hitting a mandatory item.
        step = 1
        pinned_before = False
        while step < n:
            prv = effective[(idx - step) % n]
            if last_charset(prv, dotall=d, ignorecase=i).overlaps(item_first):
                return False
            if not can_match_empty(prv):
                pinned_before = True
                break
            step += 1

        if not (pinned_after and pinned_before):
            return False
    return True


def _branches_overlap_in_loop(
    b1: ASTNode,
    b2: ASTNode,
    dotall: bool = False,
    ignorecase: bool = False,
) -> bool:
    if can_match_empty(b1) or can_match_empty(b2):
        return True
    lit1 = _extract_pure_literal(b1)
    lit2 = _extract_pure_literal(b2)
    if lit1 is not None and lit2 is not None:
        if not lit1 or not lit2:
            return True
        if ignorecase:
            lit1 = lit1.lower()
            lit2 = lit2.lower()
        return lit1.startswith(lit2) or lit2.startswith(lit1)
    return first_charset(b1, dotall=dotall, ignorecase=ignorecase).overlaps(
        first_charset(b2, dotall=dotall, ignorecase=ignorecase)
    )


def _is_wildcard_quantifier(node: ASTNode) -> bool:
    if not isinstance(node, Quantifier) or not _is_unbounded(node):
        return False
    return isinstance(node.child, Dot)


def _node_contains_backref(node: ASTNode) -> list[Escape]:
    refs: list[Escape] = []
    if isinstance(node, Escape) and node.kind == "backref":
        refs.append(node)
    elif isinstance(node, Quantifier):
        refs.extend(_node_contains_backref(node.child))
    elif isinstance(node, Group):
        refs.extend(_node_contains_backref(node.body))
    elif isinstance(node, SequenceNode):
        for item in node.items:
            refs.extend(_node_contains_backref(item))
    elif isinstance(node, Alternation):
        for branch in node.branches:
            refs.extend(_node_contains_backref(branch))
    return refs


# ── ReDoS & Structural Risk Audit Engine ───────────────────────────────────


def _risk_level_from_score(score: int) -> str:
    if score <= 0:
        return "safe"
    if score < 30:
        return "low"
    if score < 60:
        return "medium"
    if score < 80:
        return "high"
    return "critical"


def _complexity_rank(comp: str) -> int:
    return {"O(n)": 0, "O(n^2)": 1, "O(2^n)": 2}.get(comp, 0)


def _parse_flag_string(flags: str | None) -> tuple[int, bool, bool, bool]:
    """Convert flag letters (i, m, s, x, a) into ``(mask, dotall, ignorecase, verbose)``."""
    if not flags:
        return 0, False, False, False
    mapping = {
        "i": re.IGNORECASE,
        "m": re.MULTILINE,
        "s": re.DOTALL,
        "x": re.VERBOSE,
        "a": re.ASCII,
    }
    mask = 0
    for ch in flags.lower():
        if ch not in mapping:
            raise InvalidFlagsError(
                f"Unsupported regex flag {ch!r}; allowed flags are i, m, s, x, a."
            )
        mask |= mapping[ch]
    return mask, bool(mask & re.DOTALL), bool(mask & re.IGNORECASE), bool(mask & re.VERBOSE)


def _check_python_compile(pattern: str, flag_mask: int) -> tuple[bool, str | None]:
    try:
        re.compile(pattern, flag_mask)
        return True, None
    except (re.error, OverflowError, RecursionError, ValueError) as err:
        return False, str(err)


def _normalize_dialect(dialect: str | None) -> str:
    """Validate and normalize optional target dialect name (defaults to ``'python'``)."""
    if dialect is None:
        return "python"
    if not isinstance(dialect, str):
        raise InvalidDialectError(
            "Parameter 'dialect' must be one of: python, javascript, pcre, re2."
        )
    norm = dialect.strip().lower()
    if not norm:
        return "python"
    if norm not in VALID_DIALECTS:
        raise InvalidDialectError(
            f"Unsupported regex dialect {dialect!r}; allowed dialects are python, javascript, pcre, re2."
        )
    return norm


def _sample_char_from_charset(cs: CharSet) -> str:
    """Pick a deterministic, readable sample character matched by ``cs`` (purely static)."""
    for ch in ("a", "0", "_", " ", "x", "-", "A", "1", "b"):
        if (cs.ascii_mask >> ord(ch)) & 1:
            return ch
    for code in list(range(33, 127)) + [32, 9, 10]:
        if (cs.ascii_mask >> code) & 1:
            return chr(code)
    for code in range(128):
        if (cs.ascii_mask >> code) & 1:
            return chr(code) if 32 <= code < 127 else f"\\x{code:02x}"
    if cs.non_ascii:
        return "α"
    return "a"


def _sample_nonmatching_char(cs: CharSet) -> str:
    """Pick a deterministic character NOT matched by ``cs`` to act as a failing suffix."""
    inv = cs.inverted()
    for ch in ("!", "#", "@", "~", "%", "$", "?", "0", "a", "\n"):
        if (inv.ascii_mask >> ord(ch)) & 1:
            return ch
    if not inv.is_empty():
        return _sample_char_from_charset(inv)
    return ""


def _sample_string_for_node(
    node: ASTNode,
    *,
    dotall: bool = False,
    ignorecase: bool = False,
    prefer_nonempty: bool = False,
    max_len: int = 32,
    _depth: int = 0,
) -> str:
    """Synthesize a short static string matching ``node`` purely from its AST."""
    if _depth > 32 or max_len <= 0 or _is_zero_width(node):
        return ""
    if isinstance(node, Literal):
        return node.value[:max_len]
    if isinstance(node, Dot):
        return "a"
    if isinstance(node, CharClass):
        return _sample_char_from_charset(node.charset)
    if isinstance(node, Escape):
        if node.kind == "backref":
            return ""
        return _sample_char_from_charset(_atom_charset(node, dotall=dotall, ignorecase=ignorecase))
    if isinstance(node, Quantifier):
        if node.max_repeat == 0:
            return ""
        reps = max(1, min(node.min_repeat, 4)) if prefer_nonempty else min(node.min_repeat, 4)
        if reps <= 0:
            return ""
        unit = _sample_string_for_node(
            node.child,
            dotall=dotall,
            ignorecase=ignorecase,
            prefer_nonempty=prefer_nonempty,
            max_len=max_len,
            _depth=_depth + 1,
        )
        return (unit * reps)[:max_len]
    if isinstance(node, Group):
        d, i = dotall, ignorecase
        if node.kind == "inline_flags":
            d, i, _ = _apply_inline_flag_delta(node.flags, dotall=d, ignorecase=i, verbose=False)
        return _sample_string_for_node(
            node.body,
            dotall=d,
            ignorecase=i,
            prefer_nonempty=prefer_nonempty,
            max_len=max_len,
            _depth=_depth + 1,
        )
    if isinstance(node, Alternation):
        if prefer_nonempty:
            for branch in node.branches:
                cand = _sample_string_for_node(
                    branch,
                    dotall=dotall,
                    ignorecase=ignorecase,
                    prefer_nonempty=True,
                    max_len=max_len,
                    _depth=_depth + 1,
                )
                if cand:
                    return cand
        if node.branches:
            return _sample_string_for_node(
                node.branches[0],
                dotall=dotall,
                ignorecase=ignorecase,
                prefer_nonempty=prefer_nonempty,
                max_len=max_len,
                _depth=_depth + 1,
            )
        return ""
    if isinstance(node, SequenceNode):
        parts: list[str] = []
        total = 0
        d, i = dotall, ignorecase
        for item in node.items:
            if isinstance(item, InlineFlags):
                d, i, _ = _apply_inline_flag_delta(item.flags, dotall=d, ignorecase=i, verbose=False)
                continue
            if _is_zero_width(item):
                continue
            piece = _sample_string_for_node(
                item,
                dotall=d,
                ignorecase=i,
                prefer_nonempty=prefer_nonempty,
                max_len=max_len - total,
                _depth=_depth + 1,
            )
            if piece:
                parts.append(piece)
                total += len(piece)
                if total >= max_len:
                    break
        return "".join(parts)[:max_len]
    return ""


def _synthesize_attack_shape(
    parsed: ParsedRegex,
    finding_records: list[tuple[dict[str, Any], ASTNode | None, bool, bool]],
    *,
    init_dotall: bool,
    init_ignorecase: bool,
) -> dict[str, Any] | None:
    """Derive a static, non-hanging ``attack_shape`` explanation purely from AST findings.

    Returns ``None`` when the pattern is safe or only has O(n) hygiene warnings.
    Never executes the regex.
    """
    candidates = [
        rec for rec in finding_records if _complexity_rank(rec[0]["complexity"]) >= 1
    ]
    if not candidates:
        return None

    candidates.sort(
        key=lambda rec: (rec[0]["weight"], _complexity_rank(rec[0]["complexity"])),
        reverse=True,
    )
    finding, target_node, f_dotall, f_ignorecase = candidates[0]
    code = str(finding["code"])
    complexity = str(finding["complexity"])
    excerpt = str(finding["excerpt"])

    # 1. Static prefix: minimal string satisfying top-level items preceding target_node
    prefix = ""
    if isinstance(parsed.root, SequenceNode) and target_node is not None:
        prefix_parts: list[str] = []
        d, i = init_dotall, init_ignorecase
        for item in parsed.root.items:
            if isinstance(item, InlineFlags):
                d, i, _ = _apply_inline_flag_delta(item.flags, dotall=d, ignorecase=i, verbose=False)
                continue
            if item.end <= target_node.start:
                prefix_parts.append(
                    _sample_string_for_node(item, dotall=d, ignorecase=i, prefer_nonempty=False, max_len=24)
                )
        prefix = "".join(prefix_parts)[:24]

    # 2. Static pump: character or short substring that drives backtracking partitions
    pump = ""
    if target_node is not None:
        if code == "NESTED_QUANTIFIER" and isinstance(target_node, Quantifier):
            inner_quants = [
                q
                for q in _collect_inner_quantifiers(target_node.child)
                if not q.possessive and (_is_unbounded(q) or _is_variable_repeat(q))
            ]
            if inner_quants:
                pump = _sample_string_for_node(
                    inner_quants[0].child,
                    dotall=f_dotall,
                    ignorecase=f_ignorecase,
                    prefer_nonempty=True,
                    max_len=16,
                )
            if not pump:
                pump = _sample_string_for_node(
                    target_node.child,
                    dotall=f_dotall,
                    ignorecase=f_ignorecase,
                    prefer_nonempty=True,
                    max_len=16,
                )
        elif code == "OVERLAPPING_ALTERNATION" and isinstance(target_node, Quantifier):
            alt_node: ASTNode = target_node.child
            a_d, a_i = f_dotall, f_ignorecase
            while isinstance(alt_node, Group) and alt_node.kind in (
                "capturing",
                "non_capturing",
                "named",
                "named_pcre",
                "inline_flags",
            ):
                if alt_node.kind == "inline_flags":
                    a_d, a_i, _ = _apply_inline_flag_delta(
                        alt_node.flags, dotall=a_d, ignorecase=a_i, verbose=False
                    )
                alt_node = alt_node.body
            if isinstance(alt_node, Alternation):
                branches = alt_node.branches
                for idx_a in range(len(branches)):
                    for idx_b in range(idx_a + 1, len(branches)):
                        if _branches_overlap_in_loop(
                            branches[idx_a], branches[idx_b], dotall=a_d, ignorecase=a_i
                        ):
                            lit1 = _extract_pure_literal(branches[idx_a])
                            lit2 = _extract_pure_literal(branches[idx_b])
                            if lit1 and lit2:
                                pump = lit1 if len(lit1) <= len(lit2) else lit2
                            else:
                                cs1 = first_charset(branches[idx_a], dotall=a_d, ignorecase=a_i)
                                cs2 = first_charset(branches[idx_b], dotall=a_d, ignorecase=a_i)
                                overlap = CharSet(
                                    cs1.ascii_mask & cs2.ascii_mask,
                                    cs1.non_ascii and cs2.non_ascii,
                                )
                                pump = _sample_char_from_charset(
                                    overlap if not overlap.is_empty() else cs1
                                )
                            break
                    if pump:
                        break
        elif code == "ADJACENT_AMBIGUOUS_QUANTIFIERS" and isinstance(target_node, SequenceNode) and len(target_node.items) >= 2:
            cs1 = last_charset(target_node.items[0], dotall=f_dotall, ignorecase=f_ignorecase)
            cs2 = first_charset(target_node.items[1], dotall=f_dotall, ignorecase=f_ignorecase)
            overlap = CharSet(cs1.ascii_mask & cs2.ascii_mask, cs1.non_ascii and cs2.non_ascii)
            pump = _sample_char_from_charset(overlap if not overlap.is_empty() else cs1)
        elif code == "QUANTIFIED_BACKREFERENCE" and isinstance(target_node, Quantifier):
            refs = _node_contains_backref(target_node.child)
            if refs:
                ref = refs[0]
                grp_idx = (
                    parsed.named_groups.get(ref.target_group)
                    if isinstance(ref.target_group, str)
                    else ref.target_group
                )
                grp_node = parsed.group_nodes.get(grp_idx) if grp_idx is not None else None
                if grp_node is not None:
                    pump = _sample_string_for_node(
                        grp_node.body,
                        dotall=f_dotall,
                        ignorecase=f_ignorecase,
                        prefer_nonempty=True,
                        max_len=16,
                    )
        elif code == "MULTIPLE_UNBOUNDED_WILDCARDS" and isinstance(target_node, SequenceNode):
            wc_positions = [
                idx for idx, item in enumerate(target_node.items) if _is_wildcard_quantifier(item)
            ]
            if len(wc_positions) >= 2:
                between = target_node.items[wc_positions[0] + 1 : wc_positions[1]]
                between_sample = "".join(
                    _sample_string_for_node(
                        item, dotall=f_dotall, ignorecase=f_ignorecase, prefer_nonempty=True, max_len=16
                    )
                    for item in between
                    if not _is_zero_width(item)
                )
                pump = between_sample[:16]
        elif code == "EXCESSIVE_QUANTIFIER" and isinstance(target_node, Quantifier):
            pump = _sample_string_for_node(
                target_node.child,
                dotall=f_dotall,
                ignorecase=f_ignorecase,
                prefer_nonempty=True,
                max_len=16,
            )

        if not pump:
            pump = _sample_char_from_charset(
                all_charset(target_node, dotall=f_dotall, ignorecase=f_ignorecase)
            )
    else:
        pump = "a"

    # 3. Static failing suffix: terminator that prevents final match and triggers backtracking
    suffix = "!"
    if target_node is not None:
        tail_mandatory_cs: CharSet | None = None
        if isinstance(parsed.root, SequenceNode):
            d, i = init_dotall, init_ignorecase
            for item in parsed.root.items:
                if isinstance(item, InlineFlags):
                    d, i, _ = _apply_inline_flag_delta(item.flags, dotall=d, ignorecase=i, verbose=False)
                    continue
                if item.start >= target_node.end and not _is_zero_width(item) and not can_match_empty(item):
                    tail_mandatory_cs = first_charset(item, dotall=d, ignorecase=i)
                    break
        if tail_mandatory_cs is None and code == "MULTIPLE_UNBOUNDED_WILDCARDS" and isinstance(target_node, SequenceNode):
            for item in reversed(target_node.items):
                if _is_zero_width(item) or _is_wildcard_quantifier(item):
                    continue
                if not can_match_empty(item):
                    tail_mandatory_cs = first_charset(item, dotall=f_dotall, ignorecase=f_ignorecase)
                    break
        if tail_mandatory_cs is not None and not tail_mandatory_cs.is_empty():
            suffix = _sample_nonmatching_char(tail_mandatory_cs)
        elif code == "QUANTIFIED_BACKREFERENCE" and isinstance(target_node, Quantifier):
            refs = _node_contains_backref(target_node.child)
            ref_cs: CharSet | None = None
            if refs:
                ref = refs[0]
                grp_idx = (
                    parsed.named_groups.get(ref.target_group)
                    if isinstance(ref.target_group, str)
                    else ref.target_group
                )
                grp_node = parsed.group_nodes.get(grp_idx) if grp_idx is not None else None
                if grp_node is not None:
                    ref_cs = all_charset(grp_node.body, dotall=f_dotall, ignorecase=f_ignorecase)
            suffix = _sample_nonmatching_char(ref_cs) if (ref_cs is not None and not ref_cs.is_empty()) else "!"
        else:
            suffix = _sample_nonmatching_char(
                all_charset(target_node, dotall=f_dotall, ignorecase=f_ignorecase)
            )

    # 4. Concrete static description
    if code == "NESTED_QUANTIFIER":
        description = (
            f"Repeating {pump!r} (e.g. 25+ times) followed by non-matching suffix {suffix!r} "
            f"forces {complexity} backtracking partitions across nested quantifier {excerpt!r}."
        )
    elif code == "OVERLAPPING_ALTERNATION":
        description = (
            f"Repeating {pump!r} followed by non-matching suffix {suffix!r} forces {complexity} "
            f"branch-partition backtracking inside overlapping alternation {excerpt!r}."
        )
    elif code == "ADJACENT_AMBIGUOUS_QUANTIFIERS":
        description = (
            f"Long runs of overlapping token {pump!r} followed by failing suffix {suffix!r} "
            f"force {complexity} split-point backtracking across adjacent quantifiers {excerpt!r}."
        )
    elif code == "QUANTIFIED_BACKREFERENCE":
        description = (
            f"Repeated captured text {pump!r} followed by failing suffix {suffix!r} forces "
            f"{complexity} backtracking over quantified backreference {excerpt!r}."
        )
    elif code == "MULTIPLE_UNBOUNDED_WILDCARDS":
        description = (
            f"Repeating {pump!r} without satisfying the trailing match forces {complexity} "
            f"wildcard boundary backtracking across {excerpt!r}."
        )
    else:
        description = (
            f"Large repetition bound in {excerpt!r} expands NFA/DFA states ({complexity}) and "
            f"amplifies matching cost on repeated {pump!r} inputs followed by {suffix!r}."
        )

    return {
        "prefix": prefix,
        "pump": pump,
        "suffix": suffix,
        "finding_code": code,
        "complexity": complexity,
        "description": description,
    }


def _collect_ast_features(root: ASTNode) -> set[str]:
    """Collect structural regex feature tags used for cross-dialect compatibility checks."""
    features: set[str] = set()

    def walk(node: ASTNode) -> None:
        if isinstance(node, Alternation):
            features.add("alternation")
            for branch in node.branches:
                walk(branch)
        elif isinstance(node, SequenceNode):
            for item in node.items:
                walk(item)
        elif isinstance(node, Group):
            if node.kind == "capturing":
                features.add("capturing_groups")
            elif node.kind == "non_capturing":
                features.add("non_capturing_groups")
            elif node.kind == "named":
                features.add("python_named_groups")
            elif node.kind == "named_pcre":
                features.add("pcre_js_named_groups")
            elif node.kind in ("lookahead_pos", "lookahead_neg"):
                features.add("lookahead")
            elif node.kind in ("lookbehind_pos", "lookbehind_neg"):
                features.add("lookbehind")
                if is_variable_length(node.body):
                    features.add("variable_length_lookbehind")
            elif node.kind == "atomic":
                features.add("atomic_groups")
            elif node.kind == "inline_flags":
                features.add("scoped_inline_flags")
            walk(node.body)
        elif isinstance(node, Quantifier):
            if node.lazy:
                features.add("lazy_quantifiers")
            if node.possessive:
                features.add("possessive_quantifiers")
            walk(node.child)
        elif isinstance(node, CharClass):
            features.add("char_classes")
        elif isinstance(node, Dot):
            features.add("wildcards")
        elif isinstance(node, Anchor):
            features.add("anchors")
            if node.symbol in ("\\A", "\\Z", "\\z"):
                features.add("string_boundary_escapes")
            if node.symbol == "\\z":
                features.add("strict_z_anchor")
        elif isinstance(node, Escape):
            if node.kind == "backref":
                features.add("backreferences")
                if node.raw.startswith("(?P="):
                    features.add("python_named_backref")
            elif node.kind == "shorthand":
                features.add("shorthand_classes")
            elif node.kind == "unicode":
                features.add("unicode_escapes")
        elif isinstance(node, InlineFlags):
            features.add("inline_flags")
        elif isinstance(node, CommentNode):
            features.add("inline_comments")

    walk(root)
    return features


def _build_dialect_compatibility(
    pattern: str,
    features: set[str],
    *,
    py_valid: bool,
    py_error: str | None,
) -> dict[str, dict[str, Any]]:
    """Build cross-dialect feature support matrix for Python, JS, PCRE, and RE2/Rust."""
    py_notes: list[str] = []
    if not py_valid and py_error:
        py_notes.append(f"Python re.compile error: {py_error}")
    if "pcre_js_named_groups" in features:
        py_notes.append("Python re requires (?P<name>...) rather than (?<name>...).")
    if "variable_length_lookbehind" in features:
        py_notes.append("Python stdlib re requires fixed-width lookbehind assertions.")
    if "atomic_groups" in features or "possessive_quantifiers" in features:
        py_notes.append("Requires Python 3.11+ (unsupported on Python 3.10 stdlib re).")

    js_notes: list[str] = []
    js_supported = True
    if "python_named_groups" in features or "python_named_backref" in features:
        js_supported = False
        js_notes.append("JavaScript RegExp uses (?<name>...) and \\k<name>, not (?P<name>...) / (?P=name).")
    if "string_boundary_escapes" in features:
        js_supported = False
        js_notes.append("JavaScript RegExp does not support \\A, \\Z, or \\z anchors.")
    if "atomic_groups" in features or "possessive_quantifiers" in features:
        js_supported = False
        js_notes.append("JavaScript RegExp does not support atomic groups or possessive quantifiers.")
    if "inline_flags" in features:
        js_supported = False
        js_notes.append("JavaScript RegExp uses external /flags rather than global (?i) inline flags.")
    if "inline_comments" in features:
        js_supported = False
        js_notes.append("JavaScript RegExp does not support (?#...) inline comments.")

    pcre_notes: list[str] = []
    pcre_supported = True
    if "\x00" in pattern:
        pcre_notes.append("Contains raw NUL byte; prefer '\\x00' for C-string safety in PCRE/RE2 engines.")
    if "python_named_groups" in features:
        pcre_notes.append("Supported by PCRE2; (?<name>...) is the idiomatic PCRE form.")
    if "variable_length_lookbehind" in features:
        pcre_notes.append("Variable-length lookbehind is limited in PCRE; use fixed-width branches.")

    re2_notes: list[str] = []
    re2_supported = True
    if "\x00" in pattern:
        re2_notes.append("Contains raw NUL byte; use '\\x00' escape for portability.")
    if "backreferences" in features:
        re2_supported = False
        re2_notes.append("Backreferences are unsupported in linear-time RE2/Rust regex engines.")
    if "lookahead" in features or "lookbehind" in features:
        re2_supported = False
        re2_notes.append("Lookaround assertions are unsupported in linear-time RE2/Rust regex engines.")
    if "atomic_groups" in features or "possessive_quantifiers" in features:
        re2_supported = False
        re2_notes.append(
            "Atomic groups and possessive quantifiers are unsupported in RE2/Rust (unneeded under DFA execution)."
        )
    if "pcre_js_named_groups" in features:
        re2_notes.append("RE2 uses (?P<name>...); Rust regex supports both (?P<name>...) and (?<name>...).")

    return {
        "python_re": {
            "supported": py_valid and ("pcre_js_named_groups" not in features),
            "notes": py_notes or ["Fully supported by Python stdlib re."],
        },
        "js_regexp": {
            "supported": js_supported,
            "notes": js_notes or ["Compatible with modern ES2018+ JavaScript RegExp."],
        },
        "pcre": {
            "supported": pcre_supported,
            "notes": pcre_notes or ["Compatible with PCRE / PCRE2."],
        },
        "re2_rust": {
            "supported": re2_supported,
            "notes": re2_notes or ["Compatible with linear-time RE2 and Rust regex engines."],
        },
    }


def _build_audit_dialect_guidance(
    dialect: str,
    dialect_compat: dict[str, dict[str, Any]],
    findings: list[dict[str, Any]],
    estimated_complexity: str,
) -> dict[str, Any]:
    """Assemble target-engine compatibility and backtracking guidance for ``audit_pattern``."""
    key_map = {
        "python": "python_re",
        "javascript": "js_regexp",
        "pcre": "pcre",
        "re2": "re2_rust",
    }
    entry = dialect_compat[key_map[dialect]]
    notes = list(entry["notes"])
    supported = bool(entry["supported"])
    has_backtracking = any(f["code"] in _BACKTRACKING_FINDING_CODES for f in findings)
    has_excessive_quant = any(f["code"] == "EXCESSIVE_QUANTIFIER" for f in findings)

    if dialect == "re2":
        engine = "linear_time_dfa"
        backtracking_vulnerable = False
        if has_backtracking:
            notes.append(
                "RE2 uses a linear-time Thompson NFA/DFA engine (O(n)) and does not suffer "
                "catastrophic backtracking on these repetitions, though simplifying the pattern "
                "remains recommended for portability."
            )
        if has_excessive_quant:
            notes.append(
                "RE2 expands bounded {m,n} quantifiers into finite-state instructions and may "
                "reject excessive repeat bounds due to program memory limits."
            )
    elif dialect == "javascript":
        engine = "backtracking"
        backtracking_vulnerable = has_backtracking
        if has_backtracking:
            notes.append(
                f"JavaScript RegExp uses a backtracking engine without atomic groups or possessive "
                f"quantifiers; {estimated_complexity} backtracking can stall the single-threaded event loop."
            )
        if has_excessive_quant:
            notes.append(
                "Large fixed quantifier bounds increase JavaScript RegExp compilation memory and latency."
            )
    elif dialect == "pcre":
        engine = "backtracking"
        backtracking_vulnerable = has_backtracking
        if has_backtracking:
            notes.append(
                f"PCRE/PCRE2 uses a backtracking engine; {estimated_complexity} patterns can hit "
                "match_limit/depth_limit errors or spike CPU. Structural rewrites, atomic groups "
                "(?>...), or possessive quantifiers (*+, ++) mitigate backtracking in PCRE."
            )
        if has_excessive_quant:
            notes.append(
                "Large quantifier bounds expand PCRE compiled bytecode and memory overhead."
            )
    else:
        engine = "backtracking"
        backtracking_vulnerable = has_backtracking
        if has_backtracking:
            notes.append(
                f"Python stdlib re uses a backtracking NFA engine; {estimated_complexity} patterns "
                "can stall execution on adversarial non-matching inputs. Prefer a linear-time rewrite."
            )
        if has_excessive_quant:
            notes.append(
                "Large quantifier bounds expand Python re NFA bytecode and memory consumption."
            )

    return {
        "dialect": dialect,
        "engine": engine,
        "supported": supported,
        "backtracking_vulnerable": backtracking_vulnerable,
        "notes": notes,
    }


def audit_pattern(
    pattern: str,
    *,
    flags: str = "",
    max_length: int = DEFAULT_MAX_PATTERN_LEN,
    dialect: str | None = None,
) -> dict[str, Any]:
    """Run full static ReDoS & structural risk analysis on ``pattern``."""
    target_dialect = _normalize_dialect(dialect)
    flag_mask, init_dotall, init_ignorecase, init_verbose = _parse_flag_string(flags)
    parsed = parse_regex(pattern, max_length=max_length, verbose=init_verbose)
    py_valid, py_error = _check_python_compile(pattern, flag_mask)

    findings: list[dict[str, Any]] = []
    finding_records: list[tuple[dict[str, Any], ASTNode | None, bool, bool]] = []
    seen_keys: set[tuple[str, int, int]] = set()

    def add_finding(
        code: str,
        severity: str,
        weight: int,
        complexity: str,
        message: str,
        node: ASTNode | None = None,
        excerpt: str | None = None,
        f_dotall: bool = init_dotall,
        f_ignorecase: bool = init_ignorecase,
    ) -> None:
        span = [node.start, node.end] if node is not None else [0, len(pattern)]
        key = (code, span[0], span[1])
        if key in seen_keys:
            return
        seen_keys.add(key)
        raw_excerpt = excerpt if excerpt is not None else pattern[span[0] : span[1]]
        finding_entry = {
            "code": code,
            "severity": severity,
            "weight": weight,
            "complexity": complexity,
            "span": span,
            "excerpt": raw_excerpt[:120],
            "message": message,
        }
        findings.append(finding_entry)
        finding_records.append((finding_entry, node, f_dotall, f_ignorecase))

    def walk(
        node: ASTNode,
        inside_loop: bool = False,
        dotall: bool = init_dotall,
        ignorecase: bool = init_ignorecase,
    ) -> None:
        if isinstance(node, Quantifier):
            # 0. Excessive single or nested fixed quantifier repeat counts (NFA/DFA compile bloat DoS)
            max_bound = max(node.min_repeat, node.max_repeat if node.max_repeat is not None else 0)
            if max_bound > EXCESSIVE_QUANTIFIER_HIGH:
                add_finding(
                    code="EXCESSIVE_QUANTIFIER",
                    severity="high",
                    weight=72,
                    complexity="O(n^2)",
                    message=(
                        f"Excessive quantifier repeat bound ({max_bound:,} > {EXCESSIVE_QUANTIFIER_HIGH:,}) "
                        "causes severe regex engine memory/CPU bloat."
                    ),
                    node=node,
                )
            elif max_bound > EXCESSIVE_QUANTIFIER_MEDIUM:
                add_finding(
                    code="EXCESSIVE_QUANTIFIER",
                    severity="medium",
                    weight=35,
                    complexity="O(n)",
                    message=(
                        f"Large quantifier repeat bound ({max_bound:,} > {EXCESSIVE_QUANTIFIER_MEDIUM:,}); "
                        "verify length bounds in host code instead of expanding large NFA states."
                    ),
                    node=node,
                )

            # Nested fixed repetition product explosion: e.g. `(a{1000}){1000}`
            if node.max_repeat is not None and node.max_repeat >= 2:
                inner_fixed = [
                    q
                    for q in _collect_inner_quantifiers(node.child)
                    if q.max_repeat is not None and q.max_repeat >= 2
                ]
                for inner_q in inner_fixed:
                    if inner_q.max_repeat is not None and (
                        node.max_repeat * inner_q.max_repeat > MAX_NESTED_FIXED_EXPANSION
                    ):
                        add_finding(
                            code="EXCESSIVE_QUANTIFIER",
                            severity="high",
                            weight=75,
                            complexity="O(n^2)",
                            message=(
                                f"Nested bounded quantifiers expand to {node.max_repeat * inner_q.max_repeat:,} "
                                f"repetitions (> {MAX_NESTED_FIXED_EXPANSION:,}), risking memory/CPU exhaustion."
                            ),
                            node=node,
                        )
                        break

            # Possessive quantifiers (*+, ++, ?+, {m,n}+) do not backtrack into themselves.
            repeats_multiple = node.max_repeat is None or node.max_repeat >= 2
            if repeats_multiple and not node.possessive:
                # 1. Nested quantifiers inside repetition
                inner_quants = [
                    q
                    for q in _collect_inner_quantifiers(node.child)
                    if not q.possessive and (_is_unbounded(q) or _is_variable_repeat(q))
                ]
                unbounded_inner = [q for q in inner_quants if _is_unbounded(q)]
                variable_inner = [q for q in inner_quants if _is_variable_repeat(q)]

                if unbounded_inner and not _has_safe_disjoint_delimiter(
                    node.child, dotall=dotall, ignorecase=ignorecase
                ):
                    weight = 92 if _is_unbounded(node) else 88
                    add_finding(
                        code="NESTED_QUANTIFIER",
                        severity="critical",
                        weight=weight,
                        complexity="O(2^n)",
                        message=(
                            "Nested quantifier with unbounded inner repetition creates exponential "
                            "backtracking paths on non-matching input."
                        ),
                        node=node,
                        f_dotall=dotall,
                        f_ignorecase=ignorecase,
                    )
                elif (
                    variable_inner
                    and _is_unbounded(node)
                    and not _has_safe_disjoint_delimiter(
                        node.child, dotall=dotall, ignorecase=ignorecase
                    )
                ):
                    add_finding(
                        code="NESTED_QUANTIFIER",
                        severity="critical",
                        weight=85,
                        complexity="O(2^n)",
                        message=(
                            "Unbounded outer quantifier wraps a variable-length inner quantifier "
                            "without a disjoint mandatory delimiter, causing catastrophic backtracking."
                        ),
                        node=node,
                        f_dotall=dotall,
                        f_ignorecase=ignorecase,
                    )
                elif (
                    variable_inner
                    and node.max_repeat is not None
                    and not _has_safe_disjoint_delimiter(
                        node.child, dotall=dotall, ignorecase=ignorecase
                    )
                ):
                    outer_max = node.max_repeat
                    max_inner_span = max(
                        (q.max_repeat - q.min_repeat) if q.max_repeat is not None else 100
                        for q in variable_inner
                    )
                    if outer_max >= 12 or (outer_max >= 5 and max_inner_span >= 4):
                        is_crit = outer_max >= 20
                        add_finding(
                            code="NESTED_QUANTIFIER",
                            severity="critical" if is_crit else "high",
                            weight=86 if is_crit else 76,
                            complexity="O(2^n)",
                            message=(
                                "Large bounded outer quantifier wraps a variable-length inner quantifier "
                                f"without a disjoint delimiter (up to {outer_max} iterations), causing "
                                "exponential backtracking."
                            ),
                            node=node,
                            f_dotall=dotall,
                            f_ignorecase=ignorecase,
                        )

                # 2. Overlapping alternation inside repetition
                alt_target = node.child
                alt_dotall, alt_ignorecase = dotall, ignorecase
                while isinstance(alt_target, Group) and alt_target.kind in (
                    "capturing",
                    "non_capturing",
                    "named",
                    "named_pcre",
                    "inline_flags",
                ):
                    if alt_target.kind == "inline_flags":
                        alt_dotall, alt_ignorecase, _ = _apply_inline_flag_delta(
                            alt_target.flags,
                            dotall=alt_dotall,
                            ignorecase=alt_ignorecase,
                            verbose=False,
                        )
                    alt_target = alt_target.body
                if isinstance(alt_target, Alternation):
                    branches = alt_target.branches
                    overlap_found = False
                    for i in range(len(branches)):
                        for j in range(i + 1, len(branches)):
                            if _branches_overlap_in_loop(
                                branches[i],
                                branches[j],
                                dotall=alt_dotall,
                                ignorecase=alt_ignorecase,
                            ):
                                overlap_found = True
                                break
                        if overlap_found:
                            break
                    if overlap_found:
                        add_finding(
                            code="OVERLAPPING_ALTERNATION",
                            severity="critical",
                            weight=88,
                            complexity="O(2^n)",
                            message=(
                                "Alternation inside repetition has overlapping branches, allowing "
                                "exponentially many ways to partition the same input."
                            ),
                            node=node,
                            f_dotall=alt_dotall,
                            f_ignorecase=alt_ignorecase,
                        )

                # 4. Quantified backreference
                backrefs = _node_contains_backref(node.child)
                if backrefs:
                    ref_var = False
                    for ref in backrefs:
                        grp_idx = (
                            parsed.named_groups.get(ref.target_group)
                            if isinstance(ref.target_group, str)
                            else ref.target_group
                        )
                        grp_node = parsed.group_nodes.get(grp_idx) if grp_idx is not None else None
                        if grp_node is None or is_variable_length(grp_node):
                            ref_var = True
                    add_finding(
                        code="QUANTIFIED_BACKREFERENCE",
                        severity="critical" if ref_var else "high",
                        weight=84 if ref_var else 74,
                        complexity="O(2^n)" if ref_var else "O(n^2)",
                        message=(
                            "Quantified backreference forces repeated backtracking over captured "
                            "text and is unsupported in linear-time engines (RE2/Rust)."
                        ),
                        node=node,
                        f_dotall=dotall,
                        f_ignorecase=ignorecase,
                    )

            walk(
                node.child,
                inside_loop=inside_loop or repeats_multiple,
                dotall=dotall,
                ignorecase=ignorecase,
            )
            return

        if isinstance(node, SequenceNode):
            # 3. Adjacent ambiguous unbounded quantifiers (skipping zero-width & optional items)
            items = node.items
            unbounded_wildcard_count = 0
            adjacent_chain = 0
            last_unbounded: Quantifier | None = None
            nullable_gap = True
            cur_dotall = dotall
            cur_ignorecase = ignorecase

            for item in items:
                if isinstance(item, InlineFlags):
                    cur_dotall, cur_ignorecase, _ = _apply_inline_flag_delta(
                        item.flags,
                        dotall=cur_dotall,
                        ignorecase=cur_ignorecase,
                        verbose=False,
                    )
                    continue
                if _is_zero_width(item):
                    continue
                if _is_wildcard_quantifier(item):
                    unbounded_wildcard_count += 1
                if isinstance(item, Quantifier) and _is_unbounded(item) and not item.possessive:
                    if last_unbounded is not None and nullable_gap:
                        if last_charset(
                            last_unbounded, dotall=cur_dotall, ignorecase=cur_ignorecase
                        ).overlaps(
                            first_charset(item, dotall=cur_dotall, ignorecase=cur_ignorecase)
                        ):
                            adjacent_chain += 1
                            is_chain_critical = adjacent_chain >= 2
                            both_wildcards = _is_wildcard_quantifier(
                                last_unbounded
                            ) and _is_wildcard_quantifier(item)
                            weight = 84 if is_chain_critical else (76 if both_wildcards else 72)
                            add_finding(
                                code="ADJACENT_AMBIGUOUS_QUANTIFIERS",
                                severity="critical" if is_chain_critical else "high",
                                weight=weight,
                                complexity="O(2^n)" if is_chain_critical else "O(n^2)",
                                message=(
                                    "Adjacent unbounded quantifiers match overlapping character sets, "
                                    "causing polynomial (or worse) backtracking on unmatched suffixes."
                                ),
                                node=SequenceNode(
                                    start=last_unbounded.start,
                                    end=item.end,
                                    items=(last_unbounded, item),
                                ),
                                f_dotall=cur_dotall,
                                f_ignorecase=cur_ignorecase,
                            )
                        else:
                            adjacent_chain = 0
                    else:
                        adjacent_chain = 0
                    last_unbounded = item
                    nullable_gap = True
                elif not can_match_empty(item):
                    nullable_gap = False
                    adjacent_chain = 0
                walk(
                    item,
                    inside_loop=inside_loop,
                    dotall=cur_dotall,
                    ignorecase=cur_ignorecase,
                )

            # Separated multiple wildcard loops (e.g., .*foo.*bar)
            if unbounded_wildcard_count >= 2 and not any(
                f["code"] == "ADJACENT_AMBIGUOUS_QUANTIFIERS"
                and f["span"][0] >= node.start
                and f["span"][1] <= node.end
                for f in findings
            ):
                add_finding(
                    code="MULTIPLE_UNBOUNDED_WILDCARDS",
                    severity="medium",
                    weight=35,
                    complexity="O(n^2)",
                    message=(
                        "Multiple unbounded wildcards ('.*' / '.+') in the same sequence can "
                        "degrade to quadratic backtracking on long inputs."
                    ),
                    node=node,
                )
            return

        if isinstance(node, Group):
            if node.kind != "atomic":
                d, i = dotall, ignorecase
                if node.kind == "inline_flags":
                    d, i, _ = _apply_inline_flag_delta(node.flags, dotall=d, ignorecase=i, verbose=False)
                walk(node.body, inside_loop=inside_loop, dotall=d, ignorecase=i)
            return

        if isinstance(node, Alternation):
            for branch in node.branches:
                walk(branch, inside_loop=inside_loop, dotall=dotall, ignorecase=ignorecase)
            return

    walk(parsed.root, inside_loop=False, dotall=init_dotall, ignorecase=init_ignorecase)

    # 5. Unanchored leading / trailing .* or .+
    if isinstance(parsed.root, SequenceNode) and parsed.root.items:
        seq_items = parsed.root.items
        first_item = seq_items[0]
        last_item = seq_items[-1]
        if _is_wildcard_quantifier(first_item):
            add_finding(
                code="UNANCHORED_WILDCARD",
                severity="low",
                weight=18,
                complexity="O(n)",
                message=(
                    "Unanchored leading wildcard ('.*' / '.+') is redundant for substring search "
                    "and adds unnecessary backtracking overhead."
                ),
                node=first_item,
            )
        if len(seq_items) > 1 and _is_wildcard_quantifier(last_item):
            add_finding(
                code="UNANCHORED_WILDCARD",
                severity="low",
                weight=16,
                complexity="O(n)",
                message=(
                    "Unanchored trailing wildcard ('.*' / '.+') is redundant for substring search "
                    "and consumes extra input unnecessarily."
                ),
                node=last_item,
            )

    # Pattern length & nesting hygiene
    if len(pattern) > 1000:
        add_finding(
            code="EXCESSIVE_LENGTH",
            severity="medium",
            weight=30,
            complexity="O(n)",
            message=f"Pattern is {len(pattern)} characters long (> 1000); split into composable rules.",
            excerpt=pattern[:60] + "...",
        )
    elif len(pattern) > 500:
        add_finding(
            code="EXCESSIVE_LENGTH",
            severity="low",
            weight=15,
            complexity="O(n)",
            message=f"Pattern is {len(pattern)} characters long (> 500); consider simplifying.",
            excerpt=pattern[:60] + "...",
        )

    if parsed.max_nesting_depth > 10:
        add_finding(
            code="DEEP_NESTING",
            severity="low",
            weight=15,
            complexity="O(n)",
            message=(
                f"Pattern nesting depth is {parsed.max_nesting_depth} (> 10); deeply nested groups "
                "hurt maintainability and static reasoning."
            ),
        )

    # Compute overall risk score cleanly without pushing pure O(n^2) high findings into critical
    if not findings:
        risk_score = 0
        estimated_complexity = "O(n)"
    else:
        weights = sorted((f["weight"] for f in findings), reverse=True)
        base = weights[0]
        bonus = sum(max(1, w // 6) for w in weights[1:])
        has_critical = any(f["severity"] == "critical" for f in findings)
        cap = 100 if has_critical else (79 if base >= 60 else (59 if base >= 30 else 29))
        risk_score = min(cap, base + bonus)
        estimated_complexity = max(
            (f["complexity"] for f in findings),
            key=_complexity_rank,
        )

    risk_level = _risk_level_from_score(risk_score)
    attack_shape = _synthesize_attack_shape(
        parsed,
        finding_records,
        init_dotall=init_dotall,
        init_ignorecase=init_ignorecase,
    )
    features = _collect_ast_features(parsed.root)
    dialect_compat = _build_dialect_compatibility(
        pattern,
        features,
        py_valid=py_valid,
        py_error=py_error,
    )
    dialect_guidance = _build_audit_dialect_guidance(
        target_dialect,
        dialect_compat,
        findings,
        estimated_complexity,
    )

    return {
        "pattern": pattern,
        "dialect": target_dialect,
        "valid_python_regex": py_valid,
        "python_compile_error": py_error,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "estimated_complexity": estimated_complexity,
        "safe_for_execution": risk_score < SAFE_TEST_RISK_LIMIT and py_valid,
        "attack_shape": attack_shape,
        "dialect_compatibility": dialect_guidance,
        "dialect_notes": dialect_guidance["notes"],
        "findings_count": len(findings),
        "findings": findings,
        "stats": {
            "length": len(pattern),
            "capture_groups": parsed.group_count,
            "named_groups": sorted(parsed.named_groups.keys()),
            "max_nesting_depth": parsed.max_nesting_depth,
        },
    }


# ── AST Explainer & Cross-Dialect Portability ──────────────────────────────


_GROUP_KIND_LABELS: dict[str, str] = {
    "capturing": "Capturing group",
    "non_capturing": "Non-capturing group",
    "named": "Python named capturing group",
    "named_pcre": "JS/PCRE named capturing group",
    "lookahead_pos": "Positive lookahead assertion",
    "lookahead_neg": "Negative lookahead assertion",
    "lookbehind_pos": "Positive lookbehind assertion",
    "lookbehind_neg": "Negative lookbehind assertion",
    "atomic": "Atomic non-backtracking group",
    "inline_flags": "Scoped inline flag group",
}

_ANCHOR_LABELS: dict[str, str] = {
    "^": "Start of string (or line in multiline mode)",
    "$": "End of string (or line in multiline mode)",
    "\\b": "Word boundary",
    "\\B": "Non-word boundary",
    "\\A": "Absolute start of string",
    "\\Z": "Absolute end of string",
    "\\z": "Strict end of string",
}

_SHORTHAND_LABELS: dict[str, str] = {
    "d": "Digit character [0-9]",
    "D": "Non-digit character [^0-9]",
    "w": "Word character [A-Za-z0-9_]",
    "W": "Non-word character",
    "s": "Whitespace character",
    "S": "Non-whitespace character",
}


def explain_pattern(
    pattern: str,
    *,
    flags: str = "",
    max_length: int = DEFAULT_MAX_PATTERN_LEN,
) -> dict[str, Any]:
    """Produce a structured AST breakdown, capture group inventory, and dialect compatibility."""
    flag_mask, _, _, verbose = _parse_flag_string(flags)
    parsed = parse_regex(pattern, max_length=max_length, verbose=verbose)
    py_valid, py_error = _check_python_compile(pattern, flag_mask)

    tokens: list[dict[str, Any]] = []
    capture_groups: list[dict[str, Any]] = []
    features: set[str] = set()

    def describe_quantifier(q: Quantifier) -> str:
        if q.min_repeat == 0 and q.max_repeat is None:
            qty = "zero or more times"
        elif q.min_repeat == 1 and q.max_repeat is None:
            qty = "one or more times"
        elif q.min_repeat == 0 and q.max_repeat == 1:
            qty = "optional (0 or 1 time)"
        elif q.max_repeat is None:
            qty = f"at least {q.min_repeat} times"
        elif q.min_repeat == q.max_repeat:
            qty = f"exactly {q.min_repeat} times"
        else:
            qty = f"between {q.min_repeat} and {q.max_repeat} times"
        mode = "lazy" if q.lazy else ("possessive" if q.possessive else "greedy")
        return f"Repeat preceding element {qty} ({mode})"

    def walk(node: ASTNode, depth: int = 0) -> None:
        raw = pattern[node.start : node.end]

        if isinstance(node, Alternation):
            features.add("alternation")
            tokens.append(
                {
                    "type": "alternation",
                    "raw": raw,
                    "span": [node.start, node.end],
                    "depth": depth,
                    "description": f"Alternation with {len(node.branches)} branches",
                }
            )
            for branch in node.branches:
                walk(branch, depth + 1)
            return

        if isinstance(node, SequenceNode):
            for item in node.items:
                walk(item, depth)
            return

        if isinstance(node, Group):
            label = _GROUP_KIND_LABELS.get(node.kind, node.kind)
            if node.kind == "capturing":
                features.add("capturing_groups")
            elif node.kind == "non_capturing":
                features.add("non_capturing_groups")
            elif node.kind == "named":
                features.add("python_named_groups")
            elif node.kind == "named_pcre":
                features.add("pcre_js_named_groups")
            elif node.kind in ("lookahead_pos", "lookahead_neg"):
                features.add("lookahead")
            elif node.kind in ("lookbehind_pos", "lookbehind_neg"):
                features.add("lookbehind")
                if is_variable_length(node.body):
                    features.add("variable_length_lookbehind")
            elif node.kind == "atomic":
                features.add("atomic_groups")
            elif node.kind == "inline_flags":
                features.add("scoped_inline_flags")

            if node.index is not None:
                capture_groups.append(
                    {
                        "index": node.index,
                        "name": node.name,
                        "kind": node.kind,
                        "raw": raw,
                        "span": [node.start, node.end],
                    }
                )
                extra = f" #{node.index}" + (f" ({node.name})" if node.name else "")
                label = label + extra

            tokens.append(
                {
                    "type": "group",
                    "kind": node.kind,
                    "raw": raw,
                    "span": [node.start, node.end],
                    "depth": depth,
                    "description": label,
                }
            )
            walk(node.body, depth + 1)
            return

        if isinstance(node, Quantifier):
            if node.lazy:
                features.add("lazy_quantifiers")
            if node.possessive:
                features.add("possessive_quantifiers")
            walk(node.child, depth)
            tokens.append(
                {
                    "type": "quantifier",
                    "raw": node.raw,
                    "span": [node.end - len(node.raw), node.end],
                    "depth": depth,
                    "min": node.min_repeat,
                    "max": node.max_repeat,
                    "lazy": node.lazy,
                    "possessive": node.possessive,
                    "description": describe_quantifier(node),
                }
            )
            return

        if isinstance(node, CharClass):
            features.add("char_classes")
            desc = f"{'Negated c' if node.negated else 'C'}haracter class {node.raw}"
            tokens.append(
                {
                    "type": "char_class",
                    "raw": node.raw,
                    "span": [node.start, node.end],
                    "depth": depth,
                    "negated": node.negated,
                    "description": desc,
                }
            )
            return

        if isinstance(node, Dot):
            features.add("wildcards")
            tokens.append(
                {
                    "type": "wildcard",
                    "raw": ".",
                    "span": [node.start, node.end],
                    "depth": depth,
                    "description": "Any character except newline (unless DOTALL flag set)",
                }
            )
            return

        if isinstance(node, Anchor):
            features.add("anchors")
            if node.symbol in ("\\A", "\\Z", "\\z"):
                features.add("string_boundary_escapes")
            if node.symbol == "\\z":
                features.add("strict_z_anchor")
            tokens.append(
                {
                    "type": "anchor",
                    "raw": node.symbol,
                    "span": [node.start, node.end],
                    "depth": depth,
                    "description": _ANCHOR_LABELS.get(node.symbol, f"Anchor {node.symbol}"),
                }
            )
            return

        if isinstance(node, Escape):
            if node.kind == "backref":
                features.add("backreferences")
                if node.raw.startswith("(?P="):
                    features.add("python_named_backref")
                desc = f"Backreference to group {node.target_group}"
            elif node.kind == "shorthand":
                features.add("shorthand_classes")
                desc = _SHORTHAND_LABELS.get(node.code, f"Shorthand escape {node.raw}")
            elif node.kind == "unicode":
                features.add("unicode_escapes")
                desc = f"Unicode character escape {node.raw}"
            elif node.kind == "control":
                desc = f"Control/hex character escape {node.raw}"
            else:
                desc = f"Escaped literal {node.code!r}"
            tokens.append(
                {
                    "type": "escape",
                    "kind": node.kind,
                    "raw": node.raw,
                    "span": [node.start, node.end],
                    "depth": depth,
                    "description": desc,
                }
            )
            return

        if isinstance(node, InlineFlags):
            features.add("inline_flags")
            tokens.append(
                {
                    "type": "inline_flags",
                    "raw": node.raw,
                    "span": [node.start, node.end],
                    "depth": depth,
                    "description": f"Inline flags {node.flags!r}",
                }
            )
            return

        if isinstance(node, CommentNode):
            features.add("inline_comments")
            tokens.append(
                {
                    "type": "comment",
                    "raw": raw,
                    "span": [node.start, node.end],
                    "depth": depth,
                    "description": f"Inline comment: {node.text}",
                }
            )
            return

        if isinstance(node, Literal):
            tokens.append(
                {
                    "type": "literal",
                    "raw": node.value,
                    "span": [node.start, node.end],
                    "depth": depth,
                    "description": f"Literal character {node.value!r}",
                }
            )

    walk(parsed.root, depth=0)

    # Cross-dialect compatibility assessment (shared with audit_pattern)
    dialect_compatibility = _build_dialect_compatibility(
        pattern,
        features,
        py_valid=py_valid,
        py_error=py_error,
    )

    summary_parts = [f"{len(tokens)} AST token(s)"]
    if capture_groups:
        summary_parts.append(f"{len(capture_groups)} capture group(s)")
    if features:
        summary_parts.append("features: " + ", ".join(sorted(features)))
    summary = "; ".join(summary_parts)

    return {
        "pattern": pattern,
        "valid_python_regex": py_valid,
        "python_compile_error": py_error,
        "summary": summary,
        "tokens": tokens,
        "capture_groups": capture_groups,
        "features_used": sorted(features),
        "dialect_compatibility": dialect_compatibility,
    }


# ── Safe Linear-Time Rewrite Advisor ───────────────────────────────────────


def _rewrite_node(node: ASTNode, pattern: str, dotall: bool = False) -> tuple[str, list[str]]:
    """Transform known ReDoS AST subtrees into concrete linear-time equivalents."""
    raw = pattern[node.start : node.end]

    if isinstance(node, Alternation):
        parts: list[str] = []
        notes: list[str] = []
        for branch in node.branches:
            b_str, b_notes = _rewrite_node(branch, pattern, dotall=dotall)
            parts.append(b_str)
            notes.extend(b_notes)
        return "|".join(parts), notes

    if isinstance(node, SequenceNode):
        items = list(node.items)
        out_parts: list[str] = []
        notes: list[str] = []
        idx = 0
        while idx < len(items):
            cur = items[idx]
            # Merge adjacent identical/overlapping unbounded quantifiers: .*.*=, \s+\s+, \w+\w+
            if (
                idx + 1 < len(items)
                and isinstance(cur, Quantifier)
                and _is_unbounded(cur)
                and isinstance(items[idx + 1], Quantifier)
                and _is_unbounded(items[idx + 1])
            ):
                nxt = items[idx + 1]
                cur_child_raw = pattern[cur.child.start : cur.child.end]
                nxt_child_raw = pattern[nxt.child.start : nxt.child.end]
                if cur_child_raw == nxt_child_raw:
                    total_min = cur.min_repeat + nxt.min_repeat
                    # If followed by a single literal delimiter (like `.*.*=`), prefer negated class `[^=]*=`!
                    if (
                        isinstance(cur.child, Dot)
                        and idx + 2 < len(items)
                        and isinstance(items[idx + 2], Literal)
                        and items[idx + 2].value not in "]\\^-"
                    ):
                        delim = items[idx + 2].value
                        q_suffix = "*" if total_min == 0 else ("+" if total_min == 1 else f"{{{total_min},}}")
                        out_parts.append(f"[^{delim}]{q_suffix}")
                        notes.append(
                            f"Collapsed adjacent wildcards before {delim!r} into negated character class '[^{delim}]{q_suffix}'."
                        )
                        idx += 2
                        continue
                    merged_q = "*" if total_min == 0 else ("+" if total_min == 1 else f"{{{total_min},}}")
                    out_parts.append(f"{cur_child_raw}{merged_q}")
                    notes.append(
                        f"Merged adjacent unbounded quantifiers '{cur_child_raw}{cur.raw}{nxt_child_raw}{nxt.raw}' into '{cur_child_raw}{merged_q}'."
                    )
                    idx += 2
                    continue
                if last_charset(cur, dotall=dotall).overlaps(first_charset(nxt, dotall=dotall)):
                    # Subsumption: e.g. [a-z]+[a-z0-9]+ -> [a-z][a-z0-9]+
                    c1 = first_charset(cur.child, dotall=dotall)
                    c2 = first_charset(nxt.child, dotall=dotall)
                    if c1.is_subset_of(c2):
                        prefix = cur_child_raw if cur.min_repeat >= 1 else ""
                        out_parts.append(f"{prefix}{nxt_child_raw}{nxt.raw}")
                        notes.append(
                            f"Removed redundant overlapping quantifier '{pattern[cur.start:cur.end]}' subsumed by '{pattern[nxt.start:nxt.end]}'."
                        )
                        idx += 2
                        continue

            part_str, part_notes = _rewrite_node(cur, pattern, dotall=dotall)
            out_parts.append(part_str)
            notes.extend(part_notes)
            idx += 1
        return "".join(out_parts), notes

    if isinstance(node, Group):
        body_str, body_notes = _rewrite_node(node.body, pattern, dotall=dotall)
        if node.kind == "capturing":
            return f"({body_str})", body_notes
        if node.kind == "non_capturing":
            return f"(?:{body_str})", body_notes
        if node.kind == "named":
            return f"(?P<{node.name}>{body_str})", body_notes
        if node.kind == "named_pcre":
            return f"(?<{node.name}>{body_str})", body_notes
        if node.kind == "lookahead_pos":
            return f"(?={body_str})", body_notes
        if node.kind == "lookahead_neg":
            return f"(?!{body_str})", body_notes
        if node.kind == "lookbehind_pos":
            return f"(?<={body_str})", body_notes
        if node.kind == "lookbehind_neg":
            return f"(?<!{body_str})", body_notes
        if node.kind == "atomic":
            return f"(?>{body_str})", body_notes
        if node.kind == "inline_flags":
            return f"(?{node.flags}:{body_str})", body_notes
        return raw, body_notes

    if isinstance(node, Quantifier):
        repeats_multiple = node.max_repeat is None or node.max_repeat >= 2
        if repeats_multiple and not node.possessive:
            unwrapped = node.child
            while isinstance(unwrapped, Group) and unwrapped.kind in ("capturing", "non_capturing", "named"):
                unwrapped = unwrapped.body

            # Case 1: Direct nested quantifier `(a+)+`, `(a*)*`, `([a-z]+){2,}`, `(a{1,50}){1,50}`
            if isinstance(unwrapped, SequenceNode) and len(unwrapped.items) == 1:
                only = unwrapped.items[0]
                if isinstance(only, Quantifier) and _is_unbounded(only):
                    atom_raw = pattern[only.child.start : only.child.end]
                    eff_min = only.min_repeat * node.min_repeat
                    if eff_min == 0:
                        q_str = "*"
                    elif eff_min == 1:
                        q_str = "+"
                    else:
                        q_str = f"{{{eff_min},}}"
                    return (
                        f"{atom_raw}{q_str}",
                        [f"Flattened nested quantifier '{raw}' into linear '{atom_raw}{q_str}'."],
                    )
                if (
                    isinstance(only, Quantifier)
                    and _is_variable_repeat(only)
                    and only.max_repeat is not None
                    and only.min_repeat <= 1
                ):
                    atom_raw = pattern[only.child.start : only.child.end]
                    eff_min = only.min_repeat * node.min_repeat
                    if node.max_repeat is None:
                        q_str = "*" if eff_min == 0 else ("+" if eff_min == 1 else f"{{{eff_min},}}")
                    else:
                        eff_max = only.max_repeat * node.max_repeat
                        if eff_max <= MAX_QUANTIFIER_VALUE:
                            q_str = f"{{{eff_min},{eff_max}}}"
                        else:
                            q_str = "*" if eff_min == 0 else ("+" if eff_min == 1 else f"{{{eff_min},}}")
                    return (
                        f"{atom_raw}{q_str}",
                        [f"Flattened nested bounded quantifier '{raw}' into linear '{atom_raw}{q_str}'."],
                    )

            # Case 2: `(a+b?)+` -> `a+(?:ba+)*b?` when `a` and `b` are disjoint
            if (
                isinstance(unwrapped, SequenceNode)
                and len(unwrapped.items) == 2
                and isinstance(unwrapped.items[0], Quantifier)
                and _is_unbounded(unwrapped.items[0])
                and isinstance(unwrapped.items[1], Quantifier)
                and unwrapped.items[1].min_repeat == 0
                and unwrapped.items[1].max_repeat == 1
            ):
                q_main = unwrapped.items[0]
                q_opt = unwrapped.items[1]
                main_atom = pattern[q_main.child.start : q_main.child.end]
                opt_atom = pattern[q_opt.child.start : q_opt.child.end]
                if not first_charset(q_main.child, dotall=dotall).overlaps(
                    first_charset(q_opt.child, dotall=dotall)
                ):
                    rewritten = f"{main_atom}{q_main.raw}(?:{opt_atom}{main_atom}{q_main.raw})*{opt_atom}?"
                    return (
                        rewritten,
                        [
                            f"Unrolled optional-delimiter loop '{raw}' into linear equivalent '{rewritten}'."
                        ],
                    )

            # Case 3: Overlapping alternation inside repetition: (a|aa)+, (a|ab)*, (\w|[a-z])+
            if isinstance(unwrapped, Alternation):
                branches = unwrapped.branches
                # 3a. Literal prefix factoring: (a|aa)+ -> a+, (a|ab)* -> (?:ab?)*
                lits = [_extract_pure_literal(b) for b in branches]
                if all(item is not None for item in lits):
                    clean_lits = [item for item in lits if item is not None]
                    unique_lits = sorted(set(clean_lits), key=len)
                    if len(unique_lits) == 1:
                        target = unique_lits[0]
                        wrapped = target if len(target) == 1 else f"(?:{target})"
                        return (
                            f"{wrapped}{node.raw}",
                            [f"Deduplicated alternation '{raw}' into '{wrapped}{node.raw}'."],
                        )
                    shortest = unique_lits[0]
                    if shortest and all(s == shortest * (len(s) // len(shortest)) and len(s) % len(shortest) == 0 for s in unique_lits):
                        wrapped = shortest if len(shortest) == 1 else f"(?:{shortest})"
                        return (
                            f"{wrapped}{node.raw}",
                            [f"Collapsed repeated-literal alternation '{raw}' into '{wrapped}{node.raw}'."],
                        )
                    if shortest and all(s.startswith(shortest) for s in unique_lits[1:]):
                        suffixes = [s[len(shortest) :] for s in unique_lits[1:]]
                        if len(suffixes) == 1:
                            suf = suffixes[0]
                            suf_part = f"{suf}?" if len(suf) == 1 else f"(?:{suf})?"
                            rewritten = f"(?:{shortest}{suf_part}){node.raw}"
                            return (
                                rewritten,
                                [f"Factored common prefix '{shortest}' in '{raw}' -> '{rewritten}'."],
                            )
                        suf_union = "|".join(suffixes)
                        rewritten = f"(?:{shortest}(?:{suf_union})?){node.raw}"
                        return (
                            rewritten,
                            [f"Factored common prefix '{shortest}' in '{raw}' -> '{rewritten}'."],
                        )

                # 3b. Subsumed single-char branches: (\w|[a-z])+ -> \w+
                single_atoms: list[tuple[ASTNode, CharSet]] = []
                all_single = True
                for b in branches:
                    if isinstance(b, SequenceNode) and len(b.items) == 1 and _fixed_length(b.items[0]) == 1:
                        single_atoms.append((b.items[0], first_charset(b.items[0], dotall=dotall)))
                    else:
                        all_single = False
                        break
                if all_single and len(single_atoms) >= 2:
                    kept: list[tuple[ASTNode, CharSet]] = []
                    for atom_node, cs in single_atoms:
                        if any(cs.is_subset_of(other_cs) for _, other_cs in single_atoms if other_cs is not cs):
                            # Keep one copy if identical
                            if not any(cs == k_cs for _, k_cs in kept) and all(
                                not (cs.is_subset_of(o_cs) and cs != o_cs) for _, o_cs in single_atoms
                            ):
                                kept.append((atom_node, cs))
                            continue
                        kept.append((atom_node, cs))
                    if len(kept) == 1:
                        atom_raw = pattern[kept[0][0].start : kept[0][0].end]
                        rewritten = f"{atom_raw}{node.raw}"
                        return (
                            rewritten,
                            [f"Collapsed subsumed alternation '{raw}' into '{rewritten}'."],
                        )

                # 3c. Alternation with quantified single-atom branches inside loop: `(a+|b+)+` -> `(?:a|b)+`
                flattened_branches: list[str] = []
                stripped_any_quant = False
                can_flatten_alt = True
                for b in branches:
                    if isinstance(b, SequenceNode) and len(b.items) == 1:
                        it = b.items[0]
                        if (
                            isinstance(it, Quantifier)
                            and _is_unbounded(it)
                            and _fixed_length(it.child) == 1
                        ):
                            flattened_branches.append(pattern[it.child.start : it.child.end])
                            stripped_any_quant = True
                        elif _fixed_length(it) == 1:
                            flattened_branches.append(pattern[it.start : it.end])
                        else:
                            can_flatten_alt = False
                            break
                    else:
                        can_flatten_alt = False
                        break
                if can_flatten_alt and stripped_any_quant:
                    deduped = list(dict.fromkeys(flattened_branches))
                    outer_q = "*" if any(
                        isinstance(b.items[0], Quantifier) and b.items[0].min_repeat == 0
                        for b in branches
                        if isinstance(b, SequenceNode) and len(b.items) == 1
                    ) else node.raw
                    if len(deduped) == 1:
                        rewritten = f"{deduped[0]}{outer_q}"
                    else:
                        rewritten = f"(?:{'|'.join(deduped)}){outer_q}"
                    return (
                        rewritten,
                        [f"Flattened nested branch quantifiers in '{raw}' into linear '{rewritten}'."],
                    )

            # Case 4: Quantified backreference: (\w+)\1+ -> bound repeat
            if _node_contains_backref(node.child):
                child_raw = pattern[node.child.start : node.child.end]
                bounded = f"{child_raw}{{1,4}}"
                return (
                    bounded,
                    [
                        f"Bounded quantified backreference '{raw}' to '{bounded}'; for untrusted input, "
                        "prefer checking repeated captures in host code instead of regex backtracking."
                    ],
                )

        child_str, child_notes = _rewrite_node(node.child, pattern, dotall=dotall)
        return f"{child_str}{node.raw}", child_notes

    return raw, []


def suggest_rewrites(
    pattern: str,
    *,
    flags: str = "",
    max_length: int = DEFAULT_MAX_PATTERN_LEN,
) -> dict[str, Any]:
    """Generate concrete, validated linear-time rewrite suggestions with before/after risk scores."""
    audit = audit_pattern(pattern, flags=flags, max_length=max_length)
    flag_mask, dotall, _, verbose = _parse_flag_string(flags)
    parsed = parse_regex(pattern, max_length=max_length, verbose=verbose)

    suggestions: list[dict[str, Any]] = []
    seen_patterns: set[str] = {pattern}

    def record_candidate(candidate: str, rationale: str, strategy: str) -> None:
        if not candidate or candidate in seen_patterns:
            return
        py_ok, _ = _check_python_compile(candidate, flag_mask)
        if not py_ok:
            return
        try:
            after = audit_pattern(candidate, flags=flags, max_length=max_length)
        except (RegexParseError, ValueError):
            return
        seen_patterns.add(candidate)
        suggestions.append(
            {
                "strategy": strategy,
                "rewritten_pattern": candidate,
                "rationale": rationale,
                "before_risk_score": audit["risk_score"],
                "after_risk_score": after["risk_score"],
                "after_risk_level": after["risk_level"],
                "after_complexity": after["estimated_complexity"],
                "risk_reduction": audit["risk_score"] - after["risk_score"],
            }
        )

    # Strategy 1: Structural AST rewrite
    rewritten, notes = _rewrite_node(parsed.root, pattern, dotall=dotall)
    if rewritten != pattern:
        rationale = " ".join(dict.fromkeys(notes)) or "Eliminated backtracking ambiguity via AST normalization."
        record_candidate(rewritten, rationale, "ast_linearize")

    # Strategy 2: Strip redundant unanchored leading/trailing .* or .+
    if isinstance(parsed.root, SequenceNode) and parsed.root.items:
        seq = list(parsed.root.items)
        trimmed = False
        while seq and _is_wildcard_quantifier(seq[0]):
            seq.pop(0)
            trimmed = True
        while seq and _is_wildcard_quantifier(seq[-1]):
            seq.pop()
            trimmed = True
        if trimmed and seq:
            stripped = pattern[seq[0].start : seq[-1].end]
            record_candidate(
                stripped,
                "Removed redundant unanchored leading/trailing '.*'/'.+' (substring search already matches anywhere).",
                "strip_unanchored_wildcards",
            )

    # Strategy 3: Bound capture group length when quantified backreference exists
    if any(f["code"] == "QUANTIFIED_BACKREFERENCE" for f in audit["findings"]):
        bounded = re.sub(r"\\w\+", r"\\w{1,32}", rewritten if rewritten != pattern else pattern)
        record_candidate(
            bounded,
            "Bounded capture group length and repetition count to curb worst-case backreference backtracking.",
            "bound_backreference",
        )

    # Sort best risk reduction first
    suggestions.sort(key=lambda item: (item["after_risk_score"], -item["risk_reduction"]))

    return {
        "original_pattern": pattern,
        "original_risk_score": audit["risk_score"],
        "original_risk_level": audit["risk_level"],
        "original_complexity": audit["estimated_complexity"],
        "needs_rewrite": audit["risk_score"] > 0,
        "suggestions": suggestions,
        "guidance": (
            "Pattern is already linear-time and low risk; no rewrite needed."
            if audit["risk_score"] == 0
            else (
                "Apply the lowest-risk suggestion and verify behavior with regex_guard_test."
                if suggestions
                else "Refactor nested/overlapping repetitions using explicit negated character classes or linear-time RE2 syntax."
            )
        ),
    }


# ── Safe Bounded Pattern Tester (Isolated Worker with Hard Timeout) ────────


def _minimal_worker_env() -> dict[str, str]:
    """Build a minimal environment for the regex worker with all host secrets stripped."""
    env: dict[str, str] = {"PYTHONUTF8": "1"}
    for key in _WORKER_ENV_ALLOWLIST:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    return env


def _terminate_worker_process(proc: subprocess.Popen[bytes]) -> None:
    """Hard-kill the worker process (and its POSIX process group), reap it, and close pipes."""
    if proc.poll() is None:
        if os.name != "nt":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except OSError:
                    pass
        else:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _run_regex_worker(
    pattern: str,
    flag_mask: int,
    mode: str,
    samples: list[str],
    *,
    max_matches: int = MAX_MATCHES_PER_SAMPLE,
    timeout_ms: int = DEFAULT_TEST_TIMEOUT_MS,
) -> dict[str, Any]:
    """Execute regex matching inside an isolated local Python worker killed on timeout expiry.

    Never executes user-supplied regex matching in the Hermes host process and never
    falls back to unbounded in-process matching on error or expiry.
    """
    if not _WORKER_PATH.is_file():
        return {
            "ok": False,
            "timed_out": False,
            "error": {
                "code": "REGEX_WORKER_ERROR",
                "message": "Isolated regex worker script is missing.",
            },
        }

    payload = {
        "pattern": pattern,
        "flag_mask": int(flag_mask),
        "mode": mode,
        "samples": samples,
        "max_matches": int(max_matches),
        "deadline_ms": int(timeout_ms),
    }
    payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    try:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-B", str(_WORKER_PATH)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_minimal_worker_env(),
            close_fds=True,
            start_new_session=(os.name != "nt"),
        )
    except OSError as err:
        return {
            "ok": False,
            "timed_out": False,
            "error": {
                "code": "REGEX_WORKER_ERROR",
                "message": f"Failed to spawn isolated regex worker: {err}",
            },
        }

    try:
        stdout_bytes, stderr_bytes = proc.communicate(
            input=payload_bytes,
            timeout=timeout_ms / 1000.0,
        )
    except subprocess.TimeoutExpired:
        _terminate_worker_process(proc)
        return {
            "ok": False,
            "timed_out": True,
            "error": {
                "code": "REGEX_TIMEOUT",
                "message": (
                    f"Regex execution exceeded hard time limit of {timeout_ms} ms "
                    "and the isolated worker process was terminated."
                ),
            },
        }
    except OSError as err:
        _terminate_worker_process(proc)
        return {
            "ok": False,
            "timed_out": False,
            "error": {
                "code": "REGEX_WORKER_ERROR",
                "message": f"Isolated regex worker communication failed: {err}",
            },
        }
    finally:
        if proc.poll() is None:
            _terminate_worker_process(proc)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    if proc.returncode != 0:
        err_detail = stderr_bytes.decode("utf-8", errors="replace").strip()[:200]
        msg = f"Isolated regex worker exited with status {proc.returncode}."
        if err_detail:
            msg = f"{msg} {err_detail}"
        return {
            "ok": False,
            "timed_out": False,
            "error": {"code": "REGEX_WORKER_ERROR", "message": msg},
        }

    try:
        decoded = json.loads(stdout_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as err:
        return {
            "ok": False,
            "timed_out": False,
            "error": {
                "code": "REGEX_WORKER_ERROR",
                "message": f"Isolated regex worker returned malformed JSON: {err}",
            },
        }

    if not isinstance(decoded, dict):
        return {
            "ok": False,
            "timed_out": False,
            "error": {
                "code": "REGEX_WORKER_ERROR",
                "message": "Isolated regex worker returned an unexpected response type.",
            },
        }

    if decoded.get("timed_out") is True:
        return {
            "ok": False,
            "timed_out": True,
            "error": {
                "code": "REGEX_TIMEOUT",
                "message": (
                    f"Regex execution exceeded hard time limit of {timeout_ms} ms "
                    "inside the isolated worker."
                ),
            },
        }

    if not decoded.get("ok"):
        raw_err = decoded.get("error")
        if isinstance(raw_err, dict) and raw_err.get("code") == "INVALID_REGEX":
            return {
                "ok": False,
                "timed_out": False,
                "error": {
                    "code": "INVALID_REGEX",
                    "message": str(raw_err.get("message", "Invalid Python regex.")),
                },
            }
        err_msg = (
            str(raw_err.get("message", "Isolated regex worker failed."))
            if isinstance(raw_err, dict)
            else "Isolated regex worker failed."
        )
        return {
            "ok": False,
            "timed_out": False,
            "error": {"code": "REGEX_WORKER_ERROR", "message": err_msg},
        }

    sample_matches = decoded.get("sample_matches")
    if not isinstance(sample_matches, list) or len(sample_matches) != len(samples):
        return {
            "ok": False,
            "timed_out": False,
            "error": {
                "code": "REGEX_WORKER_ERROR",
                "message": "Isolated regex worker returned an inconsistent match result count.",
            },
        }

    return {
        "ok": True,
        "timed_out": False,
        "sample_matches": sample_matches,
    }


def safe_test_pattern(
    pattern: str,
    *,
    positive_samples: list[str] | None = None,
    negative_samples: list[str] | None = None,
    samples: list[str] | None = None,
    flags: str = "",
    mode: str = "search",
    max_length: int = DEFAULT_MAX_PATTERN_LEN,
    timeout_ms: int = DEFAULT_TEST_TIMEOUT_MS,
    redact_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Execute a safe, bounded regex test suite inside an isolated worker with a hard timeout.

    Refuses patterns with ``risk_score >= SAFE_TEST_RISK_LIMIT`` and terminates the
    worker process immediately if matching exceeds ``timeout_ms`` (50-5000 ms).
    """
    if mode not in ("search", "match", "fullmatch", "findall"):
        return {
            "ok": False,
            "error": {
                "code": "INVALID_ARGS",
                "message": f"Unsupported test mode {mode!r}; expected search, match, fullmatch, or findall.",
            },
        }

    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int):
        return {
            "ok": False,
            "error": {
                "code": "INVALID_ARGS",
                "message": (
                    f"Parameter 'timeout_ms' must be an integer between "
                    f"{MIN_TEST_TIMEOUT_MS} and {MAX_TEST_TIMEOUT_MS}."
                ),
            },
        }
    if timeout_ms < MIN_TEST_TIMEOUT_MS or timeout_ms > MAX_TEST_TIMEOUT_MS:
        return {
            "ok": False,
            "error": {
                "code": "INVALID_ARGS",
                "message": (
                    f"Parameter 'timeout_ms' ({timeout_ms}) out of range; "
                    f"expected between {MIN_TEST_TIMEOUT_MS} and {MAX_TEST_TIMEOUT_MS}."
                ),
            },
        }

    try:
        audit = audit_pattern(pattern, flags=flags, max_length=max_length)
    except RegexParseError as err:
        return {"ok": False, "error": {"code": err.code, "message": err.message}}
    except InvalidFlagsError as err:
        return {"ok": False, "error": {"code": "INVALID_FLAGS", "message": str(err)}}

    if not audit["valid_python_regex"]:
        return {
            "ok": False,
            "error": {
                "code": "INVALID_REGEX",
                "message": f"Invalid Python regex: {audit['python_compile_error']}",
            },
        }

    if audit["risk_score"] >= SAFE_TEST_RISK_LIMIT:
        rewrites = suggest_rewrites(pattern, flags=flags, max_length=max_length)
        return {
            "ok": False,
            "error": {
                "code": "UNSAFE_PATTERN",
                "message": (
                    f"Refused to execute pattern with ReDoS risk_score={audit['risk_score']} "
                    f"({audit['risk_level']}, {audit['estimated_complexity']}; limit < {SAFE_TEST_RISK_LIMIT})."
                ),
            },
            "audit": audit,
            "suggested_rewrites": rewrites["suggestions"][:3],
        }

    # Assemble bounded sample list
    test_cases: list[tuple[str, bool | None]] = []
    for item in positive_samples or []:
        if not isinstance(item, str):
            return {
                "ok": False,
                "error": {"code": "INVALID_ARGS", "message": "All positive_samples entries must be strings."},
            }
        test_cases.append((item, True))
    for item in negative_samples or []:
        if not isinstance(item, str):
            return {
                "ok": False,
                "error": {"code": "INVALID_ARGS", "message": "All negative_samples entries must be strings."},
            }
        test_cases.append((item, False))
    for item in samples or []:
        if not isinstance(item, str):
            return {
                "ok": False,
                "error": {"code": "INVALID_ARGS", "message": "All samples entries must be strings."},
            }
        test_cases.append((item, None))

    if len(test_cases) > MAX_TEST_SAMPLES:
        return {
            "ok": False,
            "error": {
                "code": "INPUT_LIMIT_EXCEEDED",
                "message": f"Too many test samples ({len(test_cases)}); maximum allowed is {MAX_TEST_SAMPLES}.",
            },
        }

    for idx, (sample_text, _) in enumerate(test_cases):
        byte_len = len(sample_text.encode("utf-8"))
        if byte_len > MAX_TEST_INPUT_BYTES:
            return {
                "ok": False,
                "error": {
                    "code": "INPUT_LIMIT_EXCEEDED",
                    "message": (
                        f"Sample #{idx + 1} size ({byte_len} bytes) exceeds "
                        f"the {MAX_TEST_INPUT_BYTES}-byte (16 KiB) limit."
                    ),
                },
            }

    flag_mask, _, _, _ = _parse_flag_string(flags)
    clean_text = redact_fn if callable(redact_fn) else (lambda s: s)

    if test_cases:
        worker_res = _run_regex_worker(
            pattern,
            flag_mask,
            mode,
            [sample_text for sample_text, _ in test_cases],
            max_matches=MAX_MATCHES_PER_SAMPLE,
            timeout_ms=timeout_ms,
        )
        if not worker_res.get("ok"):
            raw_err = worker_res.get("error", {})
            err_code = str(raw_err.get("code", "REGEX_WORKER_ERROR"))
            err_msg = clean_text(str(raw_err.get("message", "Regex worker failed.")))
            return {
                "ok": False,
                "timed_out": bool(worker_res.get("timed_out", False)),
                "timeout_ms": timeout_ms,
                "error": {"code": err_code, "message": err_msg},
                "pattern": pattern,
                "flags": flags,
                "mode": mode,
                "risk_score": audit["risk_score"],
                "risk_level": audit["risk_level"],
            }
        raw_sample_matches: list[Any] = worker_res["sample_matches"]
    else:
        raw_sample_matches = []

    results: list[dict[str, Any]] = []
    matched_count = 0
    passed_count = 0
    failed_count = 0

    for idx, ((sample_text, expected), raw_matches) in enumerate(
        zip(test_cases, raw_sample_matches, strict=True)
    ):
        if not isinstance(raw_matches, list):
            return {
                "ok": False,
                "timed_out": False,
                "timeout_ms": timeout_ms,
                "error": {
                    "code": "REGEX_WORKER_ERROR",
                    "message": "Isolated regex worker returned a malformed match list.",
                },
                "pattern": pattern,
                "flags": flags,
                "mode": mode,
                "risk_score": audit["risk_score"],
                "risk_level": audit["risk_level"],
            }

        matches_payload: list[dict[str, Any]] = []
        for raw_match in raw_matches[:MAX_MATCHES_PER_SAMPLE]:
            if not isinstance(raw_match, dict):
                return {
                    "ok": False,
                    "timed_out": False,
                    "timeout_ms": timeout_ms,
                    "error": {
                        "code": "REGEX_WORKER_ERROR",
                        "message": "Isolated regex worker returned a malformed match entry.",
                    },
                    "pattern": pattern,
                    "flags": flags,
                    "mode": mode,
                    "risk_score": audit["risk_score"],
                    "risk_level": audit["risk_level"],
                }
            raw_span = raw_match.get("span")
            if (
                not isinstance(raw_span, list)
                or len(raw_span) != 2
                or not all(isinstance(v, int) and not isinstance(v, bool) for v in raw_span)
            ):
                return {
                    "ok": False,
                    "timed_out": False,
                    "timeout_ms": timeout_ms,
                    "error": {
                        "code": "REGEX_WORKER_ERROR",
                        "message": "Isolated regex worker returned a malformed match span.",
                    },
                    "pattern": pattern,
                    "flags": flags,
                    "mode": mode,
                    "risk_score": audit["risk_score"],
                    "risk_level": audit["risk_level"],
                }
            raw_match_text = raw_match.get("match")
            raw_groups = raw_match.get("groups")
            raw_named = raw_match.get("named_groups")
            matches_payload.append(
                {
                    "span": [raw_span[0], raw_span[1]],
                    "match": clean_text(raw_match_text if isinstance(raw_match_text, str) else ""),
                    "groups": [
                        clean_text(g) if isinstance(g, str) else None
                        for g in (raw_groups if isinstance(raw_groups, list) else [])
                    ],
                    "named_groups": {
                        str(k): (clean_text(v) if isinstance(v, str) else None)
                        for k, v in (raw_named.items() if isinstance(raw_named, dict) else ())
                    },
                }
            )

        did_match = len(matches_payload) > 0
        if did_match:
            matched_count += 1
        passed: bool | None = None
        if expected is not None:
            passed = did_match == expected
            if passed:
                passed_count += 1
            else:
                failed_count += 1

        results.append(
            {
                "index": idx,
                "input_preview": clean_text(sample_text[:200]),
                "input_length": len(sample_text),
                "matched": did_match,
                "expected": expected,
                "passed": passed,
                "matches": matches_payload,
            }
        )

    return {
        "ok": True,
        "pattern": pattern,
        "flags": flags,
        "mode": mode,
        "timeout_ms": timeout_ms,
        "timed_out": False,
        "risk_score": audit["risk_score"],
        "risk_level": audit["risk_level"],
        "summary": {
            "total": len(test_cases),
            "matched": matched_count,
            "unmatched": len(test_cases) - matched_count,
            "passed": passed_count,
            "failed": failed_count,
            "all_assertions_passed": failed_count == 0,
        },
        "results": results,
    }
