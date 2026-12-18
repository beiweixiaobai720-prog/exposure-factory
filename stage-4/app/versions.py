"""Version text and order for the four ecosystems (spec stage 2, Versions).

Each parser mirrors the reference order exactly: a version's sort key is a tuple, and two
versions are the same version when their keys are equal, however they are written.
`order` raises ValueError for an unknown ecosystem or text that is not one of its versions;
the validation layer turns that into 422 validation_failed.
"""
from __future__ import annotations

import functools
import json
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64                                           # characters of a version
_N = r"(?:0|[1-9][0-9]{0,8})"                          # a number
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                   r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_END = ((0,), 0)                                       # the end of a crane part


def _plain(text: str) -> tuple:
    found = _PLAIN.fullmatch(text)
    if not found:
        raise ValueError(f"not a plain version: {text!r}")
    return tuple(int(n) for n in found.groups())


def _wren(text: str) -> tuple:
    found = _WREN.fullmatch(text)
    if not found:
        raise ValueError(f"not a wren version: {text!r}")
    core = tuple(int(n) for n in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    ids = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if not re.fullmatch(_N, identifier):
                raise ValueError(f"not a wren version: {text!r}")
            ids.append((1, int(identifier)))
        else:
            ids.append((0, identifier))
    return core, 0, tuple(ids)


def _heron(text: str) -> tuple:
    found = _HERON.fullmatch(text)
    if not found:
        raise ValueError(f"not a heron version: {text!r}")
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, n = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), _RANK[kind], int(n or 0)


def _weight(char: str) -> int:
    """Crane non-digit run order: `~` < end of a run < letters < `.` < `+`."""
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _part(text: str) -> tuple:
    runs = [((*map(_weight, letters), 0), int(digits or 0))
            for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text) if letters or digits]
    return (*runs, _END)


def _crane(text: str) -> tuple:
    found = _CRANE.fullmatch(text)
    if not found or re.search(r"[0-9]{10}", text):
        raise ValueError(f"not a crane version: {text!r}")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_ORDERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=200_000)
def order(ecosystem: str, text: str) -> tuple:
    """What a version of `ecosystem` sorts by. Raises ValueError for an unknown ecosystem
    or text that is not one of its versions (including non-ASCII or over 64 characters)."""
    if ecosystem not in _ORDERS or not isinstance(text, str) or not text.isascii() \
            or len(text) > LONGEST:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return _ORDERS[ecosystem](text)


def same(ecosystem: str, a: str, b: str) -> bool:
    """Whether `a` and `b` are the same version, however they are written."""
    return order(ecosystem, a) == order(ecosystem, b)


def key_text(ecosystem: str, text: str) -> str:
    """A canonical, exactly comparable text for a version's order key (for SQL indexes)."""
    return json.dumps(order(ecosystem, text), separators=(",", ":"), ensure_ascii=True)


def inside(ecosystem: str, at: tuple, ranges: list[tuple]) -> bool:
    """Whether a parsed version lies inside parsed ranges [(introduced, fixed), ...],
    each bound a parsed key of the same ecosystem or None."""
    return any((introduced is None or at >= introduced)
               and (fixed is None or at < fixed)
               for introduced, fixed in ranges)
