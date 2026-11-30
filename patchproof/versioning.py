"""Deterministic firmware version parsing and range matching for Fortinet and Cisco."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Optional


@dataclass(frozen=True)
class ParsedVersion:
    """Normalized firmware version supporting numeric segments and optional suffix letters."""

    raw: str
    segments: tuple[tuple[int, str], ...]

    @property
    def major_minor(self) -> tuple[int, int]:
        if len(self.segments) >= 2:
            return (self.segments[0][0], self.segments[1][0])
        if len(self.segments) == 1:
            return (self.segments[0][0], 0)
        return (0, 0)

    @property
    def branch_str(self) -> str:
        maj, min_ = self.major_minor
        return f"{maj}.{min_}"

    @property
    def canonical(self) -> str:
        parts = []
        for num, suf in self.segments:
            parts.append(f"{num}{suf}")
        return ".".join(parts)

    def _padded_key(self, length: int) -> tuple[tuple[int, str], ...]:
        pad = ((0, ""),) * max(0, length - len(self.segments))
        return self.segments + pad

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, ParsedVersion):
            return NotImplemented
        n = max(len(self.segments), len(other.segments))
        return self._padded_key(n) < other._padded_key(n)

    def __le__(self, other: object) -> bool:
        if not isinstance(other, ParsedVersion):
            return NotImplemented
        n = max(len(self.segments), len(other.segments))
        return self._padded_key(n) <= other._padded_key(n)

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, ParsedVersion):
            return NotImplemented
        n = max(len(self.segments), len(other.segments))
        return self._padded_key(n) > other._padded_key(n)

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, ParsedVersion):
            return NotImplemented
        n = max(len(self.segments), len(other.segments))
        return self._padded_key(n) >= other._padded_key(n)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ParsedVersion):
            return NotImplemented
        n = max(len(self.segments), len(other.segments))
        return self._padded_key(n) == other._padded_key(n)


_VERSION_CLEAN_RE = re.compile(
    r"(?:v|fortios[- ]?|ios[- ]?xe[- ]?|asa[- ]?|ftd[- ]?)?\s*(\d+(?:[.\(\)]\d+[a-z]?)*(?:[a-z]\d*)?)",
    re.I,
)


def parse_version(raw: str) -> Optional[ParsedVersion]:
    """Parse FortiOS, Cisco ASA, FTD, IOS-XE, or IOS version strings into a comparable tuple."""
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    # Strip trailing FortiOS build info like ",build1396" or " build 1396"
    text = re.split(r"[,\s]+build\b", text, maxsplit=1, flags=re.I)[0].strip()

    # Check if text contains at least one digit
    m = _VERSION_CLEAN_RE.search(text)
    if not m:
        return None
    token = m.group(1)

    # Normalize Cisco parenthesized forms: 9.16(4)50 -> 9.16.4.50, 15.9(3)M9 -> 15.9.3.M9
    normalized = token.replace("(", ".").replace(")", ".")
    # Split alpha-numeric transitions like 3M9 -> 3.M9, 4a -> keep 4a as (4, 'a')
    raw_parts = [p for p in normalized.split(".") if p]
    if not raw_parts:
        return None

    segments: list[tuple[int, str]] = []
    for part in raw_parts:
        # Handle pure letters e.g. 'M9' -> (0, 'm'), (9, '') or 'M' -> (0, 'm')
        m_num_suf = re.fullmatch(r"(\d+)([a-z]*)", part, re.I)
        if m_num_suf:
            segments.append((int(m_num_suf.group(1)), m_num_suf.group(2).lower()))
            continue
        m_let_num = re.fullmatch(r"([a-z]+)(\d+)", part, re.I)
        if m_let_num:
            segments.append((0, m_let_num.group(1).lower()))
            segments.append((int(m_let_num.group(2)), ""))
            continue
        m_only_let = re.fullmatch(r"([a-z]+)", part, re.I)
        if m_only_let:
            segments.append((0, m_only_let.group(1).lower()))
            continue
        return None

    if not segments:
        return None
    return ParsedVersion(raw=raw.strip(), segments=tuple(segments))


def version_matches_range(version_str: str, range_spec: dict) -> bool:
    """Deterministically evaluate whether a firmware version falls within a range dict.

    Supported keys in range_spec:
      - branch: e.g. "7.2" (optional; if exact_versions/bounds absent, matches all on branch)
      - min_incl / min_excl / max_incl / max_excl: version strings
      - exact_versions: list of exact version strings
      - all_on_branch: bool
    """
    ver = parse_version(version_str)
    if ver is None:
        return False

    exact = range_spec.get("exact_versions") or []
    if exact:
        for ev in exact:
            pev = parse_version(ev)
            if pev is not None and ver == pev:
                return True
        if not any(range_spec.get(k) for k in ("min_incl", "min_excl", "max_incl", "max_excl", "all_on_branch")):
            return False

    branch = range_spec.get("branch")
    if range_spec.get("all_on_branch") and branch:
        return ver.branch_str == branch

    # When NVD gives versionEndExcluding without versionStartIncluding, enforce same major
    # or check explicit bounds cleanly.
    has_bounds = any(range_spec.get(k) for k in ("min_incl", "min_excl", "max_incl", "max_excl"))
    if not has_bounds:
        return False

    if branch and not range_spec.get("min_incl") and not range_spec.get("min_excl"):
        # If an upper bound exists on a specific branch (e.g. <= 7.2.7), require same branch
        if ver.branch_str != branch:
            return False

    min_incl = parse_version(range_spec["min_incl"]) if range_spec.get("min_incl") else None
    min_excl = parse_version(range_spec["min_excl"]) if range_spec.get("min_excl") else None
    max_incl = parse_version(range_spec["max_incl"]) if range_spec.get("max_incl") else None
    max_excl = parse_version(range_spec["max_excl"]) if range_spec.get("max_excl") else None

    if min_incl is not None and ver < min_incl:
        return False
    if min_excl is not None and ver <= min_excl:
        return False
    if max_incl is not None and ver > max_incl:
        return False
    if max_excl is not None and ver >= max_excl:
        return False

    return True


def parse_fortinet_csaf_expr(expr: str) -> Optional[dict]:
    """Parse a Fortinet CSAF product_id / branch expression into a normalized range dict.

    Examples:
      'FortiOS >=7.6.0|<=7.6.4' -> {product: 'fortios', branch: '7.6', min_incl: '7.6.0', max_incl: '7.6.4'}
      'FortiOS 7.2 all versions' -> {product: 'fortios', branch: '7.2', all_on_branch: True}
      'FortiOS-7.6.5' -> {product: 'fortios', branch: '7.6', exact_versions: ['7.6.5']}
    """
    if not expr or "fortios" not in expr.lower():
        return None
    clean = re.sub(r"^FortiOS[/\s-]*", "", expr.strip(), flags=re.I).strip()

    # e.g., "7.2 all versions"
    m_all = re.match(r"^(\d+\.\d+)\s+all\s+versions$", clean, re.I)
    if m_all:
        return {
            "product": "fortios",
            "branch": m_all.group(1),
            "all_on_branch": True,
            "raw_expr": expr,
        }

    # Range expression split by | or , or whitespace e.g. ">=7.6.0|<=7.6.4" or "<= 7.0.12"
    clauses = re.findall(r"(>=|<=|>|<|=)?\s*(\d+\.\d+(?:\.\d+)*)", clean)
    if not clauses:
        return None

    spec: dict = {"product": "fortios", "raw_expr": expr}
    if len(clauses) == 1 and not clauses[0][0]:
        v = clauses[0][1]
        pv = parse_version(v)
        spec["branch"] = pv.branch_str if pv else None
        spec["exact_versions"] = [v]
        return spec

    for op, ver in clauses:
        pv = parse_version(ver)
        if pv and "branch" not in spec:
            spec["branch"] = pv.branch_str
        if op == ">=":
            spec["min_incl"] = ver
        elif op == ">":
            spec["min_excl"] = ver
        elif op == "<=":
            spec["max_incl"] = ver
        elif op == "<":
            spec["max_excl"] = ver
        elif op == "=" or not op:
            spec.setdefault("exact_versions", []).append(ver)
    return spec


def choose_safe_target_for_branch(
    current_version: str,
    affected_ranges: Iterable[dict],
    fixed_versions: Iterable[dict],
) -> Optional[str]:
    """Find the lowest version on the current branch that clears all known affected ranges."""
    cur = parse_version(current_version)
    if cur is None:
        return None
    cur_branch = cur.branch_str

    # Collect candidate fixed versions on the same branch that are > current
    candidates: list[ParsedVersion] = []
    for fv in fixed_versions:
        vstr = fv.get("version") if isinstance(fv, dict) else str(fv)
        pv = parse_version(vstr)
        if pv is not None and pv.branch_str == cur_branch and pv > cur:
            candidates.append(pv)

    # Also infer minimal upper bound from max_excl on same branch
    for rng in affected_ranges:
        if rng.get("branch") == cur_branch and rng.get("max_excl"):
            pv = parse_version(rng["max_excl"])
            if pv is not None and pv > cur:
                candidates.append(pv)

    if not candidates:
        return None

    # Deduplicate and sort ascending; pick the lowest candidate NOT matching any affected range
    unique_sorted = sorted(
        {c.canonical: c for c in candidates}.values(),
        key=lambda x: x._padded_key(5),
    )
    rng_list = list(affected_ranges)
    for cand in unique_sorted:
        if not any(version_matches_range(cand.canonical, r) for r in rng_list):
            return cand.canonical

    # If even highest known fix on branch is superseded, return highest fixed on branch
    return unique_sorted[-1].canonical
