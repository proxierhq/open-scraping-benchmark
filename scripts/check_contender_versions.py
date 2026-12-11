#!/usr/bin/env python3
"""Daily contender version checker with strict >=24-hour cooldown and license guard.

Checks PyPI, npm, crates.io, GitHub Releases, and Chrome for Testing for all
non-frozen contenders listed in `adapters/versions.json`, strictly enforcing:
  - Frozen contenders (e.g., `cloakbrowser==0.6.5`, `invisible-playwright==0.62.0`)
    are never queried or bumped
  - Draft, prerelease, and yanked versions are ignored
  - Any release published less than `--cooldown-hours` ago (default 24h) or
    lacking a valid RFC 3339 / ISO 8601 UTC publish timestamp is ignored
  - Candidate release licenses (and exact `==`-pinned PyPI runtime dependencies)
    must match the SPDX baseline in `adapters/versions.json`; changed, missing,
    or `NOASSERTION` licenses are held under "License changed: needs a decision"
    and never auto-bumped (license checks are skipped for `chrome_for_testing`)

Never performs silent live upgrades: writes eligible updates to adapter pin files
in the working tree so CI can open/update a reviewable pull request for smoke testing.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_COOLDOWN_HOURS = 24
REQUEST_TIMEOUT_SEC = 15

_STABLE_SEMVER_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?$")
_PRERELEASE_HINT_RE = re.compile(r"(alpha|beta|rc|dev|pre|post|nightly|canary|next|a\d|b\d)", re.IGNORECASE)
_EXACT_DEP_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s,;]+)\s*$")
_EXTRA_MARKER_RE = re.compile(r"""extra\s*==\s*["']([^"']+)["']""", re.IGNORECASE)
_GITHUB_REPO_RE = re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?(?:/|$)")

_UNVERIFIED_LICENSES = frozenset({"", "NOASSERTION", "NONE", "UNKNOWN"})

_LICENSE_ALIASES: dict[str, str] = {
    "mit": "MIT",
    "mit license": "MIT",
    "the mit license (mit)": "MIT",
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "apache-2.0 license": "Apache-2.0",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd 3-clause license": "BSD-3-Clause",
    "bsd-3-clause license": "BSD-3-Clause",
    "3-clause bsd": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 2-clause license": "BSD-2-Clause",
    "freebsd": "BSD-2-Clause",
    "bsd": "BSD",
    "bsd license": "BSD",
    "mpl-2.0": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "agpl-3.0": "AGPL-3.0",
    "agpl-3.0-only": "AGPL-3.0",
    "agplv3": "AGPL-3.0",
    "gnu affero general public license v3": "AGPL-3.0",
    "agpl-3.0-or-later": "AGPL-3.0-or-later",
    "agplv3+": "AGPL-3.0-or-later",
    "gnu affero general public license v3 or later (agplv3+)": "AGPL-3.0-or-later",
    "gpl-3.0": "GPL-3.0",
    "gpl-3.0-only": "GPL-3.0",
    "gplv3": "GPL-3.0",
    "gnu general public license v3 (gplv3)": "GPL-3.0",
    "lgpl-2.0-or-later": "LGPL-2.0-or-later",
    "lgplv2+": "LGPL-2.0-or-later",
    "gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.0-or-later",
    "lgpl-3.0": "LGPL-3.0",
    "lgplv3": "LGPL-3.0",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0",
    "isc": "ISC",
    "isc license (iscl)": "ISC",
}

_OSI_CLASSIFIER_MAP: dict[str, str] = {
    "license :: osi approved :: mit license": "MIT",
    "license :: osi approved :: apache software license": "Apache-2.0",
    "license :: osi approved :: bsd license": "BSD",
    "license :: osi approved :: mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "license :: osi approved :: gnu affero general public license v3": "AGPL-3.0",
    "license :: osi approved :: gnu affero general public license v3 or later (agplv3+)": "AGPL-3.0-or-later",
    "license :: osi approved :: gnu general public license v3 (gplv3)": "GPL-3.0",
    "license :: osi approved :: gnu general public license v3 or later (gplv3+)": "GPL-3.0-or-later",
    "license :: osi approved :: gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.0-or-later",
    "license :: osi approved :: gnu lesser general public license v3 (lgplv3)": "LGPL-3.0",
    "license :: osi approved :: isc license (iscl)": "ISC",
}


@dataclass(frozen=True)
class CandidateRelease:
    version: str
    raw_tag: str
    published_at: datetime
    source_url: str


@dataclass(frozen=True)
class VersionBump:
    slug: str
    source: str
    current_version: str
    proposed_version: str
    proposed_raw: str
    published_at: datetime
    age_hours: float
    source_url: str
    files_changed: tuple[str, ...]
    license: str = ""


@dataclass(frozen=True)
class LicenseHold:
    slug: str
    source: str
    current_version: str
    candidate_version: str
    old_license: str
    new_license: str
    reason: str
    license_url: str
    dependency: str | None = None


@dataclass(frozen=True)
class ContenderStatus:
    slug: str
    source: str
    current_version: str
    candidate_version: str
    baseline_license: str
    candidate_license: str
    status: str


@dataclass(frozen=True)
class CheckResult:
    bumps: list[VersionBump]
    license_holds: list[LicenseHold]
    warnings: list[str]
    statuses: list[ContenderStatus]


def parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_stable_version_tuple(raw: str) -> tuple[int, ...] | None:
    """Parse a pure stable numeric version (e.g. '1.2.3', 'v2.11.0') into an int tuple.

    Prereleases, dev builds, and non-numeric suffixes return None so automated
    bumping strictly targets stable releases.
    """
    cleaned = (raw or "").strip()
    if not cleaned or "-" in cleaned or "+" in cleaned or _PRERELEASE_HINT_RE.search(cleaned):
        return None
    m = _STABLE_SEMVER_RE.match(cleaned)
    if not m:
        return None
    parts = [int(g) for g in m.groups() if g is not None]
    if len(parts) < 2:
        return None
    return tuple(parts)


def compare_versions(a: str, b: str) -> int:
    """Compare two stable version strings (-1 if a < b, 0 if equal, 1 if a > b)."""
    ta = parse_stable_version_tuple(a)
    tb = parse_stable_version_tuple(b)
    if ta is None or tb is None:
        return 0
    max_len = max(len(ta), len(tb))
    pa = ta + (0,) * (max_len - len(ta))
    pb = tb + (0,) * (max_len - len(tb))
    if pa < pb:
        return -1
    if pa > pb:
        return 1
    return 0


def is_cooldown_satisfied(
    published_at: datetime | None,
    *,
    now: datetime,
    cooldown_hours: float = DEFAULT_COOLDOWN_HOURS,
) -> bool:
    """Return True strictly when published_at is present and at least cooldown_hours old."""
    if published_at is None:
        return False
    age = now.astimezone(timezone.utc) - published_at.astimezone(timezone.utc)
    return age >= timedelta(hours=cooldown_hours)


def default_fetch_json(url: str, headers: dict[str, str] | None = None) -> Any:
    req_headers = {
        "User-Agent": "open-scraping-benchmark-version-checker/1.0",
        "Accept": "application/json",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT_SEC) as resp:
        return json.loads(resp.read().decode("utf-8"))


def normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def is_unverified_license(raw: str | None) -> bool:
    if raw is None or not isinstance(raw, str):
        return True
    return raw.strip().upper() in _UNVERIFIED_LICENSES


def normalize_license_expression(raw: str | None) -> str | None:
    """Normalize a single license string or simple SPDX expression for comparison."""
    if is_unverified_license(raw):
        return None
    assert raw is not None
    collapsed = " ".join(raw.strip().split())
    lowered = collapsed.lower()
    if lowered in _LICENSE_ALIASES:
        return _LICENSE_ALIASES[lowered]

    # Handle simple compound SPDX expressions (e.g. "MIT OR Apache-2.0", "MIT AND Apache-2.0").
    for op in (" AND ", " OR "):
        parts = re.split(rf"\s+{op.strip()}\s+", collapsed, flags=re.IGNORECASE)
        if len(parts) > 1 and all("(" not in p and ")" not in p for p in parts):
            norm_parts = []
            for part in parts:
                p_clean = part.strip()
                p_norm = _LICENSE_ALIASES.get(p_clean.lower(), p_clean)
                norm_parts.append(p_norm)
            return op.join(norm_parts)
    return collapsed


def _canonical_license_key(raw: str) -> str:
    norm = normalize_license_expression(raw)
    if norm is None:
        return ""
    # Treat pure top-level OR / AND operand ordering as commutative when comparing.
    for op in (" AND ", " OR "):
        if op in norm and "(" not in norm and ")" not in norm:
            other = " OR " if op == " AND " else " AND "
            if other not in norm:
                return op.join(sorted(p.strip().lower() for p in norm.split(op)))
    return norm.lower()


def licenses_match(baseline: str | None, candidate: str | None) -> bool:
    if is_unverified_license(baseline) or is_unverified_license(candidate):
        return False
    assert baseline is not None and candidate is not None
    return _canonical_license_key(baseline) == _canonical_license_key(candidate)


_FULLTEXT_RESTRICTION_TOKENS = (
    "noncommercial",
    "non-commercial",
    "polyform",
    "proprietary",
    "source-available",
    "source available",
    "additional restriction",
    "commercial use",
    "no commercial",
    "except for commercial",
    "not open source",
    "fair source",
    "business source",
    "elastic license",
    "server side public",
    "sspl",
    "commons clause",
    "functional source",
    "subject to the following additional",
    "for profit is forbidden",
    "for-profit is forbidden",
)

_CANONICAL_MIT_BODY = (
    "permission is hereby granted, free of charge, to any person obtaining a copy "
    "of this software and associated documentation files (the \"software\"), to deal "
    "in the software without restriction, including without limitation the rights "
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell "
    "copies of the software, and to permit persons to whom the software is "
    "furnished to do so, subject to the following conditions: "
    "the above copyright notice and this permission notice shall be included in all "
    "copies or substantial portions of the software. "
    "the software is provided \"as is\", without warranty of any kind, express or "
    "implied, including but not limited to the warranties of merchantability, "
    "fitness for a particular purpose and noninfringement. in no event shall the "
    "authors or copyright holders be liable for any claim, damages or other "
    "liability, whether in an action of contract, tort or otherwise, arising from, "
    "out of or in connection with the software or the use or other dealings in the "
    "software."
)


def _extract_license_from_full_text(text: str) -> str | None:
    stripped = text.strip()
    if not stripped:
        return None
    head = " ".join(stripped[:400].split())
    lower_head = head.lower()
    lower_full = " ".join(stripped.lower().split())

    # Reject any license text that carries noncommercial, proprietary, or
    # custom restriction terms anywhere in the body.
    if any(tok in lower_full for tok in _FULLTEXT_RESTRICTION_TOKENS):
        return None

    # Canonical AGPL-3.0 / GPL-3.0 (check before generic multi-family check because
    # AGPL-3.0 Section 13 explicitly references the GNU General Public License).
    if "gnu affero general public license" in lower_head and "version 3" in lower_head:
        if "gnu affero general public license" in lower_full and "everyone is permitted to copy and distribute verbatim copies" in lower_full:
            return "AGPL-3.0"
        if "version 3, 19 november 2007" in lower_head:
            return "AGPL-3.0"
        return None
    if "gnu general public license" in lower_head and "version 3" in lower_head:
        if "version 3, 29 june 2007" in lower_head or "everyone is permitted to copy and distribute verbatim copies" in lower_full:
            return "GPL-3.0"
        return None

    # Reject multi-license / modified composite full texts so no secondary terms
    # are silently dropped.
    family_hits: list[str] = []
    if "mit license" in lower_full or "permission is hereby granted, free of charge" in lower_full:
        family_hits.append("MIT")
    if "bsd 3-clause" in lower_full or (
        "redistribution and use in source and binary forms" in lower_full
        and "neither the name" in lower_full
    ):
        family_hits.append("BSD-3-Clause")
    elif "bsd 2-clause" in lower_full:
        family_hits.append("BSD-2-Clause")
    if "apache license" in lower_full and "version 2.0" in lower_full:
        family_hits.append("Apache-2.0")
    if "mozilla public license" in lower_full and "version 2.0" in lower_full:
        family_hits.append("MPL-2.0")
    if len(family_hits) != 1:
        return None

    family = family_hits[0]
    if family == "MIT":
        # Require an exact match to the canonical MIT license body (ignoring optional
        # title/copyright header lines and minor punctuation/whitespace) so ANY
        # custom rider or added sentence is held for human review.
        perm_idx = lower_full.find("permission is hereby granted, free of charge")
        if perm_idx == -1:
            return None
        body_norm = lower_full[perm_idx:].replace("“", '"').replace("”", '"').replace("’", "'")
        if body_norm == _CANONICAL_MIT_BODY:
            return "MIT"
        return None
    if family == "BSD-3-Clause":
        if (
            "redistribution and use in source and binary forms" in lower_full
            and "neither the name" in lower_full
            and "this software is provided" in lower_full
            and len(lower_full) <= 2200
        ):
            return "BSD-3-Clause"
        return None
    if family == "BSD-2-Clause":
        if (
            "redistribution and use in source and binary forms" in lower_full
            and "this software is provided" in lower_full
            and len(lower_full) <= 1800
        ):
            return "BSD-2-Clause"
        return None
    if family == "Apache-2.0" and "apache license" in lower_head and "version 2.0" in lower_head:
        return "Apache-2.0"
    if family == "MPL-2.0" and "mozilla public license" in lower_head and "version 2.0" in lower_head:
        return "MPL-2.0"
    return None


def extract_pypi_license(info: dict[str, Any]) -> str | None:
    """Extract candidate license from PyPI metadata in priority order:
    1. `license_expression`
    2. `license`
    3. `License ::` classifiers
    """
    if not isinstance(info, dict):
        return None

    lic_expr = info.get("license_expression")
    if isinstance(lic_expr, str) and lic_expr.strip():
        collapsed = " ".join(lic_expr.strip().split())
        if collapsed.upper() == "NOASSERTION":
            return "NOASSERTION"
        return normalize_license_expression(collapsed)

    lic_raw = info.get("license")
    if isinstance(lic_raw, str) and lic_raw.strip():
        stripped = lic_raw.strip()
        if stripped.upper() == "NOASSERTION":
            return "NOASSERTION"
        if "\n" not in stripped and len(stripped) <= 100:
            return normalize_license_expression(stripped)
        return _extract_license_from_full_text(stripped)

    classifiers = info.get("classifiers")
    if isinstance(classifiers, list):
        lic_classifiers = [
            c.strip()
            for c in classifiers
            if isinstance(c, str) and c.strip().lower().startswith("license ::")
        ]
        if lic_classifiers:
            mapped: list[str] = []
            for clf in lic_classifiers:
                low = clf.lower()
                if "proprietary" in low or "other/" in low:
                    return "Proprietary"
                spdx = _OSI_CLASSIFIER_MAP.get(low)
                if spdx is None:
                    return None
                if spdx not in mapped:
                    mapped.append(spdx)
            if len(mapped) == 1:
                return mapped[0]
            if len(mapped) > 1:
                return " OR ".join(sorted(mapped))

    return None


def extract_npm_license(meta: dict[str, Any] | None) -> str | None:
    if not isinstance(meta, dict):
        return None
    raw = meta.get("license")
    if isinstance(raw, dict):
        raw = raw.get("type")
    if not isinstance(raw, str) or not raw.strip():
        return None
    cleaned = " ".join(raw.strip().split())
    if cleaned.upper() == "NOASSERTION":
        return "NOASSERTION"
    return normalize_license_expression(cleaned)


def extract_crates_io_license(version_meta: dict[str, Any] | None) -> str | None:
    if not isinstance(version_meta, dict):
        return None
    raw = version_meta.get("license")
    if not isinstance(raw, str) or not raw.strip():
        return None
    cleaned = " ".join(raw.strip().split())
    if cleaned.upper() == "NOASSERTION":
        return "NOASSERTION"
    return normalize_license_expression(cleaned)


_ADAPTER_MARKER_ENV: dict[str, str] = {
    "os_name": "posix",
    "sys_platform": "linux",
    "platform_machine": "x86_64",
    "platform_python_implementation": "CPython",
    "platform_release": "6.8.0",
    "platform_system": "Linux",
    "platform_version": "",
    "python_version": "3.12",
    "python_full_version": "3.12.0",
    "implementation_name": "cpython",
    "implementation_version": "3.12.0",
}

_PEP508_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*\[[^\]]*\])?\s*(.*)$")
_MARKER_TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<lparen>\() |
        (?P<rparen>\)) |
        (?P<str>'[^']*'|"[^"]*") |
        (?P<op>not\s+in\b|===|==|!=|<=|>=|~=|in\b|<|>) |
        (?P<logic>and\b|or\b) |
        (?P<ident>[A-Za-z_][A-Za-z0-9_.-]*)
    )""",
    re.VERBOSE | re.IGNORECASE,
)


def _version_cmp_tuple(raw: str) -> tuple[int, ...] | None:
    parts = raw.strip().split(".")
    nums: list[int] = []
    for part in parts:
        m = re.match(r"^(\d+)", part)
        if not m:
            return None
        nums.append(int(m.group(1)))
    return tuple(nums) if nums else None


def _compare_marker_values(lhs: str, op: str, rhs: str, *, is_version: bool) -> bool:
    op_norm = " ".join(op.lower().split())
    if op_norm == "in":
        return lhs in rhs
    if op_norm == "not in":
        return lhs not in rhs
    if is_version:
        if op_norm in ("==", "!=") and (rhs.strip().endswith(".*") or lhs.strip().endswith(".*")):
            if rhs.strip().endswith(".*"):
                prefix = _version_cmp_tuple(rhs.strip()[:-2])
                target = _version_cmp_tuple(lhs)
            else:
                prefix = _version_cmp_tuple(lhs.strip()[:-2])
                target = _version_cmp_tuple(rhs)
            if prefix is not None and target is not None:
                target_pad = target + (0,) * max(0, len(prefix) - len(target))
                matched = target_pad[: len(prefix)] == prefix
                return matched if op_norm == "==" else not matched
        lv = _version_cmp_tuple(lhs)
        rv = _version_cmp_tuple(rhs)
        if lv is not None and rv is not None:
            max_len = max(len(lv), len(rv))
            lv_pad = lv + (0,) * (max_len - len(lv))
            rv_pad = rv + (0,) * (max_len - len(rv))
            if op_norm in ("==", "==="):
                return lv_pad == rv_pad
            if op_norm == "!=":
                return lv_pad != rv_pad
            if op_norm == "<":
                return lv_pad < rv_pad
            if op_norm == "<=":
                return lv_pad <= rv_pad
            if op_norm == ">":
                return lv_pad > rv_pad
            if op_norm == ">=":
                return lv_pad >= rv_pad
    if op_norm in ("==", "==="):
        return lhs == rhs
    if op_norm == "!=":
        return lhs != rhs
    if op_norm == "<":
        return lhs < rhs
    if op_norm == "<=":
        return lhs <= rhs
    if op_norm == ">":
        return lhs > rhs
    if op_norm == ">=":
        return lhs >= rhs
    raise ValueError(f"unsupported marker operator: {op}")


def _eval_stdlib_marker(marker: str, env: dict[str, str]) -> bool:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(marker):
        if marker[pos].isspace():
            pos += 1
            continue
        m = _MARKER_TOKEN_RE.match(marker, pos)
        if not m:
            raise ValueError(f"unexpected marker token at {marker[pos:]!r}")
        kind = m.lastgroup or ""
        tokens.append((kind, m.group(kind)))
        pos = m.end()

    idx = 0

    def parse_or() -> bool:
        nonlocal idx
        val = parse_and()
        while idx < len(tokens) and tokens[idx][0] == "logic" and tokens[idx][1].lower() == "or":
            idx += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal idx
        val = parse_atom()
        while idx < len(tokens) and tokens[idx][0] == "logic" and tokens[idx][1].lower() == "and":
            idx += 1
            rhs = parse_atom()
            val = val and rhs
        return val

    def resolve_val(kind: str, raw: str) -> tuple[str, bool]:
        if kind == "str":
            return raw[1:-1], False
        if kind == "ident":
            key = raw.lower()
            if key not in env:
                raise ValueError(f"unknown marker variable: {raw}")
            return env[key], key in ("python_version", "python_full_version", "implementation_version")
        raise ValueError(f"unexpected marker operand: {kind}:{raw}")

    def parse_atom() -> bool:
        nonlocal idx
        if idx >= len(tokens):
            raise ValueError("unexpected end of marker")
        if tokens[idx][0] == "lparen":
            idx += 1
            val = parse_or()
            if idx >= len(tokens) or tokens[idx][0] != "rparen":
                raise ValueError("missing closing parenthesis in marker")
            idx += 1
            return val
        if idx + 2 >= len(tokens):
            raise ValueError("incomplete comparison in marker")
        lhs_kind, lhs_raw = tokens[idx]
        op_kind, op_raw = tokens[idx + 1]
        rhs_kind, rhs_raw = tokens[idx + 2]
        if op_kind != "op":
            raise ValueError(f"expected operator in marker, got {op_raw!r}")
        idx += 3
        lhs_val, lhs_ver = resolve_val(lhs_kind, lhs_raw)
        rhs_val, rhs_ver = resolve_val(rhs_kind, rhs_raw)
        if lhs_kind == "ident" and lhs_raw.lower() == "extra":
            lhs_val = lhs_val.lower()
            rhs_val = rhs_val.lower()
        elif rhs_kind == "ident" and rhs_raw.lower() == "extra":
            lhs_val = lhs_val.lower()
            rhs_val = rhs_val.lower()
        return _compare_marker_values(lhs_val, op_raw, rhs_val, is_version=(lhs_ver or rhs_ver))

    result = parse_or()
    if idx != len(tokens):
        raise ValueError(f"trailing marker tokens: {tokens[idx:]!r}")
    return result


def _marker_applies_to_linux_py312(marker: str, active_extras: set[str]) -> bool:
    cleaned = marker.strip()
    if not cleaned:
        return True
    extra_candidates = sorted(active_extras) if active_extras else [""]
    try:
        from packaging.markers import Marker  # type: ignore

        parsed_marker = Marker(cleaned)
        return any(
            parsed_marker.evaluate({**_ADAPTER_MARKER_ENV, "extra": ex})
            for ex in extra_candidates
        )
    except ImportError:
        pass
    except Exception:
        # Fail closed on unparseable markers so we never skip a dependency license check.
        return True

    try:
        return any(
            _eval_stdlib_marker(cleaned, {**_ADAPTER_MARKER_ENV, "extra": ex})
            for ex in extra_candidates
        )
    except Exception:
        return True


def _parse_pep508_exact_dep(item: str, extras_lower: set[str]) -> tuple[str, str] | None:
    """Parse one PEP 508 requirement and return (pkg_name, exact_ver) if it applies and has an exact `==` pin."""
    try:
        from packaging.requirements import Requirement  # type: ignore

        req = Requirement(item)
        if req.marker is not None and not _marker_applies_to_linux_py312(str(req.marker), extras_lower):
            return None
        for spec in req.specifier:
            if spec.operator == "==" and spec.version and not spec.version.endswith(".*"):
                return req.name, spec.version
        return None
    except ImportError:
        pass
    except Exception:
        # Fall through to stdlib parser below.
        pass

    req_part, _, marker = item.partition(";")
    if not _marker_applies_to_linux_py312(marker, extras_lower):
        return None
    m = _PEP508_REQ_NAME_RE.match(req_part)
    if not m:
        return None
    pkg_name = m.group(1).strip()
    spec_str = m.group(2).strip()
    if spec_str.startswith("(") and spec_str.endswith(")"):
        spec_str = spec_str[1:-1].strip()
    if not spec_str or spec_str.startswith("@"):
        return None
    for clause in spec_str.split(","):
        clause_clean = clause.strip()
        em = re.match(r"^==\s*([A-Za-z0-9._!+-]+)$", clause_clean)
        if em:
            ver = em.group(1).strip()
            if ver and not ver.endswith(".*"):
                return pkg_name, ver
    return None


def extract_pypi_exact_deps(
    requires_dist: list[str] | None,
    *,
    active_extras: set[str] | None = None,
) -> list[tuple[str, str]]:
    """Return [(package_name, pinned_version)] for runtime `==`-pinned PyPI deps."""
    if not isinstance(requires_dist, list):
        return []
    extras_lower = {e.strip().lower() for e in (active_extras or set()) if e.strip()}
    deps: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in requires_dist:
        if not isinstance(item, str) or not item.strip():
            continue
        parsed = _parse_pep508_exact_dep(item, extras_lower)
        if parsed is None:
            continue
        pkg_name, ver = parsed
        key = (normalize_pypi_name(pkg_name), ver)
        if key not in seen:
            seen.add(key)
            deps.append((pkg_name, ver))
    return deps


def _extract_github_repo(raw_url: str | None) -> str | None:
    if not raw_url or not isinstance(raw_url, str):
        return None
    m = _GITHUB_REPO_RE.search(raw_url.strip())
    if not m:
        return None
    return m.group(1).rstrip("/")


def _resolve_github_license_html_url(
    repo: str | None,
    refs: list[str],
    *,
    fetch_json: FetchJSONFn | None = None,
    gh_headers: dict[str, str] | None = None,
) -> str | None:
    """Resolve the actual license file html_url on GitHub at the candidate revision."""
    if not repo or fetch_json is None:
        return None
    tried: list[str | None] = []
    for ref in refs:
        if ref and ref not in tried:
            tried.append(ref)
    if not tried:
        tried.append(None)
    for ref in tried:
        api_url = (
            f"https://api.github.com/repos/{repo}/license?ref={urllib.parse.quote(ref, safe='')}"
            if ref
            else f"https://api.github.com/repos/{repo}/license"
        )
        try:
            payload = fetch_json(api_url, gh_headers)
        except Exception:
            continue
        if isinstance(payload, dict):
            html_url = payload.get("html_url")
            if isinstance(html_url, str) and html_url.strip():
                return html_url.strip()
    return None


def _candidate_github_refs(version: str) -> list[str]:
    clean = version.strip()
    if not clean:
        return []
    if clean.startswith("v"):
        return [clean, clean[1:]]
    return [f"v{clean}", clean]


def resolve_pypi_license_url(
    package: str,
    version: str,
    info: dict[str, Any] | None,
    fallback_repo_url: str | None = None,
    *,
    fetch_json: FetchJSONFn | None = None,
    gh_headers: dict[str, str] | None = None,
) -> str:
    gh_repo: str | None = None
    if isinstance(info, dict):
        project_urls = info.get("project_urls")
        if isinstance(project_urls, dict):
            for key in ("Source", "Repository", "Source Code", "Homepage", "Code"):
                for k, v in project_urls.items():
                    if isinstance(k, str) and k.lower() == key.lower():
                        gh_repo = _extract_github_repo(v)
                        if gh_repo:
                            break
                if gh_repo:
                    break
            if not gh_repo:
                for v in project_urls.values():
                    gh_repo = _extract_github_repo(v)
                    if gh_repo:
                        break
        if not gh_repo:
            gh_repo = _extract_github_repo(info.get("home_page"))
    if not gh_repo:
        gh_repo = _extract_github_repo(fallback_repo_url)
    resolved = _resolve_github_license_html_url(
        gh_repo,
        _candidate_github_refs(version),
        fetch_json=fetch_json,
        gh_headers=gh_headers,
    )
    if resolved:
        return resolved
    return f"https://pypi.org/project/{urllib.parse.quote(package)}/{urllib.parse.quote(version)}/"


def resolve_npm_license_url(
    meta: dict[str, Any] | None,
    source_url: str,
    fallback_repo_url: str | None = None,
    *,
    version: str = "",
    fetch_json: FetchJSONFn | None = None,
    gh_headers: dict[str, str] | None = None,
) -> str:
    gh_repo: str | None = None
    if isinstance(meta, dict):
        repo = meta.get("repository")
        repo_url = repo.get("url") if isinstance(repo, dict) else repo
        gh_repo = _extract_github_repo(repo_url) or _extract_github_repo(meta.get("homepage"))
    if not gh_repo:
        gh_repo = _extract_github_repo(fallback_repo_url)
    resolved = _resolve_github_license_html_url(
        gh_repo,
        _candidate_github_refs(version),
        fetch_json=fetch_json,
        gh_headers=gh_headers,
    )
    if resolved:
        return resolved
    return source_url


def resolve_crates_license_url(
    payload: dict[str, Any] | None,
    source_url: str,
    fallback_repo_url: str | None = None,
    *,
    version: str = "",
    fetch_json: FetchJSONFn | None = None,
    gh_headers: dict[str, str] | None = None,
) -> str:
    gh_repo: str | None = None
    if isinstance(payload, dict):
        crate_meta = payload.get("crate")
        if isinstance(crate_meta, dict):
            gh_repo = _extract_github_repo(crate_meta.get("repository"))
    if not gh_repo:
        gh_repo = _extract_github_repo(fallback_repo_url)
    resolved = _resolve_github_license_html_url(
        gh_repo,
        _candidate_github_refs(version),
        fetch_json=fetch_json,
        gh_headers=gh_headers,
    )
    if resolved:
        return resolved
    return source_url


def select_latest_pypi_release(
    package: str,
    payload: dict[str, Any],
    *,
    now: datetime,
    cooldown_hours: float = DEFAULT_COOLDOWN_HOURS,
) -> CandidateRelease | None:
    releases = payload.get("releases")
    if not isinstance(releases, dict):
        return None

    best: CandidateRelease | None = None
    for ver_str, files in releases.items():
        if parse_stable_version_tuple(ver_str) is None:
            continue
        if not isinstance(files, list) or not files:
            continue
        active_files = [f for f in files if isinstance(f, dict) and not f.get("yanked", False)]
        if not active_files:
            continue
        timestamps = [
            ts
            for f in active_files
            if (ts := parse_iso_utc(f.get("upload_time_iso_8601") or f.get("upload_time"))) is not None
        ]
        if not timestamps:
            continue
        # Use earliest non-yanked artifact timestamp for this release's publish time.
        published_at = min(timestamps)
        if not is_cooldown_satisfied(published_at, now=now, cooldown_hours=cooldown_hours):
            continue
        cand = CandidateRelease(
            version=ver_str.lstrip("vV"),
            raw_tag=ver_str,
            published_at=published_at,
            source_url=f"https://pypi.org/project/{urllib.parse.quote(package)}/{urllib.parse.quote(ver_str)}/",
        )
        if best is None or compare_versions(cand.version, best.version) > 0:
            best = cand
    return best


def select_latest_npm_release(
    package: str,
    payload: dict[str, Any],
    *,
    now: datetime,
    cooldown_hours: float = DEFAULT_COOLDOWN_HOURS,
) -> CandidateRelease | None:
    time_map = payload.get("time")
    versions_map = payload.get("versions")
    if not isinstance(time_map, dict) or not isinstance(versions_map, dict):
        return None

    best: CandidateRelease | None = None
    for ver_str, meta in versions_map.items():
        if parse_stable_version_tuple(ver_str) is None:
            continue
        if isinstance(meta, dict) and meta.get("deprecated"):
            continue
        published_at = parse_iso_utc(time_map.get(ver_str))
        if not is_cooldown_satisfied(published_at, now=now, cooldown_hours=cooldown_hours):
            continue
        assert published_at is not None
        cand = CandidateRelease(
            version=ver_str.lstrip("vV"),
            raw_tag=ver_str,
            published_at=published_at,
            source_url=f"https://www.npmjs.com/package/{urllib.parse.quote(package, safe='@/')}/v/{urllib.parse.quote(ver_str)}",
        )
        if best is None or compare_versions(cand.version, best.version) > 0:
            best = cand
    return best


def select_latest_crates_io_release(
    package: str,
    payload: dict[str, Any],
    *,
    now: datetime,
    cooldown_hours: float = DEFAULT_COOLDOWN_HOURS,
) -> CandidateRelease | None:
    if not isinstance(payload, dict):
        return None
    versions = payload.get("versions")
    if not isinstance(versions, list):
        return None

    best: CandidateRelease | None = None
    for meta in versions:
        if not isinstance(meta, dict):
            continue
        if meta.get("yanked", False):
            continue
        ver_str = str(meta.get("num") or "").strip()
        if parse_stable_version_tuple(ver_str) is None:
            continue
        published_at = parse_iso_utc(meta.get("created_at"))
        if not is_cooldown_satisfied(published_at, now=now, cooldown_hours=cooldown_hours):
            continue
        assert published_at is not None
        cand = CandidateRelease(
            version=ver_str.lstrip("vV"),
            raw_tag=ver_str,
            published_at=published_at,
            source_url=f"https://crates.io/crates/{urllib.parse.quote(package)}/{urllib.parse.quote(ver_str)}",
        )
        if best is None or compare_versions(cand.version, best.version) > 0:
            best = cand
    return best


def select_latest_github_release(
    repo: str,
    releases: list[dict[str, Any]],
    *,
    now: datetime,
    cooldown_hours: float = DEFAULT_COOLDOWN_HOURS,
) -> CandidateRelease | None:
    if not isinstance(releases, list):
        return None

    best: CandidateRelease | None = None
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        if rel.get("draft") or rel.get("prerelease"):
            continue
        tag = str(rel.get("tag_name") or "").strip()
        if parse_stable_version_tuple(tag) is None:
            continue
        # Strictly require `published_at` (never fall back to `created_at`, which
        # reflects tag/commit creation time and can bypass the >=24h cooldown).
        published_at = parse_iso_utc(rel.get("published_at"))
        if not is_cooldown_satisfied(published_at, now=now, cooldown_hours=cooldown_hours):
            continue
        assert published_at is not None
        html_url = str(rel.get("html_url") or f"https://github.com/{repo}/releases/tag/{tag}")
        cand = CandidateRelease(
            version=tag.lstrip("vV"),
            raw_tag=tag,
            published_at=published_at,
            source_url=html_url,
        )
        if best is None or compare_versions(cand.version, best.version) > 0:
            best = cand
    return best


def select_latest_chrome_for_testing_release(
    dash_releases: list[dict[str, Any]],
    cft_known_good_payload: dict[str, Any],
    *,
    now: datetime,
    cooldown_hours: float = DEFAULT_COOLDOWN_HOURS,
    download_platform: str = "linux64",
) -> CandidateRelease | None:
    """Select the newest Stable Chrome for Testing build that has both:
      1. A verified download URL for `download_platform` in the Chrome for Testing
         known-good versions feed (`versions[]`), and
      2. A Chromium Dash release publish timestamp (`time` ms) >= cooldown_hours old.
    """
    if not isinstance(dash_releases, list) or not isinstance(cft_known_good_payload, dict):
        return None

    available_downloads: dict[str, str] = {}
    versions_list = cft_known_good_payload.get("versions")
    if isinstance(versions_list, list):
        for meta in versions_list:
            if not isinstance(meta, dict):
                continue
            ver = str(meta.get("version") or "").strip()
            downloads = (meta.get("downloads") or {}).get("chrome")
            if not ver or not isinstance(downloads, list):
                continue
            for item in downloads:
                if isinstance(item, dict) and item.get("platform") == download_platform and item.get("url"):
                    available_downloads[ver] = str(item["url"])
                    break

    best: CandidateRelease | None = None
    for rel in dash_releases:
        if not isinstance(rel, dict):
            continue
        ver = str(rel.get("version") or "").strip()
        if parse_stable_version_tuple(ver) is None:
            continue
        download_url = available_downloads.get(ver)
        if not download_url:
            continue
        raw_ms = rel.get("time")
        if not isinstance(raw_ms, (int, float)) or raw_ms <= 0:
            continue
        published_at = datetime.fromtimestamp(float(raw_ms) / 1000.0, tz=timezone.utc)
        if not is_cooldown_satisfied(published_at, now=now, cooldown_hours=cooldown_hours):
            continue
        cand = CandidateRelease(
            version=ver,
            raw_tag=ver,
            published_at=published_at,
            source_url=download_url,
        )
        if best is None or compare_versions(cand.version, best.version) > 0:
            best = cand
    return best


def read_current_pin(repo_root: Path, entry: dict[str, Any]) -> str | None:
    updates = entry.get("updates") or []
    if not updates:
        return None
    spec = updates[0]
    utype = spec["type"]
    path = repo_root / spec["file"]
    text = path.read_text(encoding="utf-8")

    if utype == "requirements_pin":
        pkg = re.escape(spec["package"])
        m = re.search(rf"^(?P<pkg>{pkg}(?:\[[^\]]+\])?)==(?P<ver>[^\s#]+)", text, re.MULTILINE | re.IGNORECASE)
        return m.group("ver").strip() if m else None
    if utype == "package_json_dep":
        data = json.loads(text)
        raw = (data.get("dependencies") or {}).get(spec["package"])
        return str(raw).strip().lstrip("^~") if raw else None
    if utype == "cargo_toml_pin":
        pkg = re.escape(spec["package"])
        m = re.search(
            rf'^(?P<pkg>{pkg})\s*=\s*(?:\{{[^}}]*?\bversion\s*=\s*"=?([^"]+)"|"(?P<simple>=?[^"]+)")',
            text,
            re.MULTILINE,
        )
        if not m:
            return None
        ver = (m.group(2) or m.group("simple") or "").strip().lstrip("=^~")
        return ver or None
    if utype == "dockerfile_arg":
        arg = re.escape(spec["arg"])
        m = re.search(rf"^ARG\s+{arg}=(?P<ver>[^\s]+)", text, re.MULTILINE)
        return m.group("ver").strip().lstrip("vV") if m else None
    if utype == "compose_firecrawl_tag":
        m = re.search(
            r"firecrawl\.git#(?:\$\{FIRECRAWL_VERSION:-)?v?(?P<ver>\d+\.\d+(?:\.\d+)*)\}?:apps/api",
            text,
        )
        return m.group("ver").strip() if m else None
    return None


def read_requested_pypi_extras(repo_root: Path, entry: dict[str, Any]) -> set[str]:
    updates = entry.get("updates") or []
    if not updates:
        return set()
    spec = updates[0]
    if spec.get("type") != "requirements_pin":
        return set()
    path = repo_root / spec["file"]
    if not path.exists():
        return set()
    text = path.read_text(encoding="utf-8")
    pkg = re.escape(spec["package"])
    m = re.search(rf"^{pkg}\[(?P<extras>[^\]]+)\]==", text, re.MULTILINE | re.IGNORECASE)
    if not m:
        return set()
    return {e.strip().lower() for e in m.group("extras").split(",") if e.strip()}


def apply_update_spec(repo_root: Path, spec: dict[str, Any], new_version: str, tag_prefix: str = "") -> bool:
    utype = spec["type"]
    path = repo_root / spec["file"]
    original = path.read_text(encoding="utf-8")
    updated = original

    if utype == "requirements_pin":
        pkg = re.escape(spec["package"])
        pattern = re.compile(rf"^(?P<head>{pkg}(?:\[[^\]]+\])?==)([^\s#]+)", re.MULTILINE | re.IGNORECASE)
        updated, count = pattern.subn(rf"\g<head>{new_version}", original, count=1)
        if count == 0:
            raise ValueError(f"could not locate pin for {spec['package']} in {spec['file']}")
    elif utype == "package_json_dep":
        data = json.loads(original)
        deps = data.get("dependencies")
        if not isinstance(deps, dict) or spec["package"] not in deps:
            raise ValueError(f"missing dependency {spec['package']} in {spec['file']}")
        if deps[spec["package"]] != new_version:
            deps[spec["package"]] = new_version
            updated = json.dumps(data, indent=2) + "\n"
    elif utype == "cargo_toml_pin":
        pkg = re.escape(spec["package"])
        inline_pat = re.compile(
            rf'^(?P<head>{pkg}\s*=\s*\{{[^}}]*?\bversion\s*=\s*"=?)(?P<ver>[^"]+)(?P<tail>")',
            re.MULTILINE,
        )
        updated, count = inline_pat.subn(rf"\g<head>{new_version}\g<tail>", original, count=1)
        if count == 0:
            simple_pat = re.compile(
                rf'^(?P<head>{pkg}\s*=\s*"=?)(?P<ver>[^"]+)(?P<tail>")',
                re.MULTILINE,
            )
            updated, count = simple_pat.subn(rf"\g<head>{new_version}\g<tail>", original, count=1)
        if count == 0:
            raise ValueError(f"could not locate Cargo.toml pin for {spec['package']} in {spec['file']}")
    elif utype == "dockerfile_arg":
        arg = re.escape(spec["arg"])
        formatted = f"{tag_prefix}{new_version}"
        pattern = re.compile(rf"^(?P<head>ARG\s+{arg}=)([^\s]+)", re.MULTILINE)
        updated, count = pattern.subn(rf"\g<head>{formatted}", original, count=1)
        if count == 0:
            raise ValueError(f"could not locate ARG {spec['arg']} in {spec['file']}")
    elif utype == "compose_firecrawl_tag":
        formatted = f"{tag_prefix}{new_version}"
        updated, img_count = re.subn(
            r"(proxier-firecrawl-(?:nuq-postgres|playwright|api):(?:\$\{FIRECRAWL_VERSION:-)?)v?\d+\.\d+(?:\.\d+)*(\}?)",
            rf"\g<1>{formatted}\g<2>",
            original,
        )
        updated, ctx_count = re.subn(
            r"(https://github\.com/firecrawl/firecrawl\.git#(?:\$\{FIRECRAWL_VERSION:-)?)v?\d+\.\d+(?:\.\d+)*(\}?:apps/)",
            rf"\g<1>{formatted}\g<2>",
            updated,
        )
        updated, env_count = re.subn(
            r"(FIRECRAWL_VERSION:\s*\"?\$\{FIRECRAWL_VERSION:-)v?\d+\.\d+(?:\.\d+)*(\}\"?)",
            rf"\g<1>{formatted}\g<2>",
            updated,
        )
        if img_count == 0 or ctx_count == 0 or env_count == 0:
            raise ValueError(
                f"could not locate Firecrawl tags in {spec['file']} "
                f"(images={img_count}, contexts={ctx_count}, env={env_count})"
            )
    else:
        raise ValueError(f"unsupported update type: {utype}")

    if updated != original:
        path.write_text(updated, encoding="utf-8")
        return True
    return False


def _load_seed_repo_urls(repo_root: Path) -> dict[str, str]:
    seeds_path = repo_root / "seeds" / "contenders.json"
    if not seeds_path.exists():
        return {}
    try:
        items = json.loads(seeds_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(items, list):
        return {}
    return {
        str(item["slug"]): str(item["repo_url"])
        for item in items
        if isinstance(item, dict) and item.get("slug") and item.get("repo_url")
    }


def _verify_candidate_license(
    *,
    repo_root: Path,
    entry: dict[str, Any],
    current_ver: str,
    candidate: CandidateRelease,
    registry_payload: Any,
    fetch_json: Callable[[str, dict[str, str] | None], Any],
    gh_headers: dict[str, str],
    seed_repo_url: str | None,
) -> tuple[str | None, LicenseHold | None]:
    """Verify candidate license against baseline.

    Returns (verified_license_label, None) on pass, or (candidate_license_label, LicenseHold)
    when the bump must be held.
    """
    slug = entry["slug"]
    source = entry["source"]
    baseline_raw = entry.get("license")
    baseline = str(baseline_raw).strip() if isinstance(baseline_raw, str) else ""

    if source == "chrome_for_testing":
        return (baseline or "skipped") + " (skipped)", None

    default_license_url = (
        _resolve_github_license_html_url(
            _extract_github_repo(seed_repo_url),
            _candidate_github_refs(candidate.version),
            fetch_json=fetch_json,
            gh_headers=gh_headers,
        )
        or candidate.source_url
    )

    if is_unverified_license(baseline):
        return (
            "unverified",
            LicenseHold(
                slug=slug,
                source=source,
                current_version=current_ver,
                candidate_version=candidate.version,
                old_license=baseline or "<missing>",
                new_license="unverified",
                reason="baseline license missing or NOASSERTION in adapters/versions.json",
                license_url=default_license_url,
            ),
        )

    if source == "pypi":
        pkg = entry["package"]
        ver_url = f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/{urllib.parse.quote(candidate.version)}/json"
        try:
            cand_payload = fetch_json(ver_url, None)
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
            return (
                "unreadable",
                LicenseHold(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version=candidate.version,
                    old_license=baseline,
                    new_license="unreadable",
                    reason=f"could not read PyPI metadata for {pkg}=={candidate.version} ({exc})",
                    license_url=default_license_url,
                ),
            )
        cand_info = cand_payload.get("info") if isinstance(cand_payload, dict) else None
        cand_lic = extract_pypi_license(cand_info or {})
        lic_url = resolve_pypi_license_url(
            pkg,
            candidate.version,
            cand_info,
            seed_repo_url,
            fetch_json=fetch_json,
            gh_headers=gh_headers,
        )
        if is_unverified_license(cand_lic):
            return (
                cand_lic or "unreadable",
                LicenseHold(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version=candidate.version,
                    old_license=baseline,
                    new_license=cand_lic or "unreadable",
                    reason=f"candidate {pkg}=={candidate.version} license is missing or NOASSERTION",
                    license_url=lic_url,
                ),
            )
        assert cand_lic is not None
        if not licenses_match(baseline, cand_lic):
            return (
                cand_lic,
                LicenseHold(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version=candidate.version,
                    old_license=baseline,
                    new_license=cand_lic,
                    reason=f"license changed on {pkg}=={candidate.version}",
                    license_url=lic_url,
                ),
            )

        # Also inspect every runtime dependency pinned exactly (`==`) by the candidate.
        active_extras = read_requested_pypi_extras(repo_root, entry)
        cand_exact_deps = extract_pypi_exact_deps(
            (cand_info or {}).get("requires_dist"),
            active_extras=active_extras,
        )
        if cand_exact_deps:
            cur_exact_map: dict[str, str] = {}
            cur_url = f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/{urllib.parse.quote(current_ver)}/json"
            try:
                cur_payload = fetch_json(cur_url, None)
            except (urllib.error.URLError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
                return (
                    "unreadable",
                    LicenseHold(
                        slug=slug,
                        source=source,
                        current_version=current_ver,
                        candidate_version=candidate.version,
                        old_license="unreadable",
                        new_license=cand_lic,
                        reason=f"could not read current PyPI metadata for {pkg}=={current_ver} to verify exact dependency baselines ({exc})",
                        license_url=lic_url,
                    ),
                )
            cur_info = cur_payload.get("info") if isinstance(cur_payload, dict) else None
            cur_requires = cur_info.get("requires_dist") if isinstance(cur_info, dict) else None
            if not isinstance(cur_info, dict) or (cur_requires is not None and not isinstance(cur_requires, list)):
                return (
                    "unreadable",
                    LicenseHold(
                        slug=slug,
                        source=source,
                        current_version=current_ver,
                        candidate_version=candidate.version,
                        old_license="unreadable",
                        new_license=cand_lic,
                        reason=f"current PyPI metadata for {pkg}=={current_ver} is unreadable; cannot verify exact dependency baselines",
                        license_url=lic_url,
                    ),
                )
            for dep_name, dep_ver in extract_pypi_exact_deps(
                cur_requires,
                active_extras=active_extras,
            ):
                cur_exact_map[normalize_pypi_name(dep_name)] = dep_ver

            for dep_name, cand_dep_ver in cand_exact_deps:
                dep_norm = normalize_pypi_name(dep_name)
                dep_url = f"https://pypi.org/pypi/{urllib.parse.quote(dep_name)}/{urllib.parse.quote(cand_dep_ver)}/json"
                try:
                    dep_payload = fetch_json(dep_url, None)
                except (urllib.error.URLError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
                    return (
                        "unreadable",
                        LicenseHold(
                            slug=slug,
                            source=source,
                            current_version=current_ver,
                            candidate_version=candidate.version,
                            old_license=baseline,
                            new_license="unreadable",
                            reason=f"could not read PyPI metadata for exact dependency {dep_name}=={cand_dep_ver} ({exc})",
                            license_url=f"https://pypi.org/project/{urllib.parse.quote(dep_name)}/{urllib.parse.quote(cand_dep_ver)}/",
                            dependency=f"{dep_name}=={cand_dep_ver}",
                        ),
                    )
                dep_info = dep_payload.get("info") if isinstance(dep_payload, dict) else None
                cand_dep_lic = extract_pypi_license(dep_info or {})
                dep_lic_url = resolve_pypi_license_url(
                    dep_name,
                    cand_dep_ver,
                    dep_info,
                    fetch_json=fetch_json,
                    gh_headers=gh_headers,
                )
                if is_unverified_license(cand_dep_lic):
                    return (
                        cand_dep_lic or "unreadable",
                        LicenseHold(
                            slug=slug,
                            source=source,
                            current_version=current_ver,
                            candidate_version=candidate.version,
                            old_license=baseline,
                            new_license=cand_dep_lic or "unreadable",
                            reason=f"exact dependency {dep_name}=={cand_dep_ver} license is missing or NOASSERTION",
                            license_url=dep_lic_url,
                            dependency=f"{dep_name}=={cand_dep_ver}",
                        ),
                    )
                assert cand_dep_lic is not None
                prev_dep_ver = cur_exact_map.get(dep_norm)
                if prev_dep_ver is not None:
                    if prev_dep_ver != cand_dep_ver:
                        prev_dep_url = f"https://pypi.org/pypi/{urllib.parse.quote(dep_name)}/{urllib.parse.quote(prev_dep_ver)}/json"
                        try:
                            prev_dep_payload = fetch_json(prev_dep_url, None)
                        except (urllib.error.URLError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
                            return (
                                cand_dep_lic,
                                LicenseHold(
                                    slug=slug,
                                    source=source,
                                    current_version=current_ver,
                                    candidate_version=candidate.version,
                                    old_license="unreadable",
                                    new_license=cand_dep_lic,
                                    reason=f"could not read baseline license for exact dependency {dep_name}=={prev_dep_ver} ({exc})",
                                    license_url=dep_lic_url,
                                    dependency=f"{dep_name}=={cand_dep_ver}",
                                ),
                            )
                        prev_dep_info = prev_dep_payload.get("info") if isinstance(prev_dep_payload, dict) else None
                        prev_dep_lic = extract_pypi_license(prev_dep_info or {})
                        if is_unverified_license(prev_dep_lic) or not licenses_match(prev_dep_lic, cand_dep_lic):
                            return (
                                cand_dep_lic,
                                LicenseHold(
                                    slug=slug,
                                    source=source,
                                    current_version=current_ver,
                                    candidate_version=candidate.version,
                                    old_license=prev_dep_lic or "unreadable",
                                    new_license=cand_dep_lic,
                                    reason=f"exact dependency {dep_name} changed license ({prev_dep_ver} -> {cand_dep_ver})",
                                    license_url=dep_lic_url,
                                    dependency=f"{dep_name}=={cand_dep_ver}",
                                ),
                            )
                else:
                    # Brand-new exact-pinned dependency not present in the current pin:
                    # require its license to match the contender baseline or hold for decision.
                    if not licenses_match(baseline, cand_dep_lic):
                        return (
                            cand_dep_lic,
                            LicenseHold(
                                slug=slug,
                                source=source,
                                current_version=current_ver,
                                candidate_version=candidate.version,
                                old_license=baseline,
                                new_license=cand_dep_lic,
                                reason=f"new exact dependency {dep_name}=={cand_dep_ver} has different license than baseline",
                                license_url=dep_lic_url,
                                dependency=f"{dep_name}=={cand_dep_ver}",
                            ),
                        )

        return cand_lic, None

    if source == "npm":
        versions_map = registry_payload.get("versions") if isinstance(registry_payload, dict) else None
        meta = versions_map.get(candidate.raw_tag) if isinstance(versions_map, dict) else None
        cand_lic = extract_npm_license(meta)
        lic_url = resolve_npm_license_url(
            meta,
            candidate.source_url,
            seed_repo_url,
            version=candidate.raw_tag,
            fetch_json=fetch_json,
            gh_headers=gh_headers,
        )
        if is_unverified_license(cand_lic):
            return (
                cand_lic or "unreadable",
                LicenseHold(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version=candidate.version,
                    old_license=baseline,
                    new_license=cand_lic or "unreadable",
                    reason=f"npm package version {candidate.raw_tag} license is missing or NOASSERTION",
                    license_url=lic_url,
                ),
            )
        assert cand_lic is not None
        if not licenses_match(baseline, cand_lic):
            return (
                cand_lic,
                LicenseHold(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version=candidate.version,
                    old_license=baseline,
                    new_license=cand_lic,
                    reason=f"license changed on npm version {candidate.raw_tag}",
                    license_url=lic_url,
                ),
            )
        return cand_lic, None

    if source == "crates_io":
        versions_list = registry_payload.get("versions") if isinstance(registry_payload, dict) else None
        version_meta = None
        if isinstance(versions_list, list):
            for item in versions_list:
                if isinstance(item, dict) and str(item.get("num") or "").strip() == candidate.raw_tag:
                    version_meta = item
                    break
        cand_lic = extract_crates_io_license(version_meta)
        lic_url = resolve_crates_license_url(
            registry_payload,
            candidate.source_url,
            seed_repo_url,
            version=candidate.raw_tag,
            fetch_json=fetch_json,
            gh_headers=gh_headers,
        )
        if is_unverified_license(cand_lic):
            return (
                cand_lic or "unreadable",
                LicenseHold(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version=candidate.version,
                    old_license=baseline,
                    new_license=cand_lic or "unreadable",
                    reason=f"crates.io version {candidate.raw_tag} license is missing or NOASSERTION",
                    license_url=lic_url,
                ),
            )
        assert cand_lic is not None
        if not licenses_match(baseline, cand_lic):
            return (
                cand_lic,
                LicenseHold(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version=candidate.version,
                    old_license=baseline,
                    new_license=cand_lic,
                    reason=f"license changed on crates.io version {candidate.raw_tag}",
                    license_url=lic_url,
                ),
            )
        return cand_lic, None

    if source == "github_release":
        repo = entry["repo"]
        tag = candidate.raw_tag
        fallback_gh_lic_url = f"https://github.com/{repo}/releases/tag/{urllib.parse.quote(tag, safe='.')}"
        lic_api_url = f"https://api.github.com/repos/{repo}/license?ref={urllib.parse.quote(tag)}"
        try:
            lic_payload = fetch_json(lic_api_url, gh_headers)
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
            return (
                "unreadable",
                LicenseHold(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version=candidate.version,
                    old_license=baseline,
                    new_license="unreadable",
                    reason=f"could not read GitHub license at tag {tag} ({exc})",
                    license_url=fallback_gh_lic_url,
                ),
            )
        lic_obj = lic_payload.get("license") if isinstance(lic_payload, dict) else None
        raw_spdx = lic_obj.get("spdx_id") if isinstance(lic_obj, dict) else None
        lic_url = (
            str(lic_payload.get("html_url"))
            if isinstance(lic_payload, dict) and lic_payload.get("html_url")
            else fallback_gh_lic_url
        )
        cand_lic = str(raw_spdx).strip() if isinstance(raw_spdx, str) and raw_spdx.strip() else None
        if is_unverified_license(cand_lic):
            return (
                cand_lic or "unreadable",
                LicenseHold(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version=candidate.version,
                    old_license=baseline,
                    new_license=cand_lic or "unreadable",
                    reason=f"GitHub license spdx_id at tag {tag} is missing or NOASSERTION",
                    license_url=lic_url,
                ),
            )
        assert cand_lic is not None
        if not licenses_match(baseline, cand_lic):
            return (
                cand_lic,
                LicenseHold(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version=candidate.version,
                    old_license=baseline,
                    new_license=cand_lic,
                    reason=f"GitHub repository license changed at tag {tag}",
                    license_url=lic_url,
                ),
            )
        return cand_lic, None

    return (
        "unreadable",
        LicenseHold(
            slug=slug,
            source=source,
            current_version=current_ver,
            candidate_version=candidate.version,
            old_license=baseline,
            new_license="unreadable",
            reason=f"unsupported source {source!r} for license verification",
            license_url=default_license_url,
        ),
    )


def check_all_contenders(
    repo_root: Path,
    *,
    now: datetime | None = None,
    cooldown_hours: float = DEFAULT_COOLDOWN_HOURS,
    apply: bool = False,
    fetch_json: Callable[[str, dict[str, str] | None], Any] = default_fetch_json,
    github_token: str = "",
) -> CheckResult:
    now_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    manifest_path = repo_root / "adapters" / "versions.json"
    entries = json.loads(manifest_path.read_text(encoding="utf-8"))
    seed_repo_urls = _load_seed_repo_urls(repo_root)

    bumps: list[VersionBump] = []
    license_holds: list[LicenseHold] = []
    warnings: list[str] = []
    statuses: list[ContenderStatus] = []

    gh_headers: dict[str, str] = {}
    if github_token.strip():
        gh_headers["Authorization"] = f"Bearer {github_token.strip()}"

    for entry in entries:
        slug = entry["slug"]
        source = str(entry.get("source") or "")
        baseline_license = str(entry.get("license") or "").strip() or "<missing>"
        current_ver = read_current_pin(repo_root, entry)

        if entry.get("frozen", False):
            statuses.append(
                ContenderStatus(
                    slug=slug,
                    source=source,
                    current_version=current_ver or str(entry.get("frozen_version") or "?"),
                    candidate_version="-",
                    baseline_license=baseline_license,
                    candidate_license=baseline_license,
                    status="frozen",
                )
            )
            continue

        if not current_ver:
            warnings.append(f"{slug}: could not read current pinned version")
            statuses.append(
                ContenderStatus(
                    slug=slug,
                    source=source,
                    current_version="?",
                    candidate_version="-",
                    baseline_license=baseline_license,
                    candidate_license="-",
                    status="warning",
                )
            )
            continue

        registry_payload: Any = None
        try:
            candidate: CandidateRelease | None = None
            if source == "pypi":
                pkg = entry["package"]
                registry_payload = fetch_json(f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/json", None)
                candidate = select_latest_pypi_release(pkg, registry_payload, now=now_utc, cooldown_hours=cooldown_hours)
            elif source == "npm":
                pkg = entry["package"]
                registry_payload = fetch_json(f"https://registry.npmjs.org/{urllib.parse.quote(pkg, safe='@/')}", None)
                candidate = select_latest_npm_release(pkg, registry_payload, now=now_utc, cooldown_hours=cooldown_hours)
            elif source == "crates_io":
                pkg = entry["package"]
                registry_payload = fetch_json(f"https://crates.io/api/v1/crates/{urllib.parse.quote(pkg)}", None)
                candidate = select_latest_crates_io_release(pkg, registry_payload, now=now_utc, cooldown_hours=cooldown_hours)
            elif source == "github_release":
                repo = entry["repo"]
                registry_payload = fetch_json(f"https://api.github.com/repos/{repo}/releases?per_page=15", gh_headers)
                candidate = select_latest_github_release(repo, registry_payload, now=now_utc, cooldown_hours=cooldown_hours)
            elif source == "chrome_for_testing":
                channel = urllib.parse.quote(str(entry.get("channel") or "Stable"))
                platform = urllib.parse.quote(str(entry.get("platform") or "Linux"))
                download_platform = str(entry.get("download_platform") or "linux64")
                dash_payload = fetch_json(
                    f"https://chromiumdash.appspot.com/fetch_releases?channel={channel}&platform={platform}&num=10",
                    None,
                )
                cft_payload = fetch_json(
                    "https://googlechromelabs.github.io/chrome-for-testing/known-good-versions-with-downloads.json",
                    None,
                )
                candidate = select_latest_chrome_for_testing_release(
                    dash_payload,
                    cft_payload,
                    now=now_utc,
                    cooldown_hours=cooldown_hours,
                    download_platform=download_platform,
                )
            else:
                warnings.append(f"{slug}: unknown source {source!r}")
                statuses.append(
                    ContenderStatus(
                        slug=slug,
                        source=source,
                        current_version=current_ver,
                        candidate_version="-",
                        baseline_license=baseline_license,
                        candidate_license="-",
                        status="warning",
                    )
                )
                continue
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
            warnings.append(f"{slug}: registry check failed ({exc})")
            statuses.append(
                ContenderStatus(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version="-",
                    baseline_license=baseline_license,
                    candidate_license="-",
                    status="warning",
                )
            )
            continue

        if candidate is None or compare_versions(candidate.version, current_ver) <= 0:
            cand_label = candidate.version if candidate is not None else current_ver
            lic_display = (
                f"{baseline_license} (skipped)"
                if source == "chrome_for_testing"
                else baseline_license
            )
            statuses.append(
                ContenderStatus(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version=cand_label,
                    baseline_license=baseline_license,
                    candidate_license=lic_display,
                    status="up-to-date",
                )
            )
            continue

        verified_license, hold = _verify_candidate_license(
            repo_root=repo_root,
            entry=entry,
            current_ver=current_ver,
            candidate=candidate,
            registry_payload=registry_payload,
            fetch_json=fetch_json,
            gh_headers=gh_headers,
            seed_repo_url=seed_repo_urls.get(slug),
        )
        if hold is not None:
            license_holds.append(hold)
            statuses.append(
                ContenderStatus(
                    slug=slug,
                    source=source,
                    current_version=current_ver,
                    candidate_version=candidate.version,
                    baseline_license=baseline_license,
                    candidate_license=f"{hold.old_license} -> {hold.new_license}",
                    status="license-hold",
                )
            )
            continue

        tag_prefix = str(entry.get("tag_prefix") or "")
        changed_files: list[str] = []
        if apply:
            for spec in entry.get("updates") or []:
                if apply_update_spec(repo_root, spec, candidate.version, tag_prefix=tag_prefix):
                    changed_files.append(spec["file"])
        else:
            changed_files = [spec["file"] for spec in (entry.get("updates") or [])]

        age_hours = (now_utc - candidate.published_at).total_seconds() / 3600.0
        bumps.append(
            VersionBump(
                slug=slug,
                source=source,
                current_version=current_ver,
                proposed_version=candidate.version,
                proposed_raw=f"{tag_prefix}{candidate.version}",
                published_at=candidate.published_at,
                age_hours=age_hours,
                source_url=candidate.source_url,
                files_changed=tuple(changed_files),
                license=verified_license or baseline_license,
            )
        )
        statuses.append(
            ContenderStatus(
                slug=slug,
                source=source,
                current_version=current_ver,
                candidate_version=candidate.version,
                baseline_license=baseline_license,
                candidate_license=verified_license or baseline_license,
                status="bump",
            )
        )

    return CheckResult(
        bumps=bumps,
        license_holds=license_holds,
        warnings=warnings,
        statuses=statuses,
    )


def format_license_holds_section(license_holds: list[LicenseHold]) -> list[str]:
    if not license_holds:
        return []
    lines = [
        "### License changed: needs a decision",
        "",
        "The following contenders were **held** (pins left untouched) because the candidate release's license (or an exact `==`-pinned PyPI dependency's license) differs from the baseline, could not be read, or returned `NOASSERTION`:",
        "",
        "| Contender | Current | Candidate | Old License | New License | Details | License File |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for h in license_holds:
        details = h.reason
        if h.dependency and h.dependency not in details:
            details = f"{details} (`{h.dependency}`)"
        lines.append(
            f"| `{h.slug}` | `{h.current_version}` | `{h.candidate_version}` | `{h.old_license}` | `{h.new_license}` | {details} | [LICENSE]({h.license_url}) |"
        )
    return lines


def format_status_table(statuses: list[ContenderStatus]) -> str:
    lines = [
        "### Contender Check Status",
        "",
        "| Contender | Source | Current | Candidate | License | Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for s in statuses:
        lines.append(
            f"| `{s.slug}` | `{s.source}` | `{s.current_version}` | `{s.candidate_version}` | `{s.candidate_license}` | {s.status} |"
        )
    return "\n".join(lines) + "\n"


def format_pr_summary(
    bumps: list[VersionBump],
    warnings: list[str],
    cooldown_hours: float,
    license_holds: list[LicenseHold] | None = None,
) -> str:
    holds = license_holds or []
    lines = [
        "## Proposed Contender Version Updates",
        "",
        f"Automated daily check across PyPI, npm, crates.io, GitHub Releases, and Chrome for Testing enforcing a **>={cooldown_hours:g}-hour release cooldown** and SPDX license verification (frozen contenders remain pinned).",
        "",
    ]
    if bumps:
        lines.extend(
            [
                "| Contender | Source | Current | Proposed | License | Published (UTC) | Age | Release |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for b in bumps:
            pub = b.published_at.strftime("%Y-%m-%d %H:%M UTC")
            lines.append(
                f"| `{b.slug}` | `{b.source}` | `{b.current_version}` | `{b.proposed_version}` | `{b.license}` | {pub} | {b.age_hours:.1f}h | [Link]({b.source_url}) |"
            )
        lines.extend(
            [
                "",
                "### Rollout Checklist",
                "- [ ] Review upstream changelogs for breaking changes",
                "- [ ] Confirm old and new versions match the expected license baseline",
                "- [ ] Run CI and staging adapter build + smoke test before merging",
                "- [ ] Verify `/healthz` reports the updated `tool_version` after deploy",
            ]
        )
    else:
        lines.append("No eligible version bumps found.")

    if holds:
        lines.append("")
        lines.extend(format_license_holds_section(holds))

    if warnings:
        lines.extend(["", "### Checker Warnings"])
        for w in warnings:
            lines.append(f"- {w}")
    return "\n".join(lines) + "\n"


def format_holds_issue_body(license_holds: list[LicenseHold], cooldown_hours: float) -> str:
    lines = [
        "## Contender License Holds",
        "",
        f"Automated daily check (>= {cooldown_hours:g}-hour release cooldown) held the following contender updates because a license changed, could not be verified, or returned `NOASSERTION`. No adapter pins were bumped.",
        "",
    ]
    lines.extend(format_license_holds_section(license_holds))
    lines.extend(
        [
            "",
            "### Required Action",
            "- Inspect the upstream `LICENSE` file for each held contender.",
            '- Either freeze the contender in `adapters/versions.json` at the last acceptable version, or approve and update the baseline `"license"` in `adapters/versions.json` before bumping.',
        ]
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check contender versions with >=24h cooldown and license guard.")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--cooldown-hours", type=float, default=DEFAULT_COOLDOWN_HOURS)
    parser.add_argument("--apply", action="store_true", help="Apply eligible version bumps to adapter manifests")
    parser.add_argument("--summary-file", default="", help="Write Markdown PR summary to path")
    parser.add_argument("--holds-file", default="", help="Write Markdown license-holds issue body to path (only when holds exist)")
    args = parser.parse_args(argv)

    if args.cooldown_hours < 24:
        print("ERROR: --cooldown-hours must be >= 24", file=sys.stderr)
        return 2

    repo_root = Path(args.repo_root).resolve()
    result = check_all_contenders(
        repo_root,
        cooldown_hours=args.cooldown_hours,
        apply=args.apply,
        github_token=os.environ.get("GITHUB_TOKEN", ""),
    )

    for w in result.warnings:
        print(f"WARN: {w}", file=sys.stderr)

    if args.holds_file and result.license_holds:
        Path(args.holds_file).write_text(
            format_holds_issue_body(result.license_holds, args.cooldown_hours),
            encoding="utf-8",
        )

    summary = format_pr_summary(
        result.bumps,
        result.warnings,
        args.cooldown_hours,
        license_holds=result.license_holds,
    )
    if args.summary_file and (result.bumps or result.license_holds):
        Path(args.summary_file).write_text(summary, encoding="utf-8")

    if not args.apply:
        print(format_status_table(result.statuses))

    if not result.bumps and not result.license_holds:
        print("All non-frozen contenders are up to date (respecting >=24h release cooldown and license baselines).")
        return 0

    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
