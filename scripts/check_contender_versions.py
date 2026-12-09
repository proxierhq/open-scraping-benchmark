#!/usr/bin/env python3
"""Daily contender version checker with strict >=24-hour release cooldown.

Checks PyPI, npm, crates.io, and GitHub Releases for all unpinned/non-frozen contenders
listed in `adapters/versions.json`, strictly ignoring:
  - Frozen contenders (e.g., `cloakbrowser==0.6.5`)
  - Draft, prerelease, and yanked versions
  - Any release published less than `--cooldown-hours` ago (default 24h) or
    lacking a valid RFC 3339 / ISO 8601 UTC publish timestamp

Never performs silent live upgrades: writes updates to adapter pin files in the
working tree so CI can open/update a reviewable pull request for smoke testing.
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


def check_all_contenders(
    repo_root: Path,
    *,
    now: datetime | None = None,
    cooldown_hours: float = DEFAULT_COOLDOWN_HOURS,
    apply: bool = False,
    fetch_json: Callable[[str, dict[str, str] | None], Any] = default_fetch_json,
    github_token: str = "",
) -> tuple[list[VersionBump], list[str]]:
    now_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    manifest_path = repo_root / "adapters" / "versions.json"
    entries = json.loads(manifest_path.read_text(encoding="utf-8"))

    bumps: list[VersionBump] = []
    warnings: list[str] = []

    gh_headers: dict[str, str] = {}
    if github_token.strip():
        gh_headers["Authorization"] = f"Bearer {github_token.strip()}"

    for entry in entries:
        slug = entry["slug"]
        if entry.get("frozen", False):
            continue
        source = entry.get("source")
        current_ver = read_current_pin(repo_root, entry)
        if not current_ver:
            warnings.append(f"{slug}: could not read current pinned version")
            continue

        try:
            candidate: CandidateRelease | None = None
            if source == "pypi":
                pkg = entry["package"]
                payload = fetch_json(f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/json", None)
                candidate = select_latest_pypi_release(pkg, payload, now=now_utc, cooldown_hours=cooldown_hours)
            elif source == "npm":
                pkg = entry["package"]
                payload = fetch_json(f"https://registry.npmjs.org/{urllib.parse.quote(pkg, safe='@/')}", None)
                candidate = select_latest_npm_release(pkg, payload, now=now_utc, cooldown_hours=cooldown_hours)
            elif source == "crates_io":
                pkg = entry["package"]
                payload = fetch_json(f"https://crates.io/api/v1/crates/{urllib.parse.quote(pkg)}", None)
                candidate = select_latest_crates_io_release(pkg, payload, now=now_utc, cooldown_hours=cooldown_hours)
            elif source == "github_release":
                repo = entry["repo"]
                payload = fetch_json(f"https://api.github.com/repos/{repo}/releases?per_page=15", gh_headers)
                candidate = select_latest_github_release(repo, payload, now=now_utc, cooldown_hours=cooldown_hours)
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
                continue
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
            warnings.append(f"{slug}: registry check failed ({exc})")
            continue

        if candidate is None:
            continue
        if compare_versions(candidate.version, current_ver) <= 0:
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
            )
        )

    return bumps, warnings


def format_pr_summary(bumps: list[VersionBump], warnings: list[str], cooldown_hours: float) -> str:
    lines = [
        "## Proposed Contender Version Updates",
        "",
        f"Automated daily check across PyPI, npm, crates.io, and GitHub Releases enforcing a **>={cooldown_hours:g}-hour release cooldown** (CloakBrowser remains strictly frozen at `0.6.5`).",
        "",
        "| Contender | Source | Current | Proposed | Published (UTC) | Age | Release |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for b in bumps:
        pub = b.published_at.strftime("%Y-%m-%d %H:%M UTC")
        lines.append(
            f"| `{b.slug}` | `{b.source}` | `{b.current_version}` | `{b.proposed_version}` | {pub} | {b.age_hours:.1f}h | [Link]({b.source_url}) |"
        )
    lines.extend(
        [
            "",
            "### Rollout Checklist",
            "- [ ] Review upstream changelogs for breaking changes",
            "- [ ] Run CI and staging adapter build + smoke test before merging",
            "- [ ] Verify `/healthz` reports the updated `tool_version` after deploy",
        ]
    )
    if warnings:
        lines.extend(["", "### Checker Warnings"])
        for w in warnings:
            lines.append(f"- {w}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check contender versions with >=24h cooldown.")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--cooldown-hours", type=float, default=DEFAULT_COOLDOWN_HOURS)
    parser.add_argument("--apply", action="store_true", help="Apply eligible version bumps to adapter manifests")
    parser.add_argument("--summary-file", default="", help="Write Markdown PR summary to path")
    args = parser.parse_args(argv)

    if args.cooldown_hours < 24:
        print("ERROR: --cooldown-hours must be >= 24", file=sys.stderr)
        return 2

    repo_root = Path(args.repo_root).resolve()
    bumps, warnings = check_all_contenders(
        repo_root,
        cooldown_hours=args.cooldown_hours,
        apply=args.apply,
        github_token=os.environ.get("GITHUB_TOKEN", ""),
    )

    for w in warnings:
        print(f"WARN: {w}", file=sys.stderr)

    if not bumps:
        print("All non-frozen contenders are up to date (respecting >=24h release cooldown).")
        return 0

    summary = format_pr_summary(bumps, warnings, args.cooldown_hours)
    print(summary)
    if args.summary_file:
        Path(args.summary_file).write_text(summary, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
