"""Unit tests for the daily contender version checker and >=24h cooldown."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from scripts.check_contender_versions import (
    apply_update_spec,
    check_all_contenders,
    compare_versions,
    is_cooldown_satisfied,
    parse_stable_version_tuple,
    select_latest_chrome_for_testing_release,
    select_latest_crates_io_release,
    select_latest_github_release,
    select_latest_npm_release,
    select_latest_pypi_release,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestVersionChecker(unittest.TestCase):
    def test_cooldown_boundary_strictly_requires_24_hours(self) -> None:
        now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
        too_new = now - timedelta(hours=23, minutes=59, seconds=59)
        exact_24h = now - timedelta(hours=24)
        older = now - timedelta(hours=25)

        self.assertFalse(is_cooldown_satisfied(None, now=now, cooldown_hours=24))
        self.assertFalse(is_cooldown_satisfied(too_new, now=now, cooldown_hours=24))
        self.assertTrue(is_cooldown_satisfied(exact_24h, now=now, cooldown_hours=24))
        self.assertTrue(is_cooldown_satisfied(older, now=now, cooldown_hours=24))

    def test_stable_version_parsing_and_comparison(self) -> None:
        self.assertEqual(parse_stable_version_tuple("1.65.2"), (1, 65, 2))
        self.assertEqual(parse_stable_version_tuple("v2.11.0"), (2, 11, 0))
        self.assertIsNone(parse_stable_version_tuple("1.0.7-rc1"))
        self.assertIsNone(parse_stable_version_tuple("2.0.0a1"))
        self.assertIsNone(parse_stable_version_tuple("3.1.0.dev0"))
        self.assertEqual(compare_versions("1.9.0", "1.10.0"), -1)
        self.assertEqual(compare_versions("2.11.0", "2.8.0"), 1)
        self.assertEqual(compare_versions("0.6.5", "0.6.5"), 0)

    def test_pypi_selector_skips_recent_yanked_and_prerelease(self) -> None:
        now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
        payload = {
            "releases": {
                "1.2.0": [
                    {"upload_time_iso_8601": "2026-12-01T00:00:00Z", "yanked": False},
                ],
                "1.3.0": [
                    # Published 12h ago -> must be ignored by >=24h cooldown!
                    {"upload_time_iso_8601": "2026-12-07T00:00:00Z", "yanked": False},
                ],
                "1.4.0": [
                    # Yanked -> must be ignored!
                    {"upload_time_iso_8601": "2026-11-20T00:00:00Z", "yanked": True},
                ],
                "1.5.0rc1": [
                    # Prerelease -> must be ignored!
                    {"upload_time_iso_8601": "2026-11-15T00:00:00Z", "yanked": False},
                ],
            }
        }
        cand = select_latest_pypi_release("example-pkg", payload, now=now, cooldown_hours=24)
        self.assertIsNotNone(cand)
        assert cand is not None
        self.assertEqual(cand.version, "1.2.0")

    def test_npm_selector_respects_cooldown_and_skips_deprecated(self) -> None:
        now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
        payload = {
            "versions": {
                "1.65.2": {},
                "1.66.0": {},
                "1.67.0": {"deprecated": "broken release"},
                "1.68.0-beta.1": {},
            },
            "time": {
                "1.65.2": "2026-12-01T10:00:00.000Z",
                "1.66.0": "2026-12-06T12:00:01.000Z",  # 23h59m59s ago -> ignored
                "1.67.0": "2026-11-30T10:00:00.000Z",  # deprecated -> ignored
                "1.68.0-beta.1": "2026-11-25T10:00:00.000Z",  # prerelease -> ignored
            },
        }
        cand = select_latest_npm_release("playwright", payload, now=now, cooldown_hours=24)
        self.assertIsNotNone(cand)
        assert cand is not None
        self.assertEqual(cand.version, "1.65.2")

    def test_crates_io_selector_skips_recent_yanked_and_prerelease(self) -> None:
        now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
        payload = {
            "versions": [
                {"num": "0.16.5", "created_at": "2026-11-25T00:10:41.000Z", "yanked": False},
                {"num": "0.16.6", "created_at": "2026-12-07T06:00:00.000Z", "yanked": False},
                {"num": "0.17.0", "created_at": "2026-11-20T00:00:00.000Z", "yanked": True},
                {"num": "0.18.0-rc.1", "created_at": "2026-11-15T00:00:00.000Z", "yanked": False},
            ]
        }
        cand = select_latest_crates_io_release("wreq", payload, now=now, cooldown_hours=24)
        self.assertIsNotNone(cand)
        assert cand is not None
        self.assertEqual(cand.version, "0.16.5")
        self.assertEqual(cand.source_url, "https://crates.io/crates/wreq/0.16.5")

    def test_github_release_selector_respects_cooldown_and_skips_draft_prerelease(self) -> None:
        now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
        releases = [
            {"tag_name": "v2.13.0", "published_at": None, "created_at": "2026-11-01T00:00:00Z", "draft": False, "prerelease": False},
            {"tag_name": "v2.12.0", "published_at": "2026-12-07T06:00:00Z", "draft": False, "prerelease": False},
            {"tag_name": "v2.11.1", "published_at": "2026-12-01T00:00:00Z", "draft": True, "prerelease": False},
            {"tag_name": "v2.11.0-rc1", "published_at": "2026-12-01T00:00:00Z", "draft": False, "prerelease": True},
            {"tag_name": "v2.11.0", "published_at": "2026-12-05T00:00:00Z", "draft": False, "prerelease": False},
        ]
        cand = select_latest_github_release("firecrawl/firecrawl", releases, now=now, cooldown_hours=24)
        self.assertIsNotNone(cand)
        assert cand is not None
        self.assertEqual(cand.version, "2.11.0")
        self.assertEqual(cand.raw_tag, "v2.11.0")

    def test_chrome_for_testing_selector_requires_download_and_24h_cooldown(self) -> None:
        now = datetime(2026, 12, 2, 6, 0, 0, tzinfo=timezone.utc)
        old_ms = int((now - timedelta(hours=36)).timestamp() * 1000)
        too_new_ms = int((now - timedelta(hours=10)).timestamp() * 1000)
        # Reproduces same-milestone displacement: 158.0.8127.107 is <24h old, while
        # 158.0.8127.88 cleared cooldown and MUST still be selected from known-good versions.
        dash_releases = [
            {"version": "158.0.8127.107", "time": too_new_ms},  # <24h -> must ignore
            {"version": "158.0.8127.99", "time": old_ms},       # missing from CFT downloads -> must ignore
            {"version": "158.0.8127.88", "time": old_ms},       # valid & >=24h (same milestone!)
            {"version": "157.0.8103.78", "time": old_ms},       # older milestone
        ]
        cft_payload = {
            "versions": [
                {
                    "version": "157.0.8103.78",
                    "downloads": {
                        "chrome": [
                            {"platform": "linux64", "url": "https://storage.googleapis.com/chrome-for-testing-public/157.0.8103.78/linux64/chrome-linux64.zip"}
                        ]
                    },
                },
                {
                    "version": "158.0.8127.88",
                    "downloads": {
                        "chrome": [
                            {"platform": "linux64", "url": "https://storage.googleapis.com/chrome-for-testing-public/158.0.8127.88/linux64/chrome-linux64.zip"}
                        ]
                    },
                },
                {
                    "version": "158.0.8127.107",
                    "downloads": {
                        "chrome": [
                            {"platform": "linux64", "url": "https://storage.googleapis.com/chrome-for-testing-public/158.0.8127.107/linux64/chrome-linux64.zip"}
                        ]
                    },
                },
            ]
        }
        cand = select_latest_chrome_for_testing_release(dash_releases, cft_payload, now=now, cooldown_hours=24)
        self.assertIsNotNone(cand)
        assert cand is not None
        self.assertEqual(cand.version, "158.0.8127.88")

    def test_versions_manifest_covers_all_20_seeds_and_freezes_pinned_contenders(self) -> None:
        seeds = json.loads((REPO_ROOT / "seeds" / "contenders.json").read_text(encoding="utf-8"))
        manifest = json.loads((REPO_ROOT / "adapters" / "versions.json").read_text(encoding="utf-8"))

        seed_slugs = {s["slug"] for s in seeds}
        manifest_by_slug = {m["slug"]: m for m in manifest}
        self.assertEqual(seed_slugs, set(manifest_by_slug.keys()))
        self.assertTrue(manifest_by_slug["cloakbrowser"]["frozen"])
        self.assertEqual(manifest_by_slug["cloakbrowser"]["frozen_version"], "0.6.5")
        self.assertTrue(manifest_by_slug["invisible-playwright"]["frozen"])
        self.assertEqual(manifest_by_slug["invisible-playwright"]["frozen_version"], "0.62.0")
        self.assertIn("PolyForm", manifest_by_slug["invisible-playwright"]["frozen_reason"])

    def test_apply_updates_never_touches_frozen_contenders_and_updates_files_cleanly(self) -> None:
        now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(REPO_ROOT / "adapters", tmp_root / "adapters")
            shutil.copy2(REPO_ROOT / "compose.adapters.yaml", tmp_root / "compose.adapters.yaml")

            def fake_fetch(url: str, _headers: dict[str, str] | None = None):
                if "pypi.org/pypi/cloakbrowser/" in url:
                    raise AssertionError("frozen cloakbrowser must never be queried or bumped")
                if "pypi.org/pypi/invisible-playwright/" in url:
                    raise AssertionError("frozen invisible-playwright must never be queried or bumped")
                if "pypi.org/pypi/curl-cffi/" in url:
                    return {
                        "releases": {
                            "0.18.0": [{"upload_time_iso_8601": "2026-12-05T00:00:00Z", "yanked": False}],
                            "0.19.0": [{"upload_time_iso_8601": "2026-12-07T08:00:00Z", "yanked": False}],
                        }
                    }
                if "registry.npmjs.org/playwright" in url:
                    return {
                        "versions": {"1.67.0": {}},
                        "time": {"1.67.0": "2026-12-04T00:00:00.000Z"},
                    }
                if "crates.io/api/v1/crates/wreq" in url:
                    return {
                        "versions": [
                            {"num": "0.16.6", "created_at": "2026-12-04T00:00:00.000Z", "yanked": False},
                            {"num": "0.16.7", "created_at": "2026-12-07T08:00:00.000Z", "yanked": False},
                        ]
                    }
                if "repos/h4ckf0r0day/obscura/releases" in url:
                    return [
                        {"tag_name": "v0.3.0", "published_at": "2026-12-04T00:00:00Z", "draft": False, "prerelease": False},
                    ]
                if "repos/firecrawl/firecrawl/releases" in url:
                    return [
                        {"tag_name": "v2.12.0", "published_at": "2026-12-04T00:00:00Z", "draft": False, "prerelease": False},
                    ]
                if "chromiumdash.appspot.com/fetch_releases" in url:
                    return [
                        {"version": "159.0.8200.50", "time": int(datetime(2026, 12, 4, 0, 0, tzinfo=timezone.utc).timestamp() * 1000)},
                    ]
                if "known-good-versions-with-downloads.json" in url:
                    return {
                        "versions": [
                            {
                                "version": "159.0.8200.50",
                                "downloads": {
                                    "chrome": [
                                        {"platform": "linux64", "url": "https://storage.googleapis.com/chrome-for-testing-public/159.0.8200.50/linux64/chrome-linux64.zip"}
                                    ]
                                },
                            }
                        ]
                    }
                if "pypi.org/" in url:
                    return {"releases": {}}
                if "registry.npmjs.org/" in url:
                    return {"versions": {}, "time": {}}
                return []

            bumps, warnings = check_all_contenders(
                tmp_root,
                now=now,
                cooldown_hours=24,
                apply=True,
                fetch_json=fake_fetch,
            )
            self.assertEqual(warnings, [])
            bumped_map = {b.slug: b.proposed_version for b in bumps}
            self.assertEqual(bumped_map["curl-cffi"], "0.18.0")
            self.assertEqual(bumped_map["wreq"], "0.16.6")
            self.assertEqual(bumped_map["playwright"], "1.67.0")
            self.assertEqual(bumped_map["obscura"], "0.3.0")
            self.assertEqual(bumped_map["firecrawl"], "2.12.0")
            self.assertEqual(bumped_map["chrome-cdp"], "159.0.8200.50")
            self.assertNotIn("cloakbrowser", bumped_map)
            self.assertNotIn("invisible-playwright", bumped_map)

            # Verify exact file edits & frozen contender preservation.
            self.assertIn("curl-cffi==0.18.0", (tmp_root / "adapters/curl-cffi/requirements.txt").read_text())
            self.assertIn('wreq = { version = "=0.16.6",', (tmp_root / "adapters/wreq/Cargo.toml").read_text())
            self.assertIn("cloakbrowser==0.6.5", (tmp_root / "adapters/cloakbrowser/requirements.txt").read_text())
            ip_reqs = (tmp_root / "adapters/invisible-playwright/requirements.txt").read_text()
            self.assertIn("invisible-playwright==0.62.0", ip_reqs)
            self.assertIn("invisible-core==72.86.0", ip_reqs)
            pw_pkg = json.loads((tmp_root / "adapters/playwright/package.json").read_text())
            cj_pkg = json.loads((tmp_root / "adapters/crawlee-js/package.json").read_text())
            self.assertEqual(pw_pkg["dependencies"]["playwright"], "1.67.0")
            self.assertEqual(cj_pkg["dependencies"]["playwright"], "1.67.0")
            self.assertIn("ARG OBSCURA_VERSION=v0.3.0", (tmp_root / "adapters/obscura/Dockerfile").read_text())
            self.assertIn("ARG CHROMIUM_VERSION=159.0.8200.50", (tmp_root / "adapters/chrome-cdp/Dockerfile").read_text())
            compose_text = (tmp_root / "compose.adapters.yaml").read_text()
            self.assertIn("proxier-firecrawl-api:${FIRECRAWL_VERSION:-v2.12.0}", compose_text)
            self.assertIn("firecrawl.git#${FIRECRAWL_VERSION:-v2.12.0}:apps/api", compose_text)
            self.assertIn('FIRECRAWL_VERSION: "${FIRECRAWL_VERSION:-v2.12.0}"', compose_text)

    def test_apply_update_spec_preserves_extras(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            req = tmp_root / "adapters/camoufox/requirements.txt"
            req.parent.mkdir(parents=True)
            req.write_text("camoufox[geoip]==0.2.15\nPillow>=11.0,<13.0\n", encoding="utf-8")
            changed = apply_update_spec(
                tmp_root,
                {"type": "requirements_pin", "file": "adapters/camoufox/requirements.txt", "package": "camoufox"},
                "0.3.0",
            )
            self.assertTrue(changed)
            self.assertEqual(req.read_text(encoding="utf-8"), "camoufox[geoip]==0.3.0\nPillow>=11.0,<13.0\n")


if __name__ == "__main__":
    unittest.main()
