"""Unit tests for the daily contender version checker, >=24h cooldown, and license guard."""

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
    extract_pypi_exact_deps,
    extract_pypi_license,
    format_holds_issue_body,
    format_pr_summary,
    is_cooldown_satisfied,
    is_unverified_license,
    licenses_match,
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

    def test_pypi_license_extraction_priority_and_fallbacks(self) -> None:
        # 1. license_expression takes precedence
        self.assertEqual(
            extract_pypi_license({
                "license_expression": "MIT AND Apache-2.0",
                "license": "Proprietary",
                "classifiers": ["License :: OSI Approved :: BSD License"],
            }),
            "MIT AND Apache-2.0",
        )
        # 2. license short field
        self.assertEqual(
            extract_pypi_license({"license_expression": None, "license": "BSD-3-Clause"}),
            "BSD-3-Clause",
        )
        # 2b. license full text (canonical BSD-3-Clause and AGPL-3.0)
        bsd3_full = (
            "BSD 3-Clause License\n\n"
            "Copyright (c) Example\n"
            "Redistribution and use in source and binary forms, with or without modification, are permitted.\n"
            "Neither the name of the copyright holder nor the names of its contributors may be used to endorse.\n"
            "THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS \"AS IS\"."
        )
        self.assertEqual(
            extract_pypi_license({
                "license": bsd3_full,
                "classifiers": ["License :: OSI Approved :: BSD License"],
            }),
            "BSD-3-Clause",
        )
        self.assertEqual(
            extract_pypi_license({
                "license": "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007\n" + ("x" * 200),
                "classifiers": ["License :: OSI Approved :: GNU Affero General Public License v3"],
            }),
            "AGPL-3.0",
        )
        # 2c. Unrecognized custom full-text license must NOT silently trust an outdated OSI classifier
        self.assertIsNone(
            extract_pypi_license({
                "license": "Custom Source-Available Commercial Restriction\n" + ("terms " * 40),
                "classifiers": ["License :: OSI Approved :: MIT License"],
            })
        )
        # 3. classifiers fallback when license_expression and license are empty
        self.assertEqual(
            extract_pypi_license({
                "license_expression": None,
                "license": "",
                "classifiers": ["License :: OSI Approved :: MIT License"],
            }),
            "MIT",
        )
        # Missing / NOASSERTION
        self.assertIsNone(extract_pypi_license({"license_expression": None, "license": None, "classifiers": []}))
        self.assertEqual(extract_pypi_license({"license_expression": "NOASSERTION"}), "NOASSERTION")
        self.assertTrue(is_unverified_license("NOASSERTION"))
        self.assertFalse(licenses_match("MIT", "NOASSERTION"))
        self.assertTrue(licenses_match("MIT AND Apache-2.0", "Apache-2.0 AND MIT"))
        self.assertFalse(licenses_match("MIT AND Apache-2.0", "LicenseRef-PolyForm-Noncommercial-1.0.0 AND MIT AND Apache-2.0"))

    def test_extract_pypi_exact_deps_filters_inactive_extras_and_other_platforms(self) -> None:
        requires = [
            "invisible-core==72.86.0",
            'playwright==1.61.0; extra == "dev"',
            'maxminddb==3.3.0; extra == "geoip"',
            'pywin32==306; platform_system == "Windows"',
            'filelock==4.1.0; python_version == "3.10"',
            "requests>=2.31",
            "pytest==9.1.1; python_version >= '3.11'",
        ]
        self.assertEqual(
            extract_pypi_exact_deps(requires),
            [("invisible-core", "72.86.0"), ("pytest", "9.1.1")],
        )
        self.assertEqual(
            extract_pypi_exact_deps(requires, active_extras={"geoip"}),
            [("invisible-core", "72.86.0"), ("maxminddb", "3.3.0"), ("pytest", "9.1.1")],
        )

    def test_pypi_selector_skips_recent_yanked_and_prerelease(self) -> None:
        now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
        payload = {
            "releases": {
                "1.2.0": [
                    {"upload_time_iso_8601": "2026-12-01T00:00:00Z", "yanked": False},
                ],
                "1.3.0": [
                    {"upload_time_iso_8601": "2026-12-07T00:00:00Z", "yanked": False},
                ],
                "1.4.0": [
                    {"upload_time_iso_8601": "2026-11-20T00:00:00Z", "yanked": True},
                ],
                "1.5.0rc1": [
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
                "1.66.0": "2026-12-06T12:00:01.000Z",
                "1.67.0": "2026-11-30T10:00:00.000Z",
                "1.68.0-beta.1": "2026-11-25T10:00:00.000Z",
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
        dash_releases = [
            {"version": "158.0.8127.107", "time": too_new_ms},
            {"version": "158.0.8127.99", "time": old_ms},
            {"version": "158.0.8127.88", "time": old_ms},
            {"version": "157.0.8103.78", "time": old_ms},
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

    def test_versions_manifest_covers_all_20_seeds_freezes_pinned_and_has_license_baselines(self) -> None:
        seeds = json.loads((REPO_ROOT / "seeds" / "contenders.json").read_text(encoding="utf-8"))
        manifest = json.loads((REPO_ROOT / "adapters" / "versions.json").read_text(encoding="utf-8"))

        seed_slugs = {s["slug"] for s in seeds}
        manifest_by_slug = {m["slug"]: m for m in manifest}
        self.assertEqual(seed_slugs, set(manifest_by_slug.keys()))
        self.assertTrue(manifest_by_slug["cloakbrowser"]["frozen"])
        self.assertEqual(manifest_by_slug["cloakbrowser"]["frozen_version"], "0.6.5")
        self.assertTrue(manifest_by_slug["invisible-playwright"]["frozen"])
        self.assertEqual(manifest_by_slug["invisible-playwright"]["frozen_version"], "0.62.0")
        self.assertEqual(manifest_by_slug["invisible-playwright"]["license"], "MIT AND Apache-2.0")
        self.assertIn("PolyForm", manifest_by_slug["invisible-playwright"]["frozen_reason"])

        for entry in manifest:
            lic = entry.get("license")
            self.assertIsInstance(lic, str, f"{entry['slug']} missing string license baseline")
            self.assertFalse(is_unverified_license(lic), f"{entry['slug']} has unverified baseline license {lic!r}")

    def test_apply_updates_bumps_matching_licenses_and_skips_frozen(self) -> None:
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
                if url == "https://pypi.org/pypi/curl-cffi/json":
                    return {
                        "releases": {
                            "0.18.0": [{"upload_time_iso_8601": "2026-12-05T00:00:00Z", "yanked": False}],
                            "0.19.0": [{"upload_time_iso_8601": "2026-12-07T08:00:00Z", "yanked": False}],
                        }
                    }
                if url == "https://pypi.org/pypi/curl-cffi/0.18.0/json":
                    return {"info": {"license_expression": "MIT", "requires_dist": []}}
                if "registry.npmjs.org/playwright" in url:
                    return {
                        "versions": {"1.67.0": {"license": "Apache-2.0"}},
                        "time": {"1.67.0": "2026-12-04T00:00:00.000Z"},
                    }
                if "crates.io/api/v1/crates/wreq" in url:
                    return {
                        "crate": {"repository": "https://github.com/0x676e67/wreq"},
                        "versions": [
                            {"num": "0.16.6", "created_at": "2026-12-04T00:00:00.000Z", "yanked": False, "license": "Apache-2.0"},
                            {"num": "0.16.7", "created_at": "2026-12-07T08:00:00.000Z", "yanked": False, "license": "Apache-2.0"},
                        ],
                    }
                if "repos/h4ckf0r0day/obscura/releases" in url:
                    return [
                        {"tag_name": "v0.3.0", "published_at": "2026-12-04T00:00:00Z", "draft": False, "prerelease": False},
                    ]
                if "repos/h4ckf0r0day/obscura/license?ref=v0.3.0" in url:
                    return {
                        "license": {"spdx_id": "Apache-2.0"},
                        "html_url": "https://github.com/h4ckf0r0day/obscura/blob/v0.3.0/LICENSE",
                    }
                if "repos/firecrawl/firecrawl/releases" in url:
                    return [
                        {"tag_name": "v2.12.0", "published_at": "2026-12-04T00:00:00Z", "draft": False, "prerelease": False},
                    ]
                if "repos/firecrawl/firecrawl/license?ref=v2.12.0" in url:
                    return {
                        "license": {"spdx_id": "AGPL-3.0"},
                        "html_url": "https://github.com/firecrawl/firecrawl/blob/v2.12.0/LICENSE",
                    }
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
                if "crates.io/" in url:
                    return {"versions": []}
                return []

            res = check_all_contenders(
                tmp_root,
                now=now,
                cooldown_hours=24,
                apply=True,
                fetch_json=fake_fetch,
            )
            self.assertEqual(res.warnings, [])
            self.assertEqual(res.license_holds, [])
            bumped_map = {b.slug: b.proposed_version for b in res.bumps}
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

    def test_license_guard_holds_changed_missing_and_noassertion_licenses_without_bumping(self) -> None:
        now = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(REPO_ROOT / "adapters", tmp_root / "adapters")
            shutil.copy2(REPO_ROOT / "compose.adapters.yaml", tmp_root / "compose.adapters.yaml")

            orig_curl = (tmp_root / "adapters/curl-cffi/requirements.txt").read_text()
            orig_pw = (tmp_root / "adapters/playwright/package.json").read_text()
            orig_wreq = (tmp_root / "adapters/wreq/Cargo.toml").read_text()
            orig_obscura = (tmp_root / "adapters/obscura/Dockerfile").read_text()

            def fake_fetch(url: str, _headers: dict[str, str] | None = None):
                # 1. PyPI changed license -> HOLD
                if url == "https://pypi.org/pypi/curl-cffi/json":
                    return {
                        "releases": {
                            "0.18.0": [{"upload_time_iso_8601": "2026-12-08T00:00:00Z", "yanked": False}],
                        }
                    }
                if url == "https://pypi.org/pypi/curl-cffi/0.18.0/json":
                    return {
                        "info": {
                            "license_expression": "LicenseRef-PolyForm-Noncommercial-1.0.0",
                            "project_urls": {"Repository": "https://github.com/lexiforest/curl_cffi"},
                            "requires_dist": [],
                        }
                    }
                # 2. npm missing license -> HOLD
                if "registry.npmjs.org/playwright" in url:
                    return {
                        "versions": {
                            "1.67.0": {"repository": {"url": "https://github.com/microsoft/playwright.git"}},
                        },
                        "time": {"1.67.0": "2026-12-08T00:00:00.000Z"},
                    }
                # 3. crates.io changed license -> HOLD
                if "crates.io/api/v1/crates/wreq" in url:
                    return {
                        "crate": {"repository": "https://github.com/0x676e67/wreq"},
                        "versions": [
                            {"num": "0.16.6", "created_at": "2026-12-08T00:00:00.000Z", "yanked": False, "license": "BSL-1.1"},
                        ],
                    }
                # 4. github_release NOASSERTION license -> HOLD
                if "repos/h4ckf0r0day/obscura/releases" in url:
                    return [
                        {"tag_name": "v0.3.0", "published_at": "2026-12-08T00:00:00Z", "draft": False, "prerelease": False},
                    ]
                if "repos/h4ckf0r0day/obscura/license?ref=v0.3.0" in url:
                    return {
                        "license": {"spdx_id": "NOASSERTION"},
                        "html_url": "https://github.com/h4ckf0r0day/obscura/blob/v0.3.0/LICENSE",
                    }
                if url == "https://api.github.com/repos/lexiforest/curl_cffi/license?ref=v0.18.0":
                    return {"html_url": "https://github.com/lexiforest/curl_cffi/blob/v0.18.0/LICENSE"}
                if url == "https://api.github.com/repos/microsoft/playwright/license?ref=v1.67.0":
                    return {"html_url": "https://github.com/microsoft/playwright/blob/v1.67.0/LICENSE"}
                if "pypi.org/" in url:
                    return {"releases": {}}
                if "registry.npmjs.org/" in url:
                    return {"versions": {}, "time": {}}
                if "crates.io/" in url:
                    return {"versions": []}
                return []

            res = check_all_contenders(
                tmp_root,
                now=now,
                cooldown_hours=24,
                apply=True,
                fetch_json=fake_fetch,
            )
            self.assertEqual(res.bumps, [])
            holds_by_slug = {h.slug: h for h in res.license_holds}
            self.assertEqual(set(holds_by_slug.keys()), {"curl-cffi", "playwright", "wreq", "obscura"})

            self.assertEqual(holds_by_slug["curl-cffi"].old_license, "MIT")
            self.assertEqual(holds_by_slug["curl-cffi"].new_license, "LicenseRef-PolyForm-Noncommercial-1.0.0")
            self.assertEqual(holds_by_slug["curl-cffi"].license_url, "https://github.com/lexiforest/curl_cffi/blob/v0.18.0/LICENSE")

            self.assertEqual(holds_by_slug["playwright"].old_license, "Apache-2.0")
            self.assertEqual(holds_by_slug["playwright"].new_license, "unreadable")
            self.assertEqual(holds_by_slug["playwright"].license_url, "https://github.com/microsoft/playwright/blob/v1.67.0/LICENSE")

            self.assertEqual(holds_by_slug["wreq"].old_license, "Apache-2.0")
            self.assertEqual(holds_by_slug["wreq"].new_license, "BSL-1.1")

            self.assertEqual(holds_by_slug["obscura"].old_license, "Apache-2.0")
            self.assertEqual(holds_by_slug["obscura"].new_license, "NOASSERTION")
            self.assertEqual(holds_by_slug["obscura"].license_url, "https://github.com/h4ckf0r0day/obscura/blob/v0.3.0/LICENSE")

            # Verify zero pin files were touched!
            self.assertEqual((tmp_root / "adapters/curl-cffi/requirements.txt").read_text(), orig_curl)
            self.assertEqual((tmp_root / "adapters/playwright/package.json").read_text(), orig_pw)
            self.assertEqual((tmp_root / "adapters/wreq/Cargo.toml").read_text(), orig_wreq)
            self.assertEqual((tmp_root / "adapters/obscura/Dockerfile").read_text(), orig_obscura)

            # Verify PR summary & holds issue formatting
            pr_summary = format_pr_summary(res.bumps, res.warnings, 24, license_holds=res.license_holds)
            self.assertIn("### License changed: needs a decision", pr_summary)
            self.assertIn("LicenseRef-PolyForm-Noncommercial-1.0.0", pr_summary)
            self.assertIn("NOASSERTION", pr_summary)
            self.assertIn("[LICENSE](https://github.com/h4ckf0r0day/obscura/blob/v0.3.0/LICENSE)", pr_summary)

            issue_body = format_holds_issue_body(res.license_holds, 24)
            self.assertIn("### License changed: needs a decision", issue_body)
            self.assertIn("curl-cffi", issue_body)

    def test_license_guard_holds_when_exact_pinned_pypi_dependency_changes_license(self) -> None:
        now = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(REPO_ROOT / "adapters", tmp_root / "adapters")
            shutil.copy2(REPO_ROOT / "compose.adapters.yaml", tmp_root / "compose.adapters.yaml")

            orig_crawl4ai = (tmp_root / "adapters/crawl4ai/requirements.txt").read_text()
            orig_clearcote = (tmp_root / "adapters/clearcote/requirements.txt").read_text()

            def fake_fetch(url: str, _headers: dict[str, str] | None = None):
                # crawl4ai: top-level stays Apache-2.0, exact dep unclecode-litellm changes MIT -> PolyForm -> HOLD!
                if url == "https://pypi.org/pypi/crawl4ai/json":
                    return {
                        "releases": {
                            "0.9.7": [{"upload_time_iso_8601": "2026-12-08T00:00:00Z", "yanked": False}],
                        }
                    }
                if url == "https://pypi.org/pypi/crawl4ai/0.9.7/json":
                    return {
                        "info": {
                            "license_expression": "Apache-2.0",
                            "requires_dist": ["unclecode-litellm==1.82.0"],
                        }
                    }
                if url == "https://pypi.org/pypi/crawl4ai/0.9.6/json":
                    return {
                        "info": {
                            "license_expression": "Apache-2.0",
                            "requires_dist": ["unclecode-litellm==1.81.13"],
                        }
                    }
                if url == "https://pypi.org/pypi/unclecode-litellm/1.81.13/json":
                    return {"info": {"license_expression": "MIT"}}
                if url == "https://pypi.org/pypi/unclecode-litellm/1.82.0/json":
                    return {
                        "info": {
                            "license_expression": "LicenseRef-PolyForm-Noncommercial-1.0.0",
                            "project_urls": {"Repository": "https://github.com/example/unclecode-litellm"},
                        }
                    }
                if url == "https://api.github.com/repos/example/unclecode-litellm/license?ref=v1.82.0":
                    return {
                        "html_url": "https://github.com/example/unclecode-litellm/blob/v1.82.0/LICENSE.md"
                    }

                # clearcote: top-level stays BSD-3-Clause, exact dep bumps with SAME MIT license -> ALLOW!
                if url == "https://pypi.org/pypi/clearcote/json":
                    return {
                        "releases": {
                            "0.74.0": [{"upload_time_iso_8601": "2026-12-08T00:00:00Z", "yanked": False}],
                        }
                    }
                if url == "https://pypi.org/pypi/clearcote/0.74.0/json":
                    return {
                        "info": {
                            "license": "BSD-3-Clause",
                            "requires_dist": ["helper-core==2.0.0"],
                        }
                    }
                if url == "https://pypi.org/pypi/clearcote/0.73.0/json":
                    return {
                        "info": {
                            "license": "BSD-3-Clause",
                            "requires_dist": ["helper-core==1.0.0"],
                        }
                    }
                if url == "https://pypi.org/pypi/helper-core/1.0.0/json":
                    return {"info": {"license_expression": "MIT"}}
                if url == "https://pypi.org/pypi/helper-core/2.0.0/json":
                    return {"info": {"license_expression": "MIT"}}

                if "pypi.org/" in url:
                    return {"releases": {}}
                if "registry.npmjs.org/" in url:
                    return {"versions": {}, "time": {}}
                if "crates.io/" in url:
                    return {"versions": []}
                return []

            res = check_all_contenders(
                tmp_root,
                now=now,
                cooldown_hours=24,
                apply=True,
                fetch_json=fake_fetch,
            )
            self.assertEqual([b.slug for b in res.bumps], ["clearcote"])
            self.assertEqual(len(res.license_holds), 1)
            hold = res.license_holds[0]
            self.assertEqual(hold.slug, "crawl4ai")
            self.assertEqual(hold.dependency, "unclecode-litellm==1.82.0")
            self.assertEqual(hold.old_license, "MIT")
            self.assertEqual(hold.new_license, "LicenseRef-PolyForm-Noncommercial-1.0.0")
            self.assertEqual(hold.license_url, "https://github.com/example/unclecode-litellm/blob/v1.82.0/LICENSE.md")

            # crawl4ai pin must be untouched; clearcote bumped
            self.assertEqual((tmp_root / "adapters/crawl4ai/requirements.txt").read_text(), orig_crawl4ai)
            self.assertNotEqual((tmp_root / "adapters/clearcote/requirements.txt").read_text(), orig_clearcote)
            self.assertIn("clearcote==0.74.0", (tmp_root / "adapters/clearcote/requirements.txt").read_text())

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

    def test_pep508_compound_specifier_and_or_marker_hold_on_dep_license_change(self) -> None:
        from scripts.check_contender_versions import extract_pypi_exact_deps

        deps = extract_pypi_exact_deps(
            [
                "helper-a==2.0,>=1.0",
                'helper-b==3.0; sys_platform == "win32" or python_version >= "3.12"',
                'helper-c==4.0; sys_platform == "win32" and python_version >= "3.12"',
                'helper-d==5.0; extra == "dev"',
            ],
            active_extras=set(),
        )
        self.assertEqual(deps, [("helper-a", "2.0"), ("helper-b", "3.0")])

        now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(REPO_ROOT / "adapters", tmp_root / "adapters")
            shutil.copy2(REPO_ROOT / "compose.adapters.yaml", tmp_root / "compose.adapters.yaml")

            def fake_fetch(url: str, _headers: dict[str, str] | None = None):
                if url == "https://pypi.org/pypi/crawl4ai/json":
                    return {"releases": {"0.9.7": [{"upload_time_iso_8601": "2026-12-08T00:00:00Z", "yanked": False}]}}
                if url == "https://pypi.org/pypi/crawl4ai/0.9.7/json":
                    return {
                        "info": {
                            "license_expression": "Apache-2.0",
                            "requires_dist": [
                                'helper==2.0,>=1.0; sys_platform == "win32" or python_version >= "3.12"',
                            ],
                        }
                    }
                if url == "https://pypi.org/pypi/crawl4ai/0.9.6/json":
                    return {
                        "info": {
                            "license_expression": "Apache-2.0",
                            "requires_dist": ["helper==1.0"],
                        }
                    }
                if url == "https://pypi.org/pypi/helper/1.0/json":
                    return {"info": {"license_expression": "MIT"}}
                if url == "https://pypi.org/pypi/helper/2.0/json":
                    return {"info": {"license_expression": "LicenseRef-PolyForm-Noncommercial-1.0.0"}}
                if "pypi.org/" in url:
                    return {"releases": {}}
                if "registry.npmjs.org/" in url:
                    return {"versions": {}, "time": {}}
                if "crates.io/" in url:
                    return {"versions": []}
                return []

            res = check_all_contenders(tmp_root, now=now, cooldown_hours=24, apply=False, fetch_json=fake_fetch)
            self.assertEqual([b.slug for b in res.bumps], [])
            self.assertEqual([h.slug for h in res.license_holds], ["crawl4ai"])
            self.assertEqual(res.license_holds[0].dependency, "helper==2.0")

    def test_unreadable_current_pypi_release_holds_instead_of_bypassing_dep_baseline(self) -> None:
        import urllib.error

        now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(REPO_ROOT / "adapters", tmp_root / "adapters")
            shutil.copy2(REPO_ROOT / "compose.adapters.yaml", tmp_root / "compose.adapters.yaml")

            def fake_fetch(url: str, _headers: dict[str, str] | None = None):
                if url == "https://pypi.org/pypi/clearcote/json":
                    return {"releases": {"0.74.0": [{"upload_time_iso_8601": "2026-12-08T00:00:00Z", "yanked": False}]}}
                if url == "https://pypi.org/pypi/clearcote/0.74.0/json":
                    return {
                        "info": {
                            "license_expression": "BSD-3-Clause",
                            "requires_dist": ["dep-x==2.0"],
                        }
                    }
                if url == "https://pypi.org/pypi/clearcote/0.73.0/json":
                    raise urllib.error.URLError("upstream timeout")
                if url == "https://pypi.org/pypi/dep-x/2.0/json":
                    return {"info": {"license_expression": "BSD-3-Clause"}}
                if "pypi.org/" in url:
                    return {"releases": {}}
                if "registry.npmjs.org/" in url:
                    return {"versions": {}, "time": {}}
                if "crates.io/" in url:
                    return {"versions": []}
                return []

            res = check_all_contenders(tmp_root, now=now, cooldown_hours=24, apply=False, fetch_json=fake_fetch)
            self.assertEqual([b.slug for b in res.bumps], [])
            self.assertEqual([h.slug for h in res.license_holds], ["clearcote"])
            self.assertEqual(res.license_holds[0].old_license, "unreadable")

    def test_modified_mit_full_text_license_with_noncommercial_rider_holds(self) -> None:
        from scripts.check_contender_versions import _CANONICAL_MIT_BODY, extract_pypi_license

        canonical_mit = f"MIT License\n\nCopyright (c) 2026 Example\n\n{_CANONICAL_MIT_BODY}"
        self.assertEqual(extract_pypi_license({"license": canonical_mit}), "MIT")

        modified_mit = canonical_mit + "\nUse for profit is forbidden.\n"
        self.assertIsNone(extract_pypi_license({"license": modified_mit}))

        gpl3_canonical = (
            "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n\n"
            "Everyone is permitted to copy and distribute verbatim copies of this license document.\n"
            "7. Additional Terms.\n"
        )
        self.assertEqual(extract_pypi_license({"license": gpl3_canonical}), "GPL-3.0")

        agpl3_canonical = (
            "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007\n\n"
            "Everyone is permitted to copy and distribute verbatim copies of this license document.\n"
            "7. Additional Terms.\n13. Remote Network Interaction; Use with the GNU General Public License.\n"
        )
        self.assertEqual(extract_pypi_license({"license": agpl3_canonical}), "AGPL-3.0")

    def test_stdlib_marker_wildcard_and_malformed_current_requires_dist(self) -> None:
        from scripts.check_contender_versions import _ADAPTER_MARKER_ENV, _eval_stdlib_marker

        self.assertTrue(_eval_stdlib_marker('python_full_version == "3.12.*"', _ADAPTER_MARKER_ENV))
        self.assertFalse(_eval_stdlib_marker('python_full_version == "3.11.*"', _ADAPTER_MARKER_ENV))

        now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(REPO_ROOT / "adapters", tmp_root / "adapters")
            shutil.copy2(REPO_ROOT / "compose.adapters.yaml", tmp_root / "compose.adapters.yaml")

            def fake_fetch(url: str, _headers: dict[str, str] | None = None):
                if url == "https://pypi.org/pypi/clearcote/json":
                    return {"releases": {"0.74.0": [{"upload_time_iso_8601": "2026-12-08T00:00:00Z", "yanked": False}]}}
                if url == "https://pypi.org/pypi/clearcote/0.74.0/json":
                    return {
                        "info": {
                            "license_expression": "BSD-3-Clause",
                            "requires_dist": ["helper==2.0"],
                        }
                    }
                if url == "https://pypi.org/pypi/clearcote/0.73.0/json":
                    return {
                        "info": {
                            "license_expression": "BSD-3-Clause",
                            "requires_dist": "helper==1.0",  # malformed non-list
                        }
                    }
                if url == "https://pypi.org/pypi/helper/2.0/json":
                    return {"info": {"license_expression": "BSD-3-Clause"}}
                if "pypi.org/" in url:
                    return {"releases": {}}
                if "registry.npmjs.org/" in url:
                    return {"versions": {}, "time": {}}
                if "crates.io/" in url:
                    return {"versions": []}
                return []

            res = check_all_contenders(tmp_root, now=now, cooldown_hours=24, apply=False, fetch_json=fake_fetch)
            self.assertEqual([b.slug for b in res.bumps], [])
            self.assertEqual([h.slug for h in res.license_holds], ["clearcote"])

    def test_license_url_resolves_github_revision_or_falls_back_to_pypi_without_404_guess(self) -> None:
        from scripts.check_contender_versions import resolve_pypi_license_url

        def fake_fetch_tag(url: str, _headers: dict[str, str] | None = None):
            if url == "https://api.github.com/repos/scrapy/scrapy/license?ref=2.20.0":
                return {"html_url": "https://github.com/scrapy/scrapy/blob/2.20.0/LICENSE"}
            raise ValueError("not found")

        resolved = resolve_pypi_license_url(
            "Scrapy",
            "2.20.0",
            {"project_urls": {"Source": "https://github.com/scrapy/scrapy"}},
            fetch_json=fake_fetch_tag,
        )
        self.assertEqual(resolved, "https://github.com/scrapy/scrapy/blob/2.20.0/LICENSE")

        # When candidate refs 404, must NOT fall back to default branch license URL.
        def fake_fetch_default_only(url: str, _headers: dict[str, str] | None = None):
            if url == "https://api.github.com/repos/scrapy/scrapy/license":
                return {"html_url": "https://github.com/scrapy/scrapy/blob/master/LICENSE"}
            raise ValueError("404")

        fallback = resolve_pypi_license_url(
            "Scrapy",
            "2.20.0",
            {"project_urls": {"Source": "https://github.com/scrapy/scrapy"}},
            fetch_json=fake_fetch_default_only,
        )
        self.assertEqual(fallback, "https://pypi.org/project/Scrapy/2.20.0/")


if __name__ == "__main__":
    unittest.main()
