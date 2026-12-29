import base64
from datetime import datetime, timezone
import gzip
from unittest import TestCase
from unittest.mock import patch

from scripts.daily_nvd_digest import build_message, filter_relevant_vulnerabilities


class BuildMessageTests(TestCase):
    @patch("scripts.daily_nvd_digest.cve_description", return_value="机器翻译中文简介")
    def test_compact_message_keeps_summary_and_fix_links(self, _description):
        vulnerability = {
            "cve": {
                "id": "CVE-2026-12345",
                "published": "2026-12-29T12:00:00.000",
                "metrics": {
                    "cvssMetricV31": [{
                        "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"},
                    }],
                },
                "references": [
                    {"url": "https://vendor.example/patch", "tags": ["Patch"]},
                    {"url": "https://vendor.example/advisory", "tags": ["Vendor Advisory"]},
                    {"url": "https://unrelated.example", "tags": ["Third Party Advisory"]},
                ],
            },
            "is_kev": True,
            "cvss_score": 9.8,
            "affected_products": ["Example Product"],
        }

        message = build_message(
            [vulnerability],
            datetime(2026, 12, 28, tzinfo=timezone.utc),
            datetime(2026, 12, 29, tzinfo=timezone.utc),
            compact=True,
        )

        body = message.get_content()
        self.assertIn("CVE-2026-12345", body)
        self.assertIn("CVSS 9.8", body)
        self.assertIn("已列入 CISA KEV：是", body)
        self.assertIn("Example Product", body)
        self.assertIn("漏洞简介：机器翻译中文简介", body)
        self.assertIn("https://vendor.example/patch", body)
        self.assertIn("https://vendor.example/advisory", body)
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2026-12345", body)
        self.assertNotIn("unrelated.example", body)

    def test_filter_keeps_windows_cves_and_excludes_unrelated_products(self):
        def vulnerability(cve_id, description, target_sw="*"):
            return {
                "cve": {
                    "id": cve_id,
                    "descriptions": [{"lang": "en", "value": description}],
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {"baseScore": 8.0, "baseSeverity": "HIGH"},
                        }],
                    },
                    "configurations": [{
                        "nodes": [{
                            "cpeMatch": [{
                                "vulnerable": True,
                                "criteria": (
                                    "cpe:2.3:a:vendor:app:1.0:*:*:*:*:"
                                    f"{target_sw}:*:*"
                                ),
                            }],
                        }],
                    }],
                },
            }

        windows_description = vulnerability(
            "CVE-2026-10001",
            "A vulnerability in an application affects Microsoft Windows.",
        )
        windows_target = vulnerability(
            "CVE-2026-10002",
            "A vulnerability in the application.",
            target_sw="windows_11",
        )
        linux_only = vulnerability(
            "CVE-2026-10003",
            "A vulnerability in the application.",
            target_sw="linux",
        )
        for item in (windows_description, windows_target, linux_only):
            item["is_kev"] = False

        filtered = filter_relevant_vulnerabilities(
            [windows_description, windows_target, linux_only],
            kev_ids=set(),
        )

        self.assertEqual(
            [item["cve"]["id"] for item in filtered],
            ["CVE-2026-10001", "CVE-2026-10002"],
        )

    def test_filter_includes_qualifying_dotnet_framework_35_cves(self):
        vulnerabilities = []
        for index, score in enumerate((9.8, 8.1, 6.5)):
            vulnerabilities.append({
                "cve": {
                    "id": f"CVE-2026-2000{index}",
                    "descriptions": [{
                        "lang": "en",
                        "value": ".NET Framework vulnerability",
                    }],
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {
                                "baseScore": score,
                                "baseSeverity": "HIGH" if score >= 7 else "MEDIUM",
                            },
                        }],
                    },
                    "configurations": [{
                        "nodes": [{
                            "cpeMatch": [{
                                "vulnerable": True,
                                "criteria": (
                                    "cpe:2.3:a:microsoft:.net_framework:3.5:"
                                    "*:*:*:*:*:*:*"
                                ),
                            }],
                        }],
                    }],
                },
            })
        filtered = filter_relevant_vulnerabilities(
            vulnerabilities,
            kev_ids={vulnerabilities[2]["cve"]["id"]},
        )

        self.assertEqual(
            [item["cve"]["id"] for item in filtered],
            ["CVE-2026-20000", "CVE-2026-20001", "CVE-2026-20002"],
        )

    @patch("scripts.daily_nvd_digest.cve_description", return_value="Detailed description")
    def test_full_message_still_includes_descriptions_and_reference_links(self, _description):
        vulnerability = {
            "cve": {
                "id": "CVE-2026-12345",
                "published": "2026-12-29T12:00:00.000",
                "references": [{"url": "https://vendor.example/advisory"}],
            },
            "is_kev": False,
            "cvss_score": 8.0,
            "affected_products": ["Example Product"],
        }

        message = build_message(
            [vulnerability],
            datetime(2026, 12, 28, tzinfo=timezone.utc),
            datetime(2026, 12, 29, tzinfo=timezone.utc),
        )

        body = message.get_content()
        self.assertIn("Detailed description", body)
        self.assertIn("https://vendor.example/advisory", body)

    @patch("scripts.daily_nvd_digest.cve_description")
    def test_compact_digest_of_190_vulnerabilities_fits_dispatch_limit(self, description):
        description.side_effect = lambda cve: (
            f"此漏洞可能影响 Windows 系统和相关组件，风险说明及影响细节见编号 {cve['id']}。"
        )
        vulnerabilities = []
        for index in range(190):
            cve_id = f"CVE-2026-{index:05d}"
            vulnerabilities.append({
                "cve": {
                    "id": cve_id,
                    "published": "2026-12-29T12:00:00.000",
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"},
                        }],
                    },
                    "descriptions": [{"lang": "en", "value": "Windows vulnerability"}],
                    "references": [{
                        "url": f"https://vendor.example/patch/{index}",
                        "tags": ["Patch"],
                    }],
                },
                "is_kev": index % 4 == 0,
                "cvss_score": 9.8,
                "affected_products": [
                    "Example Enterprise Server 2026",
                    "Example Operating System 12.4",
                    "Example Cloud Platform",
                ],
            })

        message = build_message(
            vulnerabilities,
            datetime(2026, 12, 28, tzinfo=timezone.utc),
            datetime(2026, 12, 29, tzinfo=timezone.utc),
            compact=True,
        )
        payload_size = len(base64.b64encode(
            gzip.compress(message.get_content().encode("utf-8"), mtime=0)
        ))

        self.assertLess(payload_size, 55_000)
