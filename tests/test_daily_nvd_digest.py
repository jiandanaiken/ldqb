import base64
from datetime import datetime, timezone
import gzip
from unittest import TestCase
from unittest.mock import patch

from scripts.daily_nvd_digest import build_message


class BuildMessageTests(TestCase):
    @patch("scripts.daily_nvd_digest.cve_description", side_effect=AssertionError)
    def test_compact_message_keeps_key_fields_without_long_details(self, _description):
        vulnerability = {
            "cve": {
                "id": "CVE-2026-12345",
                "published": "2026-12-29T12:00:00.000",
                "metrics": {
                    "cvssMetricV31": [{
                        "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"},
                    }],
                },
                "references": [{"url": "https://vendor.example/advisory"}],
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
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2026-12345", body)
        self.assertNotIn("vendor.example", body)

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

    def test_compact_digest_of_190_vulnerabilities_fits_dispatch_limit(self):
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
