#!/usr/bin/env python3
"""Build and optionally email a digest of Windows CVEs published by NVD."""

import argparse
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import json
import os
import smtplib
import ssl
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000


def required_setting(name):
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Required Actions secret/environment variable {name} is missing")
    return value


def nvd_timestamp(value):
    return value.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def fetch_cves(start_time, end_time):
    vulnerabilities = []
    start_index = 0

    while True:
        query = urlencode({
            "pubStartDate": nvd_timestamp(start_time),
            "pubEndDate": nvd_timestamp(end_time),
            "startIndex": start_index,
            "resultsPerPage": PAGE_SIZE,
        })
        request = Request(
            f"{NVD_ENDPOINT}?{query}",
            headers={"User-Agent": "ldqb-windows-cve-digest/1.0"},
        )

        for attempt in range(4):
            try:
                with urlopen(request, timeout=45) as response:
                    payload = json.load(response)
                break
            except HTTPError as error:
                if error.code not in (429, 500, 502, 503, 504) or attempt == 3:
                    raise RuntimeError(f"NVD request failed with HTTP {error.code}") from error
                time.sleep(5 * (2**attempt))
            except URLError as error:
                if attempt == 3:
                    raise RuntimeError(f"NVD request failed: {error.reason}") from error
                time.sleep(5 * (2**attempt))

        vulnerabilities.extend(payload["vulnerabilities"])
        total_results = payload["totalResults"]
        start_index += len(payload["vulnerabilities"])
        if start_index >= total_results or not payload["vulnerabilities"]:
            return vulnerabilities
        time.sleep(6)


def iter_cpe_matches(value):
    if isinstance(value, dict):
        for match in value.get("cpeMatch", []):
            if isinstance(match, dict):
                yield match
        for key, child in value.items():
            if key != "cpeMatch":
                yield from iter_cpe_matches(child)
    elif isinstance(value, list):
        for child in value:
            yield from iter_cpe_matches(child)


def windows_products(vulnerability):
    products = set()
    configurations = vulnerability.get("cve", {}).get("configurations", [])
    for match in iter_cpe_matches(configurations):
        if match.get("vulnerable") is not True:
            continue
        criteria = match.get("criteria") or match.get("cpe23Uri", "")
        parts = criteria.split(":")
        if (
            len(parts) > 4
            and parts[0:4] == ["cpe", "2.3", "o", "microsoft"]
            and parts[4].startswith("windows")
        ):
            products.add(parts[4].replace("_", " ").title())
    return sorted(products)


def filter_windows_vulnerabilities(vulnerabilities):
    filtered = []
    for vulnerability in vulnerabilities:
        products = windows_products(vulnerability)
        if products:
            filtered.append({**vulnerability, "windows_products": products})
    return filtered


def cvss_summary(cve):
    metrics = cve.get("metrics", {})
    for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_name, [])
        if entries:
            score = entries[0].get("cvssData", {}).get("baseScore")
            severity = entries[0].get("cvssData", {}).get("baseSeverity")
            if score is not None:
                return f"CVSS {score}" + (f" ({severity})" if severity else "")
    return "CVSS not provided"


def cve_description(cve):
    descriptions = cve.get("descriptions", [])
    for description in descriptions:
        if description.get("lang") == "en":
            return description.get("value", "No English description provided")
    if descriptions:
        return descriptions[0].get("value", "No description provided")
    return "No description provided"


def build_message(vulnerabilities, start_time, end_time, recipient=None, sender=None):
    published = sorted(
        vulnerabilities,
        key=lambda item: item["cve"].get("published", ""),
        reverse=True,
    )
    day = end_time.strftime("%Y-%m-%d UTC")
    message = EmailMessage()
    message["Subject"] = f"Windows Security Vulnerability Report: {len(published)} CVEs ({day})"
    if sender:
        message["From"] = sender
    if recipient:
        message["To"] = recipient

    lines = [
        "Microsoft Windows operating-system vulnerabilities published by NVD during the previous 24 hours.",
        "Scope: CVEs mapped by NVD to an affected Microsoft Windows OS product; this is not a list of all software that runs on Windows.",
        f"Period: {start_time.isoformat()} to {end_time.isoformat()}.",
        f"Total: {len(published)} Windows CVEs.",
        "",
    ]
    if not published:
        lines.append("No Microsoft Windows OS CVEs mapped by NVD were found in this period.")
    for item in published:
        cve = item["cve"]
        cve_id = cve.get("id", "Unknown CVE")
        lines.extend([
            f"{cve_id} | Published: {cve.get('published', 'unknown')} | {cvss_summary(cve)}",
            f"Affected Windows products: {', '.join(item['windows_products'])}",
            cve_description(cve),
            f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "",
        ])
    message.set_content("\n".join(lines))
    return message


def send_email(message, host, port, username, password):
    context = ssl.create_default_context()
    if port == 465:
        with smtplib.SMTP_SSL(host, port, context=context, timeout=45) as server:
            server.login(username, password)
            server.send_message(message)
        return

    with smtplib.SMTP(host, port, timeout=45) as server:
        server.ehlo()
        server.starttls(context=context)
        server.ehlo()
        server.login(username, password)
        server.send_message(message)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-email", action="store_true")
    parser.add_argument("--output-file")
    args = parser.parse_args()

    recipient = None
    sender = None
    host = None
    port = None
    username = None
    password = None

    if not args.no_email:
        host = required_setting("SMTP_HOST")
        port = int(required_setting("SMTP_PORT"))
        username = required_setting("SMTP_USERNAME")
        password = required_setting("SMTP_PASSWORD")
        recipient = required_setting("ALERT_EMAIL")
        sender = os.environ.get("SMTP_FROM", "").strip() or username

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=24)
    vulnerabilities = filter_windows_vulnerabilities(fetch_cves(start_time, end_time))
    message = build_message(vulnerabilities, start_time, end_time, recipient, sender)

    if args.no_email:
        if not args.output_file:
            raise RuntimeError("--output-file is required with --no-email")
        payload = {
            "subject": message["Subject"],
            "body": message.get_content(),
        }
        with open(args.output_file, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False)
        print(f"Built Windows CVE digest containing {len(vulnerabilities)} CVEs without sending email.")
        return

    send_email(message, host, port, username, password)
    print(f"Sent Windows CVE digest containing {len(vulnerabilities)} CVEs to {recipient}.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)
