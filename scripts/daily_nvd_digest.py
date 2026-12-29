#!/usr/bin/env python3
"""Build and optionally email a Chinese digest of Windows and .NET CVEs from NVD."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import json
import os
import re
import smtplib
import ssl
import sys
import time
import textwrap
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_ENDPOINT = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
PAGE_SIZE = 2000
MINIMUM_CVSS = 7.0
MAX_COMPACT_DESCRIPTION_LENGTH = 300
WINDOWS_RELATED_PATTERN = re.compile(
    r"\b(?:windows(?:\s+(?:server|10|11|8|7|xp|vista|kernel|desktop))?|win32k?|win64)\b",
    re.IGNORECASE,
)
TRANSLATION_ENDPOINT = "https://translate.googleapis.com/translate_a/single"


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


def fetch_kev_ids():
    request = Request(
        CISA_KEV_ENDPOINT,
        headers={"User-Agent": "ldqb-windows-cve-digest/1.0"},
    )
    for attempt in range(4):
        try:
            with urlopen(request, timeout=45) as response:
                catalog = json.load(response)
            return {
                item["cveID"]
                for item in catalog["vulnerabilities"]
                if item.get("cveID")
            }
        except HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or attempt == 3:
                raise RuntimeError(f"CISA KEV catalog request failed with HTTP {error.code}") from error
            time.sleep(5 * (2**attempt))
        except URLError as error:
            if attempt == 3:
                raise RuntimeError(f"CISA KEV catalog request failed: {error.reason}") from error
            time.sleep(5 * (2**attempt))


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


def affected_products(vulnerability):
    products = set()
    configurations = vulnerability.get("cve", {}).get("configurations", [])
    for match in iter_cpe_matches(configurations):
        if match.get("vulnerable") is not True:
            continue
        criteria = match.get("criteria") or match.get("cpe23Uri", "")
        parts = criteria.split(":")
        if len(parts) < 6 or parts[:2] != ["cpe", "2.3"]:
            continue

        vendor, product, version = parts[3:6]
        label = f"{vendor.replace('_', ' ')}: {product.replace('_', ' ')}"
        if version not in {"*", "-"}:
            label = f"{label} {version}"
        products.add(label)
    return sorted(products)


def cvss_score(cve):
    scores = []
    for entries in cve.get("metrics", {}).values():
        for entry in entries:
            score = entry.get("cvssData", {}).get("baseScore")
            if score is not None:
                scores.append(float(score))
    return max(scores, default=None)


def is_windows_related(vulnerability):
    cve = vulnerability.get("cve", {})
    descriptions = " ".join(
        item.get("value", "")
        for item in cve.get("descriptions", [])
        if isinstance(item, dict)
    )
    if WINDOWS_RELATED_PATTERN.search(descriptions):
        return True

    for match in iter_cpe_matches(cve.get("configurations", [])):
        criteria = match.get("criteria") or match.get("cpe23Uri", "")
        parts = criteria.split(":")
        if len(parts) < 5:
            continue

        vendor, product = parts[3:5]
        target_sw = parts[10] if len(parts) > 10 else ""
        normalized = " ".join((vendor, product, target_sw)).replace("_", " ").replace("-", " ")
        if vendor.lower() == "microsoft" or WINDOWS_RELATED_PATTERN.search(normalized):
            return True
    return False


def filter_relevant_vulnerabilities(vulnerabilities, kev_ids):
    filtered = []
    for vulnerability in vulnerabilities:
        cve = vulnerability.get("cve", {})
        score = cvss_score(cve)
        is_kev = cve.get("id") in kev_ids
        if not is_kev and (score is None or score < MINIMUM_CVSS):
            continue
        if not is_windows_related(vulnerability):
            continue
        filtered.append({
            **vulnerability,
            "affected_products": affected_products(vulnerability),
            "cvss_score": score,
            "is_kev": is_kev,
        })
    return filtered


def cvss_summary(cve):
    score = cvss_score(cve)
    if score is not None:
        severity = None
        for entries in cve.get("metrics", {}).values():
            for entry in entries:
                if entry.get("cvssData", {}).get("baseScore") == score:
                    severity = entry.get("cvssData", {}).get("baseSeverity")
                    break
            if severity:
                break
        severity_zh = {"LOW": "低危", "MEDIUM": "中危", "HIGH": "高危", "CRITICAL": "严重"}.get(severity, severity)
        return f"CVSS {score:g}" + (f"（{severity_zh}）" if severity_zh else "")
    return "未提供 CVSS 评分"


class TranslationError(Exception):
    pass


def translate_to_chinese(text):
    chunks = textwrap.wrap(text, width=800, break_long_words=False, break_on_hyphens=False)
    translated_chunks = []
    for chunk in chunks:
        query = urlencode({
            "client": "gtx",
            "sl": "en",
            "tl": "zh-CN",
            "dt": "t",
            "q": chunk,
        })
        request = Request(
            f"{TRANSLATION_ENDPOINT}?{query}",
            headers={"User-Agent": "Mozilla/5.0 (compatible; ldqb-cve-digest/1.0)"},
        )
        for attempt in range(2):
            try:
                with urlopen(request, timeout=10) as response:
                    payload = json.load(response)
                translated = "".join(segment[0] for segment in payload[0] if segment and segment[0])
                if not translated:
                    raise TranslationError("translation service returned empty text")
                translated_chunks.append(translated)
                break
            except HTTPError as error:
                if error.code not in (429, 500, 502, 503, 504) or attempt == 1:
                    raise TranslationError(f"translation service returned HTTP {error.code}") from error
                time.sleep(1)
            except (URLError, TimeoutError) as error:
                if attempt == 1:
                    raise TranslationError(f"translation service request failed: {error}") from error
                time.sleep(1)
            except (json.JSONDecodeError, IndexError, TypeError) as error:
                raise TranslationError("translation service returned an invalid response") from error
    return " ".join(translated_chunks)


def cve_description(cve):
    descriptions = cve.get("descriptions", [])
    for description in descriptions:
        if description.get("lang") == "zh":
            return description.get("value", "未提供漏洞说明")
    for description in descriptions:
        if description.get("lang") == "en":
            original = description.get("value", "未提供英文漏洞说明")
            try:
                return f"漏洞说明（机器翻译）：{translate_to_chinese(original)}"
            except TranslationError as error:
                print(f"警告：CVE 描述翻译失败，将显示英文原文：{error}", file=sys.stderr)
                return f"漏洞说明翻译暂不可用，以下为英文原文：{original}"
    if descriptions:
        return descriptions[0].get("value", "未提供漏洞说明")
    return "未提供漏洞说明"


def cve_reference_links(cve, limit=5):
    references = cve.get("references", [])
    references = sorted(
        references,
        key=lambda reference: not any(
            tag in {"Vendor Advisory", "Third Party Advisory", "Patch"}
            for tag in reference.get("tags", [])
        ),
    )
    links = []
    seen = set()
    for reference in references:
        url = reference.get("url")
        if url and url not in seen:
            seen.add(url)
            links.append(url)
    return links[:limit], max(0, len(links) - limit)


def cve_fix_links(cve, limit=2):
    references = [
        reference
        for reference in cve.get("references", [])
        if {"Patch", "Vendor Advisory"}.intersection(reference.get("tags", []))
    ]
    references.sort(key=lambda reference: "Patch" not in reference.get("tags", []))
    links = []
    seen = set()
    for reference in references:
        url = reference.get("url")
        if url and url not in seen:
            seen.add(url)
            links.append(url)
    return links[:limit]


def compact_description(description):
    description = " ".join(description.split())
    if len(description) > MAX_COMPACT_DESCRIPTION_LENGTH:
        return description[:MAX_COMPACT_DESCRIPTION_LENGTH].rstrip() + "…"
    return description


def build_message(vulnerabilities, start_time, end_time, recipient=None, sender=None, compact=False):
    published = sorted(
        vulnerabilities,
        key=lambda item: (
            item["is_kev"],
            item["cvss_score"] or 0,
            item["cve"].get("published", ""),
        ),
        reverse=True,
    )
    day = end_time.strftime("%Y-%m-%d UTC")
    message = EmailMessage()
    message["Subject"] = f"高危与已知遭利用漏洞日报：{len(published)} 个漏洞（{day}）"
    if sender:
        message["From"] = sender
    if recipient:
        message["To"] = recipient

    lines = [
        "以下为 NVD 在过去 24 小时内发布的 Windows/Microsoft 相关漏洞。",
        f"收录条件：CVSS ≥ {MINIMUM_CVSS:.1f}，或已列入 CISA KEV；并且 NVD 产品信息或漏洞描述明确关联 Windows。按 KEV 优先、再按 CVSS 从高到低排序。",
        f"统计时间：{start_time.isoformat()} 至 {end_time.isoformat()}。",
        f"漏洞数量：{len(published)} 个。",
        "",
    ]
    if not published:
        lines.append("此时间段内没有符合 Windows 相关筛选条件的 CVE。")
    with ThreadPoolExecutor(max_workers=8) as executor:
        descriptions = list(executor.map(
            cve_description,
            [item["cve"] for item in published],
        ))

    for item, description in zip(published, descriptions):
        cve = item["cve"]
        cve_id = cve.get("id", "Unknown CVE")
        product_line = (
            f"受影响产品：{', '.join(item['affected_products'])}"
            if item["affected_products"]
            else "受影响产品：NVD 未提供产品映射，请查看以下厂商公告或补丁链接确认。"
        )
        lines.extend([
            f"{cve_id} | 发布时间：{cve.get('published', '未知')} | {cvss_summary(cve)}",
            "已列入 CISA KEV：是" if item["is_kev"] else "已列入 CISA KEV：否",
            product_line,
        ])
        nvd_link = f"NVD 详情：https://nvd.nist.gov/vuln/detail/{cve_id}"
        if compact:
            lines.append(f"漏洞简介：{compact_description(description)}")
            lines.append(nvd_link)
            fix_links = cve_fix_links(cve)
            if fix_links:
                lines.append("修复补丁/厂商公告：")
                lines.extend(fix_links)
            else:
                lines.append("修复补丁/厂商公告：NVD 未提供直接链接")
        else:
            lines.extend([description, nvd_link])
            reference_links, omitted_count = cve_reference_links(cve)
            if reference_links:
                lines.append("厂商/补丁及其他参考链接：")
                lines.extend(reference_links)
                if omitted_count:
                    lines.append(f"另有 {omitted_count} 个参考链接，见 NVD 详情页。")
        lines.append("")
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
    parser.add_argument("--compact", action="store_true")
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
    kev_ids = fetch_kev_ids()
    vulnerabilities = filter_relevant_vulnerabilities(
        fetch_cves(start_time, end_time),
        kev_ids,
    )
    message = build_message(
        vulnerabilities,
        start_time,
        end_time,
        recipient,
        sender,
        compact=args.compact,
    )

    if args.no_email:
        if not args.output_file:
            raise RuntimeError("--output-file is required with --no-email")
        payload = {
            "subject": message["Subject"],
            "body": message.get_content(),
        }
        with open(args.output_file, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False)
        print(f"已生成 Windows 相关漏洞日报（{len(vulnerabilities)} 个漏洞），未发送邮件。")
        return

    send_email(message, host, port, username, password)
    print(f"已向 {recipient} 发送 Windows 相关漏洞日报（{len(vulnerabilities)} 个漏洞）。")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError) as error:
        print(f"错误：{error}", file=sys.stderr)
        sys.exit(1)
