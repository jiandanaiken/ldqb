# Daily Windows Security Vulnerability Report

This repository runs daily at 09:00 UTC and emails CVEs published by NVD during the preceding 24 hours that NVD maps to an affected Microsoft Windows operating-system CPE. Each entry includes the affected Windows product, publication time, CVSS summary, description, and NVD reference. This does not include every vulnerability in third-party software that happens to run on Windows, and coverage depends on NVD product mappings. The workflow can also be started manually from the Actions tab.

## Configure email delivery

The SMTP credentials are maintained only in `jiandanaiken/kjrb`. This repository only needs a fine-grained personal access token that may dispatch repository events to `kjrb`.

In **ldqb Settings → Secrets and variables → Actions**, create one repository secret:

| Secret | Description |
| --- | --- |
| `KJRB_DISPATCH_TOKEN` | A fine-grained or classic PAT with permission to dispatch repository events to `jiandanaiken/kjrb` |

Do not add `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, or `SMTP_FROM` in this repository.

The central relay uses `kjrb` repository secrets `SENDER_EMAIL`, `SMTP_PASSWORD`, and `TARGET_EMAIL`. The recipient in `ldqb` can be changed by updating `TARGET_EMAIL` only in `kjrb`.
