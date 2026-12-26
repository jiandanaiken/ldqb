# Daily NVD CVE digest

This repository contains a GitHub Actions workflow that runs daily at 09:00 UTC and sends a digest of CVEs published by NVD during the preceding 24 hours. It can also be started manually from the Actions tab.

## Configure email delivery

The SMTP credentials are maintained only in `jiandanaiken/kjrb`. This repository only needs a fine-grained personal access token that may dispatch repository events to `kjrb`.

In **ldqb Settings → Secrets and variables → Actions**, create one repository secret:

| Secret | Description |
| --- | --- |
| `KJRB_DISPATCH_TOKEN` | A fine-grained or classic PAT with permission to dispatch Actions events to `jiandanaiken/kjrb` |

Do not add `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, or `SMTP_FROM` in this repository.

The central relay uses `kjrb` repository secrets `SENDER_EMAIL`, `SMTP_PASSWORD`, and `TARGET_EMAIL`. The recipient in `ldqb` can be changed by updating `TARGET_EMAIL` only in `kjrb`.
