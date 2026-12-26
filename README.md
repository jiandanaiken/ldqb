# Daily NVD CVE digest

This repository contains a GitHub Actions workflow that runs daily at 09:00 UTC and emails a digest of CVEs published by NVD during the preceding 24 hours. It can also be started manually from the Actions tab. The repository is currently empty of application dependencies, so the digest is not filtered for a particular product or software stack.

## Configure email delivery

In **Settings → Secrets and variables → Actions**, add these repository secrets:

| Secret | Description |
| --- | --- |
| `SMTP_HOST` | SMTP server hostname |
| `SMTP_PORT` | SMTP port: `465` for implicit TLS or `587` for STARTTLS |
| `SMTP_USERNAME` | SMTP account username |
| `SMTP_PASSWORD` | SMTP account password or app password |
| `ALERT_EMAIL` | Recipient email address |
| `SMTP_FROM` | Optional sender address; defaults to `SMTP_USERNAME` |

Credentials are read only at workflow runtime and are not stored in repository files. The workflow fails visibly if required settings are missing or NVD/SMTP requests fail. NVD results are paginated; large daily result sets may produce long emails.
