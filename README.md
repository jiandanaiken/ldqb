# Windows 与 .NET 安全漏洞日报

本仓库每天 09:00 UTC 运行，发送 NVD 在过去 24 小时内发布且映射到受影响 Microsoft Windows 操作系统、.NET Framework 或 .NET 产品的 CVE。仅当 CVSS 评分不低于 7.0，或 CVE 已列入 CISA KEV（已知遭利用漏洞目录）时，才会收录。每条报告包含受影响产品、发布时间、CVSS 摘要、CISA KEV 状态、漏洞说明和 NVD 链接。报告范围取决于 NVD 的产品映射，不包含所有可在 Windows 上运行的第三方软件漏洞。也可以从 Actions 页面手动运行工作流。

## 邮件配置

SMTP 凭据仅维护在 `jiandanaiken/kjrb`。本仓库只需要一个可向 `kjrb` 发送仓库事件的 Fine-grained personal access token。

在 **ldqb Settings → Secrets and variables → Actions** 中创建以下仓库 Secret：

| Secret | 说明 |
| --- | --- |
| `KJRB_DISPATCH_TOKEN` | 有权限向 `jiandanaiken/kjrb` 发送仓库事件的 Fine-grained 或 classic PAT |

请勿在本仓库添加 `SMTP_HOST`、`SMTP_PORT`、`SMTP_USERNAME`、`SMTP_PASSWORD` 或 `SMTP_FROM`。

中央邮件中继使用 `kjrb` 仓库中的 Secrets：`SENDER_EMAIL`、`SMTP_PASSWORD` 和 `TARGET_EMAIL`。如需更改 `ldqb` 的收件地址，只需在 `kjrb` 中更新 `TARGET_EMAIL`。
