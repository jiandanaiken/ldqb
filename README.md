# 高危与已知遭利用漏洞日报

本仓库每天 09:00 UTC 运行，报告 NVD 在过去 24 小时内发布的各类产品 CVE，不限定 Windows 或 .NET。收录条件为 **CVSS ≥ 7.0，或列入 CISA KEV（已知遭利用漏洞目录）**；已列入 KEV 的漏洞即使 CVSS 较低或缺少评分也会收录。日报按 KEV 优先、再按 CVSS 从高到低排序，邮件列出全部匹配 CVE、受影响产品、发布时间、CVSS 摘要、KEV 状态和 NVD 链接；详细描述及厂商参考链接可从 NVD 页面查看。也可以从 Actions 页面手动运行工作流，手动运行发送的邮件主题会带有“测试”标记。

## 邮件配置

SMTP 凭据仅维护在 `jiandanaiken/kjrb`。本仓库只需要一个可向 `kjrb` 发送仓库事件的 Fine-grained personal access token。

在 **ldqb Settings → Secrets and variables → Actions** 中创建以下仓库 Secret：

| Secret | 说明 |
| --- | --- |
| `KJRB_DISPATCH_TOKEN` | 有权限向 `jiandanaiken/kjrb` 发送仓库事件的 Fine-grained 或 classic PAT |

请勿在本仓库添加 `SMTP_HOST`、`SMTP_PORT`、`SMTP_USERNAME`、`SMTP_PASSWORD` 或 `SMTP_FROM`。

中央邮件中继使用 `kjrb` 仓库中的 Secrets：`SENDER_EMAIL`、`SMTP_PASSWORD` 和 `TARGET_EMAIL`。如需更改 `ldqb` 的收件地址，只需在 `kjrb` 中更新 `TARGET_EMAIL`。
