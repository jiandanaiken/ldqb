# 高危与已知遭利用漏洞日报

本仓库每天 09:00 UTC 运行，报告 NVD 在过去 24 小时内发布、且与 Windows/Microsoft 明确相关的漏洞。收录条件为 **CVSS ≥ 7.0，或列入 CISA KEV（已知遭利用漏洞目录）**，并且 NVD 的产品信息、运行平台或漏洞描述须明确关联 Windows。日报按 KEV 优先、再按 CVSS 从高到低排序，邮件包含受影响产品、发布时间、CVSS 摘要、KEV 状态、中文漏洞简介、NVD 详情和可用的补丁/厂商公告链接。若第三方软件的 NVD 记录没有标出 Windows 运行平台、产品或描述，也可能无法自动识别。手动运行发送的邮件主题会带有“测试”标记。

## 邮件配置

SMTP 凭据仅维护在 `jiandanaiken/kjrb`。本仓库只需要一个可向 `kjrb` 发送仓库事件的 Fine-grained personal access token。

在 **ldqb Settings → Secrets and variables → Actions** 中创建以下仓库 Secret：

| Secret | 说明 |
| --- | --- |
| `KJRB_DISPATCH_TOKEN` | 有权限向 `jiandanaiken/kjrb` 发送仓库事件的 Fine-grained 或 classic PAT |

请勿在本仓库添加 `SMTP_HOST`、`SMTP_PORT`、`SMTP_USERNAME`、`SMTP_PASSWORD` 或 `SMTP_FROM`。

中央邮件中继使用 `kjrb` 仓库中的 Secrets：`SENDER_EMAIL`、`SMTP_PASSWORD` 和 `TARGET_EMAIL`。如需更改 `ldqb` 的收件地址，只需在 `kjrb` 中更新 `TARGET_EMAIL`。
