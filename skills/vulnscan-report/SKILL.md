---
name: vulnscan-report
description: 对已获授权目标执行防御性漏洞扫描并自动生成报告。当用户要求"扫描""漏扫""安全评估""出报告""扫描 XX 靶场/网址/主机"时使用。流程：调用漏洞扫描 MCP（vulnscan）扫描 → 汇总分析发现 → 调用报告编写 MCP（report）输出报告文件。
---

# 漏扫报告制作 Skill

对**已获授权**的目标执行防御性漏洞扫描，并将结果整理成结构化的漏洞扫描报告。

> ⚠️ 合规红线：只扫描你**明确获得授权**的目标（如本地靶场 DVWA、自己搭建的实验环境）。
> 未授权扫描他人主机/网站可能违法。扫描前请确认授权范围。

## 前置条件

本 skill 依赖两个 MCP 服务器已注册：

1. **vulnscan**（漏洞扫描）：工具名形如 `mcp__vulnscan__scan_ports`
2. **report**（报告编写）：工具名形如 `mcp__report__write_report_from_scan`

若工具不可用，先检查 `.pi/mcp.json` 或运行 `pi mcp list` 验证连接，再重试。

## 工作流程

### 第一步：确认目标与授权

1. 从用户输入提取目标（IP / 域名 / URL / 靶场地址）。
2. 若用户未提供目标，询问"扫描哪个目标？请提供 IP 或 URL"。
3. 在回复开头声明一句："本扫描仅针对已获授权目标进行防御性评估。"

### 第二步：根据目标类型选择扫描项

根据目标形态，调用 vulnscan 的对应工具（工具名以 `mcp__vulnscan__` 开头）：

| 目标类型 | 调用工具 | 说明 |
|---|---|---|
| IP 或主机名 | `scan_ports` | 端口扫描，`ports` 用 `common`，`grab_banners=true` |
| IP 或主机名 | `check_tls` | TLS 协议与证书检查（端口 443 或扫描出的 HTTPS 端口） |
| URL（http/https） | `check_http_headers` | HTTP 安全头与 Cookie 标志 |
| URL（http/https） | `check_common_web_exposures` | `.git/.env/actuator/备份文件` 等暴露路径 |
| URL 带查询参数 | `test_sqli` + `test_xss` | 对参数做 SQL 注入 / 反射型 XSS 检测（防御性） |
| 需要漏洞关联时 | `lookup_cve` | 用扫描出的软件版本查 CVE（需联网） |

- 目标是 IP：至少跑 `scan_ports` + `check_tls`（若开放 443/8443）。
- 目标是 URL：至少跑 `check_http_headers` + `check_common_web_exposures`，再对主机名补 `check_tls`；若 URL 带查询参数，再加 `test_sqli` + `test_xss`。
- 用户要求"全量扫描"：以上全部执行。

### 第三步：收集并汇总扫描结果

1. 每个 vulnscan 工具的输出末尾都有一个 `json` 代码块，**提取该 JSON**。
2. 把所有工具的 JSON 合并成一个 `scan_results` 对象，键用工具名：

```json
{
  "scan_ports": { "target": "...", "open_ports": [...] },
  "check_tls": { "findings": [...] },
  "check_http_headers": { "findings": [...] },
  "check_common_web_exposures": { "findings": [...] }
}
```

3. 注意：`scan_ports` 的结果在 `open_ports` 字段（没有 `findings`），其余工具在 `findings` 字段。

### 第四步：分析发现（可选但推荐）

调用 `mcp__report__analyze_findings`，传入汇总后的 findings，得到严重度统计与风险评级。若发现 `CRITICAL` 或 `HIGH` 项，在最终回复中重点提示。

### 第五步：输出报告

调用 `mcp__report__write_report_from_scan`，参数：

```json
{
  "target": "<目标>",
  "scan_results": "<第三步汇总的 JSON 字符串>",
  "format": "markdown",
  "output_dir": "reports"
}
```

- 默认输出 `markdown`；用户要求纯文本时用 `txt`，要求浏览器可看时用 `html`。
- 学有余力时可补 `mcp__report__export_docx` / `export_pptx`。

### 第六步：回复用户

在最终回复中给出：
1. 报告文件路径（来自 report 工具的返回）。
2. 一句话风险结论（风险等级 + 关键发现数量）。
3. 最需优先处理的前 3 项（若有）。

## 输出约定

- 风险评级使用：**严重 / 高 / 中 / 低 / 信息**。
- 引用扫描结果时，注明来自哪个工具与字段（证据可溯源）。
- 区分"事实（扫描结果）"与"推测（经验判断）"，推测需标注。

## 故障排查

| 现象 | 处理 |
|---|---|
| `mcp__vulnscan__*` 不存在 | 运行 `pi mcp list`，确认 vulnscan 已连接；未配置则补 `.pi/mcp.json` 后 `/reload` |
| `mcp__report__*` 不存在 | 同上，确认 report 已连接 |
| 扫描超时/目标不可达 | 确认目标在线、网络可达，`timeout` 可适当调大 |
| `lookup_cve` 失败 | NVD API 未带 key 受限流或需联网，可跳过该步骤 |
