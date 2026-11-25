# Report MCP — 漏洞扫描报告编写工具

一个**零第三方依赖**（纯 Python 3.10+ 标准库）的 MCP 服务器，将漏洞扫描结果分析评级并输出为可读报告。

> ⚠️ **合规声明**：本工具仅用于整理**已获授权**目标的安全评估结果，不产生任何攻击能力。

## 提供的工具（5 个）

| 工具 | 功能 | 关键参数 |
|---|---|---|
| `analyze_findings` | 对 findings 做严重度统计、风险评级（严重/高/中/低/信息）与风险评分（0-100） | `findings`(必填，JSON 数组) |
| `write_report` | 结构化数据 → 报告文件（markdown/txt/html） | `target`(必填), `findings`/`sections`, `format` |
| `write_report_from_scan` | 一键式：完整扫描结果 JSON → 自动汇总出报告 | `target`(必填), `scan_results`(必填) |
| `export_docx` | 导出 DOCX（可选，需 `pip install python-docx`） | `target`(必填), `sections`/`findings` |
| `export_pptx` | 导出 PPTX（可选，需 `pip install python-pptx`） | `target`(必填), `sections`/`findings` |

- **最低要求**：输出可读的 `markdown` 或 `txt` 文件（标准库实现，零依赖）。
- **学有余力**：`html`（标准库）、`docx` / `pptx`（可选依赖，未安装时返回安装指引而不报错）。

## findings 统一结构

任意工具返回的 finding 会被归一化为：

```json
{
  "title": "缺少 HSTS",
  "severity": "HIGH",
  "severity_cn": "高",
  "detail": "站点未设置 Strict-Transport-Security 头",
  "recommendation": "配置 HSTS",
  "raw": {}
}
```

兼容的原始字段名：`title/check/name/path`（标题）、`detail/description/desc/evidence`（说明）、`recommendation/rec/suggestion`（建议）、`severity/level`（严重度，支持中英文）。

## 快速验证（自检）

```bash
python3 server.py --selftest
```

## 接入 pi

项目 `.pi/mcp.json` 或用户 `~/.pi/agent/mcp.json`：

```json
{
  "mcpServers": {
    "report": {
      "command": "python3",
      "args": ["F:/PI/report-mcp/server.py"],
      "description": "漏洞扫描报告编写：findings 分析评级、输出 markdown/txt/html/docx/pptx 报告",
      "exposure": "direct"
    }
  }
}
```

注册后执行 `pi mcp list` 验证，工具在 pi 中命名为 `mcp__report__write_report` 等。
