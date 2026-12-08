# VulnScan MCP — 防御性漏洞扫描工具

一个**零第三方依赖**（纯 Python 3.10+ 标准库）的 MCP 服务器，通过 stdio 提供防御性漏洞扫描工具。

> ⚠️ **合规声明**：本工具仅用于对**已获得书面授权**的目标进行安全评估。未经授权扫描他人主机/网站可能违反法律法规。使用前请确认你有扫描权限。

## 提供的工具（8 个）

| 工具 | 功能 | 关键参数 |
|---|---|---|
| `scan_ports` | 并发 TCP 端口扫描，返回开放端口/服务名/可选横幅 | `target`(必填), `ports`, `timeout`, `grab_banners` |
| `grab_banner` | 连接端口抓取服务横幅（可发送自定义探测数据） | `target`, `port`(必填), `send_data` |
| `check_http_headers` | 检查 HTTP 安全响应头（HSTS/CSP/X-Frame-Options/…）与 Cookie 标志 | `url`(必填), `verify_ssl` |
| `check_tls` | 检查 TLS 协议版本（识别 TLS1.0/1.1 弱协议）、密码套件、证书有效期 | `host`(必填), `port` |
| `check_common_web_exposures` | 探测 `.git/config`、`.env`、actuator、备份文件等常见暴露路径 | `base_url`(必填), `paths` |
| `lookup_cve` | 按关键字/软件版本查询 NVD CVE（**需联网**，未带 key 受限流） | `keyword`(必填) |
| `test_sqli` | 防御性 SQL 注入检测（注入单引号/布尔载荷，按错误回显或响应差异判定） | `url`(必填), `param` |
| `test_xss` | 防御性反射型 XSS 检测（注入载荷并检查是否原样回显） | `url`(必填), `param`, `payload` |

`ports` 参数支持：`common`（约 40 个常见端口）、`web`、`1-1024`、`22,80,8000-8100` 组合、`all`（1-65535，慎用）。

## 快速验证（自检）

```bash
python3 server.py --selftest
```

## 手动测试协议（可选）

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
| python3 server.py
```

## 接入 pi

### 方式一：命令行注册（用户级）

```bash
pi mcp add vulnscan -- python3 /path/to/vulnscan-mcp/server.py
```

> Windows 原生环境把 `python3` 换成 `python`，路径换成 `F:\PI\vulnscan-mcp\server.py`。

### 方式二：写配置文件

用户级：`~/.pi/agent/mcp.json`；项目级：项目根目录 `.pi/mcp.json`。

```json
{
  "mcpServers": {
    "vulnscan": {
      "command": "python3",
      "args": ["/mnt/f/PI/vulnscan-mcp/server.py"],
      "description": "防御性漏洞扫描：端口扫描、横幅抓取、HTTP 安全头、TLS、Web 暴露路径、CVE 查询、SQL 注入/XSS 检测",
      "exposure": "direct"
    }
  }
}
```

- 工具在 pi 中注册为 `mcp__vulnscan__scan_ports` 等。
- `exposure` 可选 `direct`（模型直接可见）或 `codemode`（默认，脚本调用）。
- 注册后执行 `pi mcp list` 验证连接，会话内用 `/mcp` 或 `/reload`。

## 输出约定

每个工具返回 Markdown 文本 + 末尾一个 `json` 代码块（机器可解析）。发现项带严重度：`HIGH / MEDIUM / LOW / INFO`，便于后续做风险评级与 SIEM/告警关联。

## 安全约束

- 仅提供**防御性评估**能力，不含任何利用代码。
- `lookup_cve` 为只读查询；`test_sqli`/`test_xss` 仅注入无害探测载荷（单引号/布尔逻辑/HTML 标签），不执行数据提取、写入或破坏性操作；其余工具只做探测。
- 扫描速率受 `max_workers`/`timeout` 控制，默认温和，避免对被扫描目标造成压力。
