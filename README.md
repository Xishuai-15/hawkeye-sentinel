# 鹰眼哨兵 · 漏洞扫描智能体

> **Hawkeye Sentinel** — 一个基于 [Pi](https://pi.dev) 编码智能体 + MCP（Model Context Protocol）的**防御性漏洞扫描与报告自动生成**项目。

![logo](frontend/public/shield.svg)

## 界面预览

| 首页（输入目标即可扫描） | 扫描结果（风险统计 + 发现列表） |
|---|---|
| ![首页](docs/home.png) | ![扫描结果](docs/scan-result.png) |

---

## ⚠️ 合规声明（必读）

本项目仅用于对**已获得书面授权**的目标进行防御性安全评估，例如：

- 你自己搭建的靶场（如 [DVWA](https://github.com/digininja/DVWA)）
- 本地/局域网内的实验环境
- 明确授权你做安全测试的资产

**未经授权扫描他人主机、网站或网络可能违反法律法规**。请务必在扫描前确认授权范围。

---

## 一、项目简介

本项目将一个"编码智能体 Pi"改造成一个**漏洞扫描智能体**，具备以下能力：

1. **漏洞扫描**：通过 `vulnscan-mcp` 提供端口扫描、HTTP 安全头检查、TLS 检查、Web 敏感路径探测、CVE 查询，以及 **SQL 注入 / 反射型 XSS** 主动检测。
2. **报告编写**：通过 `report-mcp` 对扫描发现做风险评级，输出可读的 Markdown / TXT 报告（学有余力可输出 HTML / DOCX / PPTX）。
3. **一键编排**：通过 `vulnscan-report` skill，让 Pi 自动完成「扫描 → 分析 → 出报告」全流程。
4. **图形化前端**：Vue 3 + TypeScript 构建的 Web 界面，输入目标即可扫描、看结果、下载报告。

### 命名与 Logo

- 中文名：**鹰眼哨兵**（四字，取"鹰眼"之洞察 + "哨兵"之守卫）
- 英文名：Hawkeye Sentinel
- Logo：盾牌 + 眼睛造型（`frontend/public/shield.svg`），寓意"防御性监测"

---

## 二、整体架构

```
┌─────────────────────────────────────────────────────────────┐
│                      鹰眼哨兵 智能体                          │
│                                                             │
│   ┌──────────┐   ┌──────────────────────┐                   │
│   │ Pi 智能体 │──▶│  skills/              │  SKILL.md 编排    │
│   │ (pi.dev) │   │  vulnscan-report/     │  扫描→分析→报告    │
│   └────┬─────┘   └──────────────────────┘                   │
│        │ MCP (stdio JSON-RPC 2.0)                            │
│   ┌────▼──────────────┐   ┌───────────────┐                 │
│   │  vulnscan-mcp     │   │  report-mcp    │                 │
│   │  端口/TLS/安全头/  │   │  评级/报告输出  │                 │
│   │  暴露路径/CVE      │   │  md/txt/html/  │                 │
│   └────────┬─────────┘   │  docx/pptx     │                 │
│            │             └───────────────┘                 │
│   ┌────────▼─────────────────────────────────────┐          │
│   │  backend/server.py（HTTP API，复用扫描逻辑）  │          │
│   │  /api/scan/*   /api/report   静态托管 dist/   │          │
│   └────────┬─────────────────────────────────────┘          │
│            │ HTTP                                           │
│   ┌────────▼──────────┐                                     │
│   │  frontend/（Vue3） │  浏览器图形化界面                    │
│   └───────────────────┘                                     │
└─────────────────────────────────────────────────────────────┘
```

**数据流**：Pi 通过 MCP 调用 `vulnscan` 扫描 → skill 汇总结果 → 调用 `report` 生成报告文件；前端则通过 `backend` 的 HTTP API 复用同一套扫描逻辑，实现图形化操作。

---

## 三、目录结构

```
F:/PI/
├── README.md                  # 本文档
├── .gitignore
├── LICENSE
├── vulnscan-mcp/              # 漏洞扫描 MCP（零依赖）
│   ├── server.py
│   ├── README.md
│   └── mcp.json.example
├── report-mcp/                # 报告编写 MCP（零依赖）
│   ├── server.py
│   ├── README.md
│   └── mcp.json.example
├── skills/
│   └── vulnscan-report/
│       └── SKILL.md           # 漏扫报告 skill（扫描→分析→报告）
├── backend/
│   └── server.py              # 前端后端（HTTP API + 静态托管）
├── frontend/                  # 图形化前端（Vue 3 + TS + Vite）
│   ├── src/
│   │   ├── App.vue
│   │   ├── components/
│   │   ├── api.ts
│   │   └── types.ts
│   └── public/shield.svg      # Logo
├── demo/
│   └── target.py              # 演示靶场（含 SQL 注入 + 反射型 XSS，本地练习用）
├── start.sh / start.ps1       # 一键启动脚本（Linux/WSL 与 Windows）
├── docs/                      # 界面截图 + 学习笔记
└── .pi/                       # Pi 项目配置
    ├── SYSTEM.md              # 智能体人设（网络安全专家）
    ├── mcp.json               # 注册 vulnscan + report 两个 MCP
    └── settings.json          # 注册 skills
```

---

## 四、环境要求

| 依赖 | 版本要求 | 用途 |
|---|---|---|
| Python | 3.10+ | 两个 MCP 服务器 + 后端（均零第三方依赖） |
| Node.js | 22.19+（含 npm） | 前端构建（Vite） |
| Pi | 最新版 | 编码智能体（可选，仅命令行方式需要） |
| 可选：python-docx / python-pptx | 最新 | report-mcp 输出 DOCX/PPTX |

---

## 五、快速开始

### 5.1 自检两个 MCP 服务器

```bash
cd vulnscan-mcp && python3 server.py --selftest
cd ../report-mcp && python3 server.py --selftest
```

### 5.2 命令行方式（通过 Pi）

1. 确认 Pi 已安装并登录（参考 <https://pi.dev>）。
2. 在 `F:/PI` 下启动 Pi，项目级配置 `.pi/mcp.json` 会自动加载：

   ```bash
   cd F:/PI
   pi
   ```

3. 在 Pi 会话内验证 MCP 连接：

   ```text
   pi mcp list          # 应看到 vulnscan 与 report 均已连接
   /mcp                 # 交互式查看连接状态
   ```

4. 让 Pi 执行扫描（示例：扫描本地 DVWA 靶场）：

   ```text
   使用漏扫报告 skill 扫描 http://localhost/dvwa，输出 markdown 报告
   ```

   或强制加载 skill：

   ```text
   /skill:vulnscan-report http://localhost/dvwa
   ```

   Pi 会自动：调用 `vulnscan` 扫描 → 汇总分析 → 调用 `report` 生成报告 → 返回报告文件路径。

### 5.3 图形化方式（前端）

**方式 A：单命令部署（推荐，后端已内置静态托管）**

```bash
# 1. 构建前端（首次或修改前端后）
cd frontend
npm install
npm run build

# 2. 启动后端（自动托管 frontend/dist + 提供 API）
cd ..
python3 backend/server.py --port 8000

# 3. 浏览器打开
#    http://127.0.0.1:8000/
```

> 也可以直接运行一键启动脚本：`./start.sh`（Linux/WSL）或 `start.ps1`（Windows PowerShell）。

**方式 C：配合演示靶场体验完整闭环（推荐先试这个）**

```bash
# 终端 1：启动演示靶场（内置 SQL 注入 + 反射型 XSS 两个漏洞点）
python3 demo/target.py --port 8081

# 终端 2：启动后端
python3 backend/server.py --port 8000

# 浏览器打开 http://127.0.0.1:8000，目标填：
#   http://127.0.0.1:8081/user?id=1   （自动模式，可同时扫出 SQL 注入与安全头缺失）
#   http://127.0.0.1:8081/search?q=hi （可扫出反射型 XSS）
```

**方式 B：开发模式（前后端热更新）**

```bash
# 终端 1：启动后端
python3 backend/server.py --port 8000

# 终端 2：启动前端 dev server（自动把 /api 代理到 8000）
cd frontend
npm install
npm run dev
# 打开 http://localhost:5173/
```

> Windows 原生环境请把 `python3` 换成 `python`。

---

## 六、MCP 工具清单

### 6.1 vulnscan-mcp（漏洞扫描）

| 工具 | 功能 | 关键参数 |
|---|---|---|
| `scan_ports` | 并发 TCP 端口扫描，返回开放端口/服务/横幅 | `target`(必填), `ports`, `grab_banners` |
| `grab_banner` | 连接端口抓取服务横幅 | `target`, `port`(必填) |
| `check_http_headers` | HTTP 安全头与 Cookie 标志检查 | `url`(必填) |
| `check_tls` | TLS 协议版本、密码套件、证书检查 | `host`(必填), `port` |
| `check_common_web_exposures` | 探测 `.git/.env/actuator/备份` 等暴露路径 | `base_url`(必填) |
| `lookup_cve` | 按关键字查询 NVD CVE（需联网） | `keyword`(必填) |
| `test_sqli` | 防御性 SQL 注入检测（错误回显 / 响应差异） | `url`(必填), `param` |
| `test_xss` | 防御性反射型 XSS 检测（载荷原样回显） | `url`(必填), `param`, `payload` |

`ports` 支持：`common`（约 40 个常见端口）、`web`、`1-1024`、`22,80,8000-8100`、`all`（慎用）。

### 6.2 report-mcp（报告编写）

| 工具 | 功能 | 关键参数 |
|---|---|---|
| `analyze_findings` | findings 严重度统计 + 风险评级（严重/高/中/低/信息）+ 风险评分（0-100） | `findings`(必填) |
| `write_report` | 结构化数据 → 报告文件（md/txt/html） | `target`(必填), `findings`/`sections` |
| `write_report_from_scan` | 完整扫描结果 JSON → 自动汇总出报告（一键式） | `target`, `scan_results`(必填) |
| `export_docx` | 导出 DOCX（可选，需 python-docx） | `target`(必填) |
| `export_pptx` | 导出 PPTX（可选，需 python-pptx） | `target`(必填) |

**findings 统一结构**：

```json
{
  "title": "缺少 HSTS",
  "severity": "HIGH",
  "severity_cn": "高",
  "detail": "站点未设置 Strict-Transport-Security 头",
  "recommendation": "配置 HSTS"
}
```

兼容 `title/check/name/path`、`detail/description/desc`、`recommendation/rec` 等字段名，严重度支持中英文。

---

## 七、后端 API

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/health` | 健康检查 |
| POST | `/api/scan/ports` | 端口扫描 |
| POST | `/api/scan/headers` | HTTP 安全头检查 |
| POST | `/api/scan/tls` | TLS 检查 |
| POST | `/api/scan/exposures` | Web 暴露路径检查 |
| POST | `/api/scan/sqli` | SQL 注入检测（防御性） |
| POST | `/api/scan/xss` | 反射型 XSS 检测（防御性） |
| POST | `/api/scan/full` | 一键全量扫描（按目标类型自动选扫描项） |
| POST | `/api/report` | 生成报告文件 |

示例：

```bash
curl -X POST http://127.0.0.1:8000/api/scan/full \
  -H 'Content-Type: application/json' \
  -d '{"target":"http://127.0.0.1:8000"}'
```

---

## 八、风险评级说明

| 等级 | 判定依据 | 典型场景 |
|---|---|---|
| 严重 (CRITICAL) | 可直接导致失陷/敏感数据泄露 | 数据库端口无鉴权暴露、`.env` 密钥泄露 |
| 高 (HIGH) | 高危配置错误 | 弱 TLS 协议、缺少 HSTS、git 仓库暴露 |
| 中 (MEDIUM) | 需结合条件利用 | 缺少 CSP/X-Frame-Options、数据库端口暴露 |
| 低 (LOW) | 信息泄露/加固项 | Server 头泄露、robots.txt 枚举 |
| 信息 (INFO) | 观察性发现 | 开放端口、已设置的安全头 |

风险评分（0-100）按严重度加权计算，仅作横向对比参考，不代表漏洞可利用性。

---

## 九、故障排查

| 现象 | 处理 |
|---|---|
| `pi mcp list` 报错 | 检查 `.pi/mcp.json` 中 `command`/`args` 路径是否正确（Windows 用 `python`，路径 `F:/PI/...`） |
| MCP 工具在 Pi 中不可见 | 注册后执行 `/reload`；确认 `exposure` 为 `direct` |
| 前端打不开后端 | 确认后端已启动且端口正确；开发模式确认 Vite 代理指向 8000 |
| `lookup_cve` 失败 | NVD API 未带 key 受限流，或需联网 |
| DOCX/PPTX 报错 | 执行 `pip install python-docx python-pptx` |
| 扫描超时 | 目标可能不可达；在调用参数中调大 `timeout` |

---

## 十、学习笔记

本项目的学习笔记（部署过程、MCP 开发、skill 编写、前端搭建的心得）见 [`docs/`](./docs/) 目录，也会同步到团队仓库：

- 团队学习仓库：<https://github.com/anseryu-iii/CUZ_From_Zero_To_Keep_Learning>

---

## 十一、License

MIT License，详见 [LICENSE](./LICENSE)。再次提醒：请仅用于授权目标。
