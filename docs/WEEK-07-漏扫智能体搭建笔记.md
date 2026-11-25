Tag:  #网安实验室 #MCP #智能体 #Pi
Author: #Xishuai-15
Latest Update：2026/11/25

---

# 漏扫智能体（鹰眼哨兵）搭建笔记

本文记录把 Pi 编码智能体改造成"漏洞扫描智能体"的完整过程，覆盖 MCP 开发、skill 编写、前端搭建三部分。项目代码见本仓库根目录。

## 一、认识 Pi 与 MCP

### 1.1 Pi 是什么

[Pi](https://pi.dev) 是一个**可扩展的智能体框架**（`@earendil-works/pi-coding-agent`），类比 Claude Code / Codex，但更轻量、更强调"把智能体改造成你自己的样子"。它的三大扩展点：

| 扩展点 | 作用 | 本项目对应 |
|---|---|---|
| **MCP Server** | 通过标准协议给模型加工具 | `vulnscan-mcp`、`report-mcp` |
| **Skill** | 给模型加载特定工作流的指令 | `skills/vulnscan-report/SKILL.md` |
| **SYSTEM.md** | 替换/追加系统提示词（人设） | `.pi/SYSTEM.md` |

### 1.2 MCP（Model Context Protocol）要点

MCP 是 Anthropic 提出的"AI 工具调用"标准协议，核心概念：

- **传输层**：本项目用 **stdio**（进程标准输入输出），每行一个 JSON-RPC 2.0 消息。
- **核心方法**：`initialize`（握手）、`tools/list`（列出工具）、`tools/call`（调用工具）。
- **工具命名**：Pi 中注册为 `mcp__<server>__<tool>`，如 `mcp__vulnscan__scan_ports`。

一个最小 MCP 服务器的"主循环"长这样：

```python
while True:
    line = sys.stdin.buffer.readline()
    if not line: break
    msg = json.loads(line)
    resp = handle_request(msg)
    sys.stdout.write(json.dumps(resp) + "\n")
```

> 关键坑：**日志必须写到 stderr**，否则会污染 stdout 的协议流，导致握手失败。

### 1.3 Pi 的项目配置

Pi 在项目根目录读 `.pi/`：

| 文件 | 作用 |
|---|---|
| `.pi/SYSTEM.md` | **替换**该项目的系统提示词（本项目设成"网络安全专家"人设） |
| `.pi/mcp.json` | 项目级 MCP 服务器注册 |
| `.pi/settings.json` | 项目级设置（注册 skills 等） |

## 二、开发 vulnscan-mcp（漏洞扫描）

### 2.1 设计原则

- **零第三方依赖**：只用 Python 标准库（socket / ssl / urllib），降低部署门槛。
- **防御性**：只做探测与配置审计，不含任何利用代码。
- **输出约定**：每个工具返回 Markdown 文本 + 末尾一个 `json` 代码块（机器可解析），便于 skill/前端消费。

### 2.2 六个工具的实现要点

| 工具 | 实现核心 |
|---|---|
| `scan_ports` | `ThreadPoolExecutor` 并发 `connect`，`socket.getservbyport` 做服务名识别 |
| `grab_banner` | 连接后 `recv(1024)`，可发送自定义探测数据（如 `HEAD / HTTP/1.0\r\n\r\n`） |
| `check_http_headers` | `urllib` 请求后遍历 `SECURITY_HEADER_CHECKS`，缺失即报 finding |
| `check_tls` | `ssl.SSLContext` 逐版本尝试握手，识别 TLS1.0/1.1 弱协议；`getpeercert` 读证书有效期 |
| `check_common_web_exposures` | 并发探测 `.git/config`、`.env`、`/actuator/env` 等敏感路径 |
| `lookup_cve` | 调 NVD 2.0 API，未带 key 受限流 |

### 2.3 教训

1. **工具返回类型要统一**：早期 `check_tls` 在错误时返回 dict（error_result），其他返回字符串，导致后端消费时要兼容两种。要么统一返回字符串，要么在消费端做 `isinstance` 判断。
2. **暴露路径扫描有假阳性风险**：如果目标站点有 SPA 回退（所有 404 都返回 index.html），`.git/config` 等路径会全部报 200 假阳性。真实扫描器应做**内容签名校验**（如 `.git/config` 的 200 响应需包含 `[core`）。

## 三、开发 report-mcp（报告编写）

### 3.1 findings 归一化

不同工具返回的字段名五花八门，报告模块需要**归一化**：

```python
def normalize_finding(f):
    return {
        "title": _pick(f, "title", "check", "name", "path"),
        "severity": normalize_severity(f.get("severity")),
        "detail": _pick(f, "detail", "description", "desc"),
        "recommendation": _pick(f, "recommendation", "rec", "suggestion"),
    }
```

严重度支持中英文别名映射（`HIGH`/`高`/`P1` → `HIGH`），极大提升兼容性。

### 3.2 风险评分

采用"最高严重度主导 + 数量加权"：

```python
weighted = sum(SEVERITY_WEIGHT[f["severity"]] for f in findings)
score = min(100.0, weighted / total * 20.0)
```

CRITICAL=5、HIGH=4、MEDIUM=3、LOW=2、INFO=1。评分仅作横向对比，不表示可利用性。

### 3.3 可选 docx/pptx

用 `import docx` / `import pptx` **在函数内部 try 导入**，未安装时返回安装指引而非崩溃，实现"学有余力"的渐进能力。

## 四、编写 skill（扫描 → 分析 → 报告）

skill 是一个带 frontmatter 的 `SKILL.md`，放在 `skills/` 下，通过 `.pi/settings.json` 的 `skills` 字段注册。

```markdown
---
name: vulnscan-report
description: 对已获授权目标执行防御性漏洞扫描并自动生成报告。当用户要求"扫描/漏扫/安全评估/出报告"时使用。
---
```

**关键设计**：description 决定"何时触发"。要写清"做什么 + 何时用"，否则模型不会主动加载。

skill 正文把流程拆成六步：确认授权 → 按目标类型选扫描项 → 汇总 JSON → 分析 → 出报告 → 回复用户。每一步都给出**具体工具名**（`mcp__vulnscan__scan_ports`）和参数示例。

## 五、搭建前端

### 5.1 技术选型

- **前端**：Vue 3 + TypeScript + Vite（任务参考技术栈）。
- **后端**：Python 标准库 `http.server`（复用 vulnscan/report 的扫描逻辑），用 `importlib.util.spec_from_file_location` 以不同模块名加载两个同名 `server.py`，避免 import 冲突。
- **零依赖**：后端无第三方依赖，前端仅 `vue` 一个运行时依赖。

### 5.2 前后端解耦

后端暴露 REST API（`/api/scan/*`、`/api/report`），前端通过 Vite 代理访问。后端还内置**静态托管 `frontend/dist`**，实现"一条命令部署"：

```bash
python3 backend/server.py --port 8000  # 打开 http://127.0.0.1:8000 即用
```

### 5.3 美观化要点

- 深色安全仪表盘风格（深蓝底 + 青色/绿色渐变 accent）。
- 风险等级用**色块 + 大字号**突出；严重度分布用**横向条形图**（纯 CSS，无图表库）。
- 严重度徽章按等级配色（严重=红、高=橙、中=黄、低=蓝、信息=灰）。

## 六、踩坑汇总

| 坑              | 现象                           | 解决                         |
| -------------- | ---------------------------- | -------------------------- |
| 日志写 stdout     | MCP 握手失败                     | 日志统一走 `sys.stderr`         |
| 工具返回类型不一致      | 消费端 `re.findall` 报 TypeError | 统一返回类型或消费端 `isinstance` 判断 |
| 双重归一化          | finding 的 `raw` 字段泄漏内部字段     | 归一化只做一次，raw 排除内部字段         |
| SPA 回退导致假阳性    | 暴露路径全报 200                   | 静态服务对缺失文件返回 404，扫描器做内容校验   |
| 后台进程被 shell 回收 | 测试时服务消失                      | 测试用 `nohup`，正式运行在独立终端      |

## 七、下一步计划

- [ ] 接入真实靶场 DVWA（Docker 部署）跑一次完整扫描
- [ ] 前端增加"历史报告"列表与可视化趋势
- [ ] report-mcp 完善 DOCX/PPTX 报告模板
- [ ] 引入 nuclei 作为更专业的漏扫引擎对比
