#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Report MCP Server — 漏洞扫描报告编写工具集（Report writer for vulnerability scans）

将漏洞扫描结果（findings）分析、评级，并输出为可读的报告文件。
最低要求输出 Markdown / TXT；学有余力时支持 HTML / DOCX / PPTX。

纯 Python 标准库实现（Markdown/TXT/HTML 零第三方依赖）。
DOCX / PPTX 为可选能力：仅在检测到 python-docx / python-pptx 已安装时可用，
否则返回明确的安装指引（不报错、不中断）。

通过 stdio 传输的 JSON-RPC 2.0 实现 MCP 协议。

提供的工具：
  analyze_findings        对 findings 列表做严重度统计、风险评级与修复优先级排序
  write_report            将结构化扫描结果写成报告文件（markdown/txt/html）
  write_report_from_scan  一键式：接收完整扫描结果 JSON，自动汇总并出报告
  export_docx             将报告导出为 DOCX（需 python-docx，可选）
  export_pptx             将报告导出为 PPTX（需 python-pptx，可选）

用法：
  python3 server.py             # 以 MCP stdio 服务运行
  python3 -m server --selftest  # 本地自检（不起服务）
"""

import json
import os
import re
import sys
from datetime import datetime, timezone

SERVER_NAME = "report"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

# ---------------------------------------------------------------------------
# 严重度定义与工具函数
# ---------------------------------------------------------------------------

# 严重度等级：从高到低。中文名用于报告展示。
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_CN = {
    "CRITICAL": "严重",
    "HIGH": "高",
    "MEDIUM": "中",
    "LOW": "低",
    "INFO": "信息",
}
SEVERITY_WEIGHT = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
}

# 严重度别名（兼容不同工具的命名）
_ALIAS = {
    "CRITICAL": "CRITICAL", "严重": "CRITICAL", "危急": "CRITICAL", "P0": "CRITICAL",
    "HIGH": "HIGH", "高": "HIGH", "P1": "HIGH",
    "MEDIUM": "MEDIUM", "中": "MEDIUM", "中危": "MEDIUM", "P2": "MEDIUM",
    "LOW": "LOW", "低": "LOW", "低危": "LOW", "P3": "LOW",
    "INFO": "INFO", "信息": "INFO", "提示": "INFO", "P4": "INFO", "NOTE": "INFO",
}


def log(*args):
    print("[report]", *args, file=sys.stderr, flush=True)


def now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_local():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def normalize_severity(v):
    """将任意严重度表示归一化到 CRITICAL/HIGH/MEDIUM/LOW/INFO。"""
    if v is None:
        return "INFO"
    key = str(v).strip().upper()
    return _ALIAS.get(key, _ALIAS.get(key.split()[0], "INFO"))


def _pick(obj, *keys):
    """从 dict 中按顺序取第一个存在的非空字符串值。"""
    if not isinstance(obj, dict):
        return None
    for k in keys:
        v = obj.get(k)
        if v is not None and str(v).strip():
            return v
    return None


def normalize_finding(f):
    """把不同工具返回的 finding 归一化为统一结构。

    兼容字段：title/check/name/path（标题）、detail/description/desc（说明）、
    recommendation/rec/suggestion（修复建议）、evidence/证据、severity/level。
    """
    if isinstance(f, str):
        return {
            "title": f,
            "severity": "INFO",
            "severity_cn": "信息",
            "detail": "",
            "recommendation": "",
        }
    if not isinstance(f, dict):
        return None

    sev = normalize_severity(f.get("severity") or f.get("level"))
    title = _pick(f, "title", "check", "name", "path", "id")
    if not title:
        # 兜底：无标题时用 detail 前 40 字
        detail_raw = _pick(f, "detail", "description", "desc")
        title = (str(detail_raw)[:40] + "…") if detail_raw else "(未命名发现)"
    return {
        "title": str(title).strip(),
        "severity": sev,
        "severity_cn": SEVERITY_CN[sev],
        "detail": str(_pick(f, "detail", "description", "desc", "evidence") or "").strip(),
        "recommendation": str(_pick(f, "recommendation", "rec", "suggestion", "advice") or "").strip(),
        # 保留原始额外字段，便于溯源
        "raw": {k: v for k, v in f.items()
                if k not in ("title", "check", "name", "path", "id",
                             "detail", "description", "desc", "evidence",
                             "recommendation", "rec", "suggestion", "advice",
                             "severity", "level", "severity_cn", "raw")},
    }


def parse_findings(value):
    """把 findings 参数解析为统一 finding 列表。

    支持：JSON 字符串、list、dict（单个 finding）、{"findings": [...]}。
    """
    if value is None:
        return []
    if isinstance(value, str):
        value = value.strip()
        if not value:
            return []
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            # 非 JSON 字符串，当作单条无标题发现
            return [normalize_finding({"title": value, "severity": "INFO"})]
    if isinstance(value, dict):
        # {"findings": [...]} 或 {"sections": [...]}
        if "findings" in value:
            value = value["findings"]
        elif "sections" in value:
            flat = []
            for sec in value["sections"]:
                if isinstance(sec, dict):
                    flat.extend(sec.get("findings") or [])
            return [n for n in (normalize_finding(f) for f in flat) if n]
        else:
            value = [value]
    if not isinstance(value, list):
        return []
    return [n for n in (normalize_finding(f) for f in value) if n]


# ---------------------------------------------------------------------------
# 分析逻辑
# ---------------------------------------------------------------------------


def analyze(findings):
    """统计严重度、计算风险等级与风险分。"""
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    total = len(findings)
    # 风险分：0-100。按最高严重度主导 + 数量加权。
    score = 0.0
    if total:
        weighted = sum(SEVERITY_WEIGHT[f["severity"]] for f in findings)
        score = min(100.0, weighted / total * 20.0)

    # 风险等级
    if counts["CRITICAL"] > 0:
        level = "严重"
    elif counts["HIGH"] > 0:
        level = "高"
    elif counts["MEDIUM"] > 0:
        level = "中"
    elif counts["LOW"] > 0:
        level = "低"
    elif total:
        level = "信息"
    else:
        level = "无风险"

    return {
        "total": total,
        "counts": counts,
        "score": round(score, 1),
        "level": level,
    }


def prioritize(findings):
    """按严重度降序排序。"""
    return sorted(findings, key=lambda f: -SEVERITY_WEIGHT.get(f["severity"], 0))


def render_report(title, target, sections, meta=None, recommendations=None):
    """渲染报告正文（Markdown）。返回 (md_text, flat_findings)。"""
    flat = []
    for sec in sections:
        for f in sec.get("findings", []):
            flat.append(f)

    stat = analyze(flat)
    meta = meta or {}
    recommendations = recommendations or []

    md = []
    md.append(f"# {title}")
    md.append("")
    md.append("## 一、报告摘要")
    md.append("")
    md.append("| 项目 | 内容 |")
    md.append("|---|---|")
    md.append(f"| 扫描目标 | `{target}` |")
    md.append(f"| 风险等级 | **{stat['level']}** |")
    md.append(f"| 风险评分 | {stat['score']} / 100 |")
    md.append(f"| 发现总数 | {stat['total']} |")
    md.append(f"| 生成时间 | {meta.get('generated_at', now_local())} |")
    if meta.get("scanner"):
        md.append(f"| 扫描工具 | {meta['scanner']} |")
    if meta.get("scan_time"):
        md.append(f"| 扫描时间 | {meta['scan_time']} |")
    md.append("")

    # 严重度分布
    md.append("### 严重度分布")
    md.append("")
    md.append("| 严重度 | 数量 |")
    md.append("|---|---|")
    for s in SEVERITY_ORDER:
        md.append(f"| {SEVERITY_CN[s]} ({s}) | {stat['counts'][s]} |")
    md.append("")

    # 结论
    md.append("### 结论")
    md.append("")
    md.append(_verdict_text(stat))
    md.append("")

    # 发现详情
    md.append("## 二、发现详情")
    md.append("")
    if not flat:
        md.append("未发现任何安全问题。")
        md.append("")
    else:
        # 按严重度分组展示
        for s in SEVERITY_ORDER:
            group = [f for f in flat if f["severity"] == s]
            if not group:
                continue
            md.append(f"### {SEVERITY_CN[s]}（{s}）— {len(group)} 项")
            md.append("")
            for i, f in enumerate(group, 1):
                md.append(f"#### {s}-{i} {f['title']}")
                md.append("")
                md.append(f"- **严重度**: {f['severity_cn']}（{f['severity']}）")
                if f["detail"]:
                    md.append(f"- **详情**: {f['detail']}")
                if f["recommendation"]:
                    md.append(f"- **修复建议**: {f['recommendation']}")
                if f["raw"]:
                    md.append(f"- **附加信息**: `{json.dumps(f['raw'], ensure_ascii=False)}`")
                md.append("")

    # 修复建议
    if recommendations:
        md.append("## 三、修复建议（按优先级）")
        md.append("")
        for i, r in enumerate(recommendations, 1):
            if isinstance(r, dict):
                sev = normalize_severity(r.get("severity"))
                md.append(f"{i}. **[{SEVERITY_CN[sev]}]** {r.get('title', '')} — {r.get('detail', '')}")
            else:
                md.append(f"{i}. {r}")
        md.append("")

    # 附录
    md.append("## 四、附录")
    md.append("")
    md.append("### 扫描参数")
    md.append("")
    if meta:
        md.append("```json")
        md.append(json.dumps(meta, ensure_ascii=False, indent=2))
        md.append("```")
    else:
        md.append("（未提供）")
    md.append("")
    md.append("### 免责声明")
    md.append("")
    md.append("> 本报告仅用于对**已获授权**的目标进行防御性安全评估。"
               "扫描结果基于探测时点的网络状态与配置快照，不构成对漏洞可利用性的保证。"
               "未经授权扫描他人系统可能违反法律法规。")
    md.append("")
    return "\n".join(md), flat


def _verdict_text(stat):
    if stat["total"] == 0:
        return "本次扫描未发现任何安全问题，目标当前配置未暴露明显风险。"
    if stat["level"] == "严重":
        return ("发现**严重级**风险，存在高危配置错误或敏感信息暴露，"
                "建议**立即**处置并复查受影响资产。")
    if stat["level"] == "高":
        return "发现**高**级风险，建议尽快修复，优先处理高危项。"
    if stat["level"] == "中":
        return "发现**中**级风险，建议按计划修复，并关注基线加固。"
    return "仅发现**低/信息**级风险，建议作为日常加固项持续优化。"


# ---------------------------------------------------------------------------
# 工具实现
# ---------------------------------------------------------------------------


def tool_analyze_findings(args):
    findings = parse_findings(args.get("findings"))
    if not findings:
        return error_result("缺少有效参数 findings（需 JSON 数组）")
    findings = prioritize(findings)
    stat = analyze(findings)

    lines = ["# 发现分析结果", ""]
    lines.append(f"- 发现总数: {stat['total']}")
    lines.append(f"- 风险等级: **{stat['level']}**")
    lines.append(f"- 风险评分: {stat['score']} / 100")
    lines.append("")
    lines.append("| 严重度 | 数量 |")
    lines.append("|---|---|")
    for s in SEVERITY_ORDER:
        lines.append(f"| {SEVERITY_CN[s]} ({s}) | {stat['counts'][s]} |")
    lines.append("")
    lines.append("## 按优先级排序的发现")
    lines.append("")
    for i, f in enumerate(findings, 1):
        lines.append(f"{i}. **[{f['severity_cn']}]** {f['title']}")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps({"statistics": stat, "findings": findings},
                            ensure_ascii=False, indent=2))
    lines.append("```")
    return "\n".join(lines)


def _resolve_output(args):
    out_dir = args.get("output_dir") or "reports"
    out_dir = os.path.expanduser(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    fmt = str(args.get("format") or "markdown").lower()
    if fmt in ("md", "markdown"):
        ext = "md"
    elif fmt in ("txt", "text"):
        ext = "txt"
    elif fmt in ("html", "htm"):
        ext = "html"
    else:
        ext = "md"
    filename = args.get("filename")
    if not filename:
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        target_slug = re.sub(r"[^0-9A-Za-z._-]+", "_", str(args.get("target", "target")))
        filename = f"report_{target_slug}_{ts}.{ext}"
    if not filename.endswith(f".{ext}"):
        filename += f".{ext}"
    return out_dir, ext, filename


def _md_to_txt(md):
    """Markdown 简单转纯文本（去掉符号，保留可读性）。"""
    txt = md
    txt = re.sub(r"^#{1,6}\s*", "", txt, flags=re.MULTILINE)
    txt = re.sub(r"```[a-z]*\n?", "", txt)
    txt = re.sub(r"`([^`]*)`", r"\1", txt)
    txt = re.sub(r"\*\*([^*]*)\*\*", r"\1", txt)
    txt = re.sub(r"\*([^*]*)\*", r"\1", txt)
    txt = re.sub(r"^\s*[-*]\s+", "- ", txt, flags=re.MULTILINE)
    txt = re.sub(r"\|", " ", txt)
    txt = re.sub(r"^---+$", "-" * 40, txt, flags=re.MULTILINE)
    txt = re.sub(r"^\s*>\s?", "", txt, flags=re.MULTILINE)
    return txt


def _md_to_html(md, title):
    """Markdown 极简转 HTML（仅作美观展示，覆盖报告常用语法）。"""
    import html as _html
    esc = lambda s: _html.escape(s)

    body = esc(md)
    # 标题
    body = re.sub(r"^#### (.*)$", r"<h4>\1</h4>", body, flags=re.MULTILINE)
    body = re.sub(r"^### (.*)$", r"<h3>\1</h3>", body, flags=re.MULTILINE)
    body = re.sub(r"^## (.*)$", r"<h2>\1</h2>", body, flags=re.MULTILINE)
    body = re.sub(r"^# (.*)$", r"<h1>\1</h1>", body, flags=re.MULTILINE)
    # 代码块
    body = re.sub(r"```(?:json)?\n(.*?)```", r"<pre><code>\1</code></pre>",
                  body, flags=re.DOTALL)
    body = re.sub(r"`([^`]*)`", r"<code>\1</code>", body)
    # 加粗
    body = re.sub(r"\*\*([^*]*)\*\*", r"<strong>\1</strong>", body)
    # 表格（简化为带边框的文本块）
    body = re.sub(r"^\|(.*)\|$", r"<div class='trow'>\1</div>", body, flags=re.MULTILINE)
    body = re.sub(r"<div class='trow'>\s*-+\s*</div>", "", body)
    # 列表
    body = re.sub(r"^\s*[-*]\s+(.*)$", r"<li>\1</li>", body, flags=re.MULTILINE)
    # 引用
    body = re.sub(r"^>\s?(.*)$", r"<blockquote>\1</blockquote>", body, flags=re.MULTILINE)

    css = (
        "body{font-family:-apple-system,'Segoe UI','Microsoft YaHei',sans-serif;"
        "max-width:900px;margin:2rem auto;padding:0 1rem;color:#1f2933;line-height:1.7}"
        "h1{border-bottom:3px solid #0f766e;padding-bottom:.5rem;color:#0f172a}"
        "h2{border-bottom:1px solid #e2e8f0;padding-bottom:.3rem;color:#0f172a;margin-top:2rem}"
        "h3{color:#0f766e}h4{color:#334155}"
        "code{background:#f1f5f9;padding:.1rem .4rem;border-radius:4px;font-size:.9em}"
        "pre{background:#0f172a;color:#e2e8f0;padding:1rem;border-radius:8px;overflow:auto}"
        "blockquote{border-left:4px solid #f59e0b;margin:0;padding:.3rem 1rem;background:#fffbeb}"
        "li{margin:.2rem 0}.trow{border-bottom:1px solid #e2e8f0;padding:.2rem .5rem;white-space:pre}"
    )
    return (f"<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>"
            f"<title>{esc(title)}</title><style>{css}</style></head>"
            f"<body>{body}</body></html>")


def tool_write_report(args):
    target = args.get("target")
    if not target:
        return error_result("缺少参数 target")

    # sections 或 findings 二选一（统一在下方循环里做一次归一化）
    sections = args.get("sections")
    if sections is None:
        sections = [{"name": "扫描发现", "findings": args.get("findings")}]
    elif isinstance(sections, str):
        try:
            sections = json.loads(sections)
        except json.JSONDecodeError:
            return error_result("sections 需为 JSON 数组")

    # 归一化 sections
    norm_sections = []
    for sec in sections:
        if isinstance(sec, dict):
            norm_sections.append({
                "name": sec.get("name", "未命名"),
                "findings": parse_findings(sec.get("findings")),
            })
        else:
            norm_sections.append({"name": "未命名", "findings": parse_findings(sec)})

    meta = args.get("scan_meta") or args.get("meta") or {}
    if isinstance(meta, str):
        try:
            meta = json.loads(meta)
        except json.JSONDecodeError:
            meta = {}
    meta.setdefault("scanner", args.get("scanner") or "VulnScan MCP")
    meta.setdefault("generated_at", now_local())

    recommendations = args.get("recommendations") or []
    if isinstance(recommendations, str):
        try:
            recommendations = json.loads(recommendations)
        except json.JSONDecodeError:
            recommendations = [recommendations]

    title = args.get("title") or "漏洞扫描报告"

    md, flat = render_report(title, target, norm_sections, meta, recommendations)
    out_dir, ext, filename = _resolve_output(args)
    path = os.path.join(out_dir, filename)

    if ext == "md":
        content = md
    elif ext == "txt":
        content = _md_to_txt(md)
    elif ext == "html":
        content = _md_to_html(md, title)
    else:
        content = md

    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)

    stat = analyze(flat)
    lines = ["# 报告已生成", ""]
    lines.append(f"- 文件路径: `{path}`")
    lines.append(f"- 格式: {ext}")
    lines.append(f"- 发现总数: {stat['total']}，风险等级: **{stat['level']}**")
    lines.append("")
    lines.append("## 报告预览（前 60 行）")
    lines.append("")
    preview = "\n".join(md.splitlines()[:60])
    lines.append("```")
    lines.append(preview)
    lines.append("```")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps({
        "path": path, "format": ext, "title": title, "target": target,
        "statistics": stat, "findings": flat,
    }, ensure_ascii=False, indent=2))
    lines.append("```")
    return "\n".join(lines)


def _extract_sections_from_scan(scan_results):
    """从完整扫描结果 JSON 中提取 sections。

    兼容多种结构：
      1. {"sections": [...]}（已经是 sections）
      2. {"<tool>": {"findings": [...]}} 如 {"check_tls": {...}}
      3. {"findings": [...]}（扁平）
      4. vulnscan-mcp 各工具输出的 JSON 块合并后的字典
    """
    if isinstance(scan_results, str):
        try:
            scan_results = json.loads(scan_results)
        except json.JSONDecodeError:
            return None
    if not isinstance(scan_results, dict):
        return None

    # 结构 1：已有 sections
    if "sections" in scan_results:
        return scan_results["sections"]

    sections = []
    # 结构 2：按工具名分组
    known_tool_keys = {
        "scan_ports": "端口扫描",
        "check_http_headers": "HTTP 安全头检查",
        "check_tls": "TLS 安全检查",
        "check_common_web_exposures": "Web 暴露路径检查",
        "lookup_cve": "CVE 关联",
    }
    for key, name in known_tool_keys.items():
        if key in scan_results:
            data = scan_results[key]
            findings = []
            if isinstance(data, dict):
                findings = data.get("findings") or []
                # scan_ports 没有 findings，需从 open_ports 派生
                if key == "scan_ports" and data.get("open_ports"):
                    findings = [
                        {"title": f"开放端口 {p.get('port')} ({p.get('service')})",
                         "severity": "INFO",
                         "detail": f"横幅: {p.get('banner', '-')}",
                         "recommendation": "确认该端口为业务所需，否则建议关闭或限制访问。"}
                        for p in data["open_ports"]
                    ]
            sections.append({"name": name, "findings": findings})

    # 结构 3：扁平 findings
    if not sections and "findings" in scan_results:
        sections.append({"name": "扫描发现", "findings": scan_results["findings"]})

    # 兜底：把其他 dict 值里的 findings 也扫一遍
    if not sections:
        for k, v in scan_results.items():
            if isinstance(v, dict) and v.get("findings"):
                sections.append({"name": k, "findings": v["findings"]})
    return sections


def tool_write_report_from_scan(args):
    target = args.get("target")
    if not target:
        return error_result("缺少参数 target")
    scan_results = args.get("scan_results") or args.get("results")
    if not scan_results:
        return error_result("缺少参数 scan_results")

    sections = _extract_sections_from_scan(scan_results)
    if sections is None:
        return error_result("scan_results 无法解析为 JSON")

    meta = {
        "scanner": args.get("scanner") or "VulnScan MCP",
        "scan_time": args.get("scan_time") or now_local(),
        "generated_at": now_local(),
    }
    title = args.get("title") or f"漏洞扫描报告 - {target}"

    return tool_write_report({
        "target": target,
        "title": title,
        "sections": sections,
        "scan_meta": meta,
        "recommendations": args.get("recommendations"),
        "format": args.get("format"),
        "output_dir": args.get("output_dir"),
        "filename": args.get("filename"),
    })


def _optional_docx(args):
    """可选：导出 DOCX。未装 python-docx 时返回指引。"""
    try:
        import docx  # noqa: F401
    except ImportError:
        return error_result(
            "未安装 python-docx，无法导出 DOCX。安装：pip install python-docx。"
            "当前可使用 markdown/txt/html 格式。")

    from docx import Document
    from docx.shared import Pt, RGBColor

    target = args.get("target") or "target"
    sections = args.get("sections")
    if sections is None:
        sections = [{"name": "扫描发现", "findings": parse_findings(args.get("findings"))}]
    elif isinstance(sections, str):
        sections = json.loads(sections)
    norm_sections = []
    for sec in sections:
        norm_sections.append({
            "name": sec.get("name", "未命名") if isinstance(sec, dict) else "未命名",
            "findings": parse_findings(sec.get("findings") if isinstance(sec, dict) else sec),
        })

    doc = Document()
    doc.add_heading(args.get("title") or "漏洞扫描报告", level=1)
    flat = [f for sec in norm_sections for f in sec["findings"]]
    stat = analyze(flat)
    doc.add_paragraph(f"扫描目标: {target}")
    doc.add_paragraph(f"风险等级: {stat['level']}    风险评分: {stat['score']}/100")
    doc.add_paragraph(f"发现总数: {stat['total']}    生成时间: {now_local()}")

    for sec in norm_sections:
        doc.add_heading(sec["name"], level=2)
        for f in sec["findings"]:
            p = doc.add_paragraph()
            run = p.add_run(f"[{f['severity_cn']}] {f['title']}")
            run.bold = True
            if f["severity"] in ("CRITICAL", "HIGH"):
                run.font.color.rgb = RGBColor(0xC0, 0x00, 0x00)
            if f["detail"]:
                doc.add_paragraph(f"详情: {f['detail']}")
            if f["recommendation"]:
                doc.add_paragraph(f"修复建议: {f['recommendation']}")

    out_dir, _, filename = _resolve_output({**args, "format": "markdown"})
    filename = filename.rsplit(".", 1)[0] + ".docx"
    path = os.path.join(out_dir, filename)
    doc.save(path)
    return f"DOCX 报告已生成: {path}"


def _optional_pptx(args):
    """可选：导出 PPTX。未装 python-pptx 时返回指引。"""
    try:
        import pptx  # noqa: F401
    except ImportError:
        return error_result(
            "未安装 python-pptx，无法导出 PPTX。安装：pip install python-pptx。"
            "当前可使用 markdown/txt/html 格式。")

    from pptx import Presentation
    from pptx.util import Inches, Pt

    target = args.get("target") or "target"
    sections = args.get("sections")
    if sections is None:
        sections = [{"name": "扫描发现", "findings": parse_findings(args.get("findings"))}]
    elif isinstance(sections, str):
        sections = json.loads(sections)
    norm_sections = []
    for sec in sections:
        norm_sections.append({
            "name": sec.get("name", "未命名") if isinstance(sec, dict) else "未命名",
            "findings": parse_findings(sec.get("findings") if isinstance(sec, dict) else sec),
        })

    flat = [f for sec in norm_sections for f in sec["findings"]]
    stat = analyze(flat)

    prs = Presentation()
    # 封面
    slide = prs.slides.add_slide(prs.slide_layouts[0])
    slide.shapes.title.text = args.get("title") or "漏洞扫描报告"
    slide.placeholders[1].text = f"目标: {target}\n风险等级: {stat['level']} ({stat['score']}/100)\n{now_local()}"

    # 摘要
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    slide.shapes.title.text = "风险摘要"
    body = slide.placeholders[1].text_frame
    body.text = f"发现总数: {stat['total']}"
    for s in SEVERITY_ORDER:
        body.add_paragraph().text = f"{SEVERITY_CN[s]}: {stat['counts'][s]} 项"

    # 每个 section 一页
    for sec in norm_sections:
        slide = prs.slides.add_slide(prs.slide_layouts[1])
        slide.shapes.title.text = sec["name"]
        tf = slide.placeholders[1].text_frame
        tf.text = ""
        for f in sec["findings"][:8]:
            tf.add_paragraph().text = f"[{f['severity_cn']}] {f['title']}"

    out_dir, _, filename = _resolve_output({**args, "format": "markdown"})
    filename = filename.rsplit(".", 1)[0] + ".pptx"
    path = os.path.join(out_dir, filename)
    prs.save(path)
    return f"PPTX 报告已生成: {path}"


# ---------------------------------------------------------------------------
# MCP 协议与工具注册
# ---------------------------------------------------------------------------


def _arr_schema(items=None):
    return {"type": "array", "items": items or {"type": "object"}}


TOOLS = [
    {
        "name": "analyze_findings",
        "description": (
            "对漏洞扫描的 findings（发现列表）做严重度统计、风险评级（严重/高/中/低/信息）"
            "与风险评分（0-100），并按优先级排序。findings 为 JSON 数组，"
            "每项可含 severity/title/detail/recommendation 字段。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "findings": {"type": "string",
                             "description": "findings JSON 数组（或 JSON 字符串）"},
            },
            "required": ["findings"],
        },
    },
    {
        "name": "write_report",
        "description": (
            "将结构化扫描结果写成漏洞扫描报告文件。最低支持 markdown 与 txt，"
            "可选 html。参数 target 必填；findings 为 JSON 数组，或 sections 为分组结构。"
            "返回文件路径与预览。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "扫描目标（必填）"},
                "title": {"type": "string", "description": "报告标题，默认「漏洞扫描报告」"},
                "findings": {"type": "string", "description": "findings JSON 数组"},
                "sections": {"type": "string", "description": "分组结构 JSON：[{name, findings}]"},
                "recommendations": {"type": "string", "description": "修复建议列表 JSON"},
                "scan_meta": {"type": "string", "description": "扫描元信息 JSON（scanner/scan_time 等）"},
                "format": {"type": "string", "enum": ["markdown", "txt", "html"],
                           "description": "输出格式，默认 markdown"},
                "output_dir": {"type": "string", "description": "输出目录，默认 reports"},
                "filename": {"type": "string", "description": "文件名（可选，默认自动生成）"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "write_report_from_scan",
        "description": (
            "一键式生成报告：接收完整扫描结果 JSON（可含 scan_ports/check_http_headers/"
            "check_tls/check_common_web_exposures 等各工具的 JSON 输出），"
            "自动提取发现、分析评级并写出报告文件。适合 skill 编排流程末尾调用。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "扫描目标（必填）"},
                "scan_results": {"type": "string", "description": "完整扫描结果 JSON（必填）"},
                "title": {"type": "string", "description": "报告标题"},
                "format": {"type": "string", "enum": ["markdown", "txt", "html"],
                           "description": "输出格式，默认 markdown"},
                "output_dir": {"type": "string", "description": "输出目录，默认 reports"},
                "filename": {"type": "string", "description": "文件名"},
            },
            "required": ["target", "scan_results"],
        },
    },
    {
        "name": "export_docx",
        "description": (
            "将报告导出为 DOCX（可选能力，需安装 python-docx：pip install python-docx）。"
            "未安装时返回安装指引而不报错。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "扫描目标（必填）"},
                "title": {"type": "string", "description": "报告标题"},
                "sections": {"type": "string", "description": "分组结构 JSON"},
                "findings": {"type": "string", "description": "findings JSON 数组"},
                "output_dir": {"type": "string", "description": "输出目录"},
                "filename": {"type": "string", "description": "文件名"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "export_pptx",
        "description": (
            "将报告导出为 PPTX（可选能力，需安装 python-pptx：pip install python-pptx）。"
            "未安装时返回安装指引而不报错。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "扫描目标（必填）"},
                "title": {"type": "string", "description": "报告标题"},
                "sections": {"type": "string", "description": "分组结构 JSON"},
                "findings": {"type": "string", "description": "findings JSON 数组"},
                "output_dir": {"type": "string", "description": "输出目录"},
                "filename": {"type": "string", "description": "文件名"},
            },
            "required": ["target"],
        },
    },
]

HANDLERS = {
    "analyze_findings": tool_analyze_findings,
    "write_report": tool_write_report,
    "write_report_from_scan": tool_write_report_from_scan,
    "export_docx": _optional_docx,
    "export_pptx": _optional_pptx,
}


def error_result(message):
    return {"content": [{"type": "text", "text": f"错误: {message}"}], "isError": True}


def make_response(mid, result=None, error=None):
    resp = {"jsonrpc": "2.0", "id": mid}
    if error:
        resp["error"] = error
    else:
        resp["result"] = result
    return resp


def handle_request(msg):
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "initialize":
        return make_response(mid, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        })
    if method == "ping":
        return make_response(mid, {})
    if method == "tools/list":
        return make_response(mid, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        handler = HANDLERS.get(name)
        if not handler:
            return make_response(mid, error={
                "code": -32602, "message": f"未知工具: {name}"})
        try:
            result = handler(params.get("arguments") or {})
            if isinstance(result, dict):
                return make_response(mid, result)
            return make_response(mid, {
                "content": [{"type": "text", "text": result}],
                "isError": False,
            })
        except Exception as e:
            log("tool error:", name, e)
            return make_response(mid, {
                "content": [{"type": "text", "text": f"工具执行错误: {e}"}],
                "isError": True,
            })
    return make_response(mid, error={
        "code": -32601, "message": f"方法未实现: {method}"})


def main():
    log(f"{SERVER_NAME} v{SERVER_VERSION} 启动，等待 MCP 请求...")
    stdin = sys.stdin.buffer
    while True:
        line = stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line.decode("utf-8"))
        except Exception as e:
            log("无效 JSON:", e)
            continue
        method = msg.get("method")
        if method and method.startswith("notifications/"):
            continue
        try:
            resp = handle_request(msg)
        except Exception as e:
            log("处理异常:", e)
            resp = make_response(msg.get("id"), error={
                "code": -32603, "message": f"内部错误: {e}"})
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


def selftest():
    sample = [
        {"title": "缺少 HSTS", "severity": "HIGH",
         "detail": "站点未设置 Strict-Transport-Security 头", "recommendation": "配置 HSTS"},
        {"title": "开放 3306 MySQL 端口", "severity": "MEDIUM",
         "detail": "数据库端口对外暴露", "recommendation": "限制来源 IP"},
        {"title": "缺少 CSP", "severity": "MEDIUM", "detail": "未设置 CSP", "recommendation": "配置 CSP"},
        {"title": "robots.txt 存在", "severity": "INFO", "detail": "", "recommendation": ""},
    ]
    print("=== analyze_findings ===")
    print(tool_analyze_findings({"findings": sample}))
    print("\n=== write_report (txt) ===")
    print(tool_write_report({
        "target": "127.0.0.1",
        "title": "测试报告",
        "findings": sample,
        "format": "txt",
        "output_dir": "/tmp/report_selftest",
    }))
    print("\n=== write_report_from_scan ===")
    print(tool_write_report_from_scan({
        "target": "example.com",
        "scan_results": json.dumps({
            "check_tls": {"findings": sample},
            "check_http_headers": {"findings": sample},
        }),
        "format": "markdown",
        "output_dir": "/tmp/report_selftest",
    }))


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        main()
