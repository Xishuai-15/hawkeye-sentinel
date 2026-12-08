#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VulnScan Agent Backend — 图形化前端的 HTTP API 服务

复用 vulnscan-mcp 与 report-mcp 的扫描/报告逻辑，向前端提供 REST API。
纯 Python 标准库实现（零第三方依赖），内置 CORS 支持，便于本地开发联调。

仅用于对**已获授权**目标进行防御性安全评估。

用法：
  python3 backend/server.py            # 默认监听 127.0.0.1:8000
  python3 backend/server.py --port 9000
  python3 backend/server.py --host 0.0.0.0 --port 8000

API：
  GET  /api/health                 健康检查
  POST /api/scan/ports             端口扫描
  POST /api/scan/headers           HTTP 安全头检查
  POST /api/scan/tls               TLS 检查
  POST /api/scan/exposures         Web 暴露路径检查
  POST /api/scan/sqli              SQL 注入检测（防御性）
  POST /api/scan/xss               反射型 XSS 检测（防御性）
  POST /api/scan/full              一键全量扫描（按目标类型自动选扫描项）
  POST /api/report                 生成报告文件
"""

import argparse
import importlib.util
import json
import os
import re
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_VERSION = "1.0.0"


def _load_module(name, path):
    """按独立模块名加载同名 server.py，避免 import 冲突。"""
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vulnscan = _load_module("vulnscan_mcp", os.path.join(ROOT, "vulnscan-mcp", "server.py"))
report = _load_module("report_mcp", os.path.join(ROOT, "report-mcp", "server.py"))


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------


def extract_json(md_text):
    """从工具输出的 Markdown 中提取最后一个 ```json 代码块并解析。"""
    blocks = re.findall(r"```json\s*\n(.*?)```", md_text or "", flags=re.DOTALL)
    if not blocks:
        return None
    try:
        return json.loads(blocks[-1])
    except json.JSONDecodeError:
        return None


def call_tool(mod, tool_name, args):
    """调用工具函数并返回结构化 JSON。

    兼容两种返回：工具返回 markdown 字符串（提取末尾 json 块），
    或返回 error_result 字典（转为 {"error": ...}）。
    """
    func = getattr(mod, "tool_" + tool_name, None)
    if func is None:
        return {"error": f"工具 {tool_name} 不存在"}
    try:
        out = func(args)
    except Exception as e:
        return {"error": f"{tool_name} 执行异常: {e}"}
    if isinstance(out, dict):
        if out.get("isError"):
            content = out.get("content") or []
            msg = content[0].get("text", "未知错误") if content else "未知错误"
            return {"error": msg, "tool": tool_name}
        return out
    data = extract_json(out)
    if data is None:
        return {"error": "无法解析工具输出", "raw": out[:2000]}
    return data


def _hostname_of(url):
    return urlparse(url).hostname or url


def _active_findings(key, val):
    """将 test_sqli / test_xss 的输出归一化为统一的 finding 格式（供前端与报告）。"""
    findings = []
    if key == "test_sqli" and isinstance(val, dict):
        param = val.get("param", "?")
        hits = val.get("findings") or []
        for f in hits:
            findings.append({
                "title": f"SQL 注入（{f.get('type', '')}）",
                "severity": f.get("severity", "HIGH"),
                "detail": f"参数 {param}：载荷 {f.get('payload')} → {f.get('signature')}",
                "recommendation": "使用参数化查询/预编译语句，禁止字符串拼接 SQL。",
                "source": key,
            })
        if not hits:
            findings.append({
                "title": "未发现 SQL 注入", "severity": "INFO",
                "detail": f"参数 {param} 未检测到注入特征", "source": key,
            })
    elif key == "test_xss" and isinstance(val, dict):
        param = val.get("param", "?")
        if val.get("verdict") == "vulnerable":
            findings.append({
                "title": "反射型 XSS", "severity": "HIGH",
                "detail": f"参数 {param} 载荷被回显：{', '.join(val.get('reflected', []))}",
                "recommendation": "对输出进行 HTML 实体编码（转义 < > \" ' &）。",
                "source": key,
            })
        else:
            findings.append({
                "title": "未发现反射型 XSS", "severity": "INFO",
                "detail": f"参数 {param} 未回显载荷", "source": key,
            })
    return findings


def full_scan(target, port_spec="common"):
    """按目标类型自动执行适用的扫描项，返回组合结果。"""
    results = {}
    is_url = target.lower().startswith(("http://", "https://"))

    if is_url:
        # HTTP 安全头
        results["check_http_headers"] = call_tool(
            vulnscan, "check_http_headers", {"url": target})
        # Web 暴露路径
        results["check_common_web_exposures"] = call_tool(
            vulnscan, "check_common_web_exposures", {"base_url": target})
        # TLS 检查（默认 443）
        host = _hostname_of(target)
        results["check_tls"] = call_tool(
            vulnscan, "check_tls", {"host": host, "port": 443})
        # 主动注入检测（仅当 URL 带查询参数时）
        if urlparse(target).query:
            results["test_sqli"] = call_tool(
                vulnscan, "test_sqli", {"url": target})
            results["test_xss"] = call_tool(
                vulnscan, "test_xss", {"url": target})
    else:
        # 端口扫描
        results["scan_ports"] = call_tool(
            vulnscan, "scan_ports", {"target": target, "ports": port_spec,
                                      "grab_banners": True})
        # TLS 检查（默认 443）
        results["check_tls"] = call_tool(
            vulnscan, "check_tls", {"host": target, "port": 443})

    # 汇总 findings（供前端风险统计）
    all_findings = []
    for key, val in results.items():
        if key in ("test_sqli", "test_xss"):
            all_findings.extend(_active_findings(key, val))
            continue
        if isinstance(val, dict) and val.get("findings"):
            for f in val["findings"]:
                f = dict(f)
                f.setdefault("source", key)
                all_findings.append(f)
        # scan_ports 的开放端口也作为 INFO 级发现
        if key == "scan_ports" and isinstance(val, dict) and val.get("open_ports"):
            for p in val["open_ports"]:
                all_findings.append({
                    "title": f"开放端口 {p.get('port')} ({p.get('service', 'unknown')})",
                    "severity": "INFO",
                    "detail": f"横幅: {p.get('banner', '-')}",
                    "source": "scan_ports",
                })
    results["_summary"] = report.analyze(all_findings)
    return results


def generate_report(target, scan_results, fmt="markdown", output_dir=None):
    """调用 report MCP 生成报告，返回文件路径与统计。"""
    out_dir = output_dir or os.path.join(ROOT, "reports")
    out = call_tool(report, "write_report_from_scan", {
        "target": target,
        "scan_results": json.dumps(scan_results, ensure_ascii=False),
        "format": fmt,
        "output_dir": out_dir,
    })
    return out


# ---------------------------------------------------------------------------
# HTTP 服务器
# ---------------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    server_version = f"VulnScanBackend/{BACKEND_VERSION}"

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except json.JSONDecodeError:
            return {}

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self):
        if self.path == "/api/health":
            self._json({"status": "ok", "version": BACKEND_VERSION,
                        "vulnscan_tools": [t["name"] for t in vulnscan.TOOLS],
                        "report_tools": [t["name"] for t in report.TOOLS]})
            return
        # 静态文件：托管 frontend/dist，便于单命令部署（python3 backend/server.py）
        self._serve_static(self.path)

    def _serve_static(self, path):
        dist = os.path.join(ROOT, "frontend", "dist")
        if not os.path.isdir(dist):
            self._json({"error": "not found（frontend/dist 未构建，请先运行 cd frontend && npm run build）"}, 404)
            return
        # 防止路径穿越
        rel = path.lstrip("/").split("?", 1)[0]
        if not rel:
            rel = "index.html"
        target = os.path.normpath(os.path.join(dist, rel))
        if not target.startswith(os.path.normpath(dist)):
            self._json({"error": "forbidden"}, 403)
            return
        if not os.path.isfile(target):
            self._json({"error": "not found"}, 404)
            return
        ext = os.path.splitext(target)[1].lower()
        ctype = {
            ".html": "text/html; charset=utf-8",
            ".js": "application/javascript",
            ".css": "text/css",
            ".svg": "image/svg+xml",
            ".json": "application/json",
            ".png": "image/png",
            ".ico": "image/x-icon",
        }.get(ext, "application/octet-stream")
        with open(target, "rb") as fh:
            body = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        try:
            body = self._read_body()
            path = self.path.rstrip("/")

            if path == "/api/scan/ports":
                self._json(call_tool(vulnscan, "scan_ports", body))
            elif path == "/api/scan/headers":
                self._json(call_tool(vulnscan, "check_http_headers", body))
            elif path == "/api/scan/tls":
                self._json(call_tool(vulnscan, "check_tls", body))
            elif path == "/api/scan/exposures":
                self._json(call_tool(vulnscan, "check_common_web_exposures", body))
            elif path == "/api/scan/sqli":
                self._json(call_tool(vulnscan, "test_sqli", body))
            elif path == "/api/scan/xss":
                self._json(call_tool(vulnscan, "test_xss", body))
            elif path == "/api/scan/full":
                target = body.get("target")
                if not target:
                    self._json({"error": "缺少 target"}, 400)
                    return
                self._json(full_scan(target, body.get("ports", "common")))
            elif path == "/api/report":
                target = body.get("target")
                scan_results = body.get("scan_results")
                if not target or not scan_results:
                    self._json({"error": "缺少 target 或 scan_results"}, 400)
                    return
                self._json(generate_report(
                    target, scan_results,
                    body.get("format", "markdown"),
                    body.get("output_dir"),
                ))
            else:
                self._json({"error": "not found"}, 404)
        except Exception as e:
            traceback.print_exc()
            self._json({"error": str(e)}, 500)

    def log_message(self, fmt, *args):
        print("[backend]", self.address_string(), fmt % args)


def main():
    ap = argparse.ArgumentParser(description="VulnScan Agent Backend")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"[backend] 监听 http://{args.host}:{args.port}")
    print("[backend] 健康检查: GET /api/health")
    print("[backend] 仅用于对已获授权目标进行防御性安全评估。")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[backend] 已停止")


if __name__ == "__main__":
    main()
