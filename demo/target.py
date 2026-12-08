#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
演示靶场 —— 鹰眼哨兵 (Hawkeye Sentinel) 配套练习目标

故意包含常见漏洞，仅供本地练习扫描器使用（请勿对他人系统使用）：
  - /user?id=...      SQL 注入（sqlite3，错误回显 + 布尔盲注）
  - /search?q=...     反射型 XSS（载荷原样回显）
  - /                 无任何安全响应头（可验证 check_http_headers）

用法:
  python3 demo/target.py                 # 默认 127.0.0.1:8081
  python3 demo/target.py --port 9000     # 自定义端口
"""
import argparse
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

DB = sqlite3.connect(":memory:")
DB.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
DB.executemany(
    "INSERT INTO users (id, name) VALUES (?, ?)",
    [(1, "alice"), (2, "bob"), (3, "carol")],
)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        status = 200
        body = b""

        if parsed.path == "/user":
            uid = qs.get("id", ["1"])[0]
            # 故意用字符串拼接构造 SQL，产生注入
            sql = f"SELECT name FROM users WHERE id = {uid}"
            try:
                rows = DB.execute(sql).fetchall()
                if rows:
                    body = ("<h1>用户信息</h1>"
                            f"<p>查到 {len(rows)} 条记录：{rows}</p>").encode("utf-8")
                else:
                    body = "<h1>用户信息</h1><p>未找到该用户</p>".encode("utf-8")
            except Exception as e:
                # 故意把数据库错误回显到页面（错误型 SQL 注入特征）
                status = 500
                body = f"<h1>数据库错误</h1><pre>{e}</pre>".encode("utf-8")
        elif parsed.path == "/search":
            q = qs.get("q", [""])[0]
            # 故意不转义，产生反射型 XSS
            body = f"<h1>搜索结果</h1><p>你搜索的是：{q}</p>".encode("utf-8")
        elif parsed.path == "/":
            body = (
                "<h1>演示靶场（鹰眼哨兵）</h1>"
                "<ul>"
                "<li><a href='/user?id=1'>/user?id=1　—— SQL 注入点</a></li>"
                "<li><a href='/search?q=hello'>/search?q=hello　—— 反射型 XSS 点</a></li>"
                "</ul>"
            ).encode("utf-8")
        else:
            status = 404
            body = b"<h1>404 Not Found</h1>"

        # 故意不设置任何安全响应头（HSTS/CSP/X-Frame-Options 等全部缺失）
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    ap = argparse.ArgumentParser(description="鹰眼哨兵演示靶场")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8081)
    args = ap.parse_args()
    print(f"演示靶场已启动: http://{args.host}:{args.port}")
    print(f"  SQL 注入点:   http://{args.host}:{args.port}/user?id=1")
    print(f"  反射 XSS 点:  http://{args.host}:{args.port}/search?q=hello")
    HTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
