#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VulnScan MCP Server — 防御性漏洞扫描工具集（Defensive vulnerability scanning tools）

仅用于对**已获授权**的系统进行安全评估。未授权扫描他人系统可能违法。
Only scan systems you are explicitly authorized to test.

纯 Python 标准库实现，零第三方依赖，通过 stdio 传输的 JSON-RPC 2.0 实现 MCP 协议。

提供的工具：
  scan_ports                    TCP 端口扫描（并发），可选服务识别/横幅抓取
  grab_banner                   连接指定端口并抓取服务横幅
  check_http_headers            检查 HTTP 安全响应头与 Cookie 标志
  check_tls                     检查 TLS 版本、密码套件与证书
  check_common_web_exposures    检查常见 Web 暴露路径（.git/.env/actuator 等）
  lookup_cve                    按关键字/软件版本查询 NVD CVE（需联网）
  test_sqli                     检测 URL 参数上的 SQL 注入（错误回显/响应差异）
  test_xss                      检测 URL 参数上的反射型 XSS（载荷原样回显）

用法：
  python3 server.py             # 以 MCP stdio 服务运行
  python3 -m server --selftest  # 本地自检（不起服务）
"""

import json
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

SERVER_NAME = "vulnscan"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

# ---------------------------------------------------------------------------
# 常量：常见端口、服务名、安全头、暴露路径
# ---------------------------------------------------------------------------

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 1723, 3306, 3389, 5432, 5900, 6379, 7001, 8000, 8008, 8080,
    8081, 8443, 8888, 9000, 9090, 9200, 9300, 11211, 27017, 50000, 50070,
]

WEB_PORTS = [80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 3000, 5000]

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    443: "https", 445: "microsoft-ds", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 1723: "pptp", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 7001: "weblogic", 8000: "http-alt", 8008: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8443: "https-alt", 8888: "http-alt",
    9000: "sonarqube", 9090: "http-alt", 9200: "elasticsearch", 9300: "elasticsearch",
    11211: "memcached", 27017: "mongodb", 50000: "jenkins", 50070: "hdfs",
}

SECURITY_HEADER_CHECKS = [
    # (header, severity-if-missing, risk description, recommendation)
    ("Strict-Transport-Security", "HIGH",
     "缺少 HSTS，浏览器无法强制使用 HTTPS，存在降级/中间人风险",
     "在 HTTPS 响应中设置 `Strict-Transport-Security: max-age=31536000; includeSubDomains`"),
    ("Content-Security-Policy", "MEDIUM",
     "缺少 CSP，无法限制脚本/资源来源，XSS 缓解能力弱",
     "设置 `Content-Security-Policy` 白名单策略"),
    ("X-Frame-Options", "MEDIUM",
     "缺少 X-Frame-Options，页面可能被 iframe 嵌套（点击劫持）",
     "设置 `X-Frame-Options: DENY` 或 `SAMEORIGIN`"),
    ("X-Content-Type-Options", "MEDIUM",
     "缺少 X-Content-Type-Options，存在 MIME 嗅探风险",
     "设置 `X-Content-Type-Options: nosniff`"),
    ("Referrer-Policy", "LOW",
     "缺少 Referrer-Policy，可能泄露来源 URL 中的敏感信息",
     "设置 `Referrer-Policy: strict-origin-when-cross-origin`"),
    ("Permissions-Policy", "LOW",
     "缺少 Permissions-Policy，浏览器特性未做最小化授权",
     "设置 `Permissions-Policy` 限制不必要的浏览器特性"),
]

# 常见敏感/暴露路径探测（均为防御性配置审计，非利用）
EXPOSURE_PATHS = [
    ("/.git/config", "git 配置泄露", "HIGH"),
    ("/.git/HEAD", "git 仓库暴露", "HIGH"),
    ("/.env", "环境变量文件暴露（可能含密钥）", "HIGH"),
    ("/.aws/credentials", "AWS 凭证文件暴露", "HIGH"),
    ("/id_rsa", "SSH 私钥暴露", "HIGH"),
    ("/server-status", "Apache server-status 暴露", "MEDIUM"),
    ("/server-info", "Apache server-info 暴露", "MEDIUM"),
    ("/actuator/env", "Spring Boot Actuator env 暴露", "HIGH"),
    ("/actuator/health", "Spring Boot Actuator 暴露", "LOW"),
    ("/actuator", "Spring Boot Actuator 暴露", "MEDIUM"),
    ("/debug/pprof", "Go pprof 调试端点暴露", "MEDIUM"),
    ("/phpinfo.php", "phpinfo 信息泄露", "MEDIUM"),
    ("/wp-config.php.bak", "WordPress 配置备份泄露", "HIGH"),
    ("/wp-login.php", "WordPress 登录页暴露", "LOW"),
    ("/backup.zip", "备份文件暴露", "HIGH"),
    ("/dump.sql", "数据库备份泄露", "HIGH"),
    ("/.DS_Store", "macOS 元数据文件泄露", "LOW"),
    ("/.svn/entries", "SVN 元数据泄露", "MEDIUM"),
    ("/robots.txt", "robots.txt（可枚举隐藏路径）", "INFO"),
    ("/crossdomain.xml", "Flash 跨域策略文件", "LOW"),
    ("/swagger-ui.html", "Swagger API 文档暴露", "LOW"),
    ("/metrics", "Prometheus metrics 暴露", "MEDIUM"),
]

# ---------------------------------------------------------------------------
# 基础工具函数
# ---------------------------------------------------------------------------


def log(*args):
    """仅输出到 stderr，避免污染 stdio 协议流。"""
    print("[vulnscan]", *args, file=sys.stderr, flush=True)


def now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_host(target):
    """解析主机名/IP，返回 IPv4 地址。"""
    infos = socket.getaddrinfo(target, None, socket.AF_INET, socket.SOCK_STREAM)
    return infos[0][4][0]


def parse_ports(spec):
    """解析端口表达式，返回去重排序后的端口列表。

    支持: "common" | "web" | "22,80,443" | "8000-8100" | "1-1024" | 组合
    """
    if spec is None:
        spec = "common"
    spec = str(spec).strip().lower()
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if part == "common":
            ports.update(COMMON_PORTS)
        elif part == "web":
            ports.update(WEB_PORTS)
        elif part == "all":
            ports.update(range(1, 65536))
        elif "-" in part:
            lo, _, hi = part.partition("-")
            try:
                lo, hi = int(lo), int(hi)
                if not (1 <= lo <= hi <= 65535):
                    raise ValueError
                ports.update(range(lo, hi + 1))
            except ValueError:
                raise ValueError(f"无效端口范围: {part}")
        else:
            try:
                p = int(part)
                if not (1 <= p <= 65535):
                    raise ValueError
                ports.add(p)
            except ValueError:
                raise ValueError(f"无效端口: {part}")
    if not ports:
        raise ValueError("端口列表为空")
    return sorted(ports)


def service_name(port):
    if port in SERVICE_NAMES:
        return SERVICE_NAMES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def tcp_connect(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return True
    except Exception:
        return False
    finally:
        s.close()


def grab_banner_conn(ip, port, timeout, send_data=None):
    """连接并抓取横幅（最多 1024 字节）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        if send_data:
            if isinstance(send_data, str):
                send_data = send_data.encode("utf-8")
            s.sendall(send_data)
        s.settimeout(timeout)
        data = s.recv(1024)
        return data
    except socket.timeout:
        return b"(timeout)"
    except Exception as e:
        return f"(error: {e})".encode()
    finally:
        s.close()


def http_get_limited(url, timeout, max_bytes=2048, verify_ssl=True):
    """GET 请求，返回 (status, body_snippet, final_url)。不因 4xx/5xx 抛异常。"""
    ctx = ssl.create_default_context()
    if not verify_ssl:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(
        url, headers={"User-Agent": "VulnScanMCP/1.0"}, method="GET"
    )
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        body = resp.read(max_bytes + 1)
        return resp.status, body[:max_bytes].decode("utf-8", "replace"), resp.geturl()
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(max_bytes + 1)
        except Exception:
            pass
        return e.code, body[:max_bytes].decode("utf-8", "replace"), e.geturl()
    except Exception as e:
        return None, str(e), url


# ---------------------------------------------------------------------------
# 工具 1：scan_ports
# ---------------------------------------------------------------------------


def _probe_port(ip, port, timeout, grab_banners):
    if not tcp_connect(ip, port, timeout):
        return None
    result = {
        "port": port,
        "service": service_name(port),
        "state": "open",
    }
    if grab_banners:
        banner = grab_banner_conn(ip, port, timeout, send_data=None)
        result["banner"] = banner.decode("utf-8", "replace").strip()[:256] or "(无横幅)"
    return result


def tool_scan_ports(args):
    target = args.get("target")
    if not target:
        return error_result("缺少参数 target")
    try:
        ports = parse_ports(args.get("ports", "common"))
    except ValueError as e:
        return error_result(str(e))
    timeout = float(args.get("timeout", 1.5))
    max_workers = int(args.get("max_workers", 100))
    grab_banners = bool(args.get("grab_banners", False))
    if len(ports) > 65535:
        return error_result("端口数量异常")

    try:
        ip = resolve_host(target)
    except Exception as e:
        return error_result(f"无法解析主机 {target}: {e}")

    open_ports = []
    with ThreadPoolExecutor(max_workers=min(max_workers, 500)) as ex:
        futures = {
            ex.submit(_probe_port, ip, p, timeout, grab_banners): p for p in ports
        }
        for f in as_completed(futures):
            r = f.result()
            if r:
                open_ports.append(r)
    open_ports.sort(key=lambda x: x["port"])

    lines = [f"# 端口扫描结果", ""]
    lines.append(f"- 目标: {target} ({ip})")
    lines.append(f"- 扫描端口数: {len(ports)}，开放端口数: {len(open_ports)}")
    lines.append(f"- 时间: {now_utc()}")
    lines.append("")
    if not open_ports:
        lines.append("未发现开放端口。")
    else:
        lines.append("| 端口 | 服务 | 状态 | 横幅 |")
        lines.append("|---|---|---|---|")
        for r in open_ports:
            lines.append(
                f"| {r['port']} | {r['service']} | {r['state']} | "
                f"{r.get('banner', '-')} |"
            )
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps({"target": target, "ip": ip, "open_ports": open_ports},
                            ensure_ascii=False, indent=2))
    lines.append("```")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 工具 2：grab_banner
# ---------------------------------------------------------------------------


def tool_grab_banner(args):
    target = args.get("target")
    port = args.get("port")
    if not target or port is None:
        return error_result("缺少参数 target 或 port")
    try:
        port = int(port)
        if not (1 <= port <= 65535):
            raise ValueError
    except ValueError:
        return error_result("port 必须是 1-65535 的整数")
    timeout = float(args.get("timeout", 3.0))
    send_data = args.get("send_data")
    try:
        ip = resolve_host(target)
    except Exception as e:
        return error_result(f"无法解析主机 {target}: {e}")

    try:
        data = grab_banner_conn(ip, port, timeout, send_data=send_data)
    except Exception as e:
        return error_result(f"连接失败: {e}")

    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else str(data)
    return (
        f"# 横幅抓取结果\n\n"
        f"- 目标: {target} ({ip}:{port})\n"
        f"- 服务: {service_name(port)}\n\n"
        f"```\n{text.strip()[:4096]}\n```"
    )


# ---------------------------------------------------------------------------
# 工具 3：check_http_headers
# ---------------------------------------------------------------------------


def _analyze_cookies(cookie_values):
    findings = []
    for cookie in cookie_values:
        cookie = cookie or ""
        parts = [p.strip() for p in cookie.split(";")]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0]
        attrs = {p.split("=", 1)[0].lower() for p in parts[1:]}
        issues = []
        if "secure" not in attrs:
            issues.append("缺少 Secure（仅 HTTP 明文传输 cookie）")
        if "httponly" not in attrs:
            issues.append("缺少 HttpOnly（可被 JS 读取，放大 XSS 危害）")
        if not any(p.startswith("samesite") for p in attrs):
            issues.append("缺少 SameSite（CSRF 风险）")
        if issues:
            findings.append({
                "severity": "MEDIUM",
                "check": f"Cookie 属性 (cookie 名: {name})",
                "status": "weak",
                "detail": "；".join(issues),
            })
    return findings


def _analyze_headers(headers, cookie_values, final_url):
    findings = []
    low = {k.lower(): v for k, v in headers.items()}
    is_https = final_url.lower().startswith("https://")

    for name, severity, risk, rec in SECURITY_HEADER_CHECKS:
        if name.lower() not in low:
            if name == "Strict-Transport-Security" and not is_https:
                findings.append({
                    "severity": "LOW",
                    "check": "缺少 HSTS（且未使用 HTTPS）",
                    "status": "missing",
                    "detail": "站点通过明文 HTTP 提供服务，应优先启用 HTTPS，再配置 HSTS。",
                })
                continue
            findings.append({
                "severity": severity,
                "check": f"缺少 {name}",
                "status": "missing",
                "detail": risk + "。建议: " + rec,
            })
        else:
            findings.append({
                "severity": "INFO",
                "check": f"{name} 已设置",
                "status": "present",
                "detail": low[name.lower()][:200],
            })

    if "x-content-type-options" in low and \
            low["x-content-type-options"].lower() != "nosniff":
        findings.append({
            "severity": "MEDIUM",
            "check": "X-Content-Type-Options 值异常",
            "status": "weak",
            "detail": "应设置为 nosniff，当前: " + low["x-content-type-options"],
        })

    if low.get("access-control-allow-origin") == "*":
        findings.append({
            "severity": "MEDIUM",
            "check": "CORS 配置过于宽松",
            "status": "weak",
            "detail": "Access-Control-Allow-Origin 为 *，任意源可跨域读取响应",
        })

    for leak in ["server", "x-powered-by", "x-aspnet-version"]:
        if leak in low:
            findings.append({
                "severity": "LOW",
                "check": f"信息泄露: {leak}",
                "status": "present",
                "detail": low[leak][:200],
            })

    findings.extend(_analyze_cookies(cookie_values))
    return findings


def tool_check_http_headers(args):
    url = args.get("url")
    if not url:
        return error_result("缺少参数 url")
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    timeout = float(args.get("timeout", 5.0))
    verify_ssl = bool(args.get("verify_ssl", True))

    try:
        ctx = ssl.create_default_context()
        if not verify_ssl:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(url, headers={"User-Agent": "VulnScanMCP/1.0"})
        try:
            resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
            status, headers, final_url = resp.status, resp.headers, resp.geturl()
        except urllib.error.HTTPError as e:
            status, headers, final_url = e.code, e.headers, e.geturl()
        cookie_values = headers.get_all("Set-Cookie") or []
        headers_dict = {k: v for k, v in headers.items()}
    except Exception as e:
        return error_result(f"请求失败: {e}")

    findings = _analyze_headers(headers_dict, cookie_values, final_url)

    sev_rank = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    findings_sorted = sorted(
        findings, key=lambda f: (-sev_rank.get(f["severity"], 0))
    )
    counts = {}
    for f in findings_sorted:
        if f["severity"] in ("HIGH", "MEDIUM", "LOW"):
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    lines = ["# HTTP 安全头检查结果", ""]
    lines.append(f"- URL: {url} → 最终: {final_url}")
    lines.append(f"- 状态码: {status}")
    lines.append(f"- 时间: {now_utc()}")
    lines.append("")
    if counts:
        lines.append("**风险统计**: " +
                     "，".join(f"{k} {v} 项" for k, v in counts.items()))
    lines.append("")
    lines.append("| 严重度 | 检查项 | 状态 | 说明 |")
    lines.append("|---|---|---|---|")
    for f in findings_sorted:
        lines.append(
            f"| {f['severity']} | {f['check']} | {f['status']} | {f['detail']} |"
        )
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps({
        "url": url, "final_url": final_url, "status_code": status,
        "findings": findings_sorted,
    }, ensure_ascii=False, indent=2))
    lines.append("```")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 工具 4：check_tls
# ---------------------------------------------------------------------------


def _probe_tls_version(host, port, minv, maxv, timeout):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = minv
    ctx.maximum_version = maxv
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                return ss.version()
    except Exception:
        return None


def tool_check_tls(args):
    host = args.get("host")
    port = int(args.get("port", 443))
    timeout = float(args.get("timeout", 5.0))
    if not host:
        return error_result("缺少参数 host")

    findings = []
    versions = {}
    version_specs = [
        ("TLSv1.0", ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1, "HIGH"),
        ("TLSv1.1", ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_1, "HIGH"),
        ("TLSv1.2", ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2, "INFO"),
        ("TLSv1.3", ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3, "INFO"),
    ]
    for label, mn, mx, sev in version_specs:
        v = _probe_tls_version(host, port, mn, mx, timeout)
        versions[label] = v is not None
        if v and sev == "HIGH":
            findings.append({
                "severity": "HIGH",
                "check": f"支持弱协议 {label}",
                "status": "enabled",
                "detail": f"服务器仍启用 {label}，建议禁用，仅保留 TLSv1.2/TLSv1.3",
            })

    negotiated = None
    cipher = None
    cert_info = None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                negotiated = ss.version()
                cipher = ss.cipher()
                cert = ss.getpeercert()
                der = ss.getpeercert(binary_form=True)
        if cert:
            not_after = cert.get("notAfter")
            not_before = cert.get("notBefore")
            days_left = None
            expired = False
            if not_after:
                try:
                    exp = ssl.cert_time_to_seconds(not_after)
                    days_left = (exp - datetime.now().timestamp()) / 86400
                    expired = days_left < 0
                except Exception:
                    pass
            san = cert.get("subjectAltName", [])
            serial = None
            try:
                decoded = ssl._ssl._test_decode_cert(der)
                serial = decoded.get("serialNumber")
            except Exception:
                pass
            cert_info = {
                "subject": dict(x[0] for x in cert.get("subject", ())),
                "issuer": dict(x[0] for x in cert.get("issuer", ())),
                "not_before": not_before,
                "not_after": not_after,
                "days_left": round(days_left, 1) if days_left is not None else None,
                "expired": expired,
                "subject_alt_names": san,
                "serial": serial,
            }
            if expired:
                findings.append({
                    "severity": "HIGH",
                    "check": "证书已过期",
                    "status": "expired",
                    "detail": f"证书于 {not_after} 过期",
                })
            elif days_left is not None and days_left < 30:
                findings.append({
                    "severity": "MEDIUM",
                    "check": "证书即将过期",
                    "status": "expiring",
                    "detail": f"剩余 {days_left:.1f} 天（{not_after}）",
                })
    except ssl.SSLCertVerificationError as e:
        findings.append({
            "severity": "MEDIUM",
            "check": "证书校验失败",
            "status": "weak",
            "detail": str(e),
        })
    except Exception as e:
        return error_result(f"TLS 连接失败: {e}")

    if cipher:
        cname, cproto, cbits = cipher
        weak = False
        cl = cname.lower()
        if any(x in cl for x in ("rc4", "3des", "null", "export", "des", "md5", "anon")):
            weak = True
        if cbits and cbits < 128:
            weak = True
        if weak:
            findings.append({
                "severity": "HIGH",
                "check": "协商到弱密码套件",
                "status": "weak",
                "detail": f"{cname} ({cproto}, {cbits} bits)",
            })

    lines = ["# TLS 安全检查结果", ""]
    lines.append(f"- 目标: {host}:{port}")
    lines.append(f"- 协商协议: {negotiated}")
    if cipher:
        lines.append(f"- 协商密码套件: {cipher[0]} ({cipher[1]}, {cipher[2]} bits)")
    lines.append(f"- 时间: {now_utc()}")
    lines.append("")
    lines.append("**支持的协议版本**:")
    for label, supported in versions.items():
        lines.append(f"- {label}: {'✅ 支持' if supported else '❌ 不支持'}")
    lines.append("")
    if cert_info:
        lines.append("**证书信息**:")
        lines.append(f"- 主题: {cert_info['subject']}")
        lines.append(f"- 颁发者: {cert_info['issuer']}")
        lines.append(f"- 有效期: {cert_info['not_before']} ~ {cert_info['not_after']}")
        lines.append(f"- 剩余天数: {cert_info['days_left']}")
        if cert_info["subject_alt_names"]:
            lines.append(f"- SAN: {cert_info['subject_alt_names']}")
    lines.append("")
    if findings:
        lines.append("| 严重度 | 检查项 | 状态 | 说明 |")
        lines.append("|---|---|---|---|")
        for f in findings:
            lines.append(f"| {f['severity']} | {f['check']} | {f['status']} | {f['detail']} |")
    else:
        lines.append("未发现明显的 TLS 配置问题。")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps({
        "host": host, "port": port, "negotiated_version": negotiated,
        "cipher": cipher, "versions": versions, "certificate": cert_info,
        "findings": findings,
    }, ensure_ascii=False, indent=2, default=str))
    lines.append("```")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 工具 5：check_common_web_exposures
# ---------------------------------------------------------------------------


def _probe_path(base, path, timeout, verify_ssl):
    url = base.rstrip("/") + path
    status, snippet, final = http_get_limited(url, timeout, verify_ssl=verify_ssl)
    return path, status, snippet, final


def tool_check_common_web_exposures(args):
    base_url = args.get("base_url")
    if not base_url:
        return error_result("缺少参数 base_url")
    if not base_url.lower().startswith(("http://", "https://")):
        base_url = "http://" + base_url
    timeout = float(args.get("timeout", 4.0))
    verify_ssl = bool(args.get("verify_ssl", True))
    paths = args.get("paths")
    if paths:
        paths = [p if p.startswith("/") else "/" + p for p in paths]
    else:
        paths = [p for p, _, _ in EXPOSURE_PATHS]

    results = []
    with ThreadPoolExecutor(max_workers=20) as ex:
        futs = [ex.submit(_probe_path, base_url, p, timeout, verify_ssl) for p in paths]
        for f in as_completed(futs):
            path, status, snippet, final = f.result()
            results.append({"path": path, "status": status, "snippet": snippet, "final_url": final})
    results.sort(key=lambda x: x["path"])

    findings = []
    meta = {p: (desc, sev) for p, desc, sev in EXPOSURE_PATHS}
    lines = ["# Web 暴露路径检查", ""]
    lines.append(f"- 目标: {base_url}")
    lines.append(f"- 检查路径数: {len(results)}")
    lines.append(f"- 时间: {now_utc()}")
    lines.append("")
    lines.append("| 路径 | 状态码 | 判定 | 说明 |")
    lines.append("|---|---|---|---|")
    for r in results:
        desc, sev = meta.get(r["path"], ("自定义路径", "INFO"))
        snip = (r["snippet"] or "").strip()
        if r["status"] == 200:
            detail = desc
            if ".git/config" in r["path"] and "[core" in snip:
                detail += "（确认：内容包含 git 配置）"
            elif ".env" in r["path"] and "=" in snip:
                detail += "（确认：返回键值对内容）"
            findings.append({"path": r["path"], "severity": sev,
                             "status": 200, "verdict": "exposed", "detail": detail})
            lines.append(f"| {r['path']} | 200 | ⚠️ 已暴露 | {detail} |")
        elif r["status"] in (401, 403):
            findings.append({"path": r["path"], "severity": "LOW",
                             "status": r["status"], "verdict": "restricted", "detail": desc})
            lines.append(f"| {r['path']} | {r['status']} | 存在但受限 | {desc} |")
        elif r["status"] is None:
            lines.append(f"| {r['path']} | - | 请求失败 | {snip} |")
        else:
            lines.append(f"| {r['path']} | {r['status']} | 未发现 | - |")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps({"base_url": base_url, "findings": findings},
                            ensure_ascii=False, indent=2))
    lines.append("```")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 工具 6：lookup_cve（需联网，尽力而为）
# ---------------------------------------------------------------------------


def tool_lookup_cve(args):
    keyword = args.get("keyword")
    if not keyword:
        return error_result("缺少参数 keyword")
    max_results = int(args.get("max_results", 5))
    max_results = min(max(max_results, 1), 20)
    q = urllib.parse.quote(keyword)
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0"
           f"?keywordSearch={q}&resultsPerPage={max_results}")
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "VulnScanMCP/1.0 (defensive scanner)",
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        return error_result(f"NVD 查询失败（需联网）: {e}")

    vulns = data.get("vulnerabilities", [])
    lines = ["# NVD CVE 查询结果", ""]
    lines.append(f"- 关键字: {keyword}")
    lines.append(f"- 匹配数量: {len(vulns)}（NVD API 未带 key 时限流，结果可能不完整）")
    lines.append("")
    if not vulns:
        lines.append("未找到匹配的 CVE。")
        return "\n".join(lines)
    for v in vulns:
        cve = v.get("cve", {})
        cid = cve.get("id", "?")
        desc = (cve.get("descriptions") or [{}])[0].get("value", "")[:300]
        score = None
        sev = None
        for mkey in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            m = (cve.get("metrics") or {}).get(mkey)
            if m:
                score = m[0].get("cvssData", {}).get("baseScore")
                sev = m[0].get("cvssData", {}).get("baseSeverity")
                break
        published = cve.get("published", "")
        lines.append(f"## {cid}")
        lines.append(f"- CVSS: {score} ({sev})")
        lines.append(f"- 发布时间: {published}")
        lines.append(f"- 描述: {desc}")
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 工具 7：test_sqli（SQL 注入检测，防御性）
# ---------------------------------------------------------------------------

# 防御性检测载荷：仅做单引号等错误回显探测，不执行任何数据提取或破坏性语句
SQLI_PAYLOADS = [
    "'",
    "' OR '1'='1",
    '" OR "1"="1',
]

# SQL 错误回显特征（用于判定 error-based 注入）
SQL_ERROR_SIGNATURES = [
    "sql syntax", "you have an error in your sql", "mysql", "mysqli",
    "sqlite", "unrecognized token", 'near "', "ora-", "oracle",
    "postgresql", "unclosed quotation", "warning: mysql",
    "microsoft ole db", "odbc", "jdbc", "syntax error", "operationalerror",
    "no such column",
]


def _inject_param(url, param, payload):
    """将 URL 中指定参数的取值替换为 payload；若参数不存在则追加。"""
    parts = urllib.parse.urlsplit(url)
    qs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    out = []
    found = False
    for k, v in qs:
        if k == param:
            out.append((k, payload))
            found = True
        else:
            out.append((k, v))
    if not found:
        out.append((param, payload))
    new_query = urllib.parse.urlencode(out)
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))


def _first_param(url):
    parts = urllib.parse.urlsplit(url)
    qs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    return qs[0][0] if qs else None


def _fetch_text(url, timeout, verify_ssl, max_bytes=65536):
    """GET 请求，返回 (status, body_text, final_url)。"""
    ctx = ssl.create_default_context()
    if not verify_ssl:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "VulnScanMCP/1.0"})
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        body = resp.read(max_bytes).decode("utf-8", "replace")
        return resp.status, body, resp.geturl()
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(max_bytes)
        except Exception:
            pass
        return e.code, body.decode("utf-8", "replace"), e.geturl()
    except Exception as e:
        return None, str(e), url


def tool_test_sqli(args):
    url = args.get("url")
    if not url:
        return error_result("缺少参数 url")
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    param = args.get("param")
    if not param:
        param = _first_param(url)
        if not param:
            return error_result("URL 无查询参数，且未指定 param")
    timeout = float(args.get("timeout", 5.0))
    verify_ssl = bool(args.get("verify_ssl", True))

    base_status, base_body, base_url = _fetch_text(url, timeout, verify_ssl)
    if base_status is None:
        return error_result(f"基线请求失败: {base_body}")
    base_len = len(base_body)
    base_lower = base_body.lower()

    findings = []
    tested = []
    for payload in SQLI_PAYLOADS:
        inj_url = _inject_param(url, param, payload)
        status, body, final = _fetch_text(inj_url, timeout, verify_ssl)
        if status is None:
            tested.append({"payload": payload, "status": "请求失败",
                           "detail": body[:120]})
            continue
        lower = body.lower()
        hit = None
        for sig in SQL_ERROR_SIGNATURES:
            if sig in lower and sig not in base_lower:
                hit = sig
                break
        if hit:
            findings.append({
                "payload": payload, "type": "error-based",
                "signature": hit, "url": inj_url, "severity": "HIGH",
            })
            tested.append({"payload": payload, "status": "疑似注入（错误回显）",
                           "signature": hit})
        else:
            tested.append({"payload": payload, "status": "未发现"})

    # 布尔盲注检测：成对 AND 条件（真/假仅差 1 字符），
    # 避免“参数原样回显”造成的长度变化被误判为注入。
    t_url = _inject_param(url, param, "1 AND 1=1")
    f_url = _inject_param(url, param, "1 AND 1=2")
    t_status, t_body, _ = _fetch_text(t_url, timeout, verify_ssl)
    f_status, f_body, _ = _fetch_text(f_url, timeout, verify_ssl)
    if t_status is not None and f_status is not None:
        diff = abs(len(t_body) - len(f_body)) / max(len(t_body), len(f_body), 1)
        if diff > 0.2:
            findings.append({
                "payload": "1 AND 1=1 / 1 AND 1=2",
                "type": "boolean-based（AND 真/假对比）",
                "signature": f"真/假条件响应差异 {diff*100:.0f}%",
                "url": t_url, "severity": "HIGH",
            })
            tested.append({"payload": "1 AND 1=1 vs 1=2",
                           "status": "疑似注入（布尔盲注）",
                           "signature": f"长度 {len(t_body)} vs {len(f_body)}"})
        else:
            tested.append({"payload": "1 AND 1=1 vs 1=2", "status": "未发现",
                           "signature": f"长度 {len(t_body)} vs {len(f_body)}"})

    lines = ["# SQL 注入检测结果（防御性）", ""]
    lines.append(f"- 目标: {url}")
    lines.append(f"- 参数: {param}")
    lines.append(f"- 基线状态码: {base_status}，基线长度: {base_len}")
    lines.append(f"- 时间: {now_utc()}")
    lines.append("")
    if findings:
        lines.append("**⚠️ 疑似存在 SQL 注入：**")
        for f in findings:
            lines.append(f"- [{f['severity']}] 载荷 `{f['payload']}` → {f['signature']}")
    else:
        lines.append("未发现明显的 SQL 注入特征。")
    lines.append("")
    lines.append("| 载荷 | 判定 | 说明 |")
    lines.append("|---|---|---|")
    for t in tested:
        lines.append(f"| `{t['payload']}` | {t['status']} | "
                     f"{t.get('signature', t.get('detail', ''))} |")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps({"url": url, "param": param, "findings": findings,
                             "tested": tested}, ensure_ascii=False, indent=2))
    lines.append("```")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 工具 8：test_xss（反射型 XSS 检测，防御性）
# ---------------------------------------------------------------------------


def tool_test_xss(args):
    url = args.get("url")
    if not url:
        return error_result("缺少参数 url")
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    param = args.get("param")
    if not param:
        param = _first_param(url)
        if not param:
            return error_result("URL 无查询参数，且未指定 param")
    payload = args.get("payload", "<img src=x onerror=alert(1)>")
    timeout = float(args.get("timeout", 5.0))
    verify_ssl = bool(args.get("verify_ssl", True))

    base_status, base_body, base_url = _fetch_text(url, timeout, verify_ssl)
    if base_status is None:
        return error_result(f"基线请求失败: {base_body}")

    inj_url = _inject_param(url, param, payload)
    status, body, final = _fetch_text(inj_url, timeout, verify_ssl)
    if status is None:
        return error_result(f"注入请求失败: {body}")

    variants = {
        "原样回显": payload,
        "URL编码回显": urllib.parse.quote(payload),
        "部分回显": payload.split(">")[0] + ">",
    }
    reflected = []
    for label, v in variants.items():
        if v and v in body and v not in base_body:
            reflected.append(label)

    encoded = (payload.replace("<", "&lt;").replace(">", "&gt;") in body
               and payload not in body)

    if reflected:
        verdict = "vulnerable"
        severity = "HIGH"
    elif encoded:
        verdict = "mitigated"
        severity = "INFO"
    else:
        verdict = "not-found"
        severity = "INFO"

    lines = ["# 反射型 XSS 检测结果（防御性）", ""]
    lines.append(f"- 目标: {url}")
    lines.append(f"- 参数: {param}")
    lines.append(f"- 载荷: `{payload}`")
    lines.append(f"- 时间: {now_utc()}")
    lines.append("")
    if reflected:
        lines.append(f"**⚠️ 载荷被反射回页面（{', '.join(reflected)}）——存在反射型 XSS。**")
    elif encoded:
        lines.append("载荷被 HTML 实体编码后回显（< → &lt;），XSS 已缓解。")
    else:
        lines.append("未发现载荷反射，未检测到明显反射型 XSS。")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps({
        "url": url, "param": param, "payload": payload,
        "reflected": reflected, "html_entity_encoded": encoded,
        "verdict": verdict, "severity": severity,
    }, ensure_ascii=False, indent=2))
    lines.append("```")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# MCP 协议与工具注册
# ---------------------------------------------------------------------------


TOOLS = [
    {
        "name": "scan_ports",
        "description": (
            "对目标主机执行 TCP 端口扫描（并发），返回开放端口、服务名与可选横幅。"
            "仅限扫描已获授权的目标。参数 target 必填；ports 支持 'common'/'web'/"
            "'1-1024'/逗号分隔端口/范围，如 '22,80,8000-8100'。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "主机名或 IP（必填）"},
                "ports": {"type": "string", "description": "端口表达式，默认 common"},
                "timeout": {"type": "number", "description": "单端口超时秒数，默认 1.5"},
                "max_workers": {"type": "integer", "description": "并发线程数，默认 100"},
                "grab_banners": {"type": "boolean", "description": "是否抓取横幅，默认 false"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "grab_banner",
        "description": (
            "连接目标端口并抓取服务横幅，可发送自定义数据（如 HTTP 请求头）。仅限授权目标。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "主机名或 IP（必填）"},
                "port": {"type": "integer", "description": "端口号（必填）"},
                "timeout": {"type": "number", "description": "超时秒数，默认 3"},
                "send_data": {"type": "string", "description": "连接后发送的数据，如 'HEAD / HTTP/1.0\\r\\n\\r\\n'"},
            },
            "required": ["target", "port"],
        },
    },
    {
        "name": "check_http_headers",
        "description": (
            "请求 URL 并检查 HTTP 安全响应头（HSTS/CSP/X-Frame-Options 等）与 Cookie 标志"
            "（Secure/HttpOnly/SameSite），输出缺失项与风险等级。仅限授权目标。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "目标 URL（必填），可省略协议"},
                "timeout": {"type": "number", "description": "超时秒数，默认 5"},
                "verify_ssl": {"type": "boolean", "description": "是否校验证书，默认 true"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "check_tls",
        "description": (
            "检查目标的 TLS 协议版本（识别 TLSv1.0/1.1 弱协议）、协商密码套件与证书"
            "（有效期/过期/即将过期）。仅限授权目标。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "主机名或 IP（必填）"},
                "port": {"type": "integer", "description": "端口，默认 443"},
                "timeout": {"type": "number", "description": "超时秒数，默认 5"},
            },
            "required": ["host"],
        },
    },
    {
        "name": "check_common_web_exposures",
        "description": (
            "检查常见 Web 暴露路径（.git/config、.env、actuator、备份文件等），"
            "发现信息泄露与错误配置。仅限授权目标。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_url": {"type": "string", "description": "基础 URL（必填），如 https://example.com"},
                "timeout": {"type": "number", "description": "超时秒数，默认 4"},
                "verify_ssl": {"type": "boolean", "description": "是否校验证书，默认 true"},
                "paths": {"type": "array", "items": {"type": "string"}, "description": "自定义路径列表（可选）"},
            },
            "required": ["base_url"],
        },
    },
    {
        "name": "lookup_cve",
        "description": (
            "按关键字/软件版本查询 NVD 数据库的 CVE（需联网，未带 API key 时受限流）。"
            "用于对扫描发现的软件版本做漏洞关联。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "keyword": {"type": "string", "description": "关键字，如 'Apache httpd 2.4.49'（必填）"},
                "max_results": {"type": "integer", "description": "返回条数，默认 5，最大 20"},
            },
            "required": ["keyword"],
        },
    },
    {
        "name": "test_sqli",
        "description": (
            "对 URL 查询参数进行防御性 SQL 注入检测：注入单引号与布尔逻辑载荷，"
            "根据 SQL 错误回显或响应长度差异判断是否存在注入。仅限授权目标，"
            "不执行任何数据提取/写入/破坏性语句。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "含参数的完整 URL（必填），如 http://localhost/user?id=1"},
                "param": {"type": "string", "description": "要测试的参数名，默认取第一个参数"},
                "timeout": {"type": "number", "description": "超时秒数，默认 5"},
                "verify_ssl": {"type": "boolean", "description": "是否校验证书，默认 true"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "test_xss",
        "description": (
            "对 URL 查询参数进行防御性反射型 XSS 检测：注入 XSS 载荷并检查是否"
            "原样回显在响应中。仅限授权目标。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "含参数的完整 URL（必填），如 http://localhost/search?q=hello"},
                "param": {"type": "string", "description": "要测试的参数名，默认取第一个参数"},
                "payload": {"type": "string", "description": "自定义 XSS 载荷，默认 <img src=x onerror=alert(1)>"},
                "timeout": {"type": "number", "description": "超时秒数，默认 5"},
                "verify_ssl": {"type": "boolean", "description": "是否校验证书，默认 true"},
            },
            "required": ["url"],
        },
    },
]

HANDLERS = {
    "scan_ports": tool_scan_ports,
    "grab_banner": tool_grab_banner,
    "check_http_headers": tool_check_http_headers,
    "check_tls": tool_check_tls,
    "check_common_web_exposures": tool_check_common_web_exposures,
    "lookup_cve": tool_lookup_cve,
    "test_sqli": tool_test_sqli,
    "test_xss": tool_test_xss,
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
            text = handler(params.get("arguments") or {})
            if isinstance(text, dict):
                return make_response(mid, text)
            return make_response(mid, {
                "content": [{"type": "text", "text": text}],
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
            # 通知类消息（如 notifications/initialized）无需响应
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
    """本地自检：起一个临时 HTTP 服务，验证端口扫描与头部检查。"""
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "sid=abc123; Path=/; HttpOnly")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    print("=== scan_ports ===")
    print(tool_scan_ports({"target": "127.0.0.1", "ports": str(port), "timeout": 1}))
    print("\n=== check_http_headers ===")
    print(tool_check_http_headers({"url": f"http://127.0.0.1:{port}/", "timeout": 2}))
    srv.shutdown()


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        main()
