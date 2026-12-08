#!/usr/bin/env bash
# 鹰眼哨兵（Hawkeye Sentinel）一键启动 —— Linux / WSL
set -e
cd "$(dirname "$0")"

echo "=============================================="
echo "  鹰眼哨兵 Hawkeye Sentinel · 漏洞扫描智能体"
echo "=============================================="
echo ""
echo "  前端界面:  http://127.0.0.1:8000"
echo "  健康检查:  http://127.0.0.1:8000/api/health"
echo ""
echo "  （可选）先开一个演示靶场再扫："
echo "    python3 demo/target.py --port 8081"
echo ""
echo "  按 Ctrl+C 停止。仅用于已获授权目标。"
echo "=============================================="
python3 backend/server.py --host 0.0.0.0 --port 8000
