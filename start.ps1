# 鹰眼哨兵（Hawkeye Sentinel）一键启动 —— Windows PowerShell
Set-Location $PSScriptRoot

Write-Host "==============================================" -ForegroundColor Cyan
Write-Host "  鹰眼哨兵 Hawkeye Sentinel · 漏洞扫描智能体" -ForegroundColor Cyan
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  前端界面:  http://127.0.0.1:8000"
Write-Host "  健康检查:  http://127.0.0.1:8000/api/health"
Write-Host ""
Write-Host "  （可选）先开一个演示靶场再扫："
Write-Host "    python demo/target.py --port 8081"
Write-Host ""
Write-Host "  按 Ctrl+C 停止。仅用于已获授权目标。"
Write-Host "==============================================" -ForegroundColor Cyan

python backend/server.py --host 0.0.0.0 --port 8000
