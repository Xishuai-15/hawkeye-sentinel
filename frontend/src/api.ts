// API 客户端：通过 Vite 代理访问后端
import type { FullScanResult, ReportResult } from './types'

const BASE = '/api'

async function post<T>(path: string, body: unknown): Promise<T> {
  const resp = await fetch(`${BASE}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  const data = await resp.json()
  if (!resp.ok || data.error) {
    throw new Error(data.error || `请求失败 (${resp.status})`)
  }
  return data as T
}

export function scanPorts(target: string, ports = 'common', grabBanners = true) {
  return post<Record<string, unknown>>('/scan/ports', { target, ports, grab_banners: grabBanners })
}

export function scanHeaders(url: string) {
  return post<Record<string, unknown>>('/scan/headers', { url })
}

export function scanTls(host: string, port = 443) {
  return post<Record<string, unknown>>('/scan/tls', { host, port })
}

export function scanExposures(baseUrl: string) {
  return post<Record<string, unknown>>('/scan/exposures', { base_url: baseUrl })
}

export function scanSqli(url: string, param?: string) {
  return post<Record<string, unknown>>('/scan/sqli', { url, param })
}

export function scanXss(url: string, param?: string) {
  return post<Record<string, unknown>>('/scan/xss', { url, param })
}

export function scanFull(target: string, ports = 'common') {
  return post<FullScanResult>('/scan/full', { target, ports })
}

export function generateReport(target: string, scanResults: FullScanResult, format = 'markdown') {
  return post<ReportResult>('/report', { target, scan_results: scanResults, format })
}

export async function health() {
  const resp = await fetch(`${BASE}/health`)
  return resp.json()
}
