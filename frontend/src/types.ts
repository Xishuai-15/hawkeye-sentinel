// 前后端交互的数据类型定义

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'

export interface Finding {
  title: string
  severity: Severity
  severity_cn?: string
  detail?: string
  recommendation?: string
  source?: string
  raw?: Record<string, unknown>
}

export interface Summary {
  total: number
  counts: Record<Severity, number>
  score: number
  level: string
}

export interface SectionResult {
  name: string
  findings: Finding[]
}

// 后端 /api/scan/full 返回的结构
export interface FullScanResult {
  [tool: string]: unknown
  _summary?: Summary
}

export interface ReportResult {
  path?: string
  format?: string
  title?: string
  target?: string
  statistics?: Summary
  error?: string
}

// 严重度对应的展示信息
export const SEVERITY_META: Record<Severity, { label: string; color: string; bg: string }> = {
  CRITICAL: { label: '严重', color: '#f43f5e', bg: 'rgba(244,63,94,.14)' },
  HIGH: { label: '高', color: '#fb923c', bg: 'rgba(251,146,60,.14)' },
  MEDIUM: { label: '中', color: '#facc15', bg: 'rgba(250,204,21,.14)' },
  LOW: { label: '低', color: '#38bdf8', bg: 'rgba(56,189,248,.14)' },
  INFO: { label: '信息', color: '#94a3b8', bg: 'rgba(148,163,184,.14)' },
}

export const SEVERITY_ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
