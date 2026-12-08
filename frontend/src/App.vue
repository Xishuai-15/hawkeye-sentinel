<script setup lang="ts">
import { ref } from 'vue'
import ScanForm from './components/ScanForm.vue'
import SummaryCards from './components/SummaryCards.vue'
import FindingsList from './components/FindingsList.vue'
import {
  scanFull,
  scanPorts,
  scanHeaders,
  scanTls,
  scanExposures,
  scanSqli,
  scanXss,
  generateReport,
} from './api'
import type { Finding, FullScanResult, ReportResult, Summary } from './types'

const AGENT_NAME = '鹰眼哨兵'
const AGENT_EN = 'Hawkeye Sentinel'

const sections = ref<{ name: string; findings: Finding[] }[]>([])
const summary = ref<Summary | null>(null)
const loading = ref(false)
const error = ref('')
const target = ref('')
const lastScan = ref<FullScanResult | null>(null)
const report = ref<ReportResult | null>(null)
const reportLoading = ref(false)

const formRef = ref<InstanceType<typeof ScanForm> | null>(null)

const TOOL_NAMES: Record<string, string> = {
  scan_ports: '端口扫描',
  check_http_headers: 'HTTP 安全头检查',
  check_tls: 'TLS 安全检查',
  check_common_web_exposures: 'Web 暴露路径检查',
  lookup_cve: 'CVE 关联',
  test_sqli: 'SQL 注入检测',
  test_xss: '反射型 XSS 检测',
}

// 将后端返回的扫描结果转换为前端展示的 sections
function toSections(result: Record<string, unknown>): { name: string; findings: Finding[] }[] {
  const out: { name: string; findings: Finding[] }[] = []
  for (const [key, val] of Object.entries(result)) {
    if (key === '_summary' || key.startsWith('_')) continue
    if (val == null) continue
    const name = TOOL_NAMES[key] ?? key

    if (typeof val === 'object') {
      const obj = val as Record<string, unknown>
      if (key === 'scan_ports' && Array.isArray(obj.open_ports)) {
        const findings = (obj.open_ports as Array<Record<string, unknown>>).map((p) => ({
          title: `开放端口 ${p.port}（${p.service ?? 'unknown'}）`,
          severity: 'INFO' as const,
          detail: p.banner ? `横幅: ${p.banner}` : '未抓取横幅',
          recommendation: '确认该端口为业务所需，否则建议关闭或限制来源访问。',
          source: key,
        }))
        out.push({ name, findings })
      } else if (key === 'test_sqli' && Array.isArray(obj.findings)) {
        const hits = obj.findings as Array<Record<string, unknown>>
        const findings: Finding[] = hits.map((f) => ({
          title: `SQL 注入（${f.type ?? ''}）`,
          severity: (f.severity as Finding['severity']) ?? 'HIGH',
          detail: `参数 ${obj.param}：载荷 ${f.payload} → ${f.signature}`,
          recommendation: '使用参数化查询/预编译语句，禁止字符串拼接 SQL。',
          source: key,
        }))
        if (!findings.length) {
          findings.push({
            title: '未发现 SQL 注入',
            severity: 'INFO',
            detail: `参数 ${obj.param} 未检测到注入特征`,
            source: key,
          })
        }
        out.push({ name, findings })
      } else if (key === 'test_xss' && typeof obj.verdict === 'string') {
        const findings: Finding[] =
          obj.verdict === 'vulnerable'
            ? [{
                title: '反射型 XSS',
                severity: 'HIGH',
                detail: `参数 ${obj.param} 载荷被回显：${(obj.reflected as string[]).join(', ')}`,
                recommendation: '对输出进行 HTML 实体编码（转义 < > " \' &）。',
                source: key,
              }]
            : [{
                title: '未发现反射型 XSS',
                severity: 'INFO',
                detail: `参数 ${obj.param} 未回显载荷`,
                source: key,
              }]
        out.push({ name, findings })
      } else if (Array.isArray(obj.findings)) {
        out.push({
          name,
          findings: (obj.findings as Finding[]).map((f) => ({ ...f, source: key })),
        })
      } else if (obj.error) {
        out.push({
          name,
          findings: [
            {
              title: '检查未完成',
              severity: 'INFO',
              detail: String(obj.error),
              source: key,
            },
          ],
        })
      }
    }
  }
  return out
}

function extractSummary(result: Record<string, unknown>): Summary {
  if (result._summary && typeof result._summary === 'object') {
    return result._summary as Summary
  }
  // 兜底：从 sections 汇总
  const findings = sections.value.flatMap((s) => s.findings)
  const counts: Summary['counts'] = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1
  const total = findings.length
  const level =
    counts.CRITICAL > 0 ? '严重' : counts.HIGH > 0 ? '高' : counts.MEDIUM > 0 ? '中' : counts.LOW > 0 ? '低' : total ? '信息' : '无风险'
  return { total, counts, score: 0, level }
}

async function onScan(payload: { target: string; mode: string; ports: string }) {
  target.value = payload.target
  loading.value = true
  error.value = ''
  report.value = null
  lastScan.value = null
  try {
    let result: Record<string, unknown>
    switch (payload.mode) {
      case 'ports':
        result = await scanPorts(payload.target, payload.ports, true)
        break
      case 'headers':
        result = await scanHeaders(payload.target)
        break
      case 'exposures':
        result = await scanExposures(payload.target)
        break
      case 'sqli':
        result = await scanSqli(payload.target)
        break
      case 'xss':
        result = await scanXss(payload.target)
        break
      case 'tls': {
        const host = payload.target.replace(/^https?:\/\//, '').split('/')[0]
        result = await scanTls(host, 443)
        break
      }
      default:
        result = await scanFull(payload.target, payload.ports)
        lastScan.value = result as FullScanResult
    }
    sections.value = toSections(result)
    summary.value = extractSummary(result)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
    sections.value = []
    summary.value = null
  } finally {
    loading.value = false
  }
}

async function onReport() {
  if (!lastScan.value) {
    // 没有 full 扫描结果时，用当前 sections 重建一个最小结果
    error.value = '请先执行「自动」模式的全量扫描，再生成报告。'
    return
  }
  reportLoading.value = true
  report.value = null
  try {
    report.value = await generateReport(target.value, lastScan.value, 'markdown')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    reportLoading.value = false
  }
}
</script>

<template>
  <div class="page">
    <header class="header">
      <img src="/shield.svg" alt="logo" class="logo" width="44" height="44" />
      <div class="title-wrap">
        <h1 class="title">{{ AGENT_NAME }}</h1>
        <div class="subtitle">
          {{ AGENT_EN }} · 防御性漏洞扫描智能体
        </div>
      </div>
      <div class="badge-auth">仅限授权目标</div>
    </header>

    <p class="intro">
      输入目标地址，自动执行端口扫描、HTTP 安全头检查、TLS 检查、Web 暴露路径探测，
      并对带参数的 URL 进行 SQL 注入 / 反射型 XSS 检测，汇总风险并一键生成漏洞扫描报告。
    </p>

    <ScanForm ref="formRef" @scan="onScan" />

    <div v-if="error" class="error">{{ error }}</div>

    <template v-if="summary">
      <SummaryCards :summary="summary" />
      <div class="report-bar">
        <button class="btn report" :disabled="reportLoading || !lastScan" @click="onReport">
          <span v-if="reportLoading" class="spinner" />
          <span>{{ reportLoading ? '生成中…' : '生成报告 (Markdown)' }}</span>
        </button>
        <span v-if="!lastScan" class="hint">提示：仅「自动」模式支持一键生成报告</span>
      </div>
      <div v-if="report && report.path" class="report-ok">
        ✅ 报告已生成：<code>{{ report.path }}</code>
        <span v-if="report.statistics">
          （风险等级 {{ report.statistics.level }}，共 {{ report.statistics.total }} 项）
        </span>
      </div>
      <FindingsList :sections="sections" />
    </template>

    <footer class="footer">
      <p>
        ⚠️ 本工具仅用于对<b>已获授权</b>目标进行防御性安全评估。未经授权扫描他人系统可能违法。
      </p>
    </footer>
  </div>
</template>

<style scoped>
.page {
  display: flex;
  flex-direction: column;
  gap: 1.1rem;
}

.header {
  display: flex;
  align-items: center;
  gap: 0.9rem;
}
.logo {
  filter: drop-shadow(0 0 12px rgba(34, 211, 238, 0.5));
}
.title-wrap {
  flex: 1;
}
.title {
  font-size: 1.6rem;
  font-weight: 800;
  letter-spacing: 0.02em;
  background: linear-gradient(135deg, #22d3ee, #10b981);
  -webkit-background-clip: text;
  background-clip: text;
  color: transparent;
}
.subtitle {
  color: var(--text-dim);
  font-size: 0.85rem;
}
.badge-auth {
  font-size: 0.72rem;
  color: #fbbf24;
  border: 1px solid #fbbf2455;
  background: rgba(251, 191, 36, 0.08);
  padding: 0.2rem 0.6rem;
  border-radius: 999px;
}

.intro {
  color: var(--text-dim);
  font-size: 0.9rem;
}

.error {
  background: rgba(244, 63, 94, 0.12);
  border: 1px solid rgba(244, 63, 94, 0.4);
  color: #fda4af;
  padding: 0.7rem 1rem;
  border-radius: 8px;
  font-size: 0.9rem;
}

.report-bar {
  display: flex;
  align-items: center;
  gap: 0.8rem;
}
.btn.report {
  background: var(--panel);
  border: 1px solid var(--accent);
  color: var(--accent);
  border-radius: 8px;
  padding: 0.6rem 1.1rem;
  font-weight: 600;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 0.5rem;
  transition: background 0.15s;
}
.btn.report:hover:not(:disabled) {
  background: rgba(34, 211, 238, 0.1);
}
.btn.report:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.hint {
  color: var(--text-dim);
  font-size: 0.78rem;
}
.report-ok {
  background: rgba(16, 185, 129, 0.1);
  border: 1px solid rgba(16, 185, 129, 0.35);
  color: #a7f3d0;
  padding: 0.6rem 1rem;
  border-radius: 8px;
  font-size: 0.88rem;
  word-break: break-all;
}
.report-ok code {
  background: rgba(0, 0, 0, 0.3);
  padding: 0.1rem 0.4rem;
  border-radius: 4px;
}

.footer {
  margin-top: 1.5rem;
  padding-top: 1rem;
  border-top: 1px solid var(--panel-border);
  color: var(--text-dim);
  font-size: 0.8rem;
  text-align: center;
}

.spinner {
  width: 14px;
  height: 14px;
  border: 2px solid rgba(34, 211, 238, 0.3);
  border-top-color: var(--accent);
  border-radius: 50%;
  animation: spin 0.7s linear infinite;
}
@keyframes spin {
  to {
    transform: rotate(360deg);
  }
}
</style>
