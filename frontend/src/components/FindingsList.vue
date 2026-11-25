<script setup lang="ts">
import { computed } from 'vue'
import SeverityBadge from './SeverityBadge.vue'
import { SEVERITY_ORDER, type Finding } from '../types'

const props = defineProps<{ sections: { name: string; findings: Finding[] }[] }>()

// 按严重度降序排序每个分组的发现
const sortedSections = computed(() =>
  props.sections
    .map((s) => ({
      ...s,
      findings: [...s.findings].sort(
        (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
      ),
    }))
    .filter((s) => s.findings.length > 0),
)
</script>

<template>
  <div class="findings">
    <div v-if="sortedSections.length === 0" class="empty">
      暂无扫描结果，输入目标后点击「开始扫描」。
    </div>

    <section v-for="(sec, i) in sortedSections" :key="i" class="section">
      <h3 class="section-title">
        {{ sec.name }}
        <span class="count">{{ sec.findings.length }}</span>
      </h3>

      <div v-for="(f, j) in sec.findings" :key="j" class="finding">
        <div class="finding-head">
          <SeverityBadge :severity="f.severity" />
          <span class="finding-title">{{ f.title }}</span>
        </div>
        <div v-if="f.detail" class="finding-detail">{{ f.detail }}</div>
        <div v-if="f.recommendation" class="finding-rec">
          <span class="rec-label">修复建议</span>{{ f.recommendation }}
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.findings {
  display: flex;
  flex-direction: column;
  gap: 1.1rem;
}
.empty {
  color: var(--text-dim);
  text-align: center;
  padding: 2.5rem 0;
  background: var(--panel);
  border: 1px dashed var(--panel-border);
  border-radius: var(--radius);
}

.section {
  background: var(--panel);
  border: 1px solid var(--panel-border);
  border-radius: var(--radius);
  padding: 1rem 1.1rem;
}
.section-title {
  font-size: 1rem;
  color: var(--accent);
  margin-bottom: 0.8rem;
  display: flex;
  align-items: center;
  gap: 0.5rem;
}
.count {
  background: #0d1526;
  color: var(--text-dim);
  border-radius: 999px;
  font-size: 0.72rem;
  padding: 0.1rem 0.55rem;
}

.finding {
  border-top: 1px solid var(--panel-border);
  padding: 0.7rem 0;
}
.finding:first-of-type {
  border-top: none;
  padding-top: 0;
}
.finding-head {
  display: flex;
  align-items: center;
  gap: 0.55rem;
}
.finding-title {
  font-weight: 600;
  font-size: 0.92rem;
}
.finding-detail {
  color: var(--text-dim);
  font-size: 0.84rem;
  margin-top: 0.3rem;
  padding-left: 0.2rem;
  word-break: break-word;
}
.finding-rec {
  margin-top: 0.35rem;
  font-size: 0.82rem;
  color: #a7f3d0;
  background: rgba(16, 185, 129, 0.08);
  border-left: 3px solid var(--accent-2);
  padding: 0.35rem 0.6rem;
  border-radius: 0 6px 6px 0;
}
.rec-label {
  color: var(--accent-2);
  font-weight: 600;
  margin-right: 0.4rem;
}
</style>
