<script setup lang="ts">
import { computed } from 'vue'
import { SEVERITY_META, SEVERITY_ORDER, type Summary } from '../types'

const props = defineProps<{ summary: Summary }>()

const maxCount = computed(() =>
  Math.max(1, ...SEVERITY_ORDER.map((s) => props.summary.counts[s] ?? 0)),
)

function levelColor(level: string) {
  const map: Record<string, string> = {
    严重: 'var(--danger)',
    高: 'var(--warning)',
    中: '#facc15',
    低: '#38bdf8',
    信息: '#94a3b8',
    无风险: 'var(--accent-2)',
  }
  return map[level] ?? 'var(--text-dim)'
}
</script>

<template>
  <div class="summary">
    <div class="card hero">
      <div class="hero-label">风险等级</div>
      <div class="hero-level" :style="{ color: levelColor(summary.level) }">
        {{ summary.level }}
      </div>
      <div class="hero-sub">风险评分 {{ summary.score }} / 100</div>
    </div>

    <div class="card stat">
      <div class="stat-num">{{ summary.total }}</div>
      <div class="stat-label">发现总数</div>
    </div>

    <div class="card dist">
      <div class="dist-title">严重度分布</div>
      <div v-for="s in SEVERITY_ORDER" :key="s" class="dist-row">
        <span class="dist-name" :style="{ color: SEVERITY_META[s].color }">
          {{ SEVERITY_META[s].label }}
        </span>
        <div class="dist-bar">
          <div
            class="dist-fill"
            :style="{
              width: ((summary.counts[s] ?? 0) / maxCount) * 100 + '%',
              background: SEVERITY_META[s].color,
            }"
          />
        </div>
        <span class="dist-num">{{ summary.counts[s] ?? 0 }}</span>
      </div>
    </div>
  </div>
</template>

<style scoped>
.summary {
  display: grid;
  grid-template-columns: 180px 140px 1fr;
  gap: 1rem;
}
@media (max-width: 720px) {
  .summary {
    grid-template-columns: 1fr;
  }
}

.card {
  background: var(--panel);
  border: 1px solid var(--panel-border);
  border-radius: var(--radius);
  padding: 1.1rem;
}

.hero {
  display: flex;
  flex-direction: column;
  justify-content: center;
  align-items: center;
  gap: 0.3rem;
}
.hero-label {
  color: var(--text-dim);
  font-size: 0.8rem;
}
.hero-level {
  font-size: 2.2rem;
  font-weight: 800;
  line-height: 1.1;
}
.hero-sub {
  color: var(--text-dim);
  font-size: 0.78rem;
}

.stat {
  display: flex;
  flex-direction: column;
  justify-content: center;
  align-items: center;
}
.stat-num {
  font-size: 2.6rem;
  font-weight: 800;
  color: var(--accent);
}
.stat-label {
  color: var(--text-dim);
  font-size: 0.8rem;
}

.dist {
  display: flex;
  flex-direction: column;
  gap: 0.45rem;
}
.dist-title {
  color: var(--text-dim);
  font-size: 0.8rem;
  margin-bottom: 0.2rem;
}
.dist-row {
  display: grid;
  grid-template-columns: 2.6rem 1fr 2rem;
  align-items: center;
  gap: 0.6rem;
}
.dist-name {
  font-size: 0.78rem;
}
.dist-bar {
  height: 8px;
  background: #0d1526;
  border-radius: 6px;
  overflow: hidden;
}
.dist-fill {
  height: 100%;
  border-radius: 6px;
  transition: width 0.5s ease;
}
.dist-num {
  font-size: 0.8rem;
  color: var(--text-dim);
  text-align: right;
}
</style>
