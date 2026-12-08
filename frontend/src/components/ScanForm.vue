<script setup lang="ts">
import { ref } from 'vue'

const emit = defineEmits<{
  (e: 'scan', payload: { target: string; mode: string; ports: string }): void
}>()

const target = ref('')
const mode = ref('auto')
const ports = ref('common')
const loading = ref(false)

const presets = [
  { value: 'http://127.0.0.1:8000', label: '本地后端 (127.0.0.1:8000)' },
  { value: 'http://127.0.0.1:8081/user?id=1', label: '演示靶场·SQLi' },
  { value: 'http://127.0.0.1:8081/search?q=hi', label: '演示靶场·XSS' },
  { value: 'http://localhost/dvwa', label: 'DVWA 靶场示例' },
  { value: 'https://example.com', label: 'example.com' },
]

function submit() {
  if (!target.value.trim()) return
  emit('scan', { target: target.value.trim(), mode: mode.value, ports: ports.value })
}

defineExpose({ setLoading: (v: boolean) => (loading.value = v) })
</script>

<template>
  <div class="scan-form">
    <div class="row">
      <input
        v-model="target"
        class="target-input"
        type="text"
        placeholder="输入目标 IP / 域名 / URL（仅限已获授权目标）"
        @keyup.enter="submit"
      />
      <button class="btn primary" :disabled="loading || !target.trim()" @click="submit">
        <span v-if="loading" class="spinner" />
        <span>{{ loading ? '扫描中…' : '开始扫描' }}</span>
      </button>
    </div>

    <div class="controls">
      <div class="field">
        <label>扫描模式</label>
        <select v-model="mode">
          <option value="auto">自动（按目标类型）</option>
          <option value="ports">端口扫描</option>
          <option value="headers">HTTP 安全头</option>
          <option value="exposures">Web 暴露路径</option>
          <option value="tls">TLS 检查</option>
          <option value="sqli">SQL 注入检测</option>
          <option value="xss">反射型 XSS</option>
        </select>
      </div>
      <div class="field">
        <label>端口范围</label>
        <select v-model="ports">
          <option value="common">常见端口 (~40)</option>
          <option value="web">Web 端口</option>
          <option value="1-1024">1-1024</option>
          <option value="22,80,443,3306,6379,8080">指定高危端口</option>
        </select>
      </div>
    </div>

    <div class="presets">
      <span class="presets-label">快捷填充：</span>
      <button
        v-for="p in presets"
        :key="p.value"
        class="chip"
        type="button"
        @click="target = p.value"
      >
        {{ p.label }}
      </button>
    </div>
  </div>
</template>

<style scoped>
.scan-form {
  background: var(--panel);
  border: 1px solid var(--panel-border);
  border-radius: var(--radius);
  padding: 1.1rem;
  display: flex;
  flex-direction: column;
  gap: 0.9rem;
}

.row {
  display: flex;
  gap: 0.6rem;
}

.target-input {
  flex: 1;
  background: #0d1526;
  border: 1px solid var(--panel-border);
  border-radius: 8px;
  color: var(--text);
  padding: 0.7rem 0.9rem;
  font-size: 0.95rem;
  outline: none;
  transition: border-color 0.15s;
}
.target-input:focus {
  border-color: var(--accent);
}

.btn {
  border: none;
  border-radius: 8px;
  padding: 0.7rem 1.3rem;
  font-size: 0.95rem;
  font-weight: 600;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 0.5rem;
  transition: transform 0.06s, opacity 0.15s;
}
.btn:active {
  transform: translateY(1px);
}
.btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.btn.primary {
  background: linear-gradient(135deg, var(--accent), var(--accent-2));
  color: #06202b;
}

.controls {
  display: flex;
  gap: 1.2rem;
  flex-wrap: wrap;
}
.field {
  display: flex;
  align-items: center;
  gap: 0.5rem;
}
.field label {
  color: var(--text-dim);
  font-size: 0.85rem;
}
.field select {
  background: #0d1526;
  border: 1px solid var(--panel-border);
  color: var(--text);
  border-radius: 8px;
  padding: 0.4rem 0.6rem;
  font-size: 0.85rem;
  outline: none;
}

.presets {
  display: flex;
  gap: 0.5rem;
  align-items: center;
  flex-wrap: wrap;
}
.presets-label {
  color: var(--text-dim);
  font-size: 0.8rem;
}
.chip {
  background: transparent;
  border: 1px solid var(--panel-border);
  color: var(--text-dim);
  border-radius: 999px;
  padding: 0.25rem 0.7rem;
  font-size: 0.78rem;
  cursor: pointer;
  transition: all 0.15s;
}
.chip:hover {
  border-color: var(--accent);
  color: var(--accent);
}

.spinner {
  width: 14px;
  height: 14px;
  border: 2px solid rgba(6, 32, 43, 0.35);
  border-top-color: #06202b;
  border-radius: 50%;
  animation: spin 0.7s linear infinite;
}
@keyframes spin {
  to {
    transform: rotate(360deg);
  }
}
</style>
