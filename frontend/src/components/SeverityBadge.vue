<script setup lang="ts">
import { computed } from 'vue'
import { SEVERITY_META, type Severity } from '../types'

const props = defineProps<{ severity: Severity }>()

const meta = computed(() => SEVERITY_META[props.severity] ?? SEVERITY_META.INFO)
</script>

<template>
  <span
    class="badge"
    :style="{ color: meta.color, background: meta.bg, borderColor: meta.color + '55' }"
  >
    {{ meta.label }}
  </span>
</template>

<style scoped>
.badge {
  display: inline-block;
  padding: 0.1rem 0.55rem;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 600;
  border: 1px solid;
  white-space: nowrap;
}
</style>
