<template>
  <section class="page" :data-module="meta.key">
    <header class="page-head">
      <div>
        <h2>{{ meta.name }}</h2>
        <p class="page-desc">{{ meta.desc }}</p>
      </div>
      <div class="page-actions">
        <button class="btn primary" data-testid="open-create" type="button" @click="openCreate">
          登记{{ meta.entity }}
        </button>
        <button class="btn" data-testid="export-csv" type="button" @click="exportRows">
          导出CSV清单
        </button>
        <button class="btn" data-testid="export-json" type="button" @click="exportJSON">
          导出JSON
        </button>
        <button class="btn batch-confirm" data-testid="batch-confirm" type="button" @click="batchConfirmAll" :disabled="batchPending === 0">
          批量确认({{ batchPending }})
        </button>
        <button class="btn ghost" data-testid="batch-rollback" type="button" @click="batchRollbackAll" :disabled="confirmedCount === 0">
          批量撤回({{ confirmedCount }})
        </button>
      </div>
    </header>

    <details class="cross-module-panel" v-if="crossModuleData.length">
      <summary>跨模块关联数据</summary>
      <ul class="cross-list">
        <li v-for="item in crossModuleData" :key="item.label">
          <strong>{{ item.label }}</strong>：{{ item.value }}
        </li>
      </ul>
    </details>

    <div class="stat-row">
      <article v-for="item in stats" :key="item.label" class="stat-card">
        <span class="stat-label">{{ item.label }}</span>
        <strong class="stat-value">{{ item.value }}</strong>
      </article>
    </div>

    <p class="status-legend">
      <span v-for="item in statusSummary" :key="item.status" class="legend-item">
        {{ item.status }}：{{ item.count }}
      </span>
    </p>

    <form class="filter-bar" @submit.prevent="reload">
      <label v-for="field in filterFields" :key="field" class="filter-item">
        <span>{{ field }}</span>
        <input v-model="filters[field]" :data-testid="`filter-${field}`" :placeholder="`按${field}检索`" />
      </label>
      <button class="btn" data-testid="query" type="submit">查询</button>
      <button class="btn ghost" data-testid="reset" type="button" @click="resetFilters">重置条件</button>
    </form>

    <!-- 漏洞记录：选中记录与版本范围的固定操作区，查询收起行时该区域不跳动 -->
    <section v-if="isVuln" class="handoff-bar" data-testid="vuln-handoff-bar" aria-label="漏洞复核交接操作区">
      <template v-if="handoffState.snapshot">
        <div class="handoff-head">
          <span class="handoff-title">本次复核选择（范围已固定）</span>
          <span class="handoff-token" data-testid="handoff-token">选择令牌 {{ handoffState.snapshot.token.slice(-6) }}</span>
        </div>
        <dl class="handoff-grid">
          <div class="handoff-field handoff-field-code">
            <dt>漏洞编号（完整）</dt>
            <dd class="mono code-full" data-testid="handoff-code">{{ handoffState.snapshot.code }}</dd>
          </div>
          <div class="handoff-field">
            <dt>记录主键</dt>
            <dd data-testid="handoff-vuln-id">#{{ handoffState.snapshot.vulnId }}</dd>
          </div>
          <div class="handoff-field">
            <dt>受影响包</dt>
            <dd data-testid="handoff-package">{{ handoffState.snapshot.package || '—' }}</dd>
          </div>
          <div class="handoff-field">
            <dt>选择时状态</dt>
            <dd><span class="status-pill" :data-status="handoffState.snapshot.statusAtSelection" data-testid="handoff-status-at-select">{{ handoffState.snapshot.statusAtSelection }}</span></dd>
          </div>
          <div class="handoff-field handoff-field-version">
            <dt>对应依赖版本</dt>
            <dd>
              <select
                class="version-select"
                data-testid="handoff-version-select"
                :value="handoffState.snapshot.scopeVersion"
                :aria-label="`确认 ${handoffState.snapshot.package} 的依赖版本`"
                @change="onScopeVersionChange"
              >
                <option value="" disabled>请选择依赖版本</option>
                <option
                  v-for="version in versionOptions"
                  :key="version"
                  :value="version"
                  :data-testid="`handoff-version-option-${version}`"
                >
                  {{ version }}
                </option>
              </select>
              <span class="version-source" data-testid="handoff-version-source">{{ versionSourceText }}</span>
            </dd>
          </div>
          <div class="handoff-field">
            <dt>最新核对</dt>
            <dd>
              <span v-if="handoffValidation.state === 'valid'" class="check-ok" data-testid="handoff-valid">
                原记录仍在，当前状态「{{ handoffValidation.currentStatus }}」
              </span>
              <span v-else-if="handoffValidation.state === 'missing'" class="check-blocked" data-testid="handoff-missing">
                原选中记录已找不到，不可继续办理
              </span>
              <span v-else-if="handoffValidation.state === 'identity-mismatch'" class="check-blocked" data-testid="handoff-mismatch">
                选择锚点身份已失效
              </span>
            </dd>
          </div>
        </dl>

        <div
          v-if="handoffValidation.state === 'valid' && handoffValidation.sameCodeOthers.length > 0"
          class="duplicate-notice"
          data-testid="handoff-duplicates"
          role="status"
        >
          检测到同编号「{{ handoffState.snapshot.code }}」的其它记录 {{ handoffValidation.sameCodeOthers.length }} 条：
          <span v-for="other in handoffValidation.sameCodeOthers" :key="String(other.id)" class="dup-chip" :data-testid="`handoff-duplicate-${other.id}`">
            #{{ other.id }} · {{ other.status }}<template v-if="versionMarker(other)"> · 版本 {{ versionMarker(other) }}</template>
          </span>
          本次选择仍锚定 #{{ handoffState.snapshot.vulnId }}
          <template v-if="handoffState.snapshot.scopeVersion"> / 依赖版本 {{ handoffState.snapshot.scopeVersion }}</template>
          ，补交的新记录不会悄悄代替真正选中的漏洞。
        </div>

        <div
          v-if="handoffValidation.state === 'missing' || handoffValidation.state === 'identity-mismatch'"
          class="blocked-reason"
          data-testid="handoff-blocked"
          role="alert"
        >
          <strong>为什么不能继续办理：</strong>{{ handoffValidation.reason }}
          <div class="blocked-actions">
            <button class="btn primary" type="button" data-testid="handoff-show-all" @click="showAllForReselect">
              显示完整漏洞列表，键盘重新选择
            </button>
          </div>
        </div>

        <div class="handoff-actions">
          <button
            class="btn primary"
            type="button"
            data-testid="handoff-goto-patch"
            :disabled="!canContinueHandoff"
            @click="goPatch"
          >
            把依赖版本带到补丁管理 →
          </button>
          <button class="btn ghost" type="button" data-testid="handoff-clear" @click="clearSelection">清除选择</button>
          <span class="handoff-hint">在表格中点击行，或聚焦行后用 ↑ / ↓ 键盘改选；每次选择都会立即固定编号、主键与版本范围。</span>
        </div>
      </template>

      <div v-else class="handoff-empty" data-testid="handoff-empty">
        <strong>尚未选择复核漏洞。</strong>
        <span>按完整漏洞编号查询到唯一记录后，点击该行的「选择」或「带到补丁」；同一个包存在多个安装版本时，请在上方操作区确认本次复核针对的旧版/新版版本。</span>
      </div>
    </section>

    <!-- 补丁管理：接收并核对漏洞交接范围 -->
    <section v-if="isPatch" class="handoff-panel patch-handoff" data-testid="patch-handoff-panel" aria-label="漏洞交接范围核对">
      <template v-if="patchValidation.state === 'none'">
        <div class="handoff-empty" data-testid="patch-handoff-empty">
          <p><strong>还没有从漏洞记录带入的选择。</strong></p>
          <p>请到「漏洞记录」页按完整漏洞编号检索并选择一条记录，核对依赖版本后点击「把依赖版本带到补丁管理」，这里会显示那一次选择的版本范围。</p>
          <RouterLink class="btn primary" data-testid="patch-handoff-goto-vuln" to="/vuln">前往漏洞记录选择</RouterLink>
        </div>
      </template>

      <template v-else-if="patchValidation.state === 'valid'">
        <div class="patch-handoff-head">
          <h3 data-testid="patch-handoff-title">已接收漏洞交接范围，请核对版本后申请补丁</h3>
          <span class="status-pill" :data-status="patchValidation.currentStatus" data-testid="patch-handoff-status">
            漏洞当前状态：{{ patchValidation.currentStatus }}
          </span>
        </div>
        <dl class="handoff-grid">
          <div class="handoff-field handoff-field-code">
            <dt>漏洞编号（完整）</dt>
            <dd class="mono code-full" data-testid="patch-handoff-code">{{ patchValidation.snapshot.code }}</dd>
          </div>
          <div class="handoff-field">
            <dt>选中的漏洞记录</dt>
            <dd data-testid="patch-handoff-id">漏洞主键 #{{ patchValidation.snapshot.vulnId }}</dd>
          </div>
          <div class="handoff-field">
            <dt>受影响包</dt>
            <dd data-testid="patch-handoff-package">{{ patchValidation.snapshot.package || '—' }}</dd>
          </div>
          <div class="handoff-field">
            <dt>补丁目标依赖版本</dt>
            <dd><strong class="scope-version" data-testid="patch-handoff-version">{{ patchValidation.snapshot.scopeVersion || '未确认' }}</strong></dd>
          </div>
          <div class="handoff-field">
            <dt>选择时间</dt>
            <dd data-testid="patch-handoff-time">{{ formatTime(patchValidation.snapshot.selectedAt) }}</dd>
          </div>
          <div class="handoff-field">
            <dt>选择令牌</dt>
            <dd class="mono" data-testid="patch-handoff-token">{{ patchValidation.snapshot.token }}</dd>
          </div>
        </dl>

        <div v-if="patchValidation.sameCodeOthers.length > 0" class="duplicate-notice" data-testid="patch-handoff-duplicates" role="status">
          <strong>同编号补录记录核对：</strong>发现 {{ patchValidation.sameCodeOthers.length }} 条同编号但不同主键的记录，均未替换本次选择：
          <ul class="dup-list">
            <li v-for="other in patchValidation.sameCodeOthers" :key="String(other.id)" :data-testid="`patch-duplicate-${other.id}`">
              #{{ other.id }} · 当前状态「{{ other.status }}」 · 受影响包 {{ other['受影响包'] }}<template v-if="versionMarker(other)"> · 行内版本标记 {{ versionMarker(other) }}</template>
            </li>
          </ul>
          本次补丁范围锁定为 #{{ patchValidation.snapshot.vulnId }} 的依赖版本
          <strong>{{ patchValidation.snapshot.scopeVersion || '未确认' }}</strong>。
        </div>

        <div class="patch-handoff-actions">
          <button class="btn primary" type="button" data-testid="patch-handoff-new" @click="openCreate">
            按此范围新建补丁申请
          </button>
          <RouterLink class="btn ghost" data-testid="patch-handoff-back-vuln" to="/vuln">返回漏洞列表重新选择</RouterLink>
        </div>
      </template>

      <template v-else>
        <div class="blocked-reason" data-testid="patch-handoff-blocked" role="alert">
          <h3>无法继续办理：原选中的漏洞记录找不到或身份已变化</h3>
          <p>{{ patchValidation.reason }}</p>
        </div>
        <div class="patch-handoff-actions">
          <RouterLink class="btn primary" data-testid="patch-handoff-back-vuln" to="/vuln">返回漏洞列表键盘重新选择</RouterLink>
        </div>
      </template>
    </section>

    <div class="table-scroll" :class="{ 'table-scroll--grid': isVuln }">
      <table class="data-table" :aria-rowcount="rows.length + 1">
        <thead>
          <tr>
            <th v-if="isVuln" class="col-select">选择</th>
            <th
              v-for="column in meta.fields"
              :key="column"
              :class="{ 'col-code': isVuln && column === '漏洞编号' }"
            >{{ column }}</th>
            <th>当前状态</th>
            <th>可执行动作</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="(row, index) in rows"
            :key="String(row.id)"
            v-memo="rowMemoDeps(row)"
            class="data-row"
            :class="{ 'row-selected': isVuln && selectedId === Number(row.id) }"
            :data-testid="`row-${row.id}`"
            :data-status="String(row.status)"
            :tabindex="isVuln ? (selectedId === Number(row.id) ? 0 : -1) : undefined"
            @click="onRowClick(row)"
            @keydown="onRowKeydown($event, row, index)"
          >
            <td v-if="isVuln" class="col-select" @click.stop>
              <input
                type="radio"
                class="row-radio"
                name="vuln-handoff-selection"
                :data-testid="`select-row-${row.id}`"
                :value="row.id"
                :checked="selectedId === Number(row.id)"
                :aria-label="`选择漏洞 ${String(row['漏洞编号'] ?? '')}，当前状态 ${String(row.status)}`"
                @change="onRadioChange(row)"
              />
            </td>
            <td
              v-for="column in meta.fields"
              :key="column"
              :class="{ 'cell-code': isVuln && column === '漏洞编号' }"
              :title="isVuln && column === '漏洞编号' ? String(row[column] ?? '') : undefined"
            >
              {{ row[column] ?? '—' }}
            </td>
            <td><span class="status-pill" :data-status="String(row.status)" :data-testid="`status-${row.id}`">{{ row.status }}</span></td>
            <td class="row-actions" @click.stop>
              <button
                v-for="action in meta.actions"
                :key="action"
                class="link"
                type="button"
                :data-testid="`action-${row.id}-${action}`"
                @click="runAction(action, row)"
              >
                {{ action }}
              </button>
              <button
                v-if="isVuln"
                class="link link-handoff"
                type="button"
                :data-testid="`handoff-row-${row.id}`"
                :aria-label="`将漏洞 ${String(row['漏洞编号'] ?? '')} 的依赖版本带到补丁管理`"
                @click="quickHandoff(row)"
              >
                带到补丁
              </button>
            </td>
          </tr>
          <tr v-if="!rows.length">
            <td :colspan="meta.fields.length + (isVuln ? 3 : 2)" class="empty-state">
              暂无{{ meta.name }}数据，可先登记{{ meta.entity }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="showCreate" class="modal-backdrop" data-testid="create-modal">
      <form class="modal" @submit.prevent="submitCreate">
        <h3>登记{{ meta.entity }}</h3>
        <p v-if="isPatch && patchValidation.state === 'valid'" class="modal-scope-hint" data-testid="create-scope-hint">
          本次申请范围：漏洞 {{ patchValidation.snapshot.code }}（#{{ patchValidation.snapshot.vulnId }}）→ 目标版本
          <strong>{{ patchValidation.snapshot.scopeVersion }}</strong>
        </p>
        <label v-for="field in meta.fields" :key="field" class="create-field">
          <span>{{ field }}</span>
          <input v-model="createValues[field]" :data-testid="`create-${field}`" :required="meta.fields.slice(0, 3).includes(field)" />
        </label>
        <div class="page-actions">
          <button class="btn" type="button" @click="showCreate = false">取消</button>
          <button class="btn primary" data-testid="submit-create" type="submit" :disabled="creating">
            {{ creating ? '提交中…' : '确认登记' }}
          </button>
        </div>
      </form>
    </div>

    <footer class="page-foot">
      <span class="foot-left">
        <span>共 {{ total }} 条{{ meta.name }}记录</span>
        <span v-if="lastQueryAt" class="query-hint" data-testid="query-hint">最近查询 {{ lastQueryMs }}ms · 命中 {{ total }} 条</span>
      </span>
      <span v-if="errorMessage" class="error-text" data-testid="page-error">{{ errorMessage }}</span>
    </footer>
  </section>
</template>

<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, shallowRef } from 'vue'
import { useRouter } from 'vue-router'

import {
  createEntry,
  downloadEntries,
  downloadAllJSON,
  listEntries,
  moduleMeta,
  runAction as applyAction,
  batchConfirm,
  batchRollback,
} from '@/api/local-service'
import { listRows, subscribeStore } from '@/data/local-store'
import type { EntryRow } from '@/data/types'
import {
  changeHandoffVersion,
  clearVulnHandoff,
  depVersionsForPackage,
  handoffState,
  selectVulnForPatch,
  validateHandoff,
  type HandoffValidation,
} from '@/features/handoff'
import { explicitVulnVersion, sortVersions } from '@/domain/version'

const props = defineProps<{ moduleKey: string }>()
const router = useRouter()
const meta = moduleMeta(props.moduleKey)
// 800 行级别的列表使用 shallowRef：行对象由数据层持有，替换数组即触发渲染，
// 避免 Vue 对上千行、上万个单元格做深度响应式代理。
const rows = shallowRef<EntryRow[]>([])
const total = ref(0)
const errorMessage = ref('')
const filters = ref<Record<string, string>>({})
const filterFields = meta.fields.slice(0, 3)
const showCreate = ref(false)
const creating = ref(false)
const createValues = ref<Record<string, string>>({})
const lastQueryMs = ref(0)
const lastQueryAt = ref(false)

const isVuln = computed(() => meta.key === 'vuln')
const isPatch = computed(() => meta.key === 'patch')

const stats = computed(() => [
  { label: meta.metrics[0], value: total.value },
  { label: meta.metrics[1], value: rows.value.filter((row) => row.status === meta.statuses[1]).length },
  {
    label: meta.metrics[2],
    value: rows.value.filter((row) => row.status === (meta.statuses.includes('已确认') ? '已确认' : meta.statuses[meta.statuses.length - 1])).length,
  },
])
const statusSummary = computed(() =>
  meta.statuses.map((status) => ({
    status,
    count: rows.value.filter((row) => String(row.status) === status).length,
  })),
)
const confirmedCount = computed(() => rows.value.filter(r => r.status === '已确认').length)
const batchPending = computed(() => rows.value.filter(r => r.status === '待确认').length)

// 跨模块关联数据展示
const crossModuleData = computed(() => {
  const items: { label: string; value: string }[] = []
  try {
    if (meta.key === 'dep') {
      const vulnRows = listRows('vuln')
      const relatedCount = rows.value.filter(r => vulnRows.some(v => String(v['受影响包'] ?? '') === String(r['包名'] ?? ''))).length
      items.push({ label: '关联漏洞包数', value: String(relatedCount) })
      items.push({ label: '漏洞记录总数', value: String(vulnRows.length) })
    }
    if (meta.key === 'vuln') {
      const depRows = listRows('dep')
      items.push({ label: '依赖清单数', value: String(depRows.length) })
    }
    if (meta.key === 'artifact') {
      const signRows = listRows('sign')
      const relatedSigns = rows.value.filter(r => signRows.some(s => String(s['签名对象'] ?? '') === String(r['产物路径'] ?? ''))).length
      items.push({ label: '关联签名验证数', value: String(relatedSigns) })
    }
    if (meta.key === 'sign') {
      const artifactRows = listRows('artifact')
      items.push({ label: '构建产物数', value: String(artifactRows.length) })
    }
    if (meta.key === 'config') {
      const envRows = listRows('env_var')
      items.push({ label: '环境变量数', value: String(envRows.length) })
    }
    if (meta.key === 'license') {
      const depRows = listRows('dep')
      items.push({ label: '依赖清单数', value: String(depRows.length) })
    }
    if (meta.key === 'monitor') {
      const alertCount = rows.value.filter(r => (Number(r['当前值']) || 0) > (Number(r['阈值']) || Infinity)).length
      items.push({ label: '告警项数', value: String(alertCount) })
    }
  } catch { /* ignore */ }
  return items
})

function resetFilters() {
  filters.value = {}
  void reload()
}

async function exportRows() {
  errorMessage.value = ''
  try {
    await downloadEntries(meta.key, filters.value)
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '导出失败'
  }
}

function exportJSON() {
  errorMessage.value = ''
  try { downloadAllJSON() } catch (error) { errorMessage.value = error instanceof Error ? error.message : 'JSON导出失败' }
}

async function batchConfirmAll() {
  errorMessage.value = ''
  try {
    const result = batchConfirm(meta.key)
    errorMessage.value = result.errors.length ? `批量确认：成功${result.processed}条，失败${result.failed}条` : `批量确认完成：处理${result.processed}条`
    await reload()
  } catch (error) { errorMessage.value = error instanceof Error ? error.message : '批量确认失败' }
}

async function batchRollbackAll() {
  errorMessage.value = ''
  try {
    const result = batchRollback(meta.key)
    errorMessage.value = result.errors.length ? `批量撤回：成功${result.processed}条，失败${result.failed}条` : `批量撤回完成：处理${result.processed}条`
    await reload()
  } catch (error) { errorMessage.value = error instanceof Error ? error.message : '批量撤回失败' }
}

function openCreate() {
  createValues.value = Object.fromEntries(meta.fields.map((field) => [field, '']))
  errorMessage.value = ''
  // 补丁页从漏洞交接进入时，把固定范围的依赖版本带进申请表单；
  // 若交接已失效（原记录丢失），不预填任何范围，避免沿用旧选择。
  if (meta.key === 'patch' && patchValidation.value.state === 'valid') {
    const snap = patchValidation.value.snapshot
    createValues.value['目标版本'] = snap.scopeVersion
    if (meta.fields.includes('备注')) {
      createValues.value['备注'] = `由漏洞记录 #${snap.vulnId}（${snap.code}）交接，针对依赖版本 ${snap.scopeVersion}；选择令牌 ${snap.token}`
    }
  }
  showCreate.value = true
}

async function submitCreate() {
  creating.value = true
  errorMessage.value = ''
  try {
    const extra =
      meta.key === 'patch' && patchValidation.value.state === 'valid'
        ? {
            handoffToken: patchValidation.value.snapshot.token,
            linkedVulnId: patchValidation.value.snapshot.vulnId,
            linkedVulnCode: patchValidation.value.snapshot.code,
            linkedScopeVersion: patchValidation.value.snapshot.scopeVersion,
          }
        : undefined
    const result = await createEntry(meta.key, createValues.value, extra)
    if (!result.ok) throw new Error(result.message)
    showCreate.value = false
    await reload()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '登记失败'
  } finally {
    creating.value = false
  }
}

async function runAction(action: string, row: EntryRow) {
  errorMessage.value = ''
  try {
    const result = await applyAction(meta.key, Number(row.id), action)
    if (!result.ok) throw new Error(result.message)
    await reload()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '操作失败'
  }
}

let requestNumber = 0
async function reload() {
  const current = ++requestNumber
  errorMessage.value = ''
  const started = performance.now()
  try {
    const payload = await listEntries(meta.key, filters.value)
    if (current !== requestNumber) return
    rows.value = payload.items
    total.value = payload.total
    lastQueryMs.value = Math.max(0, Math.round(performance.now() - started))
    lastQueryAt.value = Object.values(filters.value).some((v) => String(v ?? '').trim() !== '')
    validationTick.value += 1
  } catch (error) {
    if (current === requestNumber) errorMessage.value = error instanceof Error ? error.message : '业务列表读取失败'
  }
}

// ===== 漏洞 → 补丁 交接选择 =====
const selectedId = ref<number | null>(
  handoffState.snapshot && handoffState.snapshot.kind === 'vuln-to-patch' ? handoffState.snapshot.vulnId : null,
)
const validationTick = ref(0)
const handoffValidation = computed<HandoffValidation>(() => {
  void validationTick.value
  return validateHandoff(handoffState.snapshot)
})
// 补丁页与漏洞页共用同一份核对结果（同一时刻只有一个页面渲染对应面板）。
const patchValidation = handoffValidation

const versionOptions = computed<string[]>(() => {
  const snap = handoffState.snapshot
  if (!snap) return []
  const options = new Set<string>(snap.depVersions)
  for (const version of depVersionsForPackage(snap.package)) options.add(version)
  if (snap.scopeVersion) options.add(snap.scopeVersion)
  const selectedRow = rows.value.find((row) => Number(row.id) === snap.vulnId)
  const explicit = selectedRow ? explicitVulnVersion(selectedRow) : null
  if (explicit?.version) options.add(explicit.version)
  return sortVersions([...options])
})

const canContinueHandoff = computed(() => {
  const snap = handoffState.snapshot
  return !!snap && !!snap.scopeVersion.trim() && handoffValidation.value.state === 'valid'
})

const versionSourceText = computed(() => {
  const snap = handoffState.snapshot
  if (!snap) return ''
  switch (snap.versionSource) {
    case 'row-field':
      return snap.versionField ? `版本取自漏洞记录字段「${snap.versionField}」` : '版本取自漏洞记录登记'
    case 'package-unique':
      return '依赖清单中该包只有一个安装版本，已自动带入'
    case 'reviewer-choice':
      return '审查员已确认本次复核针对的安装版本'
    default:
      return '该包存在多个安装版本，请明确选择本次针对的版本'
  }
})

function versionMarker(row: EntryRow): string {
  return explicitVulnVersion(row)?.version ?? ''
}

function formatTime(iso: string): string {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleString('zh-CN', { hour12: false })
}

function selectRow(row: EntryRow) {
  selectedId.value = Number(row.id)
  // 不传版本：行内有版本字段或包只有一个依赖版本时自动固定；
  // 多版本且行内未标注时保留未确认状态，由版本选择器显式确认。
  selectVulnForPatch(row)
  validationTick.value += 1
}

function onRadioChange(row: EntryRow) {
  selectRow(row)
}

function onRowClick(row: EntryRow) {
  if (!isVuln.value) return
  selectRow(row)
}

function onScopeVersionChange(event: Event) {
  const value = (event.target as HTMLSelectElement).value
  if (!value) return
  changeHandoffVersion(value)
  validationTick.value += 1
}

function clearSelection() {
  clearVulnHandoff()
  selectedId.value = null
  validationTick.value += 1
}

async function showAllForReselect() {
  filters.value = {}
  await reload()
  // 把键盘焦点送到第一行的选择控件，随后可用 ↑/↓ 重新选择。
  focusSelectionControl(Number(rows.value[0]?.id ?? 0))
}

function focusSelectionControl(id: number) {
  void nextTick(() => {
    const control = document.querySelector<HTMLInputElement>(`[data-testid="select-row-${id}"]`)
    if (control) {
      control.focus()
      return
    }
    document.querySelector<HTMLElement>(`[data-testid="row-${id}"]`)?.focus()
  })
}

function onRowKeydown(event: KeyboardEvent, row: EntryRow, _index: number) {
  if (!isVuln.value) return
  const moveKeys = ['ArrowDown', 'ArrowUp', 'Home', 'End']
  if (!moveKeys.includes(event.key)) return
  // 阻止浏览器把方向键交给表格/页面滚动；选择范围只在当前查询结果内移动。
  event.preventDefault()
  const list = rows.value
  // 行可能被 v-memo 复用而保留旧渲染闭包里的下标，这里按主键实时定位。
  const index = list.findIndex((item) => Number(item.id) === Number(row.id))
  if (index < 0 || list.length === 0) return
  let nextIndex = index
  if (event.key === 'ArrowDown') nextIndex = Math.min(list.length - 1, index + 1)
  else if (event.key === 'ArrowUp') nextIndex = Math.max(0, index - 1)
  else if (event.key === 'Home') nextIndex = 0
  else if (event.key === 'End') nextIndex = list.length - 1
  const nextRow = list[nextIndex]
  if (!nextRow) return
  selectRow(nextRow)
  focusSelectionControl(Number(nextRow.id))
}

function quickHandoff(row: EntryRow) {
  selectedId.value = Number(row.id)
  const snap = selectVulnForPatch(row)
  validationTick.value += 1
  if (snap.scopeVersion) {
    void router.push('/patch')
    return
  }
  // 同包两个版本且这条记录没有显式版本标记：不能替审查员猜旧版/新版，
  // 落到固定操作区让其确认版本后再去补丁管理。
  void nextTick(() => {
    document.querySelector('[data-testid="vuln-handoff-bar"]')?.scrollIntoView({ block: 'nearest' })
    document.querySelector<HTMLSelectElement>('[data-testid="handoff-version-select"]')?.focus()
  })
}

async function goPatch() {
  if (!canContinueHandoff.value) return
  await router.push('/patch')
}

// v-memo 依赖：行身份/状态/选中态变化才修补该行，查询切换时复用的命中行不被无谓重渲染。
function rowMemoDeps(row: EntryRow): unknown[] {
  return [row.id, row.status, row.pending, row.abnormal, isVuln.value ? selectedId.value === Number(row.id) : false]
}

// 其它窗口补录/删除数据后，数据层会广播变更：去抖刷新列表与交接核对，
// 让「列表还在更新期间另一窗口补录同编号记录」的场景能被及时反映。
let storeTimer: ReturnType<typeof setTimeout> | undefined
const unsubscribeStore = subscribeStore(() => {
  if (storeTimer) clearTimeout(storeTimer)
  storeTimer = setTimeout(() => {
    void reload()
  }, 200)
})

onMounted(reload)
onUnmounted(() => {
  unsubscribeStore()
  if (storeTimer) clearTimeout(storeTimer)
})
</script>
