import { reactive } from 'vue'

import { listRowsFresh } from '@/data/local-store'
import type { EntryRow } from '@/data/types'
import { explicitVulnVersion, sortVersions } from '@/domain/version'

/**
 * 漏洞 → 补丁 的跨页面交接。
 *
 * 关键不变量：一次选择用漏洞记录的主键 id + 选择时刻的完整快照固定范围，
 * 而不是用「漏洞编号」这类可能重复的业务编号去反查。
 * 另一窗口补录同编号的新记录时，旧选择仍指向原来那条记录和当时核对的版本。
 */
export const HANDOFF_STORAGE_KEY = 'build-trace-desk:handoff:vuln-patch'

export type ScopeVersionSource = 'row-field' | 'package-unique' | 'reviewer-choice'

export interface VulnHandoffSnapshot {
  kind: 'vuln-to-patch'
  /** 快照结构版本，便于以后演进 */
  schema: 1
  /** 每次选择的唯一令牌；键盘重新选择后会变化，补丁申请据此采用新范围 */
  token: string
  /** 漏洞记录主键（localStorage 行 id），这是跨补录保持同一选择的锚点 */
  vulnId: number
  /** 完整漏洞编号，例如 CVE-2025-100800，不做截断 */
  code: string
  package: string
  severity: string
  /** 选择时刻记录上的当前状态，仅用于核对展示；办理时再读最新状态 */
  statusAtSelection: string
  /** 本次选择针对的依赖版本（补丁目标版本范围） */
  scopeVersion: string
  versionSource: ScopeVersionSource | 'unresolved'
  /** 版本来自漏洞行的哪个字段（若有） */
  versionField?: string
  /** 该包在依赖清单中登记过的全部安装版本（供核对/改选） */
  depVersions: string[]
  selectedAt: string
}

export type HandoffValidation =
  | { state: 'none' }
  | {
      state: 'valid'
      snapshot: VulnHandoffSnapshot
      current: EntryRow
      currentStatus: string
      /** 同漏洞编号但不同主键的其它记录（例如另一窗口补录的新版记录） */
      sameCodeOthers: EntryRow[]
      depVersions: string[]
    }
  | {
      state: 'missing'
      snapshot: VulnHandoffSnapshot
      reason: string
    }
  | {
      state: 'identity-mismatch'
      snapshot: VulnHandoffSnapshot
      current: EntryRow
      reason: string
    }

function readStoredSnapshot(): VulnHandoffSnapshot | null {
  if (typeof window === 'undefined' || !window.localStorage) return null
  const raw = window.localStorage.getItem(HANDOFF_STORAGE_KEY)
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw) as VulnHandoffSnapshot
    if (parsed && parsed.kind === 'vuln-to-patch' && typeof parsed.vulnId === 'number') {
      return parsed
    }
  } catch {
    /* 损坏的交接数据按无选择处理 */
  }
  return null
}

/** 全局单例：同一标签页内路由切换共享，跨标签页通过 localStorage + storage 事件同步。 */
export const handoffState = reactive<{ snapshot: VulnHandoffSnapshot | null }>({
  snapshot: readStoredSnapshot(),
})

function persist(snapshot: VulnHandoffSnapshot | null): void {
  handoffState.snapshot = snapshot
  if (typeof window === 'undefined' || !window.localStorage) return
  if (snapshot) {
    window.localStorage.setItem(HANDOFF_STORAGE_KEY, JSON.stringify(snapshot))
  } else {
    window.localStorage.removeItem(HANDOFF_STORAGE_KEY)
  }
}

if (typeof window !== 'undefined' && window.addEventListener) {
  window.addEventListener('storage', (event) => {
    if (event.key !== HANDOFF_STORAGE_KEY) return
    handoffState.snapshot = readStoredSnapshot()
  })
}

export function currentHandoff(): VulnHandoffSnapshot | null {
  return handoffState.snapshot
}

/** 汇总某漏洞受影响包在依赖清单里的全部已安装版本。 */
export function depVersionsForPackage(packageName: string, depRows?: EntryRow[]): string[] {
  const deps = depRows ?? listRowsFresh('dep')
  const versions = deps
    .filter((row) => String(row['包名'] ?? '').trim() === String(packageName ?? '').trim())
    .map((row) => String(row['安装版本'] ?? '').trim())
  return sortVersions(versions)
}

let tokenSeq = 0
function makeToken(): string {
  tokenSeq += 1
  return `vh-${Date.now().toString(36)}-${tokenSeq}-${Math.random().toString(36).slice(2, 8)}`
}

/**
 * 用一条漏洞行构造交接快照。
 * @param scopeVersion 审查员在版本选择器里确认的版本；不传则按行内版本字段/唯一依赖版本自动判定。
 */
export function buildHandoffSnapshot(row: EntryRow, scopeVersion?: string): VulnHandoffSnapshot {
  const code = String(row['漏洞编号'] ?? '').trim()
  const pkg = String(row['受影响包'] ?? '').trim()
  const depVersions = depVersionsForPackage(pkg)
  const explicit = explicitVulnVersion(row)

  let version = scopeVersion?.trim() ?? ''
  let source: VulnHandoffSnapshot['versionSource'] = 'unresolved'
  let versionField: string | undefined

  if (!version) {
    if (explicit?.version) {
      version = explicit.version
      versionField = explicit.field
      source = 'row-field'
    } else if (depVersions.length === 1) {
      version = depVersions[0]
      source = 'package-unique'
    }
  } else if (explicit && version === explicit.version) {
    source = 'row-field'
    versionField = explicit.field
  } else {
    source = 'reviewer-choice'
  }

  return {
    kind: 'vuln-to-patch',
    schema: 1,
    token: makeToken(),
    vulnId: Number(row.id),
    code,
    package: pkg,
    severity: String(row['严重等级'] ?? ''),
    statusAtSelection: String(row.status ?? ''),
    scopeVersion: version,
    versionSource: source,
    versionField,
    depVersions,
    selectedAt: new Date().toISOString(),
  }
}

/** 选择（或键盘改选）一条漏洞：立即固定范围并落盘。 */
export function selectVulnForPatch(row: EntryRow, scopeVersion?: string): VulnHandoffSnapshot {
  const snapshot = buildHandoffSnapshot(row, scopeVersion)
  persist(snapshot)
  return snapshot
}

/** 审查员在版本选择器中改选依赖版本（同一条漏洞、同一锚点，只更新范围版本）。 */
export function changeHandoffVersion(version: string): VulnHandoffSnapshot | null {
  const current = handoffState.snapshot
  if (!current) return null
  const next: VulnHandoffSnapshot = {
    ...current,
    scopeVersion: version.trim(),
    versionSource: current.versionSource === 'row-field' && current.versionField
      ? 'reviewer-choice'
      : current.versionSource === 'package-unique'
        ? 'reviewer-choice'
        : current.versionSource,
  }
  if (!next.scopeVersion) next.versionSource = 'unresolved'
  persist(next)
  return next
}

export function clearVulnHandoff(): void {
  persist(null)
}

/**
 * 用最新落盘数据核对快照：
 * - 主键仍在且编号一致 → valid（并找出同编号的补录记录）；
 * - 主键消失 → missing，给出可展示的原因；
 * - 主键被复用但编号变了 → identity-mismatch。
 */
export function validateHandoff(snapshot: VulnHandoffSnapshot | null = handoffState.snapshot): HandoffValidation {
  if (!snapshot) return { state: 'none' }
  const vulnRows = listRowsFresh('vuln')
  const current = vulnRows.find((row) => Number(row.id) === snapshot.vulnId)
  if (!current) {
    return {
      state: 'missing',
      snapshot,
      reason: `原来选中的漏洞记录 #${snapshot.vulnId}（${snapshot.code}${snapshot.scopeVersion ? `，针对依赖版本 ${snapshot.scopeVersion}` : ''}）已在当前数据中找不到：该记录可能已被删除、被另一窗口覆盖，或浏览器数据被重置。为避免把新补录的同编号记录误当成原选择，补丁办理已暂停，请在漏洞列表中用键盘或鼠标重新选择一条记录。`,
    }
  }
  if (String(current['漏洞编号'] ?? '').trim() !== snapshot.code) {
    return {
      state: 'identity-mismatch',
      snapshot,
      current,
      reason: `选择锚点 #${snapshot.vulnId} 的漏洞编号已由 ${snapshot.code} 变为 ${String(current['漏洞编号'] ?? '')}，原选择的身份已失效，请重新选择。`,
    }
  }
  const sameCodeOthers = vulnRows.filter(
    (row) => Number(row.id) !== snapshot.vulnId && String(row['漏洞编号'] ?? '').trim() === snapshot.code,
  )
  const depVersions = depVersionsForPackage(snapshot.package)
  return {
    state: 'valid',
    snapshot,
    current,
    currentStatus: String(current.status ?? ''),
    sameCodeOthers,
    depVersions,
  }
}
