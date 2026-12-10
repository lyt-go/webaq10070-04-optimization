import { SEED_ROWS } from './seed'
import type { EntryRow } from './types'

// 本地持久化：数据放在 localStorage 里，刷新、关掉再打开都还在。
const STORAGE_KEY = 'build-trace-desk:entries'

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T
}

function parseStorage(raw: string | null): Record<string, EntryRow[]> {
  const fallback = clone(SEED_ROWS)
  if (raw === null) {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(fallback))
    }
    return fallback
  }
  try {
    const parsed = JSON.parse(raw) as Record<string, EntryRow[]>
    return { ...fallback, ...parsed }
  } catch {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(fallback))
    }
    return fallback
  }
}

function readStorage(): Record<string, EntryRow[]> {
  if (typeof window === 'undefined' || !window.localStorage) {
    return clone(SEED_ROWS)
  }
  return parseStorage(window.localStorage.getItem(STORAGE_KEY))
}

let cache: Record<string, EntryRow[]> | null = null

// 数据变更订阅：同一标签页写入与其它窗口的 storage 事件都会通知，
// 列表可以在「另一窗口补录」后自动刷新，而不是拿着过期缓存继续办理。
type StoreChangeListener = (key: string | null) => void
const listeners = new Set<StoreChangeListener>()

function emitChange(key: string | null): void {
  for (const listener of listeners) {
    try {
      listener(key)
    } catch {
      /* 订阅方异常不影响数据层 */
    }
  }
}

if (typeof window !== 'undefined' && window.addEventListener) {
  window.addEventListener('storage', (event) => {
    if (event.key !== STORAGE_KEY) return
    // 其它窗口改写了整份数据：丢弃内存缓存并按最新落盘内容重建。
    cache = parseStorage(event.newValue)
    emitChange(null)
  })
}

export function subscribeStore(listener: StoreChangeListener): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

export function allRows(): Record<string, EntryRow[]> {
  if (cache === null) {
    cache = readStorage()
  }
  return cache
}

export function listRows(key: string): EntryRow[] {
  return allRows()[key] ?? []
}

/**
 * 绕过内存缓存，直接从 localStorage 读取某个模块的最新行。
 * 跨窗口补录/删除后做选择核对时必须使用它，避免旧缓存把新记录误当成本次选择。
 */
export function listRowsFresh(key: string): EntryRow[] {
  const fresh = readStorage()
  cache = fresh
  return fresh[key] ?? []
}

export function saveRows(key: string, rows: EntryRow[]): void {
  const next = { ...allRows(), [key]: rows }
  cache = next
  if (typeof window !== 'undefined' && window.localStorage) {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next))
  }
  emitChange(key)
}

export function resetRows(key: string): EntryRow[] {
  const rows = clone(SEED_ROWS[key] ?? [])
  saveRows(key, rows)
  return rows
}

export function storageKey(): string {
  return STORAGE_KEY
}
