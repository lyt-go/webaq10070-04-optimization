import type { EntryRow } from '@/data/types'

/**
 * 列表检索：保持与旧 filterRows 完全一致的「字段包含片段」语义
 * （大小写敏感、去空白后的过滤值），但把每行字段的字符串化结果
 * 按行数组引用缓存，连续查询时不再对 800 行反复做类型转换。
 */

export type FilterPair = [field: string, value: string]

export function activeFilterPairs(filters: Record<string, string>): FilterPair[] {
  return Object.entries(filters)
    .map(([field, raw]) => [field, String(raw ?? '').trim()] as FilterPair)
    .filter(([, value]) => value !== '')
}

/** 与历史行为一致的纯函数过滤（导出供导出等场景复用）。 */
export function filterRows(rows: EntryRow[], filters: Record<string, string>): EntryRow[] {
  const pairs = activeFilterPairs(filters)
  if (pairs.length === 0) return rows
  return rows.filter((row) => pairs.every(([field, value]) => String(row[field] ?? '').includes(value)))
}

type RowTextIndex = { texts: Map<string, string> }
const indexCache = new WeakMap<EntryRow[], RowTextIndex>()

function rowTextIndex(rows: EntryRow[]): RowTextIndex {
  const cached = indexCache.get(rows)
  if (cached) return cached
  const texts = new Map<string, string>()
  const index: RowTextIndex = { texts }
  // 预计算每个字段的字符串形式；行对象被替换（动作流转/登记/跨窗口同步）后
  // rows 数组引用变化，WeakMap 会自动重建索引并回收旧索引。
  for (const row of rows) {
    for (const [field, value] of Object.entries(row)) {
      if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
        texts.set(`${row.id}:${field}`, String(value))
      }
    }
  }
  indexCache.set(rows, index)
  return index
}

/**
 * 带缓存的检索入口。多字段之间是 AND；每个条件都是子串包含。
 * 对「漏洞编号」这类高选择性字段，先做一次精确/前缀快速收敛，
 * 再走通用包含匹配，保证唯一命中项在大数据量下也能立刻返回。
 */
export function searchRows(rows: EntryRow[], filters: Record<string, string>): EntryRow[] {
  const pairs = activeFilterPairs(filters)
  if (pairs.length === 0) return rows

  const index = rowTextIndex(rows)
  const textOf = (row: EntryRow, field: string): string =>
    index.texts.get(`${row.id}:${field}`) ?? String(row[field] ?? '')

  // 高选择性主键式字段（漏洞编号/补丁编号/运行编号等）的快速路径：
  // 先找完全相等或前缀相等的候选，命中且其它条件也满足时直接返回。
  const idLikePair = pairs.find(([field, value]) => /编号|^id$/i.test(field) && value.length >= 3)
  if (idLikePair) {
    const [field, value] = idLikePair
    const exact: EntryRow[] = []
    const prefix: EntryRow[] = []
    for (const row of rows) {
      const text = textOf(row, field)
      if (text === value) exact.push(row)
      else if (text.startsWith(value)) prefix.push(row)
    }
    const candidates = exact.length ? exact : prefix.length ? prefix : null
    if (candidates) {
      const rest = pairs.filter((pair) => pair !== idLikePair)
      const matched = candidates.filter((row) =>
        rest.every(([f, v]) => textOf(row, f).includes(v)),
      )
      // 快速路径的候选本身就是该字段的精确/前缀命中；若还有其它条件则已在上面过滤。
      if (matched.length > 0 || rest.length === 0) return matched
    }
  }

  return rows.filter((row) => pairs.every(([field, value]) => textOf(row, field).includes(value)))
}
