/**
 * 依赖版本范围工具：漏洞记录本身只登记受影响包，
 * 具体针对哪一个安装版本需要从依赖清单核对。
 */

export type ParsedSemver = {
  major: number
  minor: number
  patch: number
  prerelease: string
  raw: string
}

const SEMVER_PARSE_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?$/

export function parseSemver(value: unknown): ParsedSemver | null {
  const raw = String(value ?? '').trim()
  const match = SEMVER_PARSE_RE.exec(raw)
  if (!match) return null
  const prereleaseMatch = /[-+]([0-9A-Za-z.-]+)$/.exec(raw)
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: prereleaseMatch ? prereleaseMatch[1] : '',
    raw,
  }
}

/** 语义化版本比较：返回负数表示 a 旧于 b。无法解析的版本按字符串兜底比较。 */
export function compareVersions(a: string, b: string): number {
  const pa = parseSemver(a)
  const pb = parseSemver(b)
  if (pa && pb) {
    if (pa.major !== pb.major) return pa.major - pb.major
    if (pa.minor !== pb.minor) return pa.minor - pb.minor
    if (pa.patch !== pb.patch) return pa.patch - pb.patch
    // 正式版优先于预发布版（如 1.0.0 > 1.0.0-beta）
    if (pa.prerelease === pb.prerelease) return 0
    if (!pa.prerelease) return 1
    if (!pb.prerelease) return -1
    return pa.prerelease.localeCompare(pb.prerelease)
  }
  return String(a).localeCompare(String(b), 'zh-Hans-CN', { numeric: true })
}

/** 按版本从旧到新排序并去重。 */
export function sortVersions(versions: Array<string | undefined | null>): string[] {
  return [...new Set(versions.map((v) => String(v ?? '').trim()).filter(Boolean))].sort(compareVersions)
}

/** 漏洞行上可能携带的版本范围字段（种子/补录数据可能用不同键名）。 */
export const VULN_VERSION_FIELDS = [
  '受影响版本',
  '依赖版本',
  '影响版本',
  '漏洞版本',
  '安装版本',
  '目标版本',
  '修复版本',
  '版本',
]

/** 从一条漏洞记录中读出它显式声明的版本范围。 */
export function explicitVulnVersion(row: Record<string, unknown>): { version: string; field: string } | null {
  for (const field of VULN_VERSION_FIELDS) {
    const value = row[field]
    if (value !== undefined && value !== null && String(value).trim() !== '') {
      return { version: String(value).trim(), field }
    }
  }
  // 兜底：任何键名里带「版本」或 version 的非空字段
  for (const [field, value] of Object.entries(row)) {
    if (VULN_VERSION_FIELDS.includes(field)) continue
    if (/版本|version/i.test(field) && value !== undefined && value !== null && String(value).trim() !== '') {
      return { version: String(value).trim(), field }
    }
  }
  return null
}
