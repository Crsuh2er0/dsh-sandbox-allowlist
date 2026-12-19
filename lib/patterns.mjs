/**
 * Wildcard pattern matching and filesystem expansion for DSH trusted writable
 * roots (`allowedDirs`, see policy.mjs).
 *
 * Pattern vocabulary (platform-independent; both `\` and `/` are separators):
 *   - `D:\Shared\Tools`   — that exact directory (and its whole subtree)
 *   - `D:\Shared\**`      — the subtree rooted at `D:\Shared`; the root itself
 *                           is included, so future top-level children are
 *                           covered by one inherited grant
 *   - `D:\Data\logs\*`    — every existing immediate child directory of
 *                           `D:\Data\logs`
 *   - `D:\Archive\202?`   — `?` matches exactly one non-separator character
 *
 * Expansion is an on-demand snapshot: at each expansion pass, existing
 * directories matching the pattern are collected, canonicalized (symlinks
 * resolved) and deduplicated. Non-existent literal paths yield nothing.
 * Patterns anchored at a drive root / filesystem root are refused outright,
 * and a drive-root anchor combined with `**` (`D:\**\cache`) is refused too —
 * expanding them would walk the whole drive. UNC shares are refused as well:
 * authorized roots are local directories only.
 *
 * @module dsh-sandbox-allowlist/patterns
 */

import { readdirSync, realpathSync, statSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, parse, resolve, sep } from 'node:path'

const SEP_RE = /[\\/]/u
const META_RE = /[*?]/u

/**
 * Canonical spelling of a path even when it (or part of it) does not exist:
 * the deepest existing ancestor is realpath-resolved and the remainder is
 * appended. Used for identity checks where a missing write target must not
 * skip the check.
 * @param target - the path to canonicalize.
 * @returns the canonical path (the input resolved when nothing exists).
 */
export function canonicalLenient(target) {
  let current = resolve(target)
  let suffix = ''
  for (;;) {
    try {
      const base = realpathSync.native(current)
      return suffix.length === 0 ? base : join(base, suffix)
    } catch {
      const parent = dirname(current)
      if (parent === current) return resolve(target)
      suffix = suffix.length === 0 ? basename(current) : join(basename(current), suffix)
      current = parent
    }
  }
}

/** Whether a pattern contains glob metacharacters. */
export function hasMeta(pattern) {
  return META_RE.test(pattern)
}

/** Translate one pattern into a full-path regular expression. */
export function patternToRegExp(pattern) {
  let source = ''
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        if (/[\\/]/u.test(pattern[i + 2] ?? '')) {
          // `**/` spans ZERO or more whole segments: `D:/Vault/**/*.key` must
          // also match `D:/Vault/a.key`, not only deeper files (the docs use
          // exactly that example).
          source += '(?:.*[\\\\/])?'
          i += 2 // the separator is part of the group
        } else {
          source += '.*' // `**` crosses segment boundaries
          i += 1
        }
      } else {
        source += '[^\\\\/]*' // `*` stays inside one segment
      }
    } else if (ch === '?') {
      source += '[^\\\\/]'
    } else if (ch === '\\' || ch === '/') {
      source += '[\\\\/]'
    } else {
      source += ch.replace(/[.+^${}()|[\]\\]/gu, '\\$&')
    }
  }
  return new RegExp(`^${source}$`, process.platform === 'win32' ? 'iu' : 'u')
}

/** The longest leading path portion that contains no glob metacharacters. */
export function staticPrefix(pattern, meta = META_RE) {
  const segments = pattern.split(SEP_RE).filter((part) => part.length > 0)
  const prefixSegments = []
  for (const segment of segments) {
    if (meta.test(segment)) break
    prefixSegments.push(segment)
  }
  if (prefixSegments.length === 0) return null
  const joined = prefixSegments.join(sep)
  if (!isAbsolute(pattern)) return joined
  return prefixSegments[0].includes(':') ? joined : sep + joined
}

/** `realpathSync.native(path)` or null when the path does not exist. */
export function canonicalOrNull(path) {
  try {
    return realpathSync.native(path)
  } catch {
    return null
  }
}

/**
 * Comparable form of a filesystem path for containment checks: on Windows
 * separators are unified to `\` and case is folded; elsewhere the text is
 * used as-is. Shared by the policy service, the noRead engine and the policy
 * reconcile so the layers never disagree about "under a root" — a model can
 * emit `D:/dir/file` for `D:\dir\file`, and a check that compares raw text
 * would miss it.
 * @param value - a path-like string.
 * @returns the comparable form.
 */
export function comparablePath(value) {
  const text = String(value)
  return process.platform === 'win32' ? text.replace(/[\\/]+/g, '\\').toLowerCase() : text
}

/**
 * Whether `path` is `root` itself or lies beneath it — lexical containment
 * with platform-consistent separators and case (the fs fence adds a
 * filesystem-identity walk on top for 8.3/casing aliases).
 * @param root - the candidate root directory.
 * @param path - the candidate descendant path.
 * @returns `true` when `path` equals `root` or starts with `root` + separator.
 */
export function pathUnderDirectory(root, path) {
  const r = comparablePath(root).replace(/[\\/]+$/, '')
  const p = comparablePath(path)
  if (p === r) return true
  return p.startsWith(`${r}\\`) || p.startsWith(`${r}/`)
}

export const DEFAULT_MAX_DEPTH = 16
export const DEFAULT_MAX_MATCHES = 1024

/** Translate one glob segment (`*`, `?`, literals; no `**`) into a regex. */
export function segmentToRegExp(segment) {
  let source = ''
  for (const ch of segment) {
    if (ch === '*') source += '[^\\\\/]*'
    else if (ch === '?') source += '[^\\\\/]'
    else source += ch.replace(/[.+^${}()|[\]\\]/gu, '\\$&')
  }
  return new RegExp(`^${source}$`, process.platform === 'win32' ? 'iu' : 'u')
}

/**
 * Shape problem of a configured directory pattern, or `null` when it is
 * usable. Mirrors the client-side validation (the panel flags the same cases)
 * and is the server-side guard for values arriving through the state API:
 * without it an invalid entry would be stored, reported as saved, and then
 * silently skipped by expansion.
 * @param pattern - the raw pattern.
 * @returns 'notString' | 'empty' | 'notAbsolute' | 'uncPath' | 'rootPath' | 'tooWide' | null.
 */
export function dirPatternIssue(pattern) {
  if (typeof pattern !== 'string') return 'notString'
  const value = pattern.trim()
  if (value.length === 0) return 'empty'
  if (!isAbsolute(value)) return 'notAbsolute'
  // UNC shares would validate but never expand (see expandTrustedRoots).
  if (/^[\\/]{2}/u.test(value)) return 'uncPath'
  const segments = value.split(SEP_RE).filter((part) => part.length > 0)
  const staticSegments = []
  for (const segment of segments) {
    if (/[*?]/u.test(segment)) break
    staticSegments.push(segment)
  }
  if (staticSegments.length === 0
    || (staticSegments.length === 1 && /^[A-Za-z]:$/u.test(staticSegments[0]))) return 'rootPath'
  if (value.includes('**') && staticSegments.length <= 1) return 'tooWide'
  return null
}

/**
 * Expand one trusted-root pattern into concrete canonical directory paths.
 * @param pattern - absolute path pattern (literal, `**`, `*`, `?`).
 * @param options - `maxDepth`, `maxMatches` and `readdir` (injectable for
 *   tests) walk options.
 * @returns canonical existing directories matching the pattern, deduplicated.
 * @throws on malformed, relative, UNC, or dangerously broad patterns.
 */
export function expandTrustedRoots(pattern, options = {}) {
  const { maxDepth = DEFAULT_MAX_DEPTH, maxMatches = DEFAULT_MAX_MATCHES, readdir = readdirSync, onTruncated = null } = options
  if (typeof pattern !== 'string' || pattern.trim().length === 0) {
    throw new TypeError(`trusted root pattern must be a non-empty string, got ${JSON.stringify(pattern)}`)
  }
  if (!isAbsolute(pattern)) {
    throw new Error(`trusted root pattern must be absolute: "${pattern}"`)
  }
  // UNC shares are not supported as authorized roots: the static-prefix rebuild
  // below is drive-based, so a UNC pattern would validate and then silently
  // expand to nothing. Refusing here keeps the failure explicit (the panel's
  // dirPatternIssue mirrors the same refusal).
  if (/^[\\/]{2}/u.test(pattern.trim())) {
    throw new Error(`trusted root pattern "${pattern}" is a UNC path (\\server\\share); authorized roots must be local directories`)
  }
  // POSIX-style absolute path on Windows: `path.win32` resolves it against the
  // CURRENT drive, so the user would authorize a different directory than the
  // one they wrote. Require the drive letter instead of silently reinterpreting.
  if (process.platform === 'win32' && /^[\\/](?![\\/])/u.test(pattern.trim())) {
    throw new Error(`trusted root pattern "${pattern}" is POSIX-style; on Windows write an absolute path with a drive letter (e.g. "C:\\opt\\tools")`)
  }
  if (!hasMeta(pattern)) {
    const canonical = canonicalOrNull(pattern)
    if (canonical === null) return []
    // The roots are directories by contract (the fence, the ACE materializer
    // and the workspace matching all assume one). A file spelling used to slip
    // through as a "root" and would grant an ACE on a single file.
    if (!statSync(canonical).isDirectory()) {
      throw new Error(`trusted root pattern "${pattern}" is not a directory: "${canonical}"`)
    }
    // A volume/filesystem root would authorize the WHOLE volume: the wildcard
    // branch has always refused it, and the literal spelling must not sneak
    // past that guard (the Windows provider and the fs fence trust this list).
    if (parse(canonical).root === canonical) {
      throw new Error(`trusted root pattern "${pattern}" is a filesystem root (it would authorize the whole volume); name a directory under it`)
    }
    return [canonical]
  }

  const prefix = staticPrefix(pattern)
  if (prefix === null) {
    // The first segment is already a wildcard: the pattern names nothing but
    // the filesystem root (e.g. `/*`), which is the same refusal as below.
    throw new Error(
      `trusted root pattern "${pattern}" is anchored at a filesystem root (it would authorize the whole volume); `
      + 'anchor at least one named directory level',
    )
  }
  const prefixParts = prefix.split(SEP_RE).filter((part) => part.length > 0)
  if (prefixParts.length <= 1 && pattern.includes('**')) {
    // A drive/volume root anchor is the same refusal dirPatternIssue reports
    // as `rootPath`; keep the two messages aligned.
    if (parse(prefix).root === prefix) {
      throw new Error(`trusted root pattern "${pattern}" is anchored at a filesystem root (it would authorize the whole volume); anchor at least one named directory level`)
    }
    throw new Error(
      `trusted root pattern "${pattern}" is anchored too broadly (would walk ${prefix}); `
      + 'anchor at least one named directory level',
    )
  }

  // If the static prefix does not exist, no path can ever match (every match
  // must start with the prefix), so bail out instead of walking an ancestor —
  // otherwise `D:\Shared\*` with a missing `D:\Shared` would walk all of `D:\`.
  // The static prefix must name a directory, not just a volume: `D:\*` (or
  // `/*`) would otherwise expand to every first-level directory of the volume,
  // the same whole-volume authorization the literal guard refuses. Judged on
  // the prefix parts, not on a canonicalized anchor: realpath('C:') resolves to
  // the current directory of that drive and would hide the root.
  const prefixHasNamedLevel = prefixParts.length > 1
    || (prefixParts.length === 1 && !/^[A-Za-z]:$/u.test(prefixParts[0]))
  if (!prefixHasNamedLevel) {
    throw new Error(
      `trusted root pattern "${pattern}" is anchored at a filesystem root (it would authorize the whole volume); `
      + 'anchor at least one named directory level',
    )
  }
  const anchor = canonicalOrNull(prefix)
  if (anchor === null) return []
  // A static prefix that RESOLVES to a volume root (`D:\..`, `C:\Windows\..`)
  // would authorize the whole volume: the same refusal the literal branch makes.
  if (parse(anchor).root === anchor) {
    throw new Error(`trusted root pattern "${pattern}" resolves to a filesystem root (it would authorize the whole volume); anchor at least one named directory level`)
  }
  // Match against the RESOLVED anchor spelling: when the configured prefix is a
  // junction / symlink, the walk enumerates the TARGET's children and the
  // literal pattern would never match them (a silent empty expansion).
  // Rebuild the tail from SEGMENTS, not by slicing characters: staticPrefix
  // collapses repeated separators, so a character slice would start mid-token
  // (`D:\\Shared\\\\*` → `\\*`) and never match.
  const matchSegments = pattern.split(SEP_RE).filter((part) => part.length > 0).slice(prefixParts.length)
  const regex = patternToRegExp(matchSegments.length === 0 ? anchor : `${anchor}${sep}${matchSegments.join(sep)}`)
  const matches = new Set()
  let truncated = false

  // Segment pruning: for patterns without `**` every candidate directory must
  // satisfy the pattern segment-by-segment, so the walk only recurses into
  // entries that match the segment at that depth. A literal-anchored wildcard
  // like `D:\Data\exports\202?-*` then reads the anchor's children once and
  // descends only into `pnpm-*` directories, instead of walking the whole
  // `AppData\Local` tree. `**` patterns are exempt: `**` may span any number
  // of segments, so nothing below it can be pruned safely.
  const patternSegments = pattern.split(SEP_RE).filter((part) => part.length > 0)
  const prunable = !pattern.includes('**') && patternSegments.length > prefixParts.length
  const tailMatchers = prunable
    ? patternSegments.slice(prefixParts.length).map((segment) =>
        META_RE.test(segment)
          ? { kind: 'glob', re: segmentToRegExp(segment) }
          : { kind: 'literal', value: process.platform === 'win32' ? segment.toLowerCase() : segment },
      )
    : []

  const walk = (dir, depth) => {
    if (depth > maxDepth) return
    // The match cap is a silent cut otherwise: report it once so the caller can
    // warn (or fail under strict) instead of shrinking the grant set quietly.
    if (matches.size >= maxMatches) {
      if (!truncated) {
        truncated = true
        if (typeof onTruncated === 'function') onTruncated(maxMatches)
      }
      return
    }
    if (dir !== anchor && regex.test(dir)) {
      const canonical = canonicalOrNull(dir)
      // Defense in depth: the dirent filter below already skips links and
      // junctions, but a directory swapped for one between readdir and this
      // canonicalization would otherwise materialize a grant for a target
      // OUTSIDE the configured tree. `anchor` is already canonical here, so
      // containment is checked against the resolved tree, not the spelling.
      if (canonical !== null && pathUnderDirectory(anchor, canonical)) matches.add(canonical)
      // This directory consumed the last pattern segment — no deeper path can
      // match (there is no `**`), so its subtree needs no traversal at all.
      if (prunable && depth >= tailMatchers.length - 1) return
    }
    let entries
    try {
      entries = readdir(dir, { withFileTypes: true })
    } catch {
      return // unreadable directory — skip its subtree
    }
    for (const entry of entries) {
      // Directories only; never follow symlinks/junctions (loop safety).
      // The directory test already excludes links and junctions; the explicit
      // isSymbolicLink check is defensive redundancy.
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue
      if (prunable) {
        const matcher = tailMatchers[depth]
        if (matcher) {
          const name = process.platform === 'win32' ? entry.name.toLowerCase() : entry.name
          if (matcher.kind === 'literal' ? name !== matcher.value : !matcher.re.test(name)) continue
        }
      }
      walk(join(dir, entry.name), depth + 1)
    }
  }
  walk(anchor, 0)

  // A trailing `**` names the anchor directory itself, so the whole subtree
  // (including future top-level children) is covered by one inherited grant
  // instead of only the current descendants. Only when it is the WHOLE
  // remaining pattern: in `D:\Data\*\**` the anchor is the parent of the
  // matched children, and granting it would authorize D:\Data's own files
  // (and materialize an inherited ACE on the parent).
  const tailSegments = patternSegments.slice(prefixParts.length)
  if (tailSegments.length === 1 && tailSegments[0] === '**') matches.add(anchor)

  return [...matches]
}
