/**
 * Read-restriction ("noRead") rule engine for the model-facing filesystem
 * tools.
 *
 * Stock dsh permits reading in EVERY sandbox mode — the fs fence only
 * contains mutations ("reads pass through"). `noRead` is the orthogonal
 * counterpart: a deny/ask list that restricts READS by file name / path
 * pattern. Deny is enforced at two layers (see policy.mjs / fs.mjs /
 * read-gate.mjs):
 *
 *   1. the fs fence (`fs.mjs`) refuses every content read whose target
 *      matches a `deny` rule — readText / streamText / readBytes, editText
 *      (its read-match-write needs the old content), writeText over an
 *      EXISTING file (the stock write reads the previous content back for
 *      the diff basis and the write tool returns it as `before`), and
 *      listDir on a denied directory. Creating a brand-new file whose name
 *      matches stays allowed — only reading is restricted.
 *   2. the `tools/pre-execute` gate (read-gate.mjs) turns a match into an
 *      immediate `deny`/`ask` decision for the read / read_image / edit
 *      tools — `ask` routes through the approval service (`allowed-once`),
 *      and the fs fence does NOT double-deny an approved ask-rule read.
 *
 * Rule vocabulary (mirrors the wildcards of patterns.mjs / command-rules.mjs):
 *
 *   - no separator — matched against the FILE NAME at any depth: `*.pem` any
 *     .pem anywhere, `.env` the exact name, `.env*` also `.env.local`,
 *     `id_rsa*`.
 *   - separator with glob meta (`*` / `?`) — matched against the FULL PATH:
 *     `**` (two stars) crosses directories, a single `*` stays inside one
 *     segment — e.g. `D:\Vault\**\*.key` (any .key under the vault), or a
 *     dotfile at any depth written as two stars, a separator, then the name.
 *   - separator WITHOUT glob meta — DIRECTORY rule (auto-detected): a literal
 *     absolute directory (e.g. `D:\Vault`) or an absolute path ending in
 *     `/**` (e.g. `D:\Vault/**`) denies reading EVERYTHING under that
 *     directory — file contents, edits, overwrites and the directory listing
 *     itself. A literal absolute FILE path also lands here and simply denies
 *     that one path (files have no descendants).
 *
 * Guards (refused at compile with an issue, never silently broad):
 *   - pure-wildcard basename rules (`*`, `?`, `**`) would deny every file;
 *   - directory rules anchored at a drive or filesystem root (`D:\`, `/`)
 *     would deny the whole drive/tree;
 *   - a literal path WITH a separator must be absolute to be a directory rule
 *     (a relative literal like `sub/x` would never match canonical fs paths);
 *     relative GLOB patterns stay valid full-path rules.
 *
 * There is deliberately NO `allow` action: reading is already permitted by
 * default, so an explicit allow would be a silent no-op — a restriction rule
 * may only deny or ask. When several rules match one target, `deny` wins
 * over `ask` (same deny > ask priority as the command allow-list).
 *
 * Matching is case-insensitive on Windows, case-sensitive elsewhere (the
 * same convention as patterns.mjs).
 *
 * This module is pure and side-effect free so it can be unit-tested without
 * a running dsh / cordis context.
 *
 * @module dsh-sandbox-allowlist/read-deny
 */

import { realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathUnderDirectory, patternToRegExp, segmentToRegExp, staticPrefix } from './patterns.mjs'
import { globIntersects } from './command-rules.mjs'

/**
 * Canonical spelling of a directory when it exists (realpath), else `null`.
 * A directory-level deny must follow a junction/symlink identity: matching the
 * literal spelling alone lets `D:\Vault -> D:\Secret` be read through the
 * target spelling.
 * @param path - the directory path.
 * @returns the canonical path or `null`.
 */
function canonicalDirOrNull(path) {
  try {
    return resolve(realpathSync.native(path))
  } catch {
    return null
  }
}

/** Valid per-rule actions. `allow` is intentionally absent (see module docs). */
export const NO_READ_ACTIONS = ['deny', 'ask']

/** The model-facing tools the pre-execute gate restricts (by `file_path`). */
export const NO_READ_TOOLS = ['read', 'read_image', 'edit']

const SEP_RE = /[\\/]/u
const META_RE = /[*?]/u
const ABS_DRIVE_RE = /^[A-Za-z]:[\\/]/u
const UNC_RE = /^[\\]{2}/u
const ROOT_ONLY_RE = /^[A-Za-z]:[\\/]*$/u
const TRAILING_DSTAR_RE = /[\\/]\*\*$/u
const ACTION_SET = new Set(NO_READ_ACTIONS)
const PURE_WILDCARDS = new Set(['*', '**', '?'])

/** Whether a pattern addresses the full path (contains a path separator). */
export function hasPathSeparator(pattern) {
  return SEP_RE.test(pattern)
}

/** Last path segment of a target path, with the platform-neutral splitter. */
export function basenameOf(targetPath) {
  const parts = String(targetPath).split(SEP_RE).filter((part) => part.length > 0)
  return parts.length === 0 ? String(targetPath) : parts[parts.length - 1]
}

/** Absolute-path detection: drive letter, POSIX root, or UNC root. */
export function isAbsolutePath(path) {
  return ABS_DRIVE_RE.test(path) || path.startsWith('/') || UNC_RE.test(path)
}

function stripTrailingSeparators(value) {
  let out = value
  while (out.length > 1 && /[\\/]$/u.test(out)) out = out.slice(0, -1)
  return out
}

/**
 * Validate one noRead rule object's SHAPE (pattern non-empty; action deny or
 * ask — `allow` is rejected on purpose). Returns an issue string or `null`.
 * @param rule - a candidate rule (any shape).
 * @returns an error string, or `null` when the shape is valid.
 */
export function validateNoReadRule(rule) {
  if (rule === null || typeof rule !== 'object' || Array.isArray(rule)) {
    return `noRead rule must be an object, got ${JSON.stringify(rule)}`
  }
  if (typeof rule.pattern !== 'string' || rule.pattern.trim().length === 0) {
    return `noRead rule pattern must be a non-empty string, got ${JSON.stringify(rule.pattern)}`
  }
  if (rule.action !== undefined && rule.action !== null && !ACTION_SET.has(rule.action)) {
    return `noRead rule action must be one of ${NO_READ_ACTIONS.join(', ')} (or omitted, default deny) — there is no "allow" action because reading is already permitted by default, got ${JSON.stringify(rule.action)}`
  }
  return null
}

function dirAnchorIssue(root) {
  if (root.length === 0) return 'directory rule has an empty anchor'
  // `D:\..` resolves to the volume root: reject the dot segments themselves
  // (a lexical check on the spelling would pass it).
  if (/(^|[\\/])\.\.([\\/]|$)/u.test(root)) {
    return `noRead directory rule "${root}" contains a ".." segment, which can resolve to a filesystem root or an unrelated tree — write the resolved directory instead`
  }
  if (ROOT_ONLY_RE.test(root) || root === '/') {
    return `noRead directory rule "${root}" is anchored at a drive / filesystem root and would deny reading the whole tree — add at least one named directory level`
  }
  return null
}

/**
 * Classify one rule into its matching kind. Directory semantics are
 * auto-detected: an absolute literal (no glob meta) or an absolute path whose
 * only wildcard is a trailing `/**` becomes a `dir` rule denying the anchor
 * and every descendant (including directory listings). Returns `{ issue }`
 * when the pattern is malformed or dangerously broad.
 * @param rule - a validated candidate rule (pattern non-empty, action valid).
 * @returns `{ kind, pattern, ... }` or `{ issue }`.
 */
export function classifyNoReadRule(rule) {
  // A copied path often ends with a separator (`D:\Vault\**\`): normalize it
  // first, or the trailing-`**` form is not recognized and the whole rule is
  // silently dead. A drive/volume ROOT keeps its separator (`D:\`).
  let raw = rule.pattern.trim()
  // Extended-length spellings name the same file but never match the
  // normalized targets: strip the prefix before classifying.
  if (/^\\\\\?\\UNC\\/iu.test(raw)) raw = `\\\\${raw.slice(8)}`
  else if (/^\\\\\?\\/u.test(raw)) raw = raw.slice(4)
  const pattern = /^[A-Za-z]:$/u.test(raw.replace(/[\\/]+$/u, '')) ? raw : stripTrailingSeparators(raw)
  const hasSep = hasPathSeparator(pattern)
  if (!hasSep) {
    if (PURE_WILDCARDS.has(pattern)) {
      return { issue: `noRead rule "${pattern}" would match every file name — refused; use a concrete name or extension pattern such as "*.pem"` }
    }
    return { kind: 'basename', pattern, regex: patternToRegExp(pattern) }
  }
  const trailingDstar = TRAILING_DSTAR_RE.test(pattern)
  if (trailingDstar && isAbsolutePath(pattern)) {
    // `D:\Vault/**` — a trailing double-star is the explicit subtree form.
    const prefix = pattern.replace(TRAILING_DSTAR_RE, '')
    if (!META_RE.test(prefix)) {
      const root = stripTrailingSeparators(prefix)
      const issue = dirAnchorIssue(root)
      if (issue !== null) return { issue }
      return { kind: 'dir', pattern, root }
    }
    // The prefix still carries glob meta — generic full-path rule below.
  }
  if (!META_RE.test(pattern)) {
    if (!isAbsolutePath(pattern)) {
      // A relative literal with a separator never matches canonical (absolute)
      // fs targets — keep the legacy exact-path behavior only as a path rule.
      return { kind: 'path', pattern, regex: patternToRegExp(pattern) }
    }
    // Absolute literal: a directory (subtree deny, incl. the dir itself and
    // its listings) or a single file (no descendants — effectively exact).
    const root = stripTrailingSeparators(pattern)
    const issue = dirAnchorIssue(root)
    if (issue !== null) return { issue }
    return { kind: 'dir', pattern, root }
  }
  // A path rule whose static prefix is only a drive/root and whose remainder is
  // all wildcards (`D:\*`, `D:\**\*`, `/*`) would deny the whole volume: same
  // refusal as the directory branch, so the settings-page promise holds here too.
  const segments = pattern.split(SEP_RE).filter((part) => part.length > 0)
  const staticSegments = []
  for (const segment of segments) {
    if (META_RE.test(segment)) break
    staticSegments.push(segment)
  }
  const rootOnly = staticSegments.length === 0
    || (staticSegments.length === 1 && /^[A-Za-z]:$/u.test(staticSegments[0]))
  const remainder = segments.slice(staticSegments.length)
  if (rootOnly && remainder.length > 0 && remainder.every((segment) => PURE_WILDCARDS.has(segment))) {
    return { issue: `noRead rule "${pattern}" is anchored at a drive / filesystem root and would deny reading the whole tree — anchor at least one named directory level` }
  }
  return { kind: 'path', pattern, regex: patternToRegExp(pattern) }
}

/**
 * Compile configured rules into a reusable matcher list. Malformed or
 * dangerously broad entries are skipped (see {@link noReadRuleIssues} for the
 * reasons).
 * @param rules - the raw configured rule list.
 * @returns `[{ pattern, action, kind, regex?|root? }]` in declaration order.
 */
export function compileNoReadRules(rules) {
  const compiled = []
  if (!Array.isArray(rules)) return compiled
  for (const rule of rules) {
    if (validateNoReadRule(rule) !== null) continue
    const classified = classifyNoReadRule(rule)
    if (classified.issue !== undefined) continue
    const canonicalRoot = classified.kind === 'dir' ? canonicalDirOrNull(classified.root) : null
    compiled.push({
      pattern: classified.pattern,
      action: rule.action === 'ask' ? 'ask' : 'deny',
      kind: classified.kind,
      ...classified.kind === 'dir'
        ? { root: classified.root, ...canonicalRoot === null ? {} : { canonicalRoot } }
        : { regex: classified.regex },
    })
  }
  return compiled
}

/**
 * Issues for every configured rule that is malformed or refused as too broad
 * (compile skips them silently; callers may warn/log the reasons).
 * @param rules - the raw configured rule list.
 * @returns an array of human-readable issue strings (empty when all fine).
 */
export function noReadRuleIssues(rules) {
  const issues = []
  if (!Array.isArray(rules)) return issues
  for (const rule of rules) {
    const shapeIssue = validateNoReadRule(rule)
    if (shapeIssue !== null) {
      issues.push(shapeIssue)
      continue
    }
    const classified = classifyNoReadRule(rule)
    if (classified.issue !== undefined) {
      issues.push(classified.issue)
      continue
    }
    // A relative literal WITH a separator compiles to a path rule anchored at
    // its own spelling, while every target handed to it is absolute: it can
    // never match. Warn instead of letting it look configured.
    // A leading wildcard (`**/vault/**`) still matches absolute targets; only a
    // rule starting with a literal segment is doomed.
    if (classified.kind === 'path' && !isAbsolutePath(rule.pattern.trim()) && !/^[*?]/u.test(rule.pattern.trim())) {
      issues.push(`noRead rule "${rule.pattern}" is a relative path: targets are absolute, so it never matches; use a file name or an absolute path`)
    }
  }
  return issues
}

/** Whether `target` is `root` or lies beneath it (lexical, case per platform). */
function underDirectory(root, target) {
  return pathUnderDirectory(root, String(target))
}

/**
 * Collapse '.' and '..' segments lexically (no filesystem access): a rule
 * match must not depend on how the caller spelled the path. Leading '..' of a
 * relative path are kept, and a drive/UNC/root prefix is not folded away.
 * @param value - a path-like string.
 * @returns the folded spelling.
 */
function foldDotSegments(value) {
  const text = String(value)
  if (!text.includes('.')) return text
  const prefixMatch = /^([A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+[\\/]|\/)/u.exec(text)
  const prefix = prefixMatch === null ? '' : prefixMatch[1]
  const rest = text.slice(prefix.length)
  const separator = rest.includes('/') && !rest.includes('\\') ? '/' : '\\'
  const parts = []
  for (const part of rest.split(/[\\/]+/u)) {
    if (part === '' || part === '.') continue
    if (part === '..') {
      if (parts.length > 0 && parts[parts.length - 1] !== '..') parts.pop()
      else if (prefix === '') parts.push('..')
      continue
    }
    parts.push(part)
  }
  return prefix + parts.join(separator)
}

/**
 * Whether a glob target could name a rule directory or something under it.
 * Segment-wise: * and ? stay inside one segment, ** spans segments, and once
 * every root segment is consumed the expansion lands at or below the root.
 */
function globReachesDir(target, root) {
  const toSegments = (value) => String(value).replace(/\[[^\]]*\]/gu, '*').split(/[\\/]+/u).filter((part) => part.length > 0)
  const pattern = toSegments(target)
  const dir = toSegments(root)
  const seen = new Set()
  const match = (pi, di) => {
    if (di === dir.length) return true
    if (pi === pattern.length) return false
    const key = pi + ':' + di
    if (seen.has(key)) return false
    seen.add(key)
    const segment = pattern[pi]
    if (segment === '**') return match(pi + 1, di) || match(pi, di + 1) || match(pi + 1, di + 1)
    if (!segmentToRegExp(segment).test(dir[di])) return false
    return match(pi + 1, di + 1)
  }
  return match(0, 0)
}

/**
 * Glob overlap under the platform case convention: the rule regexes are
 * case-insensitive on Windows, so the glob comparison must be too (a case
 * variant opens the same file there).
 */
function globOverlaps(left, right) {
  return process.platform === 'win32'
    ? globIntersects(String(left).toLowerCase(), String(right).toLowerCase())
    : globIntersects(String(left), String(right))
}

/**
 * Resolve the winning restriction for one target path. `deny` outranks `ask`
 * when several rules match; the first `ask` match is remembered otherwise.
 * @param compiled - output of {@link compileNoReadRules}.
 * @param targetPath - the display path (absolute for fs-fence calls; raw for
 *   pre-execute gate calls — basename rules still match a relative argument).
 * @returns `{ pattern, action }` of the winning rule, or `null` when no rule
 *   matches.
 */
export function resolveNoRead(compiled, targetPath) {
  // Extended-length spellings name the same file: strip the prefix here so
  // every caller gets the same answer (the rule side already does).
  let raw = String(targetPath)
  if (/^\\\\\?\\UNC\\/iu.test(raw)) raw = '\\\\' + raw.slice(8)
  else if (/^\\\\\?\\/u.test(raw)) raw = raw.slice(4)
  // Fold dot segments first: 'C:/repo/other/../vault/x' names the same file as
  // 'C:/repo/vault/x', and a dir rule must not be bypassed by the spelling.
  const target = foldDotSegments(raw)
  // A glob target names a set of files, not one spelling: judge what it can
  // reach. The literal prefix bounds the walk; the pattern decides the rest.
  const targetMeta = /[*?[]/u.test(target)
  const literalTarget = targetMeta ? staticPrefix(target, /[*?[]/u) : null
  const lexicalTarget = literalTarget ?? target
  const needle = basenameOf(target)
  let ask = null
  for (const rule of compiled) {
    let matches = false
    if (rule.kind === 'dir') {
      // Either spelling: the literal configured path or the resolved identity.
      matches = underDirectory(rule.root, lexicalTarget)
        || (targetMeta && globReachesDir(target, rule.root))
        || (typeof rule.canonicalRoot === 'string' && (underDirectory(rule.canonicalRoot, lexicalTarget) || (targetMeta && globReachesDir(target, rule.canonicalRoot))))
      if (!matches) {
        // The directory's IDENTITY can change after compilation (a real
        // directory replaced by a junction), so re-resolve under a 5 s
        // throttle instead of trusting the first snapshot forever.
        const now = Date.now()
        if (rule.canonicalCheckedAt === undefined || now - rule.canonicalCheckedAt > 5000) {
          rule.canonicalCheckedAt = now
          const resolved = canonicalDirOrNull(rule.root)
          if (resolved !== null) {
            rule.canonicalRoot = resolved
            if (underDirectory(resolved, lexicalTarget) || (targetMeta && globReachesDir(target, resolved))) matches = true
          } else {
            delete rule.canonicalRoot
          }
        }
      }
    } else if (rule.kind === 'basename') {
      matches = targetMeta ? globOverlaps(needle, rule.pattern) : rule.regex.test(needle)
    } else {
      matches = targetMeta ? globOverlaps(target, rule.pattern) : rule.regex.test(target)
    }
    if (!matches) continue
    if (rule.action === 'deny') return { pattern: rule.pattern, action: 'deny' }
    if (ask === null) ask = { pattern: rule.pattern, action: 'ask' }
  }
  return ask
}
