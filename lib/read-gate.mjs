/**
 * Read-restriction gate — the `tools/pre-execute` listener that turns
 * configured `noRead` rules into `deny` / `ask` dispositions for the
 * content-reading tools (`read`, `read_image`, `edit`), mirroring how the
 * command allow-list gate (command-gate.mjs) treats the shell tools.
 *
 *   - no rule matches        ⇒ `next()` — reading stays permitted (stock);
 *   - a `deny` rule matches  ⇒ `{ kind: 'deny', reason }` — the call is
 *     blocked before any file I/O, with the matched rule named;
 *   - an `ask` rule matches  ⇒ `{ kind: 'ask', reason }` — the pipeline runs
 *     the approval service; only `allowed-once` lets the call proceed (no
 *     approval service ⇒ the ask degrades to a denial, fail-closed). Once
 *     approved, the fs fence does NOT re-refuse: ask rules are enforced only
 *     at this gate, deny rules at both this gate AND the fs fence (fs.mjs).
 *
 * The `write` tool is intentionally absent from {@link NO_READ_TOOLS}:
 * creating a new file of a restricted format stays allowed, and overwriting
 * an existing one needs an existence check that lives in the fs fence
 * (writeText override), not here.
 *
 * Rules come from a `getRules` provider (the policy service) and the enabled
 * check from the deployment mode, so a reload after a settings save picks up
 * the new list without any listener bookkeeping here.
 */

import { realpathSync } from 'node:fs'
import { NO_READ_TOOLS, compileNoReadRules, resolveNoRead } from './read-deny.mjs'

export const name = 'dsh-sandbox-allowlist-read-gate'

/** Sentinel meaning "no restriction applies — delegate downstream". */
export const DELEGATE = 'delegate'

/** Human-readable denial reason naming the matched rule. */
export function denyReason(filePath, pattern) {
  return `sandbox-allowlist: reading "${String(filePath).slice(0, 200)}" is blocked by the noRead rule "${pattern}" (deny). Remove it from the sandbox-allowlist.noRead settings to allow reading.`
}

/** Human-readable ask reason naming the matched rule. */
export function askReason(filePath, pattern) {
  return `sandbox-allowlist: reading "${String(filePath).slice(0, 200)}" matches the noRead rule "${pattern}" (ask) — approve this call to read it once.`
}

/**
 * Spellings of one path that a rule may be written against. Besides the raw
 * argument this includes the extended-length form without its `\\?\` prefix
 * and — when the file exists — the canonical (realpath) spelling, so 8.3
 * short names, junctions and `\\?\` aliases cannot slip past a directory
 * rule. Best effort: a missing/inaccessible file keeps the raw spelling.
 * @param filePath - the call's `file_path` argument.
 * @returns the candidate spellings, raw first.
 */
function pathCandidates(filePath) {
  const candidates = [filePath]
  const add = (value) => {
    if (typeof value === 'string' && value.length > 0 && !candidates.includes(value)) candidates.push(value)
  }
  if (filePath.startsWith('\\\\?\\UNC\\')) add(`\\\\${filePath.slice(8)}`)
  else if (filePath.startsWith('\\\\?\\')) add(filePath.slice(4))
  try {
    add(realpathSync.native(filePath))
  } catch {
    // Path does not exist yet or is not accessible: the raw spellings stand.
  }
  return candidates
}

/**
 * Decide one tool call against the compiled rules.
 * @param compiled - output of `compileNoReadRules`.
 * @param tool - the tool name being called.
 * @param filePath - the call's `file_path` argument.
 * @returns `{ kind: 'deny'|'ask', reason }`, or the `DELEGATE` sentinel.
 */
export function decideNoRead(compiled, tool, filePath) {
  if (!NO_READ_TOOLS.includes(tool)) return DELEGATE
  if (typeof filePath !== 'string' || filePath.trim().length === 0) return DELEGATE
  let ask = null
  for (const candidate of pathCandidates(filePath)) {
    const hit = resolveNoRead(compiled, candidate)
    if (hit === null) continue
    if (hit.action === 'deny') return { kind: 'deny', reason: denyReason(filePath, hit.pattern) }
    if (ask === null) ask = hit
  }
  if (ask === null) return DELEGATE
  return { kind: 'ask', reason: askReason(filePath, ask.pattern) }
}

export const inject = ['tools']

/**
 * Plugin entry — registers the `tools/pre-execute` listener applying the
 * noRead rules to every content-reading tool call.
 * @param ctx - the cordis context registering the listener.
 * @param config - `{ getRules?: () => raw rule list, getCompiled?: () => compiled,
 *   isEnabled?: () => boolean }`. Both readers are resolved lazily per call:
 *   `getCompiled` lets a caller that already caches the compilation (the
 *   policy service) share it instead of serializing and compiling again;
 *   `getRules` serves standalone mounts. Without either the gate is inert
 *   (delegates everything).
 * @returns the listener disposer, owned by the caller: wrap this call in
 *   `ctx.effect(...)` so a plugin reload disposes the previous listener
 *   instead of stacking a duplicate.
 */
export function apply(ctx, config = {}) {
  const getRules = typeof config.getRules === 'function' ? config.getRules : () => []
  const getCompiled = typeof config.getCompiled === 'function' ? config.getCompiled : null
  const isEnabled = typeof config.isEnabled === 'function' ? config.isEnabled : () => true
  // Compiled rules are cached against the raw rule list (settings edits
  // change the JSON and rebuild automatically), so a burst of tool calls
  // does not recompile the same regexes on every one of them. A caller that
  // already caches them (getCompiled) skips this second cache entirely.
  let cache = { key: null, compiled: [] }

  // Prepend like the command gate so a deny/ask decision is authoritative and
  // an ask is not swallowed by a downstream allow-producing listener.
  return ctx.on('tools/pre-execute', (exec, next) => {
    if (!isEnabled()) return next()
    let compiled
    if (getCompiled !== null) {
      compiled = getCompiled()
    } else {
      const raw = getRules()
      const key = JSON.stringify(raw)
      if (cache.key !== key) cache = { key, compiled: compileNoReadRules(raw) }
      compiled = cache.compiled
    }
    const decision = decideNoRead(compiled, exec.name, exec.arguments?.file_path)
    if (decision === DELEGATE) return next()
    return decision
  }, { prepend: true })
}
