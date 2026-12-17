/**
 * Per-session sandbox-allowlist directory configuration.
 *
 * The global `allowedDirs` list (policy.mjs Config) applies to every session.
 * This module adds a SECOND, per-session layer: each session may carry its own
 * list of authorized writable directories, merged (union) with the global
 * list when the policy resolves for that session. A directory granted to one
 * session only is not visible to the others.
 *
 * Storage is a JSON sidecar next to the grants manifest in the DSH home
 * (same durability pattern as grant-manifest.mjs — derived state, not user
 * configuration in Config):
 *
 *   { "version": 1, "sessions": { "<sessionId>": {
 *       "dirs": ["D:\\Shared\\Tools"],
 *       "workspaceRoot": "<repo>",     // workspace root the grants were
 *                                        // materialized under (refreshed on
 *                                        // resolve; may be null for records
 *                                        // written before the field existed)
 *       "updatedAt": "<ISO time>" } } }
 *
 * `workspaceRoot` is recorded so the ACL reconcile knows which workspace
 * record a session's grants belong to (Windows ACEs are keyed by workspace
 * root). It is refreshed whenever the session resolves with a different root,
 * so a moved session does not leave stale grants behind.
 *
 * Session ids are opaque identifiers from the session store; they are
 * validated against a conservative charset before they touch the file, so a
 * hostile or malformed id can never escape the sidecar's own shape.
 *
 * Retention: a record lives as long as the session keeps directories. Clearing
 * a session's list removes its record (policy.mjs calls removeSessionRecord when
 * the saved list is empty), but nothing subscribes to session deletion yet, so a
 * session that is deleted while still carrying directories leaves its record
 * behind. removeSessionRecord is called by the policy when a session's list is
 * cleared (policy.mjs), and stays exported for a future session-deletion hook.
 * Multi-instance caveat: the policy caches this file in memory for the
 * life of the process and saves the WHOLE session map, so two DSH instances
 * sharing one DSH_HOME are last-write-wins (a save from one can drop records the
 * other just wrote). That is bounded in
 * practice by the store's UUID-shaped ids (a reused id inheriting an old record
 * is not a realistic hazard) and the file is derived state: deleting it resets
 * the whole layer. removeSessionRecord is exported for a future lifecycle hook.
 *
 * @module dsh-sandbox-allowlist/session-dirs
 */

import { existsSync, mkdirSync, readFileSync, renameSync, realpathSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { comparablePath } from './patterns.mjs'

/** realpath when the path exists, the spelling as-is otherwise (missing → identity). */
function canonicalOrSelf(path) {
  try {
    return realpathSync.native(path)
  } catch {
    return path
  }
}

/** File name of the per-session directory sidecar inside the DSH home. */
export const SESSION_DIRS_FILE_NAME = 'sandbox-allowlist-session-dirs.json'

/** Current sidecar schema version. */
export const SESSION_DIRS_VERSION = 1

/**
 * Session ids are opaque store identifiers. Accept a conservative charset
 * (letters, digits, dash, underscore) and a sane length cap; anything else is
 * rejected before it can be used as a sidecar key.
 */
const SESSION_ID_RE = /^[A-Za-z0-9_-]{1,128}$/u

/**
 * Object.prototype member names: a session id matching one of these would
 * hit the prototype chain instead of creating an own property, letting a
 * hostile payload pollute or silently drop sidecar data (`__proto__` assignment
 * never persists; `constructor` reads back attacker-written values). The id
 * comes from the session store, but the state API also accepts client-supplied
 * ids, so the check must close this hole.
 */
const PROTOTYPE_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
  'toString',
  'toLocaleString',
  'valueOf',
  'hasOwnProperty',
  'isPrototypeOf',
  'propertyIsEnumerable',
  '__defineGetter__',
  '__defineSetter__',
  '__lookupGetter__',
  '__lookupSetter__',
  '__noSuchMethod__',
  '__count__',
  '__deny__',
])

/** Cap on how many directories one session may carry (abuse guard). */
export const MAX_SESSION_DIRS = 200

/** Whether a value is a usable session id (charset + not a prototype key). */
export function isValidSessionId(value) {
  return typeof value === 'string' && SESSION_ID_RE.test(value) && !PROTOTYPE_KEYS.has(value)
}

/** The sidecar location for a given store directory. */
export function sessionDirsPath(storeDir) {
  return join(storeDir, SESSION_DIRS_FILE_NAME)
}

/**
 * Normalize a raw directory list: trim entries, drop non-strings and blanks,
 * collapse duplicates by comparable path, and cap at {@link MAX_SESSION_DIRS}.
 * The single normalization point for BOTH the load path (a sidecar written by
 * an older version or edited externally) and the save path, so the abuse guard
 * cannot be bypassed by seeding the file with more entries.
 */
export function normalizeDirList(list) {
  const seen = new Set()
  const stored = []
  if (!Array.isArray(list)) return stored
  for (const entry of list) {
    if (typeof entry !== 'string') continue
    const trimmed = entry.trim()
    if (trimmed.length === 0) continue
    const key = comparablePath(trimmed)
    if (seen.has(key)) continue
    seen.add(key)
    stored.push(trimmed)
    if (stored.length >= MAX_SESSION_DIRS) break
  }
  return stored
}

/**
 * Coerce one parsed session record into the full shape (defaults fill gaps).
 * Directory entries go through {@link normalizeDirList} (same normalization
 * and cap as the save path).
 */
function normalizeSessionRecord(value) {
  const record = { dirs: [], workspaceRoot: null, updatedAt: null }
  if (!value || typeof value !== 'object') return record
  record.dirs = normalizeDirList(value.dirs)
  if (typeof value.workspaceRoot === 'string' && value.workspaceRoot.length > 0) {
    record.workspaceRoot = value.workspaceRoot
  }
  if (typeof value.updatedAt === 'string') record.updatedAt = value.updatedAt
  return record
}

/**
 * Tolerant load: a missing or corrupt sidecar yields an empty structure.
 * Malformed session ids and records are dropped (the file is derived state;
 * a bad entry must never break the sandbox).
 */
export function loadSessionDirs(file) {
  if (!existsSync(file)) return { version: SESSION_DIRS_VERSION, sessions: emptySessions() }
  try {
    const parsed = JSON.parse(readFileSync(file, 'utf8'))
    if (parsed && typeof parsed === 'object' && parsed.sessions && typeof parsed.sessions === 'object') {
      // Null-prototype map: a session id that happens to be a prototype name
      // can never reach the prototype chain, and isValidSessionId already
      // refuses those names. Own properties only — no inherited lookups.
      const sessions = emptySessions()
      for (const [sessionId, value] of Object.entries(parsed.sessions)) {
        if (!isValidSessionId(sessionId)) continue
        defineSessionRecord(sessions, sessionId, normalizeSessionRecord(value))
      }
      return { version: SESSION_DIRS_VERSION, sessions }
    }
  } catch {
    // corrupt sidecar — treat as empty; the next save rebuilds it
  }
  return { version: SESSION_DIRS_VERSION, sessions: emptySessions() }
}

/** A null-prototype session map (no inherited properties, no prototype traps). */
function emptySessions() {
  return Object.create(null)
}

/**
 * Define one session record as an OWN data property. `Object.defineProperty`
 * (instead of a plain assignment) guarantees the write cannot trigger a
 * prototype setter even if the id somehow slipped past validation, and the
 * `writable/enumerable/configurable` flags keep the map a plain data store.
 */
export function defineSessionRecord(sessions, sessionId, record) {
  Object.defineProperty(sessions, sessionId, {
    value: record,
    writable: true,
    enumerable: true,
    configurable: true,
  })
}

/** Atomic, best-effort persist: write a temp sibling then rename over. */
export function saveSessionDirs(file, data) {
  mkdirSync(dirname(file), { recursive: true })
  const clean = { version: SESSION_DIRS_VERSION, sessions: data.sessions }
  // Fixed sibling name on purpose: a save reclaims the temp file a crashed
  // write left behind. Two instances sharing one DSH_HOME can collide here,
  // which is part of the documented last-write-wins limitation (the header of
  // session-dirs.mjs states it); a unique name would only turn that collision
  // into silently orphaned temp files.
  const temp = `${file}.tmp`
  writeFileSync(temp, `${JSON.stringify(clean, null, 2)}\n`, 'utf8')
  renameSync(temp, file)
}

/** The record for one session, or `undefined` when the session has none. */
export function getSessionRecord(data, sessionId) {
  if (!isValidSessionId(sessionId)) return undefined
  const record = data.sessions[sessionId]
  return record && typeof record === 'object' ? record : undefined
}

/** The directory list for one session (empty array when none / invalid id). */
export function getSessionDirs(data, sessionId) {
  const record = getSessionRecord(data, sessionId)
  return record ? record.dirs : []
}

/**
 * Replace one session's directory list. Validates the session id and
 * normalizes the list (trim, drop blanks, dedupe, cap). Records the workspace
 * root the grants belong to when given (the caller resolves it from the
 * session's cwd); an absent `workspaceRoot` leaves the previous value
 * untouched so a re-save without the hint does not orphan the mapping.
 * @returns the stored record (the caller persists).
 */
export function setSessionDirs(data, sessionId, dirs, workspaceRoot) {
  if (!isValidSessionId(sessionId)) {
    throw new Error(`invalid session id: ${JSON.stringify(sessionId)}`)
  }
  if (!Array.isArray(dirs)) {
    throw new Error('session dirs must be an array of patterns')
  }
  const stored = normalizeDirList(dirs)
  const record = normalizeSessionRecord(data.sessions[sessionId])
  record.dirs = stored
  if (typeof workspaceRoot === 'string' && workspaceRoot.length > 0) {
    record.workspaceRoot = workspaceRoot
  }
  record.updatedAt = new Date().toISOString()
  // Own data property (see defineSessionRecord): a plain assignment could
  // hit a prototype setter for a hostile id; validation already refuses those
  // names, and this keeps the write shape honest regardless.
  defineSessionRecord(data.sessions, sessionId, record)
  return record
}

/**
 * Restore a previously-held session record (rollback after a failed save).
 * Uses the same defineProperty shape as defineSessionRecord so the restored
 * record is an own data property with no prototype-chain surprises.
 */
export function restoreSessionRecord(sessions, sessionId, record) {
  defineSessionRecord(sessions, sessionId, record)
}

/**
 * Drop one session's record entirely (the session's directories are gone).
 * @returns whether a record was actually removed (an absent record is not a
 *   removal — `delete` reports `true` for missing keys, so the check is done
 *   explicitly to keep the return value honest).
 */
export function removeSessionRecord(data, sessionId) {
  if (!isValidSessionId(sessionId)) return false
  if (!Object.prototype.hasOwnProperty.call(data.sessions, sessionId)) return false
  delete data.sessions[sessionId]
  return true
}

/**
 * The union of every session's directory list recorded against one
 * workspace root. The ACL reconcile uses this to compute the wanted grant
 * set for that root: a session's directories materialize ACEs under the
 * workspace root the session resolved with, so the root's record must know
 * the full pattern set that covers it.
 * @param data - the loaded sidecar.
 * @param workspaceRoot - the canonical workspace root to collect for.
 * @returns the merged, deduplicated pattern list (order: insertion).
 */
export function sessionDirsForWorkspace(data, workspaceRoot) {
  // Both sides go through realpath-or-identity before the comparable-path
  // comparison: the stored mapping may come from the client's sessionCwd
  // (canonicalized at the API edge) while the reconcile key is the policy's
  // resolved workspace root — a symlink or casing difference between the two
  // spellings would otherwise drop the session's patterns from the wanted set.
  const key = comparablePath(canonicalOrSelf(workspaceRoot))
  const merged = []
  const seen = new Set()
  for (const record of Object.values(data.sessions)) {
    if (!record || typeof record.workspaceRoot !== 'string') continue
    if (comparablePath(canonicalOrSelf(record.workspaceRoot)) !== key) continue
    for (const dir of record.dirs) {
      const dirKey = comparablePath(dir)
      if (seen.has(dirKey)) continue
      seen.add(dirKey)
      merged.push(dir)
    }
  }
  return merged
}
