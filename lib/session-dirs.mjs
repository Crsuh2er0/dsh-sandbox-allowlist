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
 *       "workspaceRoot": "C:\\repo",   // workspace root the grants were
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
 * @module dsh-sandbox-allowlist/session-dirs
 */

import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { comparablePath } from './patterns.mjs'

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

/** Cap on how many directories one session may carry (abuse guard). */
export const MAX_SESSION_DIRS = 200

/** Whether a value is a usable session id. */
export function isValidSessionId(value) {
  return typeof value === 'string' && SESSION_ID_RE.test(value)
}

/** The sidecar location for a given store directory. */
export function sessionDirsPath(storeDir) {
  return join(storeDir, SESSION_DIRS_FILE_NAME)
}

/**
 * Coerce one parsed session record into the full shape (defaults fill gaps).
 * Non-string dir entries and blanks are dropped; duplicates collapse.
 */
function normalizeSessionRecord(value) {
  const record = { dirs: [], workspaceRoot: null, updatedAt: null }
  if (!value || typeof value !== 'object') return record
  if (Array.isArray(value.dirs)) {
    const seen = new Set()
    for (const entry of value.dirs) {
      if (typeof entry !== 'string') continue
      const trimmed = entry.trim()
      if (trimmed.length === 0) continue
      const key = comparablePath(trimmed)
      if (seen.has(key)) continue
      seen.add(key)
      record.dirs.push(trimmed)
    }
  }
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
  if (!existsSync(file)) return { version: SESSION_DIRS_VERSION, sessions: {} }
  try {
    const parsed = JSON.parse(readFileSync(file, 'utf8'))
    if (parsed && typeof parsed === 'object' && parsed.sessions && typeof parsed.sessions === 'object') {
      const sessions = {}
      for (const [sessionId, value] of Object.entries(parsed.sessions)) {
        if (!isValidSessionId(sessionId)) continue
        sessions[sessionId] = normalizeSessionRecord(value)
      }
      return { version: SESSION_DIRS_VERSION, sessions }
    }
  } catch {
    // corrupt sidecar — treat as empty; the next save rebuilds it
  }
  return { version: SESSION_DIRS_VERSION, sessions: {} }
}

/** Atomic, best-effort persist: write a temp sibling then rename over. */
export function saveSessionDirs(file, data) {
  mkdirSync(dirname(file), { recursive: true })
  const clean = { version: SESSION_DIRS_VERSION, sessions: data.sessions }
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
  const seen = new Set()
  const stored = []
  for (const entry of dirs) {
    if (typeof entry !== 'string') continue
    const trimmed = entry.trim()
    if (trimmed.length === 0) continue
    const key = comparablePath(trimmed)
    if (seen.has(key)) continue
    seen.add(key)
    stored.push(trimmed)
    if (stored.length >= MAX_SESSION_DIRS) break
  }
  const record = normalizeSessionRecord(data.sessions[sessionId])
  record.dirs = stored
  if (typeof workspaceRoot === 'string' && workspaceRoot.length > 0) {
    record.workspaceRoot = workspaceRoot
  }
  record.updatedAt = new Date().toISOString()
  data.sessions[sessionId] = record
  return record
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
  const key = comparablePath(workspaceRoot)
  const merged = []
  const seen = new Set()
  for (const record of Object.values(data.sessions)) {
    if (!record || typeof record.workspaceRoot !== 'string') continue
    if (comparablePath(record.workspaceRoot) !== key) continue
    for (const dir of record.dirs) {
      const dirKey = comparablePath(dir)
      if (seen.has(dirKey)) continue
      seen.add(dirKey)
      merged.push(dir)
    }
  }
  return merged
}
