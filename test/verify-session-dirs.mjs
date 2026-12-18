/**
 * Per-session authorized directories — verification suite.
 *
 * Covers the new per-session layer end-to-end against the real policy
 * service mounted in a scratch cordis context (the same mounting the loader
 * performs):
 *
 *   1. session-dirs.mjs pure contract: tolerant load, atomic save, normalization
 *      (trim/drop/dedupe/cap), session-id validation, workspace-root merge.
 *   2. resolve() merges the session's directories into extraRoots; the global
 *      list and the session layer never drift; a session without directories
 *      resolves exactly like the instance-root resolution.
 *   3. ACL side: on win32 the session's directories materialize under the
 *      session's workspace root, the reconcile accounts them, and the audit
 *      mirror (_patternRoots) covers them per workspace.
 *   4. The state API: session-dirs view, session-dirs-set (normalize + persist
 *      + reconcile kick), payload validation, and the platform gate that keeps
 *      the manifest half win32-only while the session-dirs half serves every
 *      platform.
 *   5. The command gate context resolves the session's own root set (workspace
 *      root + merged roots) so commands writing into session-only directories
 *      stay in scope.
 *
 * Run from this directory:
 *   node verify-session-dirs.mjs
 */

import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Context } from '@deepseek-ai/cordis'
import PolicyPlugin from '../lib/policy.mjs'
import { applyStateRoutes, createApiHandler } from '../lib/state-routes.mjs'
import {
  SESSION_DIRS_FILE_NAME,
  MAX_SESSION_DIRS,
  isValidSessionId,
  sessionDirsPath,
  loadSessionDirs,
  saveSessionDirs,
  getSessionDirs,
  setSessionDirs as storeSessionDirs,
  sessionDirsForWorkspace,
  removeSessionRecord,
} from '../lib/session-dirs.mjs'

const created = []
process.on('exit', () => {
  // Only the directories this run created (the isolated home is one of them):
  // reading process.env.DSH_HOME here would delete the developer's real DSH
  // home when an assertion fires before the test home is assigned.
  for (const dir of created) { try { rmSync(dir, { recursive: true, force: true }) } catch { /* best effort */ } }
})

const canon = (p) => {
  try { return realpathSync.native(p) } catch { return p }
}
const mktemp = (prefix) => {
  const dir = canon(mkdtempSync(join(tmpdir(), prefix)))
  created.push(dir)
  return dir
}

// ───────────────────────────────────────────────────────────────────────────
// 1. session-dirs.mjs pure contract
// ───────────────────────────────────────────────────────────────────────────

console.log('1. session-dirs sidecar contract')

assert.equal(isValidSessionId('sess-abc_1'), true, 'a conservative session id passes')
assert.equal(isValidSessionId(''), false, 'an empty session id is rejected')
assert.equal(isValidSessionId('a/b'), false, 'a path-like session id is rejected')
assert.equal(isValidSessionId('a\\b'), false, 'a backslash-bearing session id is rejected')
assert.equal(isValidSessionId(null), false, 'a non-string session id is rejected')
// Prototype-chain keys must never be accepted: they could otherwise smuggle a
// write into the object's prototype or shadow inherited lookups.
for (const key of ['__proto__', 'constructor', 'prototype', 'toString', 'valueOf', '__defineGetter__', 'hasOwnProperty']) {
  assert.equal(isValidSessionId(key), false, `a prototype-chain key (${key}) is rejected`)
}
// The length cap is part of the abuse guard: the boundary itself is asserted.
assert.equal(isValidSessionId('a'.repeat(128)), true, '128 characters pass')
assert.equal(isValidSessionId('a'.repeat(129)), false, '129 characters are rejected')

// Tolerant load: missing file → empty structure; corrupt file → empty structure.
const sidecarDir = mktemp('dsh-session-dirs-')
const sidecarFile = join(sidecarDir, SESSION_DIRS_FILE_NAME)
const missingSidecar = loadSessionDirs(sidecarFile)
assert.equal(missingSidecar.sessions && Object.keys(missingSidecar.sessions).length, 0, 'a missing sidecar loads as empty')
// The session map is null-prototype: no inherited properties, no prototype traps.
assert.equal(Object.getPrototypeOf(missingSidecar.sessions), null, 'the sessions map is null-prototype')

{
  writeFileSync(sidecarFile, '{not json', 'utf8')
  const loaded = loadSessionDirs(sidecarFile)
  assert.ok(loaded && loaded.sessions, 'a corrupt sidecar self-heals into an empty structure')
  assert.equal(Object.keys(loaded.sessions).length, 0, 'a corrupt sidecar carries no sessions')
}

// Normalization: trim, drop blanks/non-strings, dedupe by comparable path, cap.
{
  const data = loadSessionDirs(sidecarFile)
  const record = storeSessionDirs(data, 'sess-demo', [
    '  D:\\Shared\\Tools  ',
    '',
    42,
    'd:/shared/tools', // same directory, different spelling — deduped on Windows
    'D:\\Archive\\202?',
  ], 'C:\\repo')
  // 2 on win32 (the two spellings of D:\\Shared\\Tools collapse) vs 3 elsewhere.
  const expectedCount = process.platform === 'win32' ? 2 : 3
  assert.equal(record.dirs.length, expectedCount, 'normalization trims, drops and dedupes')
  assert.equal(record.workspaceRoot, 'C:\\repo', 'the workspace root hint is stored')
  assert.equal(typeof record.updatedAt, 'string', 'the record carries an updatedAt')
  // Persist + reload round-trip.
  saveSessionDirs(sidecarFile, data)
  const reloaded = loadSessionDirs(sidecarFile)
  assert.deepEqual(getSessionDirs(reloaded, 'sess-demo'), record.dirs, 'the sidecar round-trips the stored list')
  // An absent workspaceRoot hint keeps the previous mapping.
  const kept = storeSessionDirs(reloaded, 'sess-demo', ['D:\\Shared\\Tools'], undefined)
  assert.equal(kept.workspaceRoot, 'C:\\repo', 'an absent hint keeps the stored workspace root')
  // Invalid session ids throw.
  assert.throws(() => storeSessionDirs(reloaded, 'bad/id', []), /invalid session id/, 'an invalid session id is rejected')
  assert.throws(() => storeSessionDirs(reloaded, 'sess-demo', 'not-an-array'), /array/, 'a non-array dirs payload is rejected')
  // A cap guards abuse.
  const many = Array.from({ length: 300 }, (_, i) => `D:\\Cap\\dir${i}`)
  const capped = storeSessionDirs(reloaded, 'sess-cap', many, null)
  assert.ok(capped.dirs.length <= MAX_SESSION_DIRS, 'the per-session list is capped')

  // The cap also applies on LOAD: a sidecar written by an older version or
  // edited externally must not smuggle more entries past the abuse guard.
  const overfullFile = join(sidecarDir, 'overfull.json')
  writeFileSync(overfullFile, JSON.stringify({
    version: 1,
    sessions: { 'sess-over': { dirs: Array.from({ length: MAX_SESSION_DIRS + 60 }, (_, i) => `D:\\Over\\dir${i}`) } },
  }), 'utf8')
  assert.equal(getSessionDirs(loadSessionDirs(overfullFile), 'sess-over').length, MAX_SESSION_DIRS, 'the load path caps at MAX_SESSION_DIRS')
}

// sessionDirsForWorkspace: only sessions recorded against the root contribute.
{
  const data = loadSessionDirs(sidecarFile)
  storeSessionDirs(data, 'sess-a', ['D:\\A'], 'C:\\ws-a')
  storeSessionDirs(data, 'sess-b', ['D:\\B'], 'C:\\ws-b')
  const forA = sessionDirsForWorkspace(data, 'C:\\ws-a')
  assert.deepEqual(forA, ['D:\\A'], 'only the sessions of this workspace contribute')
  assert.deepEqual(sessionDirsForWorkspace(data, 'C:\\nope'), [], 'an unknown workspace collects nothing')
  // removeSessionRecord cleans up.
  assert.equal(removeSessionRecord(data, 'sess-a'), true, 'removal reports success')
  assert.equal(removeSessionRecord(data, 'sess-a'), false, 'removing twice reports failure')
}

// ───────────────────────────────────────────────────────────────────────────
// 2-5. policy service: resolve merge, ACL accounting, state API, command context
// ───────────────────────────────────────────────────────────────────────────

console.log('2. policy resolve merges per-session directories')

const home = mktemp('dsh-session-dirs-home-')
process.env.DSH_HOME = home
const wsA = mktemp('dsh-session-dirs-ws-a-')
const wsB = mktemp('dsh-session-dirs-ws-b-')
const sessionDirA = mktemp('dsh-session-dirs-dir-a-')
const sessionDirB = mktemp('dsh-session-dirs-dir-b-')
const globalDir = mktemp('dsh-session-dirs-global-')

const ctx = new Context()
ctx.provide('sessionProjections', { register() { return { stateOf: () => undefined } }, stateOf: () => undefined })
const promptSpecs = []
ctx.provide('systemPrompt', { context(spec) { promptSpecs.push(spec); return () => {} } })
ctx.provide('fileUploads', { registerAgentResolver() {} })
let routeSpec = null
ctx.provide('webServer', { register(spec) { routeSpec = spec; return () => {} } })

const fiber = ctx.plugin(PolicyPlugin, {
  mode: 'workspace-write',
  workspaceRoot: wsA,
  allowedDirs: [globalDir],
  expandTtlMs: 0,
})
await fiber
const policy = ctx.sandboxPolicy

// The session's directories are saved through the policy's own save path
// (the same path the state API uses).
const saveA = policy.setSessionDirs('sess-a', [sessionDirA], wsA)
assert.equal(saveA.ok, true, 'setSessionDirs succeeds for a valid session')
assert.deepEqual(saveA.view.dirs, [sessionDirA], 'the view carries the saved list')
assert.equal(saveA.view.workspaceRoot, wsA, 'the view carries the workspace root')

assert.equal(saveA.view.mergedCount, 2, 'the view reports the merged root count (global + session)')
assert.ok(existsSync(sessionDirsPath(home)), 'the sidecar file exists in the DSH home')

// resolve() for the session merges the global list + the session's directories.
// The stock base resolves the workspace root from the workingDirectory service
// or the session's header cwd; this bare context has neither, so the session
// stub carries the header (the production Session does).
const sessionA = { id: 'sess-a', header: { cwd: wsA } }
const resolvedA = policy.resolve({ session: sessionA })
assert.equal(resolvedA.mode, 'workspace-write')
assert.equal(resolvedA.workspaceRoot, wsA, 'the session resolves under its own workspace root')
const rootsA = resolvedA.extraRoots ?? []
assert.ok(rootsA.some((root) => canon(root).toLowerCase() === canon(globalDir).toLowerCase()), 'the global root rides the resolved policy')
assert.ok(rootsA.some((root) => canon(root).toLowerCase() === canon(sessionDirA).toLowerCase()), 'the session root rides the resolved policy')

// A different session resolves its own set: the first session's directories
// do not leak into the second.
const saveB = policy.setSessionDirs('sess-b', [sessionDirB], wsB)
assert.equal(saveB.ok, true, 'a second session saves independently')
const resolvedB = policy.resolve({ session: { id: 'sess-b', header: { cwd: wsB } } })
const rootsB = resolvedB.extraRoots ?? []
assert.ok(rootsB.some((root) => canon(root).toLowerCase() === canon(sessionDirB).toLowerCase()), 'the second session carries its own directory')
assert.ok(!rootsB.some((root) => canon(root).toLowerCase() === canon(sessionDirA).toLowerCase()), 'the first session directory does not leak into the second')

// A session without directories resolves like the instance root (global only).
const resolvedNone = policy.resolve({ session: { id: 'sess-none', header: { cwd: wsA } } })
const rootsNone = resolvedNone.extraRoots ?? []
assert.ok(!rootsNone.some((root) => canon(root).toLowerCase() === canon(sessionDirA).toLowerCase()), 'a directory-less session gets no session directories')
assert.ok(rootsNone.some((root) => canon(root).toLowerCase() === canon(globalDir).toLowerCase()), 'a directory-less session still gets the global list')

// Invalid session ids never widen the boundary.
const resolvedBad = policy.resolve({ session: { id: 'bad/id', header: { cwd: wsA } } })
assert.ok(!(resolvedBad.extraRoots ?? []).some((root) => canon(root).toLowerCase() === canon(sessionDirA).toLowerCase()), 'an invalid session id contributes nothing')

// A session-only directory must survive revoke → restore: the restore's
// coverage check reads the workspace's MERGED pattern set (global + session),
// so a directory authorized only at the session layer is re-materialized
// instead of being refused as uncovered (the retryGrant fix must apply here
// too, not only to the manual re-grant). The exclusion is seeded directly in
// the manifest so this check runs on every platform without needing ACL rights.
{
  const restoreDir = mktemp('dsh-session-dirs-dir-restore-')
  const saveRestore = policy.setSessionDirs('sess-restore', [restoreDir], wsA)
  assert.equal(saveRestore.ok, true, 'the restore fixture saves against the workspace')
  const record = policy._manifestFor(wsA)
  record.history.push({ path: restoreDir, origin: 'excluded', revokedAt: new Date().toISOString() })
  // Stub the reconcile kick: this check is about the coverage decision, not the
  // ACL side (same isolation the dry-mount suite uses for _revokeAces).
  const originalReconcile = policy._reconcile
  policy._reconcile = () => Promise.resolve()
  try {
    const restored = policy.setRootExcluded(wsA, restoreDir, false)
    assert.equal(restored.ok, true, 'restore of a session-only directory succeeds (merged coverage)')
    assert.equal(
      record.history.some((item) => item.origin === 'excluded' && item.path === restoreDir),
      false,
      'the restore consumes the exclusion record',
    )
  } finally {
    policy._reconcile = originalReconcile
  }
}

// Clearing a session's list drops its sidecar record entirely (the sidecar must
// not accumulate empty shells): removeSessionRecord is the cleanup path, and
// the reconcile still targets the root the ACEs were materialized under.
{
  const clearDir = mktemp('dsh-session-dirs-dir-clear-')
  const saved = policy.setSessionDirs('sess-clear', [clearDir], wsA)
  assert.equal(saved.ok, true, 'the clear fixture saves')
  assert.ok(policy._sessionDirsData().sessions['sess-clear'], 'the record exists after saving')
  const originalReconcile = policy._reconcile
  policy._reconcile = () => Promise.resolve()
  try {
    const cleared = policy.setSessionDirs('sess-clear', [], wsA)
    assert.equal(cleared.ok, true, 'clearing the list succeeds')
    assert.deepEqual(cleared.view.dirs, [], 'the cleared view is empty')
  } finally {
    policy._reconcile = originalReconcile
  }
  assert.equal(policy._sessionDirsData().sessions['sess-clear'], undefined, 'clearing drops the sidecar record')
}

// The save path refuses an over-long list instead of truncating it silently
// (the panel would otherwise report success for a partial list).
{
  const tooMany = Array.from({ length: MAX_SESSION_DIRS + 1 }, (_, i) => join(tmpdir(), 'over', `dir${i}`))
  const badShape = policy.setSessionDirs('sess-shape', ['relative/path'], wsA)
  assert.equal(badShape.ok, false, 'a relative directory pattern is refused')
  assert.match(String(badShape.error), /notAbsolute/, 'the refusal names the shape problem')
  const overSave = policy.setSessionDirs('sess-over-save', tooMany, wsA)
  assert.equal(overSave.ok, false, 'saving more than the cap is refused')
  assert.match(String(overSave.error), /too many directories/, 'the refusal explains the cap')
  assert.equal(policy._sessionDirsData().sessions['sess-over-save'], undefined, 'the refused save writes nothing')
}

// Alignment on user activity: building the model prompt (the user sent a
// message in the session) reconciles the session's workspace against the
// current Config, throttled so a burst of turns costs one pass.
{
  const rootsContext = promptSpecs.find((spec) => spec.name === 'sandbox:allowlist')
  assert.ok(rootsContext, 'the trusted-roots prompt section is registered')
  policy._alignedAt.clear() // ignore the startup seed for this check
  const calls = []
  const originalReconcile = policy._reconcile
  policy._reconcile = (root) => { calls.push(root); return Promise.resolve() }
  try {
    rootsContext.text({ agent: { session: sessionA } })
    await new Promise((resolve) => setTimeout(resolve, 0)) // let the reconcile promise settle and stamp
    rootsContext.text({ agent: { session: sessionA } })
  } finally {
    policy._reconcile = originalReconcile
  }
  if (process.platform === 'win32') {
    assert.equal(calls.length, 1, 'the first prompt build aligns the workspace; the next one is throttled')
    assert.equal(canon(calls[0]).toLowerCase(), canon(wsA).toLowerCase(), 'the alignment targets the session workspace root')
  } else {
    assert.equal(calls.length, 0, 'nothing to align off win32 (no ACE materialization)')
  }
}

// Running sessions align immediately when the plugin (re)loads: the sweep
// enumerates the live session store (never every workspace on disk) and forces
// one reconcile per distinct workspace root.
{
  // Seed "just aligned" so the throttle is ARMED: only the forced pass can
  // still reconcile. Clearing the map instead would make this test pass even
  // if force were dropped from the running-alignment sweep.
  policy._alignedAt.set(wsA, Date.now())
  policy._alignedAt.set(wsB, Date.now())
  const calls = []
  const originalReconcile = policy._reconcile
  policy._reconcile = (root) => { calls.push(root); return Promise.resolve() }
  try {
    ctx.provide('sessions', {
      list: () => [sessionA, sessionA, { id: 'sess-other', header: { cwd: wsB } }],
    })
    // Wait for the sweep instead of betting on a fixed delay.
    const sweepDeadline = Date.now() + 5000
    const expected = process.platform === 'win32' ? 2 : 0
    while (calls.length < expected && Date.now() < sweepDeadline) {
      await new Promise((resolve) => setTimeout(resolve, 10))
    }
  } finally {
    policy._reconcile = originalReconcile
  }
  if (process.platform === 'win32') {
    assert.equal(calls.length, 2, 'one forced alignment per distinct running workspace')
    assert.ok(calls.some((root) => canon(root).toLowerCase() === canon(wsA).toLowerCase()), 'the running session workspace is aligned')
    assert.ok(calls.some((root) => canon(root).toLowerCase() === canon(wsB).toLowerCase()), 'the second running workspace is aligned')
  } else {
    assert.equal(calls.length, 0, 'nothing to align off win32 (no ACE materialization)')
  }
}

// A failed alignment pass must retry on the next activity: the throttle stamp
// is written only after the reconcile succeeds.
{
  const rootsContext = promptSpecs.find((spec) => spec.name === 'sandbox:allowlist')
  policy._alignedAt.clear()
  const retryCalls = []
  let failing = true
  const originalReconcile = policy._reconcile
  policy._reconcile = () => {
    retryCalls.push(1)
    if (failing) { failing = false; return Promise.reject(new Error('simulated reconcile failure')) }
    return Promise.resolve()
  }
  try {
    rootsContext.text({ agent: { session: sessionA } })
    await new Promise((resolve) => setTimeout(resolve, 0))
    rootsContext.text({ agent: { session: sessionA } })
    await new Promise((resolve) => setTimeout(resolve, 0))
  } finally {
    policy._reconcile = originalReconcile
  }
  if (process.platform === 'win32') {
    assert.equal(retryCalls.length, 2, 'a failed alignment is retried on the next activity')
  } else {
    assert.equal(retryCalls.length, 0, 'nothing to align off win32')
  }
}

// A reconcile already in flight must not be queued twice: that guard is what
// keeps a slow PowerShell pass from stacking up behind the throttle.
{
  const rootsContext = promptSpecs.find((spec) => spec.name === 'sandbox:allowlist')
  policy._alignedAt.clear()
  policy._aligning.clear()
  const calls = []
  let release = null
  const originalReconcile = policy._reconcile
  policy._reconcile = (root) => {
    calls.push(root)
    return new Promise((resolve) => { release = resolve })
  }
  try {
    rootsContext.text({ agent: { session: sessionA } })
    rootsContext.text({ agent: { session: sessionA } })
    assert.equal(calls.length, process.platform === 'win32' ? 1 : 0, 'a pass already in flight is not queued again')
    if (release !== null) release()
    await new Promise((resolve) => setTimeout(resolve, 0))
    assert.equal(policy._aligning.size, 0, 'the in-flight guard clears when the pass settles')
  } finally {
    policy._reconcile = originalReconcile
    policy._aligning.clear()
  }
}

// The merged count is what actually applies: a revoked session directory is
// excluded (documented as「撤销过的目录不计入」), while it stays in the list.
{
  const record = policy._manifestFor(wsA)
  record.excluded.push(sessionDirA)
  try {
    const view = policy.sessionDirsView('sess-a', wsA)
    assert.equal(view.dirs.includes(sessionDirA), true, 'the configured directory stays in the list')
    assert.equal(view.mergedCount, 1, 'the revoked directory is not counted as effective')
  } finally {
    record.excluded = record.excluded.filter((entry) => entry !== sessionDirA)
  }
}

// The alignment maps share one key per physical workspace: another spelling of
// the same root must not get its own throttle slot (and thus its own reconcile).
// Windows folds case, so the uppercased path resolves to the same directory.
if (process.platform === 'win32') {
  policy._alignedAt.clear()
  policy._aligning.clear()
  const calls = []
  const originalReconcile = policy._reconcile
  policy._reconcile = (root) => { calls.push(root); return Promise.resolve() }
  try {
    policy._alignWorkspace(wsA.toUpperCase(), true)
    policy._alignWorkspace(wsA, false)
  } finally {
    policy._reconcile = originalReconcile
    policy._alignedAt.clear()
    policy._aligning.clear()
  }
  assert.equal(calls.length, 1, 'the same workspace in another spelling shares one alignment slot')
}

// Persist-failure rollback (the fail-open guard): a save that never reached
// the disk must not leave the authorization in memory. The target is blocked
// by a regular FILE where a directory is expected, so saveSessionDirs throws
// deterministically on every platform.
{
  const rollbackDir = mktemp('dsh-session-dirs-dir-rollback-')
  const goodFile = policy._sessionDirsFile
  const blockedParent = join(home, 'blocked-parent')
  writeFileSync(blockedParent, 'not a directory', 'utf8')
  policy._sessionDirsFile = join(blockedParent, 'sandbox-allowlist-session-dirs.json')

  // (a) no record before the failed save → still none afterwards
  const failed = policy.setSessionDirs('sess-rollback', [rollbackDir], wsA)
  assert.equal(failed.ok, false, 'a persist failure is reported')
  assert.match(String(failed.error), /cannot persist/, 'the error names the persist failure')
  assert.equal(policy._sessionDirsData().sessions['sess-rollback'], undefined, 'a failed first save leaves no in-memory record')

  // (b) an existing record survives a failed replace
  policy._sessionDirsFile = goodFile
  assert.equal(policy.setSessionDirs('sess-rollback', [rollbackDir], wsA).ok, true, 'the save succeeds on a writable path')
  const beforeDirs = policy._sessionDirsData().sessions['sess-rollback'].dirs.slice()
  policy._sessionDirsFile = join(blockedParent, 'sandbox-allowlist-session-dirs.json')
  assert.equal(policy.setSessionDirs('sess-rollback', [sessionDirB], wsA).ok, false, 'the failed replace is reported')
  assert.deepEqual(policy._sessionDirsData().sessions['sess-rollback'].dirs, beforeDirs, 'the failed replace restores the previous list')

  // (c) the workspace mapping rolls back and the old root is not reconciled
  let reconcileCalls = 0
  const originalReconcile = policy._reconcile
  policy._reconcile = () => { reconcileCalls += 1; return Promise.resolve() }
  try {
    policy._rememberSessionWorkspace({ id: 'sess-rollback' }, wsB)
  } finally {
    policy._reconcile = originalReconcile
  }
  assert.equal(policy._sessionDirsData().sessions['sess-rollback'].workspaceRoot, wsA, 'the workspace mapping rolls back on a persist failure')
  assert.equal(reconcileCalls, 0, 'no reconcile is kicked for the old root after a failed persist')
  policy._sessionDirsFile = goodFile
}

console.log('3. ACL accounting covers session directories per workspace')

// The API handler is created once here (section 4 exercises it further);
// section 3 needs the state view to check the panel's merged coverage.
const api = createApiHandler(policy)

// The HTTP adapter is the panel's only network entry: exercise its boundaries
// through the registered prefix handler, not just the pure dispatcher.
{
  const makeReq = (method, url, body) => {
    const chunks = body === undefined ? [] : [Buffer.from(body, 'utf8')]
    return {
      method,
      url,
      async *[Symbol.asyncIterator]() { for (const chunk of chunks) yield chunk },
    }
  }
  const makeRes = () => {
    const captured = { statusCode: undefined, headers: {}, body: '' }
    return {
      captured,
      setHeader(name, value) { captured.headers[name] = value },
      set statusCode(value) { captured.statusCode = value },
      get statusCode() { return captured.statusCode },
      end(text) { captured.body = String(text) },
    }
  }
  const callHttp = async (method, url, body) => {
    const res = makeRes()
    await routeSpec.handler(makeReq(method, url, body), res)
    return { statusCode: res.captured.statusCode, headers: res.captured.headers, envelope: JSON.parse(res.captured.body) }
  }
  const prefix = '/sandbox-allowlist/api'

  const refused = await callHttp('GET', prefix + '/state')
  assert.equal(refused.envelope.ok, false, 'a non-POST request is refused')
  assert.equal(refused.envelope.error.code, 'bad-method', 'the refusal names the method contract')
  assert.equal(refused.statusCode, undefined, 'the adapter never sets a status (HTTP stays 200)')

  const served = await callHttp('POST', prefix + '/session-dirs', JSON.stringify({ sessionId: 'sess-a' }))
  assert.equal(served.envelope.ok, true, 'a POST is dispatched to the API handler')
  assert.equal(served.headers['content-type'], 'application/json; charset=utf-8', 'the envelope is served as JSON')

  const badJson = await callHttp('POST', prefix + '/state', '{not json')
  assert.equal(badJson.envelope.ok, false, 'invalid JSON is reported in the envelope, not thrown')
  assert.match(String(badJson.envelope.error.message), /not valid JSON/, 'the error names the parse failure')

  const tooBig = await callHttp('POST', prefix + '/session-dirs', JSON.stringify({ sessionId: 'x'.repeat(1024 * 1024 + 10) }))
  assert.equal(tooBig.envelope.ok, false, 'an oversized body is refused')
  assert.match(String(tooBig.envelope.error.message), /too large/, 'the error names the size limit')
}

// A Config removal is not a user revocation: an older manifest may still carry
// a config-removed history entry, but the panel view lists only exclusions
// (the ones the restore action can act on). Guarded by platform: the manifest
// half of the state API is served on win32 only (it answers
// platform-unsupported elsewhere, with no value to inspect).
if (process.platform === 'win32') {
  const record = policy._manifestFor(wsA)
  record.history.push({ path: 'D:\\Demo\\ConfigGone', origin: 'config-removed', revokedAt: new Date().toISOString(), fromPatterns: [] })
  record.history.push({ path: 'D:\\Demo\\UserRevoked', origin: 'excluded', revokedAt: new Date().toISOString(), fromPatterns: [] })
  const view = await api('state', { sessionCwd: wsA })
  const historyPaths = (view.value.workspaces[wsA].history || []).map((entry) => entry.path)
  assert.equal(historyPaths.includes('D:\\Demo\\ConfigGone'), false, 'a config-removed record is not shown as a revocation')
  assert.equal(historyPaths.includes('D:\\Demo\\UserRevoked'), true, 'a user exclusion stays listed (restorable)')

  // The durable registry outlives the audit history: a registry-only exclusion
  // still shows as a restorable row (never a path the policy refuses while the
  // panel hides it).
  record.excluded.push('D:\\Demo\\Durable')
  const durableView = await api('state', { sessionCwd: wsA })
  assert.ok(
    (durableView.value.workspaces[wsA].history || []).some((entry) => entry.path === 'D:\\Demo\\Durable'),
    'a registry-only exclusion is shown as a restorable row',
  )

  // Registry-only restore, end to end: the audit history is gone but the
  // exclusion is not, so the API must still restore it.
  const wildParent = mktemp('dsh-session-dirs-wild-')
  const wildChild = join(wildParent, 'child')
  mkdirSync(wildChild, { recursive: true })
  const originalWildReconcile = policy._reconcile
  policy._reconcile = () => Promise.resolve()
  let restoreEnvelope
  try {
    assert.equal(policy.setSessionDirs('sess-wild', [wildParent + '\\*'], wsA).ok, true, 'the wildcard session saves')
    record.excluded.push(wildChild)
    restoreEnvelope = await api('restore', { path: wildChild, workspace: wsA })
  } finally {
    policy._reconcile = originalWildReconcile
  }
  assert.equal(restoreEnvelope.ok, true, 'restore succeeds for a registry-only exclusion')
  assert.equal(record.excluded.includes(wildChild), false, 'restore unmarks the registry')
}

if (process.platform === 'win32') {
  // The session directories materialize ACEs under the session's workspace
  // root; the manifest records them there. The panel VIEW re-merges coverage
  // from _patternRoots at read time (collectViews), which the assertions
  // below exercise via the API state view.
  await policy._reconcileTail
  const manifest = JSON.parse(readFileSync(policy._manifestFile, 'utf8'))
  const recordA = manifest.workspaces[wsA]
  assert.ok(recordA, 'the session workspace has a manifest record')
  const grantedA = (recordA.roots || []).find((entry) => entry.path.toLowerCase() === canon(sessionDirA).toLowerCase())
  assert.ok(grantedA, 'the session directory is materialized under its workspace record')
  assert.equal(grantedA.status, 'granted', 'the materialized session directory is granted')
  // The audit mirror covers the session directories for the workspace.
  const mirror = policy._patternRoots(wsA)
  const sessionMirror = mirror.find((entry) => entry.pattern === sessionDirA)
  assert.ok(sessionMirror, 'the audit mirror covers the session directory')
  assert.ok(sessionMirror.roots.some((root) => root.toLowerCase() === canon(sessionDirA).toLowerCase()), 'the mirror expands the session directory')
  // The API view merges the coverage into the panel rows.
  const stateView = await api('state', { sessionCwd: wsA })
  const stateSlice = stateView.value.workspaces[wsA]
  const stateRow = (stateSlice.roots || []).find((entry) => entry.path.toLowerCase() === canon(sessionDirA).toLowerCase())
  assert.ok(stateRow, 'the panel view carries the session directory row')
  assert.ok((stateRow.fromPatterns || []).includes(sessionDirA), 'the panel view merges the session pattern into fromPatterns')
  // A different workspace's mirror does not carry session A's directories.
  const mirrorB = policy._patternRoots(wsB)
  assert.ok(!mirrorB.some((entry) => entry.pattern === sessionDirA), 'the other workspace mirror does not carry session A directories')
  // A session that moves its workspace root must not leave stale ACEs behind:
  // the mapping follows the new root, and the old root's reconcile reclaims
  // the directory materialized under it.
  const moveDir = mktemp('dsh-session-dirs-dir-move-')
  const saveMove = policy.setSessionDirs('sess-move', [moveDir], wsA)
  assert.equal(saveMove.ok, true, 'the moving session saves against its old workspace')
  const alignCalls = []
  const originalAlign = policy._alignWorkspace
  policy._alignWorkspace = (root, force) => { alignCalls.push({ root, force }) }
  try {
    policy._rememberSessionWorkspace({ id: 'sess-move', header: { cwd: wsB } }, wsB)
  } finally {
    policy._alignWorkspace = originalAlign
  }
  const moveRecord = policy._sessionDirsData().sessions['sess-move']
  assert.equal(moveRecord.workspaceRoot, wsB, 'the mapping follows the session to the new root')
  assert.ok(
    alignCalls.some((call) => call.force === true && canon(call.root).toLowerCase() === canon(wsB).toLowerCase()),
    'the new workspace is aligned immediately (forced)',
  )
  await policy._reconcileTail
  const moveManifest = JSON.parse(readFileSync(policy._manifestFile, 'utf8'))
  const oldRecord = moveManifest.workspaces[wsA]
  assert.ok(
    !(oldRecord.roots || []).some((entry) => entry.path.toLowerCase() === canon(moveDir).toLowerCase()),
    'the old workspace reclaims the moved session directory',
  )
} else {
  // Off win32 nothing materializes; the merge still drives the resolved roots.
  const mirror = policy._patternRoots(wsA)
  assert.ok(mirror.some((entry) => entry.pattern === sessionDirA), 'the audit mirror covers the session directory on every platform')
}

console.log('4. state API: session-dirs view/set + platform gate')

assert.ok(routeSpec, 'the state route registered on every platform (session-dirs half)')
assert.equal(routeSpec.path, '/sandbox-allowlist/api')


const viewEnvelope = await api('session-dirs', { sessionId: 'sess-a', sessionCwd: wsA })
assert.equal(viewEnvelope.ok, true, 'the session-dirs view returns an ok envelope')
assert.equal(viewEnvelope.value.sessionId, 'sess-a', 'the view carries the requested session id')
assert.deepEqual(viewEnvelope.value.dirs, [sessionDirA], 'the view carries the stored list')

// An empty / malformed session id yields an empty view, not an error.
const emptyView = await api('session-dirs', {})
assert.equal(emptyView.ok, true, 'an absent session id yields an empty view, not an error')
assert.deepEqual(emptyView.value.dirs, [], 'the empty view carries no directories')

// Payload validation.
const badSet = await api('session-dirs-set', { sessionId: '', dirs: [] })
assert.equal(badSet.ok, false, 'an empty session id is rejected')
assert.equal(badSet.error.code, 'bad-payload')
const badDirs = await api('session-dirs-set', { sessionId: 'sess-a', dirs: 'nope' })
assert.equal(badDirs.ok, false, 'a non-array dirs payload is rejected')
assert.equal(badDirs.error.code, 'bad-payload')

// The HTTP entry surfaces the policy's own refusals too (never a silent
// success): a malformed id and an over-long list come back as failures.
const badIdCharset = await api('session-dirs-set', { sessionId: 'a/b', dirs: [] })
assert.equal(badIdCharset.ok, false, 'a path-like session id is refused by the API')
assert.equal(badIdCharset.error.code, 'session-dirs-failed')
{
  const originalReconcile = policy._reconcile
  policy._reconcile = () => Promise.resolve() // isolate the cap checks from the ACL machinery
  try {
    const overCap = await api('session-dirs-set', {
      sessionId: 'sess-a',
      dirs: Array.from({ length: MAX_SESSION_DIRS + 1 }, (_, i) => join(tmpdir(), 'over-api', `dir${i}`)),
    })
    assert.equal(overCap.ok, false, 'an over-long list is refused by the API')
    assert.equal(overCap.error.code, 'session-dirs-failed')
    assert.match(String(overCap.error.message), /too many directories/, 'the API error carries the cap reason')
    const exactCap = await api('session-dirs-set', {
      sessionId: 'sess-exact',
      dirs: Array.from({ length: MAX_SESSION_DIRS }, (_, i) => join(tmpdir(), 'exact', `dir${i}`)),
    })
    assert.equal(exactCap.ok, true, 'exactly the cap is accepted')
  } finally {
    policy._reconcile = originalReconcile
  }
}

// A real save through the API: replace the list, the view refreshes.
const setEnvelope = await api('session-dirs-set', { sessionId: 'sess-a', dirs: [sessionDirA, globalDir], sessionCwd: wsA })
assert.equal(setEnvelope.ok, true, 'session-dirs-set succeeds')
assert.deepEqual(setEnvelope.value.dirs, [sessionDirA, globalDir], 'the saved list is returned normalized')
const afterSet = await api('session-dirs', { sessionId: 'sess-a' })
assert.deepEqual(afterSet.value.dirs, [sessionDirA, globalDir], 'the view reflects the saved list')

// The manifest half keeps its platform gate: off win32 it refuses, on win32
// it serves (state view shape asserted in dry-mount section 5).
if (process.platform !== 'win32') {
  const manifestRead = await api('state', {})
  assert.equal(manifestRead.ok, false, 'the manifest half refuses off win32')
  assert.equal(manifestRead.error.code, 'platform-unsupported', 'the refusal names the platform gate')
} else {
  const manifestRead = await api('state', {})
  assert.equal(manifestRead.ok, true, 'the manifest half serves on win32')
}

console.log('5. command gate context resolves the session root set')

// _commandContext is the shared "in scope" root set for the command decision
// engine. With a session it must carry the session workspace root + the
// merged roots (global + session).
const ctxA = policy._commandContext(sessionA)
assert.ok(ctxA.roots.some((root) => canon(root).toLowerCase() === canon(wsA).toLowerCase()), 'the command context carries the session workspace root')
assert.ok(ctxA.roots.some((root) => canon(root).toLowerCase() === canon(sessionDirA).toLowerCase()), 'the command context carries the session directory')
assert.ok(ctxA.roots.some((root) => canon(root).toLowerCase() === canon(globalDir).toLowerCase()), 'the command context carries the global directory')
assert.equal(ctxA.cwd, wsA, 'the command context cwd is the session workspace root')
// Without a session it falls back to the instance root + global roots.
// The context carries the session's projected mode: the escalation gate uses
// it to keep a read-only session from auto-approving writes.
assert.equal(policy._sessionMode(sessionA), policy.defaultMode, 'the session mode projects to the deployment default without an override')
assert.equal(policy._commandContext(sessionA).mode, policy.defaultMode, 'the command context carries that mode')
// strict: true turns an expansion problem into a throw (fail-fast) instead of a warn.
{
  const previous = policy.strict
  policy.strict = true
  try {
    assert.throws(() => policy.expandRoots(['relative/path']), /absolute|trusted root/, 'strict mode turns an expansion problem into a throw')
  } finally {
    policy.strict = previous
  }
}
const ctxNone = policy._commandContext()
assert.ok(ctxNone.roots.some((root) => canon(root).toLowerCase() === canon(wsA).toLowerCase()), 'the instance-root context carries the instance workspace root')
assert.ok(!ctxNone.roots.some((root) => canon(root).toLowerCase() === canon(sessionDirA).toLowerCase()), 'the instance-root context carries no session directories')

// End-to-end through the REAL gate assembly: the getContext closure injected
// into applyCommandGate must forward the session from the pre-execute event.
// (Direct _commandContext calls above bypass the closure; this dispatch proves
// the wiring actually passes the session through.)
{
  ctx.provide('tools', {})
  const captured = []
  const original = policy._commandContext
  policy._commandContext = function patched(session) {
    captured.push(session)
    return original.call(this, session)
  }
  try {
    // Re-register the gate now that `tools` is available; the effect registers
    // the pre-execute listener that calls getContext(exec.agent?.session).
    // Premise: the first registration never ran its inject callback (no `tools`
    // then), so exactly ONE listener exists here. The premise is asserted, not
    // assumed: `captured.length === 1` below fails loudly if inject semantics
    // ever change to re-run the callback (a second registration), and the
    // every() check covers every captured session rather than just the first.
    policy._registerCommandGate(ctx)
    // Wait for the inject callback instead of betting on a fixed delay.
    const injectDeadline = Date.now() + 5000
    while (captured.length === 0 && Date.now() < injectDeadline) {
      await new Promise((resolve) => setTimeout(resolve, 10))
    }
    const decision = await ctx.waterfall(ctx, 'tools/pre-execute', {
      name: 'bash',
      agent: { session: sessionA },
      arguments: { command: 'echo hello' },
    }, () => Promise.resolve({ kind: 'allow' }))
    assert.equal(captured.length, 1, 'exactly one registration ran (the premise of this block)')
    // every() rather than [0]: a duplicate registration would otherwise hide
    // half of the evidence.
    assert.ok(captured.every((session) => session === sessionA), 'the injected getContext closure forwards the event session')
    assert.ok(decision, 'the dispatch completes with a decision')
  } finally {
    policy._commandContext = original
  }
}

// A save after the session moved to another workspace reconciles the OLD root
// too, so the ACEs materialized there are reclaimed (same semantics as
// _rememberSessionWorkspace).
{
  const movedDir = mktemp('dsh-session-dirs-dir-moved-')
  const kicks = []
  const originalReconcile = policy._reconcile
  policy._reconcile = (root) => { kicks.push(root); return Promise.resolve() }
  try {
    assert.equal(policy.setSessionDirs('sess-moved', [movedDir], wsA).ok, true, 'the session saves under the first workspace')
    kicks.length = 0
    assert.equal(policy.setSessionDirs('sess-moved', [movedDir], wsB).ok, true, 'the same session saves under the second workspace')
  } finally {
    policy._reconcile = originalReconcile
  }
  if (process.platform === 'win32') {
    assert.ok(kicks.some((root) => canon(root).toLowerCase() === canon(wsB).toLowerCase()), 'the new workspace is reconciled')
    assert.ok(kicks.some((root) => canon(root).toLowerCase() === canon(wsA).toLowerCase()), 'the previous workspace is reconciled too')
  } else {
    assert.equal(kicks.length, 0, 'nothing to reconcile off win32')
  }
}

// A workspace record carrying only the durable exclusion is never pruned: the
// exclusion is authorization state, not audit residue.
{
  const pruneWs = mktemp('dsh-session-dirs-prune-ws-')
  const pruneRecord = policy._manifestFor(pruneWs)
  pruneRecord.excluded.push('D:\\Demo\\Durable')
  policy._persistGranted(pruneWs)
  const persisted = JSON.parse(readFileSync(policy._manifestFile, 'utf8'))
  assert.ok(persisted.workspaces[pruneWs], 'a record carrying only an exclusion is not pruned')
  assert.deepEqual(persisted.workspaces[pruneWs].excluded, ['D:\\Demo\\Durable'], 'the exclusion is persisted')
}

await fiber.dispose()

console.log('verify-session-dirs: all checks passed')
