/**
 * Session-facing authorization state — the host half of the session panel
 * (M1-05). Data channel: the self-built host route with the unified envelope
 * (the dsh-jenkins-proven path — knowledge note「Host↔Client 数据通道」§2:
 * the official wire domains are unstable; a prefix route over plain POST +
 * `{ ok, value }` JSON, HTTP always 200, is the stable contract).
 *
 *   - POST /sandbox-allowlist/api/state    → full view
 *     `{ supported, current, workspaces: { [root]: { sid, updatedAt,
 *     roots[], pendingRevoke[], history[] } } }`; `current` resolves the
 *     caller's session workspace when the client could see one (optional
 *     `sessionCwd` in the body), so the panel defaults to the workspace the
 *     user is actually in.
 *   - POST /sandbox-allowlist/api/session-dirs → the calling session's own
 *     directory list and merged view: `{ sessionId, dirs, workspaceRoot,
 *     mergedPatterns, mergedCount }`. Cross-platform: the
 *     per-session layer is not an ACE-manifest concern.
 *   - POST /sandbox-allowlist/api/session-dirs-set { sessionId, dirs,
 *     workspace? } — save the session's directory list (normalized,
 *     persisted to the session-dirs sidecar, ACL reconcile kicked on win32).
 *     Returns the refreshed session-dirs view.
 *   - POST /sandbox-allowlist/api/revoke   { path, workspace? } — exclude →
 *     the reconcile strips the ACE (success → history, failure →
 *     pendingRevoke).
 *   - POST /sandbox-allowlist/api/restore  { path, workspace? } — include
 *     again → re-materialize (fresh grantedAt).
 *   - POST /sandbox-allowlist/api/grant    { path, workspace? } — manual
 *     re-grant of a failed root (the panel's 重试授权 action).
 *   Actions return the refreshed full view so the panel re-renders without a
 *   second round trip. `workspace` defaults to the caller's session workspace
 *   (resolved as above), then this instance's workspace root.
 *
 * Platform gate: the prefix route is registered on EVERY platform. The
 * MANIFEST half (state / revoke / restore / grant) is SERVED on win32 only:
 * the state it exposes is the Windows ACE manifest, and on Linux/macOS grants
 * live inside the per-command bwrap mounts / Seatbelt profiles and die with
 * the process. Elsewhere the handler answers those methods with a
 * platform-unsupported envelope (the route itself still exists). The
 * SESSION-DIRS half is served everywhere: the per-session directory layer is
 * config state, not ACE state. The client probes session-dirs to decide
 * whether the session panel entry exists, so the entry appears everywhere the
 * layer works.
 *
 * Error envelope codes: bad-method / bad-payload / unknown-workspace /
 * unknown-path / not-found / platform-unsupported / reconcile-failed /
 * session-dirs-failed / internal (the adapter's last-resort catch; the client
 * degrades on platform-unsupported and falls back to a generic failure message
 * for the rest).
 *
 * Trust boundary of the SESSION-DIRS half: the route is served by the local DSH
 * web server under the host's authentication, and it does NOT bind
 * `sessionId` to the caller's session (an HTTP handler has no session
 * identity). Anything able to call this API can read or extend another
 * session's directory list, exactly as it could edit the sidecar or the
 * profile patch file on disk. The sandbox protects the AGENT's file access; it
 * is not a boundary between processes of the same user.
 *
 * Degradation: `ctx.webServer` is a composition fact — absent (headless) the
 * registration is skipped with a one-time warn; never left pending. The
 * registration runs through `ctx.effect` so a reload disposes the previous
 * round instead of failing the next activation with duplicates. Runtime data
 * never enters Config; the exclusion flag lives in the manifest sidecar.
 */

import { realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { comparablePath } from './patterns.mjs'

/** The route prefix (self-built API namespace, plugin-prefixed). */
export const STATE_API_PREFIX = '/sandbox-allowlist/api'

const MAX_BODY_BYTES = 1024 * 1024
const ENDPOINT_RE = /^[A-Za-z0-9_$.-]+$/

/** Canonical form of a filesystem path (realpath when it exists). */
function canonical(path) {
  try {
    return resolve(realpathSync.native(path))
  } catch {
    return resolve(path)
  }
}

/**
 * Wire the state API routes for one policy instance.
 *
 * `webServer` is accessed through `ctx.inject` (lazy wait), NOT by declaring
 * it in the row's inject list: the policy row is core sandbox infra and must
 * never stay pending on a web-only service in headless compositions. When
 * the service never arrives (headless), the callback simply never fires.
 * @param ctx - the plugin's cordis context.
 * @param policy - the AllowlistPolicyService instance (view source + action
 *   target: {@link manifestSliceAll}/{@link setRootExcluded}/{@link retryGrant}).
 */
export function applyStateRoutes(ctx, policy) {
  // The prefix route is registered on EVERY platform: the session-dirs half
  // (view / set) is cross-platform config state. The manifest half (state /
  // revoke / restore / grant) answers with a `platform-unsupported` envelope
  // off win32 — there is no ACE manifest to serve there (see the platform
  // gate inside createApiHandler).
  // One dispatch instance for every request: it closes over the policy only.
  const dispatch = createApiHandler(policy)
  try {
    ctx.inject(['webServer'], (scope) => {
      // The catch must live INSIDE the callback: a throw here escapes
      // ctx.inject and would abort the constructor, leaving the plugin
      // pending — degrade to a warning instead.
      try {
        scope.effect(() => scope.webServer.register({
          kind: 'prefix',
          path: STATE_API_PREFIX,
          handler: (req, res) => handleRequest(dispatch, req, res),
        }), 'sandbox-allowlist: api routes')
      } catch (error) {
        policy._warn(`state panel registration skipped: ${String(error)}`)
      }
    })
  } catch (error) {
    policy._warn(`state panel registration skipped: ${String(error)}`)
  }
}

/**
 * The method dispatch table, exposed separately from the HTTP adapter so
 * tests (dry-mount) drive it without fake req/res streams.
 * @param policy - the policy instance backing the views/actions.
 * @returns `async (method, body) => envelope` — `{ ok, value }` or
 *   `{ ok: false, error: { code, message, details } }`.
 */
export function createApiHandler(policy) {
  return async function dispatch(method, body) {
    if (typeof method !== 'string' || !ENDPOINT_RE.test(method)) {
      return errorEnvelope('bad-method', `method must match ${ENDPOINT_RE.source}`, { method })
    }
    // Session-dirs half: cross-platform (config state, not ACE state).
    if (method === 'session-dirs') {
      return okEnvelope(sessionDirsView(policy, body ?? {}))
    }
    if (method === 'session-dirs-set') {
      return sessionDirsSet(policy, body ?? {})
    }
    // Unknown methods are a caller bug on every platform: answer bad-method
    // before the platform gate, so a typo is never disguised as a platform
    // boundary (the client would render the platform note instead of an error).
    if (!['state', 'revoke', 'restore', 'grant'].includes(method)) {
      return errorEnvelope('bad-method', `unknown method "${method}" (state | revoke | restore | grant)`, { method })
    }
    // Manifest half: Windows ACE state only. Off win32 there is no manifest
    // to serve — answer with an explicit platform-unsupported envelope so
    // the client degrades to the session-dirs half instead of a raw failure.
    if (process.platform !== 'win32') {
      return errorEnvelope('platform-unsupported', 'the authorization manifest is served on Windows only', { method })
    }
    if (method === 'state') {
      return okEnvelope(collectViews(policy, body ?? {}))
    }
    const path = body?.path
    if (typeof path !== 'string' || path.length === 0) {
      return errorEnvelope('bad-payload', 'body.path must be a non-empty string', { path })
    }
    const all = policy.manifestSliceAll()
    const workspaceRoot = resolveWorkspaceArg(all, body)
    if (!Object.prototype.hasOwnProperty.call(all.workspaces, workspaceRoot)) {
      return errorEnvelope('unknown-workspace', `"${workspaceRoot}" has no recorded grants manifest`, { workspace: workspaceRoot })
    }
    // The path must hit the workspace's manifest — the panel only ever offers
    // records from the view, so a foreign path is a caller bug, not a revoke.
    const slice = all.workspaces[workspaceRoot]
    // Canonicalize before comparing: a trailing separator or a different separator
    // direction from the caller must not miss the recorded entry (resolve keeps
    // the drive root intact, so `D:\` is not folded into `D:`).
    const canonicalArg = canonical(path)
    const key = comparablePath(canonicalArg)
    const known = [...slice.roots, ...slice.pendingRevoke, ...slice.history]
      .some((entry) => comparablePath(entry.path) === key)
      // The durable exclusion registry outlives the audit history: a path whose
      // history entry was evicted is still a real revoked root of this workspace.
      || (Array.isArray(slice.excluded) ? slice.excluded : []).some((entry) => comparablePath(entry) === key)
    if (!known) {
      return errorEnvelope('unknown-path', `"${path}" is not a recorded root of workspace "${workspaceRoot}"`, { path, workspace: workspaceRoot })
    }
    let result
    // Hand the SAME canonical spelling the `known` check used: the manifest stores
    // canonical paths, so passing the caller's raw spelling would pass the check
    // and then miss the record (`not-found` for a row the panel just showed).
    if (method === 'revoke') result = policy.setRootExcluded(workspaceRoot, canonicalArg, true)
    else if (method === 'restore') result = policy.setRootExcluded(workspaceRoot, canonicalArg, false)
    else result = policy.retryGrant(workspaceRoot, canonicalArg) // the whitelist above leaves only 'grant'
    if (!result.ok) {
      return errorEnvelope('not-found', result.error ?? 'no manifest record for this path', { path, workspace: workspaceRoot })
    }
    try {
      if (result.done) await result.done // the exclusion reconcile (strip / re-materialize) settled
    } catch (error) {
      return errorEnvelope('reconcile-failed', String(error?.message ?? error), { path, workspace: workspaceRoot })
    }
    return okEnvelope(collectViews(policy, body))
  }
}

/** HTTP adapter: prefix route handler over raw req/res (jenkins-proven shape). */
async function handleRequest(dispatch, req, res) {
  try {
    const url = new URL(req.url ?? '/', 'http://localhost')
    const method = url.pathname.slice(STATE_API_PREFIX.length).replace(/^\/+|\/+$/g, '')
    if (req.method !== 'POST') {
      writeJson(res, errorEnvelope('bad-method', `only POST is supported (got ${req.method ?? '?'})`, { method: req.method }))
      return
    }
    const body = await readJsonBody(req)
    const envelope = await dispatch(method, body)
    writeJson(res, envelope)
  } catch (error) {
    writeJson(res, errorEnvelope('internal', String(error?.message ?? error)))
  }
}

function writeJson(res, payload) {
  res.setHeader('content-type', 'application/json; charset=utf-8')
  res.end(JSON.stringify(payload))
}

async function readJsonBody(req) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > MAX_BODY_BYTES) throw new Error('request body too large')
    chunks.push(chunk)
  }
  const text = Buffer.concat(chunks).toString('utf8').trim()
  if (text.length === 0) return {}
  try {
    const parsed = JSON.parse(text)
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    throw new Error('request body is not valid JSON')
  }
}

/** Resolve the workspace argument: explicit → sessionCwd match → instance root.
 * The explicit spelling is canonicalized first, like every other workspace
 * hint: the manifest is keyed by canonical roots, so a raw spelling would
 * otherwise miss the key and land on `unknown-workspace`. */
function resolveWorkspaceArg(all, body) {
  if (typeof body?.workspace === 'string' && body.workspace.length > 0) {
    const key = comparablePath(canonical(body.workspace))
    const match = Object.keys(all.workspaces).find((root) => comparablePath(root) === key)
    return match ?? canonical(body.workspace)
  }
  return resolveCurrentRoot(all, body)
}

/** `current`: the caller's session workspace when it matches a manifest key,
 * else this instance's workspace root (the client falls back to a
 * most-recently-updated heuristic when this one is not the session's). */
function resolveCurrentRoot(all, body) {
  if (typeof body?.sessionCwd === 'string' && body.sessionCwd.length > 0) {
    const key = comparablePath(canonical(body.sessionCwd))
    const match = Object.keys(all.workspaces).find((root) => comparablePath(root) === key)
    if (match !== undefined) return match
  }
  return all.current
}

/** The full view: every workspace's slice with live fromPatterns merged. */
function collectViews(policy, body) {
  const all = policy.manifestSliceAll()
  // Coverage is computed PER WORKSPACE: a session-granted root must name its
  // covering pattern (global or session) in the panel row, and a session's
  // directories belong to the workspace root they materialized under.
  const coveringOf = (workspaceRoot) => {
    // Expand once per workspace, not once per row: the panel polls this view
    // every 5s and each expansion walks the filesystem.
    const patternRoots = policy._patternRoots(workspaceRoot)
    return (path) => {
      const key = comparablePath(path)
      return patternRoots
        .filter(({ roots }) => roots.some((root) => comparablePath(root) === key))
        .map(({ pattern }) => pattern)
    }
  }
  for (const [workspaceRoot, slice] of Object.entries(all.workspaces)) {
    const covering = coveringOf(workspaceRoot)
    for (const entry of slice.roots) entry.fromPatterns = covering(entry.path)
    for (const entry of slice.pendingRevoke) entry.fromPatterns = covering(entry.path)
    // The panel lists user revocations (restorable). A Config removal is not a
    // revocation, and newer manifests do not archive one, but an older manifest
    // may still carry a config-removed entry: keep it out of the view.
    slice.history = slice.history.filter((entry) => entry.origin === 'excluded')
    // Same reason: surface a registry-only exclusion as a restorable row, so
    // the panel can never show a path as "not there" while the policy still
    // refuses to grant it.
    const carried = new Set([
      ...slice.roots.map((entry) => comparablePath(entry.path)),
      ...slice.pendingRevoke.map((entry) => comparablePath(entry.path)),
      ...slice.history.map((entry) => comparablePath(entry.path)),
    ])
    for (const entry of Array.isArray(slice.excluded) ? slice.excluded : []) {
      const key = comparablePath(entry)
      if (carried.has(key)) continue
      carried.add(key)
      slice.history.push({ path: entry, revokedAt: null, origin: 'excluded', fromPatterns: covering(entry) })
    }
  }
  return { supported: true, current: resolveCurrentRoot(all, body), workspaces: all.workspaces }
}

/**
 * The session-dirs view for one request. The session id comes from the
 * body (the client knows its own session id); an absent or malformed id
 * yields an empty view rather than an error — the panel renders an empty
 * editor state, which is honest for a session that carries no directories.
 * @param policy - the policy instance (view source).
 * @param body - the request body (`sessionId`, optional `sessionCwd`).
 * @returns the view object (see AllowlistPolicyService.sessionDirsView).
 */
function sessionDirsView(policy, body) {
  const sessionId = body?.sessionId
  const sessionCwd = typeof body?.sessionCwd === 'string' && body.sessionCwd.length > 0 ? canonical(body.sessionCwd) : undefined
  return policy.sessionDirsView(typeof sessionId === 'string' ? sessionId : '', sessionCwd)
}

/**
 * The session-dirs-set action: validates the payload shape, resolves the
 * workspace root hint from the caller's session cwd when given, and saves
 * through the policy service. Returns the refreshed view on success or an
 * error envelope on any rejection (bad session id, bad payload, persist
 * failure).
 * @param policy - the policy instance (action target).
 * @param body - `{ sessionId, dirs, workspace?, sessionCwd? }`.
 * @returns `{ ok, value }` or `{ ok: false, error }`.
 */
function sessionDirsSet(policy, body) {
  const sessionId = body?.sessionId
  if (typeof sessionId !== 'string' || sessionId.length === 0) {
    return errorEnvelope('bad-payload', 'body.sessionId must be a non-empty string', { sessionId })
  }
  if (!Array.isArray(body?.dirs)) {
    return errorEnvelope('bad-payload', 'body.dirs must be an array of directory patterns', { dirs: body?.dirs })
  }
  // workspace hint: explicit arg, else the caller's session cwd (the root
  // the session resolves under), else omitted (the stored mapping stands).
  // Both hints are canonicalized: the manifest is keyed by canonical roots, and
  // a raw spelling would create a SECOND record for the same physical
  // workspace (ACE accounting under the wrong key).
  let workspaceRoot = typeof body?.workspace === 'string' && body.workspace.length > 0 ? canonical(body.workspace) : null
  if (workspaceRoot === null && typeof body?.sessionCwd === 'string' && body.sessionCwd.length > 0) {
    workspaceRoot = canonical(body.sessionCwd)
  }
  const result = policy.setSessionDirs(sessionId, body.dirs, workspaceRoot)
  if (!result.ok) {
    return errorEnvelope('session-dirs-failed', result.error ?? 'cannot save session directories', { sessionId })
  }
  return okEnvelope(result.view)
}

const okEnvelope = (value) => ({ ok: true, value })
const errorEnvelope = (code, message, details) => ({ ok: false, error: { code, message, details } })
