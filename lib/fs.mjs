/**
 * Trusted-roots filesystem fence extension — replaces the base `fs-sandbox`
 * row (`@deepseek-ai/dsh-fs-sandbox`) so the write/edit tools honor the
 * trusted roots carried by `policy.extraRoots` (produced by policy.mjs).
 *
 * Everything else is the stock `SandboxedFileSystem`: reads pass through,
 * `read-only` denies, `danger-full-access` delegates unfenced, and the
 * workspace-write fence for workspace/temp paths is unchanged. Only the
 * denial path gains an extra containment check against the trusted roots.
 *
 * On top of that, this class also enforces the `noRead` read restriction
 * (policy.mjs): every content read whose target matches a `deny` rule is
 * refused with `FS_READ_DENIED` BEFORE any I/O —
 *
 *   - readText / streamText / readBytes (the `read` and `read_image` tools,
 *     and any future ctx.fs consumer);
 *   - editText — edit is a read-match-write whose old content is returned to
 *     the model, so a restricted file cannot be edited;
 *   - listDir — a DIRECTORY-level deny rule (a literal absolute directory or
 *     an absolute path ending in a double-star subtree, see read-deny.mjs)
 *     also refuses listing the denied directory and everything beneath it;
 *   - writeText over an EXISTING file — the stock write reads the previous
 *     content back for the diff basis and the write tool returns it as
 *     `before`, so overwriting a restricted file is refused too. Creating a
 *     brand-new file whose name matches a rule stays allowed (only reading is
 *     restricted).
 *
 * `ask` rules are NOT enforced here: they live at the pre-execute gate
 * (read-gate.mjs) where an approval can be granted; refusing again in the
 * fence would defeat the `allowed-once` approval.
 */

import { SandboxedFileSystem } from '@deepseek-ai/dsh-fs-sandbox'
import { FsError } from '@deepseek-ai/dsh-fs'
import { stat } from 'node:fs/promises'
import { dirname, sep } from 'node:path'
import { resolveNoRead } from './read-deny.mjs'
import { canonicalLenient } from './patterns.mjs'

export const name = 'dsh-sandbox-allowlist-fs'

const MISSING_CODES = new Set(['ENOENT', 'ENOTDIR'])
const isMissing = (error) => MISSING_CODES.has(error?.code)

async function statIfPresent(path) {
  try {
    return await stat(path, { bigint: true })
  } catch (error) {
    if (isMissing(error)) return undefined
    throw error
  }
}

function sameIdentity(left, right) {
  return left.dev === right.dev && left.ino === right.ino
}

/**
 * Whether `path` is `root` or lies beneath it. Lexical fast path first
 * (case-insensitive on Windows), then a filesystem-identity walk up the
 * ancestors to recognize 8.3/casing aliases — the same two-tier strategy the
 * stock fence uses.
 */
async function isPathUnder(path, root) {
  const norm = (value) => process.platform === 'win32' ? value.toLowerCase() : value
  if (norm(path) === norm(root)) return true
  const prefix = norm(root).endsWith(sep) ? norm(root) : norm(root) + sep
  if (norm(path).startsWith(prefix)) return true
  const rootInfo = await statIfPresent(root)
  if (rootInfo === undefined) return false
  let ancestor = path
  for (;;) {
    const info = await statIfPresent(ancestor)
    if (info !== undefined && sameIdentity(info, rootInfo)) return true
    const parent = dirname(ancestor)
    if (parent === ancestor) return false
    ancestor = parent
  }
}

/**
 * KI-1 compat shim (docs/issues/ki-1-session-controller-reload-race.md).
 *
 * Swapping the `fs` provider (installing, uninstalling, or toggling this
 * bundle while the client is running) makes cordis restart every surviving
 * entry that injects `fs` — `session-controller` among them. Its replacement
 * registers an Agent resolver on the long-lived `fileUploads` service right
 * from its constructor, and that registration can run before the dying
 * fiber's disposer cleared the previous resolver, so the stock registration
 * throws "file-upload: Agent resolver is already registered" and the whole
 * reload fails (ui-deliverables pends in its wake).
 *
 * Wrapping `registerAgentResolver` to drop the stale slot first makes the
 * registration idempotent: with the slot free the stock path runs unchanged;
 * when a dying registrar's disposer has not caught up, the stale entry is
 * cleared and the stock registration proceeds — that disposer is
 * identity-checked, so it neutralizes itself once the slot moves on.
 *
 * Deliberately NEVER unwrapped: disable/uninstall swap `fs` back to the
 * stock row and re-run the same race after this fiber is gone, and the
 * wrapper is semantics-preserving, so it can safely outlive the plugin.
 */
const AGENT_RESOLVER_SHIMMED = Symbol('dsh-sandbox-allowlist.agent-resolver-shim')

export function installAgentResolverShim(fileUploads) {
  if (!fileUploads || typeof fileUploads.registerAgentResolver !== 'function') return false
  if (fileUploads[AGENT_RESOLVER_SHIMMED]) return false
  const stockRegister = fileUploads.registerAgentResolver
  fileUploads[AGENT_RESOLVER_SHIMMED] = true
  fileUploads.registerAgentResolver = function (resolve) {
    if (this.agentResolver !== void 0) this.agentResolver = void 0
    return stockRegister.call(this, resolve)
  }
  return true
}

export class AllowlistFileSystem extends SandboxedFileSystem {
  // Declaring `fileUploads` injected guarantees its instance is resolved by
  // the time the constructor installs the resolver shim below — and this row
  // is the incoming `fs` provider, so cordis always activates it before
  // restarting the fs consumers (the restart the shim exists for). Nothing in
  // file-upload's own dependency chain injects `fs`, so the extra dependency
  // cannot form an activation cycle.
  static inject = [...SandboxedFileSystem.inject, 'fileUploads']

  constructor(ctx, config) {
    super(ctx, config)
    installAgentResolverShim(ctx.fileUploads)
  }

  async checkedTarget(target, sandboxPolicy) {
    // No session is available at this layer: the fallback resolves the
    // instance-root view, i.e. the GLOBAL list only. A directory authorized
    // only for the calling session is therefore refused on this fallback path
    // (fail-closed); the host passes the per-session policy on the normal path.
    const policy = sandboxPolicy ?? this.ctx.sandboxPolicy.resolve()
    const extra = policy.mode === 'workspace-write' && Array.isArray(policy.extraRoots)
      ? policy.extraRoots
      : []
    if (extra.length === 0) return super.checkedTarget(target, policy)
    try {
      return await super.checkedTarget(target, policy)
    } catch (error) {
      if (error?.code === 'FS_SANDBOX_DENIED') {
        // The stock fence refused: give the trusted roots a chance, but only
        // under workspace-write (trusted roots are a workspace-write feature).
        const fresh = await this.resolve(target.displayPath)
        for (const root of extra) {
          if (await isPathUnder(fresh.targetKey, root)) return fresh
        }
      }
      throw error
    }
  }

  /**
   * First `deny` noRead rule matching `target` (fs layer enforces deny rules
   * only — see the module docs), or `undefined`. Rules ride the resolved
   * sandbox policy (`policy.noReadRules`, attached by policy.mjs).
   *
   * The resolution here carries no session, so it reflects the instance-root
   * view (the deployment default mode). A session that is stricter than the
   * default does not add read restrictions through this path; that boundary is
   * documented in the permission-rules guide rather than silently assumed.
   */
  _noReadRules() {
    const service = this.ctx.sandboxPolicy
    // Prefer the side-effect-free projection: resolve() runs the alignment
    // and can materialize ACEs, i.e. a READ would write to disk. The fallback
    // still resolves: returning [] on a host without the projection would
    // silently DISABLE the restrictions (fail open), the worse failure.
    if (typeof service?.peekNoReadRules === 'function') return service.peekNoReadRules()
    const policy = service.resolve()
    return Array.isArray(policy?.noReadRules) ? policy.noReadRules : []
  }

  _noReadDeny(target) {
    if (target === null || target === undefined) return undefined
    const rules = this._noReadRules()
    if (rules.length === 0) return undefined
    // Match BOTH the display spelling and the canonical target key. `resolve`
    // realpaths the deepest existing ancestor, so the key closes 8.3 short
    // names, junctions and `\\?\` aliases that the display path can hide.
    const labels = []
    if (typeof target === 'string') labels.push(target)
    else {
      if (typeof target.displayPath === 'string') labels.push(target.displayPath)
      if (typeof target.targetKey === 'string' && target.targetKey !== target.displayPath) labels.push(target.targetKey)
    }
    // Extended-length spellings name the same file: check the stripped form too.
    for (const label of [...labels]) {
      if (/^\\\\\?\\UNC\\/iu.test(label)) labels.push(`\\\\${label.slice(8)}`)
      else if (/^\\\\\?\\/u.test(label)) labels.push(label.slice(4))
    }
    for (const label of labels) {
      const hit = resolveNoRead(rules, label)
      if (hit !== null && hit !== undefined && hit.action === 'deny') return hit
    }
    return undefined
  }

  /** Refuse the operation when a deny rule matches (throws FS_READ_DENIED). */
  _assertReadAllowed(target, operation) {
    const hit = this._noReadDeny(target)
    if (hit !== undefined) {
      throw new FsError(
        `cannot ${operation} "${target?.displayPath ?? target}": file access denied by the sandbox-allowlist noRead rule "${hit.pattern}"`,
        'FS_READ_DENIED',
      )
    }
  }

  async readText(target, signal) {
    this._assertReadAllowed(target, 'read')
    return super.readText(target, signal)
  }

  streamText(target, signal) {
    this._assertReadAllowed(target, 'read')
    return super.streamText(target, signal)
  }

  async readBytes(target, signal, maxBytes) {
    this._assertReadAllowed(target, 'read')
    return super.readBytes(target, signal, maxBytes)
  }

  async listDir(target, signal) {
    // Directory-level deny rules refuse listing the directory itself and any
    // directory beneath a denied anchor.
    this._assertReadAllowed(target, 'list')
    return super.listDir(target, signal)
  }

  async editText(target, edit, expected, signal, sandboxPolicy) {
    // Edit is a read-match-write that returns the old content — a restricted
    // file must not be editable. The write fence still applies via super.
    this._assertReadAllowed(target, 'edit')
    return super.editText(target, edit, expected, signal, sandboxPolicy)
  }

  async writeText(target, content, expected, signal, sandboxPolicy) {
    const hit = this._noReadDeny(target)
    if (hit !== undefined) {
      // Refuse only when the target already exists: the stock write would
      // read its previous content back for the diff basis (the write tool
      // returns it as `before`). A brand-new file of a restricted format may
      // still be created — only reading is restricted.
      // Same dual shape _noReadDeny accepts (object or plain string). A
      // plain-string target is not canonical: resolve it once so the existence
      // check and the parent check below judge the same absolute path.
      const rawKey = typeof target === 'string' ? target : target?.targetKey
      const key = typeof rawKey === 'string' && rawKey.length > 0 ? canonicalLenient(rawKey) : rawKey
      const info = await statIfPresent(key)
      if (info !== undefined) {
        throw new FsError(
          `cannot write "${target?.displayPath ?? target}": its existing content is protected by the sandbox-allowlist noRead rule "${hit.pattern}" (overwriting requires reading it first)`,
          'FS_READ_DENIED',
        )
      }
      // A brand-new file is exempt only from FILE-NAME rules: writing it under
      // a denied DIRECTORY would hide it in a subtree whose listing is already
      // refused. Check the parent path (a name rule matching the parent's own
      // name is conservatively refused too).
      const rules = this._noReadRules()
      if (typeof key !== 'string' || key.length === 0) {
        // Without the canonical key the parent cannot be judged: refuse the
        // new-file exemption rather than fall back to a relative dirname.
        throw new FsError(`cannot write "${target?.displayPath ?? target}": the target path could not be resolved`, 'FS_READ_DENIED')
      }
      const parentPath = dirname(key)
      const parentHit = rules.length > 0 ? resolveNoRead(rules, parentPath) : null
      if (parentHit !== null && parentHit !== undefined && parentHit.action === 'deny') {
        throw new FsError(
          `cannot write "${target?.displayPath ?? target}": its directory is protected by the sandbox-allowlist noRead rule "${parentHit.pattern}"`,
          'FS_READ_DENIED',
        )
      }
    }
    return super.writeText(target, content, expected, signal, sandboxPolicy)
  }
}

export default AllowlistFileSystem
