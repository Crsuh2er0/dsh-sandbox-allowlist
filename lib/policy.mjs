/**
 * Sandbox-allowlist policy extension — replaces the base `sandbox-policy`
 * row (`@deepseek-ai/dsh-sandbox-policy`).
 *
 * What it adds on top of the stock `SandboxPolicyService`:
 *   1. An `allowedDirs` setting (wildcard patterns, see patterns.mjs) that
 *      expands to concrete canonical roots on each `resolve()` (TTL cached),
 *      carried as `policy.extraRoots`. These are the directories whose
 *      modification the sandbox authorizes OUTSIDE the workspace.
 *   2. The rules come from this row's `Config` alone: `static Config` is the
 *      Schemastery schema the settings page projects its form from (the
 *      namespace is the Loader entry id, the field descriptions carry the
 *      warning copy). Saving the form makes the Loader reconcile the entry
 *      and re-apply this plugin with the merged config, so every rule read is
 *      a plain `this.*` read — there is no namespace registration and no live
 *      watch of our own.
 *      Every registration this plugin makes (prompt contexts, the two
 *      `tools/pre-execute` gates, the `approval/request` gate, the settings
 *      presentation policy) goes through `ctx.effect`, so the reload disposes
 *      the previous round instead of failing the next activation with a
 *      duplicate registration.
 *   3. Windows ACL materialization: for every workspace root, the workspace
 *      write SID's inheritable Write ACE is added to each allowed root's
 *      DACL, so confined CLI children (which carry that SID in their
 *      WRITE_RESTRICTED token) can write there without escalation. This is
 *      the "caller-owned DACL / grant reuse" pattern the sandbox seam
 *      documents. Grants are STANDING and tracked in a durable manifest
 *      (grant-manifest.mjs); removing a directory from the allowlist
 *      triggers an automatic reconcile that reclaims (removes) the ACE it
 *      previously materialized — Windows revocation is therefore complete
 *      and needs no manual cleanup (acl-revoke.mjs).
 *   4. A model-facing prompt context section so the agent knows which
 *      out-of-workspace roots are writable.
 *   5. A `noRead` read-restriction list (file-name/full-path patterns with
 *      `deny`/`ask` actions): the compiled rules ride `policy.noReadRules`,
 *      the fs fence (fs.mjs) hard-enforces `deny` on every content read, the
 *      pre-execute gate (read-gate.mjs) decides deny/ask for the read /
 *      read_image / edit tools, and a second prompt context section tells the
 *      agent which reads are restricted. There is no `allow` action — stock
 *      dsh already permits reading, so an explicit allow would be a no-op.
 *
 * The fs fence (`fs.mjs`) and the Linux provider (`provider.mjs`) consume the
 * same `policy.extraRoots`, so the CLI and the write/edit tools never drift.
 *
 * Linux/macOS: ACE materialization and reclamation are no-ops (guarded by a
 * conditional dynamic import, so the win32/koffi module is never loaded
 * there); the bwrap/landlock/seatbelt extension lives in provider.mjs.
 */

import z from '@deepseek-ai/schemastery'
import { SandboxPolicyService } from '@deepseek-ai/dsh-sandbox-policy'
import { canonicalPath } from '@deepseek-ai/dsh-sandbox'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { canonicalLenient, comparablePath, dirPatternIssue, expandTrustedRoots, pathUnderDirectory } from './patterns.mjs'
import { COMMAND_ACTIONS, DEFAULT_ESCALATION_MODE, ESCALATION_MODES, SHELL_TOOLS } from './command-rules.mjs'
import { apply as applyCommandGate } from './command-gate.mjs'
import { apply as applyApprovalGate } from './command-approval-gate.mjs'
import { CommandAudit, ProposalStore, describeProposal } from './command-audit.mjs'
import { makeScriptExpander } from './command-expand.mjs'
import { isAutoSession } from './preset.mjs'
import { NO_READ_ACTIONS, compileNoReadRules, noReadRuleIssues, resolveNoRead } from './read-deny.mjs'
import { apply as applyReadGate } from './read-gate.mjs'
import {
  manifestPath,
  loadManifest,
  saveManifest,
  workspaceRecord,
  rootEntryAt,
  ensureRootEntry,
  removeRootEntry,
  activeEntries,
  isExcludedPath,
  diffGrantedV2,
  refreshFromPatterns,
  moveRootToHistory,
  pushHistory,
  enterPendingRevoke,
  dropPendingRevoke,
  markExcluded,
  unmarkExcluded,
  emptyWorkspaceRecord,
} from './grant-manifest.mjs'
import { revokeWriteAces } from './acl-revoke.mjs'
import { applyStateRoutes } from './state-routes.mjs'
import {
  sessionDirsPath,
  MAX_SESSION_DIRS,
  loadSessionDirs,
  saveSessionDirs,
  getSessionDirs,
  setSessionDirs as storeSessionDirs,
  sessionDirsForWorkspace,
  isValidSessionId,
  removeSessionRecord,
  defineSessionRecord,
} from './session-dirs.mjs'

export const name = 'dsh-sandbox-allowlist-policy'

/**
 * Minimum interval between two Config→ACL alignments of the same workspace.
 * The alignment runs when a session builds its model prompt (the user sent a
 * message there); the pass is cheap when nothing changed, but not free, and it
 * spawns PowerShell whenever the wanted set actually moved.
 */
const ALIGN_INTERVAL_MS = 15_000

/** Entries kept in the expansion LRU (a handful of live pattern lists). */
const EXPAND_CACHE_LIMIT = 8

/**
 * Canonical key for the alignment maps (throttle + in-flight). The same
 * physical workspace can arrive with different spellings (case, separators,
 * symlinked ancestor, session cwd vs. resolved root); one key form keeps them
 * in one slot and stops _reconcileNow from creating a duplicate manifest
 * record. Falls back to the raw spelling when the path cannot resolve.
 * @param workspaceRoot - a workspace root as reported by the host or the base class.
 * @returns the canonical key.
 */
function alignmentKey(workspaceRoot) {
  try { return canonicalPath(workspaceRoot) } catch { return workspaceRoot }
}

/**
 * Whether two workspace roots name the same physical directory (canonical
 * spelling, case/separator folded). Used wherever a root is COMPARED instead
 * of used as a map key.
 */
function sameWorkspaceRoot(left, right) {
  if (typeof left !== 'string') return false
  const canon = (value) => {
    try { return comparablePath(canonicalPath(value)) } catch { return comparablePath(value) }
  }
  return canon(left) === canon(right)
}

/**
 * Prompt-context order for this plugin's two context sections, derived from
 * the official `SANDBOX_POLICY` placement constant (dsh ≥ 0.1.5 exposes
 * `systemPrompt.getContextOrder`) plus an offset. Deriving instead of
 * hard-coding 111/112 keeps the sections pinned next to the sandbox-policy
 * block even if the official order table shifts. Hosts older than 0.1.5 lack
 * the accessor; they fall back to the 0.1.1 `SANDBOX_POLICY` value (110).
 * @param systemPrompt - the injected `systemPrompt` service scope.
 * @param offset - 1 for the writable-roots section, 2 for the noRead section.
 * @returns the numeric order to pass to `context()`.
 */
function contextOrderFor(systemPrompt, offset) {
  const base = typeof systemPrompt?.getContextOrder === 'function'
    ? systemPrompt.getContextOrder('SANDBOX_POLICY')
    : undefined
  return (Number.isFinite(base) ? base : 110) + offset
}

/**
 * Render the `sandbox:allowlist` section text. The historical text inlined
 * EVERY expanded root: wildcard patterns snapshot the filesystem (up to 1024
 * directories at depth 16) and the JSON dump rode in every prompt rebuild —
 * issue #13. The boundary SHAPE is what the model actually needs, so the
 * section ALWAYS renders the configured patterns plus the matched count:
 * constant token cost at any expansion size, small configs included. The
 * count comes from `_effectiveRoots` (excluded/revoked roots filtered out),
 * so it never overstates the writable set. Exported for direct unit testing
 * (test.mjs already imports this module wholesale).
 * @param options - `{ patterns?, roots? }` — the configured patterns and the
 *   effective roots (see `_registerTrustedRootsContext`).
 * @returns the section text, or `''` when there is nothing to announce
 *   (empty roots; the host skips empty sections).
 */
export function renderRootsContext({ patterns = [], roots = [] } = {}) {
  if (!Array.isArray(roots) || roots.length === 0) return ''
  const noun = roots.length === 1 ? 'directory' : 'directories'
  const shape = Array.isArray(patterns) ? patterns : []
  return `Sandbox-authorized writable roots extend the workspace-write boundary outside the session workspace: patterns ${JSON.stringify(shape)} currently match ${roots.length} ${noun}.`
    + ' Writes inside these directories or their subtrees need no approval; anywhere else outside the workspace is denied by the sandbox, and a retry with sandbox_permissions is decided by the command rules and the escalation setting (it may be auto-approved, or it may prompt the user).'
}

/**
 * Loader entry id of this plugin's row (`cordis.patch.yml`). It is also the
 * settings namespace the form lives under: dsh 0.2.0 keys settings forms by
 * profile entry id, and the schema comes from this row's `static Config`.
 */
export const SETTINGS_ENTRY_ID = 'sandbox-allowlist-policy'

/** Warning copy shown in the settings UI (carried by the schema descriptions). */
export const WARNING_COPY = [
  '⚠️ 安全警示：以下目录是「沙箱授权目录」——沙箱内的 AI 代理被授权在这些目录'
  + '（工作区之外）执行修改操作，无需审批。',
  '请只添加你完全信任的目录；目录必须已存在且归当前用户所有。',
  '支持通配符：D:\\Shared\\**（子树）、D:\\Data\\*（一级子目录）、D:\\Archive\\202?（单字符）。',
  '撤销授权请删除对应条目（Windows 上此前授予目录的写权限会在撤销时自动回收，无需手工清理）。',
  // The settings form is rendered by the host from this schema, and the host
  // locale is not available here, so the English summary rides in the same
  // string: an English-only reader must still see the security warning.
  'English: these are sandbox-authorized directories — the AI agent inside the sandbox may modify files there (outside the workspace) without approval. Add only directories you fully trust; they must exist and be owned by the current user. Wildcards: D:\\Shared\\** (subtree), D:\\Data\\* (one level), D:\\Archive\\202? (single character). Removing an entry revokes the grant (previously granted write ACEs are reclaimed automatically on Windows).',
].join(' ')

/**
 * One command allow-list rule: a whole-command `pattern` glob (opencode /
 * Claude-Code style) plus an action. A compound command is judged per
 * statement, so `git status*` allows `git status && git log` only for the
 * first half. The LAST matching rule wins.
 */
export const CommandRuleSchema = z.object({
  tool: z.union([...SHELL_TOOLS]).required(false)
    .description('Shell tool this rule applies to (bash, pwsh). Omitted ⇒ applies to every shell tool.'),
  pattern: z.string().required()
    .description('Whole-command pattern, e.g. `git *`, `git status*`, `rm -rf *`. Supports `*` (any run of characters) and `?` (exactly one). The program token is matched after normalizing (path, quotes and `.exe`-style suffixes stripped), so `git *` also matches a quoted full path to git.exe. Program names match case-insensitively on Windows only (POSIX is case-sensitive); argument case is significant, so `git branch -d *` does NOT match `git branch -D`.'),
  action: z.union([...COMMAND_ACTIONS]).required()
    .description('allow: run without an approval prompt, AND a sandbox escalation for this shape is auto-approved too (the command may run OUTSIDE the sandbox); ask: prompt; deny: block.'),
})

/**
 * The `commands` section of the `sandbox-allowlist` settings: a rule list,
 * the action used when no rule matches, and the escalation/baseline knobs.
 */
export const CommandSettingsSchema = z.object({
  default: z.union([...COMMAND_ACTIONS, 'delegate']).required(false)
    .description('Action when no rule matches. `delegate` (default) keeps the current downstream behavior (stock approval/ask); allow/ask/deny override it.'),
  rules: z.array(CommandRuleSchema).default([])
    .description('Command allow-list rules. Evaluated in order; the last matching rule wins. Commands are split into statements and each is judged on its own, so a narrow pattern like `git status*` can allow `git status` while `git push*` asks.'),
  escalation: z.union([...ESCALATION_MODES]).required(false)
    .description(`Experimental. Controls whether a sandbox ESCALATION — the retry that runs a command outside the sandbox after it was refused inside — may be approved without a prompt. \`${DEFAULT_ESCALATION_MODE}\` (default): auto-approve when every statement is covered by an \`allow\` rule (which carries the escalation grant) or is a benign capability class (read-only, or a write whose targets stay inside the workspace and the authorized directories); everything else (interpreters, network, package managers, unknown programs, unresolved structures) still prompts the user. \`never\`: always prompt.`),
  baseline: z.boolean().required(false)
    .description('Built-in capability baseline (default true). When on, read-only commands — and commands writing only inside the workspace/authorized directories — run without an approval prompt even with no matching rule, and their escalations may be auto-approved (see `escalation`). When off there is no such built-in list: only your rules decide, and unmatched statements fall back to `default`.'),
})

/** Warning copy shown for the 禁读 (noRead) rules in the settings UI. */
export const NO_READ_COPY = [
  '⚠️ 禁读规则：命中清单的文件将被限制读取——read / read_image / edit 直接拒绝，'
  + 'write 覆盖已存在文件（需先读旧内容）也被拒绝，新建同名文件仍允许。',
  '每条规则 action 只提供 deny / ask，不提供 allow：官方默认本就允许读，显式 allow 是无意义的空操作。',
  '三种模式：① 不含路径分隔符 ⇒ 按文件名匹配任意目录深度：`*.pem`、`.env*`、`id_rsa*`；'
  + '② 含分隔符与通配符 ⇒ 按完整路径匹配：`D:\\Vault\\**\\*.key`；'
  + '③ 含分隔符但无通配符的绝对路径（如 `D:\\Vault` 或 `D:\\Vault/**`）⇒ 目录级：整棵子树禁读，含目录列表（listDir）。',
  '目录级规则不得锚定在盘符/根（`D:\\`、`/`），纯通配 `*`/`**`/`?` 会被拒绝——避免误伤整盘。',
  'deny：直接拒绝读取（默认，由文件系统栅栏强制执行）；ask：命中时弹一次人工审批，批准后本次放行。',
  '注意：只约束 dsh 自带读文件工具与经 ctx.fs 的读取——shell 命令（cat/type）与 grep 工具无法按文件名/扩展名强制拦截，目录级禁读也只覆盖工具层（进程级需 ACL/bwrap，见文档）。',
  'English: matching files are read-restricted — read / read_image / edit are refused, and overwriting an existing file (which needs its old content) is refused too, while creating a new file still works. Actions are deny / ask only: reading is allowed by default, so an explicit allow would be a no-op. Three forms: a bare file name (any depth), a full path with wildcards, or a directory path (the whole subtree, including directory listing). deny refuses; ask prompts once per hit. Only the dsh read tools and reads through ctx.fs are covered: shell commands (cat/type) and the grep tool cannot be intercepted by file name, and directory-level rules only cover the tool layer (process level needs ACL/bwrap, see the docs).',
].join(' ')

/**
 * One noRead rule: a file-name/full-path pattern and a deny/ask action. There
 * is deliberately no `allow` action (reading is permitted by default — an
 * allow would be a silent no-op).
 */
export const ReadRuleSchema = z.object({
  pattern: z.string().required()
    .description('File name or path pattern to restrict. Three forms: (1) no path separator ⇒ matches the file name at any depth (`*.pem`, `.env*`, `id_rsa*`); (2) separator + glob meta ⇒ matches the full path (`D:\\Vault\\**\\*.key`); (3) separator, NO glob meta, absolute ⇒ DIRECTORY rule: a literal directory (`D:\\Vault`) or a subtree form (`D:\\Vault/**`) denies the whole tree, including directory listings. Root-anchored directory rules (`D:\\`, `/`) and pure wildcards (`*`, `**`, `?`) are refused as too broad.'),
  action: z.union([...NO_READ_ACTIONS]).default('deny')
    .description('deny: block the read outright (default, enforced by the filesystem fence). ask: prompt the user for a one-time approval before reading (approved reads are not re-refused by the fence).'),
})

/** Form copy for the `commands` field. Shared by the section schema and
 * `Config` so the two projections can never drift; it carries both languages
 * because the host renders the form from this schema and its locale is not
 * available on the server side. */
const COMMANDS_COPY = '命令放行规则：配置哪些命令无需询问即可运行（或应被拦截）。参考 opencode / Claude Code 的权限规则设计：按工具 + 命令模式匹配，支持 `*`/`?` 通配符以忽略参数。 English: command rules decide which commands run without a prompt (or are blocked); they match per tool + whole-command pattern with `*`/`?` wildcards, and the last matching rule wins.'

/**
 * The three rule fields as a standalone section schema. The settings form no
 * longer comes from here: dsh 0.2.0 projects it from this row's
 * `AllowlistPolicyService.Config` (see the class below), which carries the
 * same three fields plus the deployment-only ones. This object stays exported
 * as the reusable section contract for callers that validate or hand a
 * rule section around without the deployment fields.
 */
export const AllowlistSettingsSchema = z.object({
  allowedDirs: z.array(z.string()).default([])
    .description(WARNING_COPY),
  commands: CommandSettingsSchema.default({})
    .description(COMMANDS_COPY),
  noRead: z.array(ReadRuleSchema).default([])
    .description(NO_READ_COPY),
})

// Windows-only: the ACL grant seam. Conditional top-level await keeps the
// module loadable on every platform — koffi/win32 bindings are only
// evaluated when this branch runs.
const acl = process.platform === 'win32' ? await import('@deepseek-ai/dsh-sandbox-windows-acl') : null

/**
 * Read through a live config reference. Fields marked `.volatile()` in the
 * Config schema arrive from the loader as a stable reference object with a
 * `get()` accessor (cosmokit `Volatile<T>`): the host updates its value in
 * place on every settings save, so the plugin sees edits without a remount.
 * Ordinary (non-volatile) config values pass through unchanged — tests and
 * callers may hand either shape.
 */
function unwrapVolatile(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && typeof value.get === 'function'
    ? value.get()
    : value
}

/**
 * Concatenate pattern lists, dropping blanks and duplicates by comparable
 * path (case/separator-insensitive on Windows). Order is preserved: earlier
 * lists win the first-seen slot, later lists only fill gaps.
 * @param lists - the pattern lists to merge (global first, additions after).
 * @returns the merged, deduplicated pattern list.
 */
function mergePatterns(...lists) {
  const merged = []
  const seen = new Set()
  for (const list of lists) {
    if (!Array.isArray(list)) continue
    for (const pattern of list) {
      if (typeof pattern !== 'string' || pattern.trim().length === 0) continue
      const trimmed = pattern.trim()
      const key = comparablePath(trimmed)
      if (seen.has(key)) continue
      seen.add(key)
      merged.push(trimmed)
    }
  }
  return merged
}

export class AllowlistPolicyService extends SandboxPolicyService {
  /**
   * The settings form's projection source. dsh 0.2.0 builds the form for a
   * Loader entry from that entry's `Config` schema and keys it by the entry id
   * ({@link SETTINGS_ENTRY_ID}), so the descriptions below are the form copy
   * and the resolved `Config` is the only rule source this service reads. The
   * composition layer is the form's `base`; the user's saves are its `user`
   * layer, merged by the Loader before this plugin is re-applied.
   */
  static Config = z.object({
    mode: z.union([
      'read-only',
      'workspace-write',
      'danger-full-access',
    ]).default('read-only'),
    workspaceRoot: z.string(),
    /** Authorized out-of-workspace writable roots (wildcard patterns). The
     * description IS the form's copy, so it carries the security warning.
     * `.volatile()` marks the field live-editable: the host projects ONLY
     * volatile fields into the settings form (`volatileForm` in dsh-settings)
     * and drops entries without any — without the marker the client's
     * configForms.get() sees no served namespace and the settings page is
     * stuck read-only. */
    allowedDirs: z.array(z.string()).default([])
      .description(WARNING_COPY)
      .volatile(),
    /** Command allow-list rules and fallback action (open/Claude-Code style). */
    commands: CommandSettingsSchema.default({})
      .description(COMMANDS_COPY)
      .volatile(),
    /** Read-restriction rules (`noRead`): file-name/full-path patterns whose
     * reads are denied or gated behind an approval prompt. */
    noRead: z.array(ReadRuleSchema).default([])
      .description(NO_READ_COPY)
      .volatile(),
    /** How long an expansion snapshot stays fresh before re-walking. */
    expandTtlMs: z.natural().default(5000),
    /** Fail hard (throw) on pattern expansion problems instead of warn+skip. */
    strict: z.boolean().default(false),
  })

  constructor(ctx, config) {
    super(ctx, config)
    // The three rule fields are `.volatile()`: whatever arrives here may be a
    // live reference — keep it raw and read through `_current*()` on every use
    // so settings saves take effect without a reload.
    this.patterns = config.allowedDirs ?? []
    this.commands = config.commands ?? {}
    this.noRead = config.noRead ?? []
    this.expandTtlMs = config.expandTtlMs ?? 5000
    this.strict = config.strict === true
    /** The workspace root this policy instance holds ACEs for. */
    this._workspaceRoot = config.workspaceRoot
    /** Map<string, { at, roots }> — small LRU of TTL-cached expansions, keyed
     * by the raw pattern list JSON. Several pattern lists are live at once
     * (global list, each session's merged list, the panel's per-workspace
     * mirror), so a single slot would thrash and re-walk the filesystem on
     * every alternation. */
    this._cache = new Map()
    /** Map<string, { at, value }> — small LRU of TTL-cached per-pattern
     * expansions for _patternRoots (the panel polls it every 5s per workspace
     * and each entry costs a directory walk; one slot would thrash across
     * workspaces). */
    this._patternRootsCache = new Map()
    /** { key: string, compiled: [] } — compiled noRead rules keyed by raw JSON
     * (settings edits rebuild automatically on the next resolve). */
    this._noReadCache = { key: null, compiled: [] }
    /** workspaceRoot -> AclWriteGrant (win32 only). */
    this._grants = new Map()
    /** workspaceRoot -> Set<root> — roots whose ACE is materialized and
     * recorded in the durable manifest (the runtime mirror of the file).
     * Keys are workspace roots seen by this process and are released at plugin
     * teardown (effect disposal); the map grows with distinct workspaces, not
     * with sessions, and holds no grant handles itself. */
    this._granted = new Map()
    /** Path of the durable grants manifest (next to the settings document). */
    this._manifestFile = manifestPath(this._storeDir())
    /** Lazily loaded manifest: { version, workspaces } (v2 records, see
     * grant-manifest.mjs for the record contract). */
    this._manifest = null
    /** Workspaces whose last manifest save failed (retried by the next reconcile). */
    this._pendingPersist = new Set()
    /** ACE reclamation primitive — an injection point so tests can fake the
     * PowerShell-backed strip and exercise the manifest accounting around it. */
    this._revokeAces = revokeWriteAces
    /** Reconcile serialization: the startup pass and rpc-driven exclusion
     * revokes/restores must never interleave (shared record + PS spawns). */
    /** Per-workspace reconcile chains: a slow workspace never blocks another. */
    this._reconcileTails = new Map()
    /** workspaceRoot -> last alignment timestamp (throttle, see _alignWorkspace).
     * Bounded by the number of distinct workspaces this process aligns; the
     * entries are plain values (no handles), released with the plugin. */
    this._alignedAt = new Map()
    /** workspaceRoot -> alignment in flight (a slow reconcile must not queue twice). */
    this._aligning = new Set()
    /** Workspaces a workspace-write session has resolved: only those may gain
     * new write ACEs. A read-only session must never materialize write access. */
    this._writeRoots = new Set()
    /** One-shot reconcile at construction: the Config is the only rule
     * source, so the first resolve() already reflects the current rules. */
    this._startupReconciled = false
    /** Path of the per-session directory sidecar (next to the grants
     * manifest, same DSH home). Session-scoped authorized directories live
     * here, not in Config: they are per-session state, and Config is the
     * profile-wide rule source. */
    this._sessionDirsFile = sessionDirsPath(this._storeDir())
    /** Lazily loaded session-dirs sidecar: { version, sessions }. */
    this._sessionDirs = null
    /** callId -> { tool, command } — shared with the command gate for the
     * escalation auto-approval gate (command-approval-gate.mjs). */
    this._callStore = new Map()
    /** Decision log: ring buffer + optional JSONL audit sink (layer 0). */
    this._audit = new CommandAudit({
      file: join(this._storeDir(), 'sandbox-allowlist-decisions.jsonl'),
      logger: { warn: (message) => this._warn(message) },
    })
    /** Repeating hand approvals -> candidate rules (never applied automatically). */
    this._proposals = new ProposalStore({
      file: join(this._storeDir(), 'sandbox-allowlist-proposals.json'),
      logger: { warn: (message) => this._warn(message) },
    })
    /** Resolves `pnpm run <script>` to the script text it executes. */
    this._scriptExpander = makeScriptExpander({
      workspaceRoot: config.workspaceRoot,
      onWarn: (message) => this._warn(message),
    })
    /** Per-workspace expanders: a session's cwd can differ from the instance root,
     *  and the script body must come from the manifest the command really runs in. */
    this._scriptExpanders = new Map([[comparablePath(config.workspaceRoot), this._scriptExpander]])
    ctx.effect(() => () => this._disposeGrants())
    this._registerTrustedRootsContext(ctx)
    this._registerNoReadContext(ctx)
    this._registerProposalContext(ctx)
    this._registerSettingsPresentation(ctx)
    this._registerCommandGate(ctx)
    this._registerReadGate(ctx)
    this._registerStateRoutes(ctx)
    this._registerRunningAlignment(ctx)
  }

  /** Authorized writable-root patterns (this row's `Config`, nothing else). */
  _currentPatterns() {
    const value = unwrapVolatile(this.patterns)
    return Array.isArray(value) ? value : []
  }

  /** Effective command rule source (this row's `Config`, nothing else). */
  _currentCommands() {
    const value = unwrapVolatile(this.commands)
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : {}
  }

  /** Effective noRead rule source (this row's `Config`, nothing else). */
  _currentNoRead() {
    const value = unwrapVolatile(this.noRead)
    return Array.isArray(value) ? value : []
  }

  /**
   * The loaded per-session directory sidecar (tolerant: a missing or corrupt
   * file yields an empty structure). Cached on the instance: the file is
   * written by this same process through the state API, so a reload
   * (new Config → new instance) is the only moment a fresh read is needed.
   */
  _sessionDirsData() {
    if (this._sessionDirs === null) this._sessionDirs = loadSessionDirs(this._sessionDirsFile)
    return this._sessionDirs
  }

  /**
   * The patterns one session carries on top of the global `allowedDirs`
   * list. An absent / malformed session id yields nothing — a bad id must
   * never widen the boundary.
   * @param session - the resolving session (its `id` is the sidecar key).
   * @returns the session's directory patterns (possibly empty).
   */
  _sessionPatterns(session) {
    const id = session?.id
    if (!isValidSessionId(id)) return []
    return getSessionDirs(this._sessionDirsData(), id)
  }

  /**
   * The merged pattern list for one resolution: the global Config patterns
   * plus this session's own directories, deduplicated by comparable path
   * (global entries first, session additions appended). The single source
   * every enforcement consumer reads, so the global and per-session layers
   * can never drift.
   * @param session - the resolving session, or `undefined` for the
   *   instance-root resolution (global list only).
   * @param sessionPatterns - optional pre-computed `_sessionPatterns(session)`,
   *   so a caller that needs the raw list too reads the sidecar only once.
   * @returns the merged pattern list.
   */
  _mergedPatterns(session, sessionPatterns) {
    return mergePatterns(this._currentPatterns(), sessionPatterns ?? this._sessionPatterns(session))
  }

  /**
   * The merged pattern list for one workspace root: the global Config
   * patterns plus the directories of every session recorded against that
   * root. The ACL reconcile and the panel's fromPatterns audit mirror read
   * this, so a session-granted root is accounted under the workspace whose
   * SID actually carries its ACE.
   * @param workspaceRoot - the canonical workspace root to collect for.
   * @returns the merged, deduplicated pattern list.
   */
  _mergedPatternsForWorkspace(workspaceRoot) {
    return mergePatterns(
      this._currentPatterns(),
      sessionDirsForWorkspace(this._sessionDirsData(), workspaceRoot),
    )
  }

  /**
   * Refresh the workspace root a session's grants are recorded against.
   * The sidecar maps session -> workspace root so the reconcile can find
   * the session's patterns per root; a session that resolves under a new
   * root (moved workspace) must not leave its old mapping behind. Cheap
   * no-op when nothing changed; persists only on a real change.
   * @param session - the resolving session.
   * @param workspaceRoot - the canonical workspace root it resolved under.
   */
  _rememberSessionWorkspace(session, workspaceRoot) {
    const id = session?.id
    if (!isValidSessionId(id)) return
    const data = this._sessionDirsData()
    const record = data.sessions[id]
    if (record === undefined || record.dirs.length === 0) return
    // Compare canonically: the same physical root can arrive with a different
    // spelling (case, separators, symlinked ancestor). A false "changed" would
    // re-persist the mapping on every resolve and reclaim the old root's ACEs.
    if (sameWorkspaceRoot(record.workspaceRoot, workspaceRoot)) return
    const oldRoot = record.workspaceRoot
    record.workspaceRoot = workspaceRoot
    try {
      saveSessionDirs(this._sessionDirsFile, data)
    } catch (error) {
      // Roll back the in-memory mapping: the disk still records oldRoot, and
      // reconciling oldRoot below would reclaim ACEs the next process would
      // re-materialize from that stale mapping (silent loss of authorization).
      // Memory and disk stay consistent, and no reclaim is kicked.
      record.workspaceRoot = oldRoot
      this._warn(`cannot persist session dirs mapping (${this._sessionDirsFile}): ${String(error?.message ?? error)}`)
      return
    }
    // A moved session leaves its grants materialized under the OLD workspace
    // root: the reconcile for the old root no longer covers the session's
    // patterns, so kick one to reclaim the stale ACEs (fire-and-forget; the
    // next reconcile of the old root removes the roots it no longer covers).
    if (acl !== null && typeof oldRoot === 'string' && oldRoot.length > 0) {
      this._reconcile(alignmentKey(oldRoot)).catch((error) => {
        this._warn(`session-move reconcile failed: ${String(error?.message ?? error)}`)
      })
      // The new root needs its own pass: the moved directory's ACE must be
      // materialized under the new workspace SID without waiting for the next
      // throttled alignment (a write in the meantime would be refused).
      this._alignWorkspace(workspaceRoot, true)
    }
  }

  /**
   * Compiled noRead rules ({@link compileNoReadRules}), cached against the raw
   * rules JSON so a reload (new Config → new instance) rebuilds them without
   * any explicit invalidation bookkeeping.
   */
  _noReadCompiled() {
    const raw = this._currentNoRead()
    const key = JSON.stringify(raw)
    if (this._noReadCache.key !== key) {
      for (const issue of noReadRuleIssues(raw)) this._warn(`noRead rule ignored (${issue})`)
      this._noReadCache = { key, compiled: compileNoReadRules(raw) }
    }
    return this._noReadCache.compiled
  }

  /** Directory holding the derived-state manifest (DSH home, else ~/.dsh). */
  _storeDir() {
    return process.env.DSH_HOME ? process.env.DSH_HOME : join(homedir(), '.dsh')
  }

  /**
   * Manifest record for a workspace, hydrating the runtime skip-set so grants
   * and revokes stay consistent with the file. Believed-to-carry-ACE =
   * `status: 'granted'` and not excluded; failed roots stay out of the
   * skip-set and are therefore retried on every resolve().
   */
  _manifestFor(workspaceRoot) {
    if (this._manifest === null) this._manifest = loadManifest(this._manifestFile)
    const record = workspaceRecord(this._manifest, workspaceRoot)
    if (!this._granted.has(workspaceRoot)) {
      // Keyed by comparablePath: the skip-set is compared against
      // expansion-produced roots, whose spelling can differ from the
      // manifest's (case / separators), and a miss only costs one extra
      // idempotent DACL write. One key form keeps the two sides comparable.
      this._granted.set(workspaceRoot, new Set(activeEntries(record).map((entry) => comparablePath(entry.path))))
    }
    return record
  }

  /**
   * A promise that settles once every queued reconcile has settled (snapshot
   * at read time). The verification suites await the startup pass through it.
   * @returns a promise resolving after the current per-workspace chains.
   */
  get _reconcileTail() {
    return Promise.allSettled([...this._reconcileTails.values()]).then(() => undefined)
  }

  _reconcile(workspaceRoot) {
    // One chain PER WORKSPACE: a long PowerShell pass in one workspace must
    // not queue every other workspace's config change behind it.
    const previous = this._reconcileTails.get(workspaceRoot) ?? Promise.resolve()
    const run = () => this._reconcileNow(workspaceRoot)
    const next = previous.then(run, run)
    this._reconcileTails.set(workspaceRoot, next)
    const cleanup = () => {
      if (this._reconcileTails.get(workspaceRoot) === next) this._reconcileTails.delete(workspaceRoot)
    }
    next.then(cleanup, cleanup)
    return next
  }

  /**
   * Align one workspace's ACL side with the current Config when the user is
   * active in it.
   *
   * A Config change reaches the rules immediately but not the materialized
   * ACEs: the manifest (and therefore the panel's accounting view) only moves
   * when a reconcile runs. Reconciling EVERY recorded workspace on each config
   * change would not scale, so the alignment is lazy and bounded: the
   * workspace of a session that builds a model prompt (the user sent a message
   * there) is reconciled, at most once per {@link ALIGN_INTERVAL_MS} unless
   * forced (a plugin reload aligns running sessions right away, bypassing the
   * throttle). The pass grants nothing outside the merged patterns, and with
   * no diff it spawns no PowerShell.
   * @param workspaceRoot - the session's resolved workspace root.
   * @param force - bypass the throttle (a Config change must land now).
   */
  _alignWorkspace(workspaceRoot, force) {
    if (acl === null) return
    // One key per PHYSICAL workspace: the running-session sweep can hand in a
    // spelling the prompt path never sees (case, separators, symlinked
    // ancestor). Without this every spelling would get its own throttle slot
    // AND its own manifest record inside _reconcileNow.
    const root = alignmentKey(workspaceRoot)
    // One pass per workspace at a time: while a slow reconcile (large subtree
    // PowerShell) is still running, further prompt builds must not queue
    // another one behind it in this workspace's reconcile chain.
    if (this._aligning.has(root)) return
    const now = Date.now()
    const last = this._alignedAt.get(root)
    if (force !== true && last !== undefined && now - last < ALIGN_INTERVAL_MS) return
    this._aligning.add(root)
    // Stamp only after the pass succeeds: a failed reconcile must retry on the
    // next activity instead of being throttled out for a whole interval.
    this._reconcile(root).then(() => {
      // Completion time, not the call time: a pass longer than the interval
      // would otherwise be throttled for a whole extra period.
      this._alignedAt.set(root, Date.now())
    }, (error) => {
      this._warn(`workspace alignment failed: ${String(error?.message ?? error)}`)
    }).then(() => {
      this._aligning.delete(root)
    })
  }

  /**
   * Align every RUNNING session's workspace right when this plugin (re)loads.
   *
   * A Config change is applied by reloading the plugin, and the ACL side only
   * moves on a reconcile: without this pass a running session would keep its
   * old materialization until the next message. The live session store
   * (`ctx.sessions.list()`) is the exact "running" set, so the sweep is
   * bounded by running sessions, never by the number of workspaces recorded on
   * disk. Forced (the throttle is bypassed) because this is precisely the
   * moment a Config change must land.
   */
  _registerRunningAlignment(ctx) {
    try {
      // One-shot work: the sweep runs when the service is available, so it
      // needs no disposer (unlike the neighbouring _register* methods).
      ctx.inject(['sessions'], () => {
        try {
          for (const workspaceRoot of this._runningWorkspaceRoots()) {
            this._alignWorkspace(workspaceRoot, true)
          }
        } catch (error) {
          this._warn(`running alignment skipped: ${String(error)}`)
        }
      })
    } catch (error) {
      this._warn(`running alignment registration skipped: ${String(error)}`)
    }
  }

  /**
   * Workspace roots of the live sessions (the session store's current set).
   * Mirrors the base resolution: the working-directory service first, then the
   * session header, then the instance root.
   * @returns the distinct roots, in store order.
   */
  _runningWorkspaceRoots() {
    const sessions = this.ctx.get('sessions')
    if (sessions === undefined || sessions === null || typeof sessions.list !== 'function') return []
    const workingDirectory = this.ctx.get('workingDirectory')
    const roots = new Set()
    for (const session of sessions.list()) {
      const root = (workingDirectory !== undefined ? workingDirectory.get(session) : undefined)
        ?? session?.header?.cwd
        ?? this._workspaceRoot
      if (typeof root === 'string' && root.length > 0) roots.add(root)
    }
    return [...roots]
  }

  /**
   * Reconcile the materialized OS state with the current allowlist: grant
   * roots that were added and reclaim (remove) ACEs on roots that were
   * removed — revocation is therefore complete (the ACL mirrors the config).
   * Runs once per instance at the first resolve() (one-shot startup guard),
   * plus on every exclusion change. Async and fire-and-forget: ACE
   * reclamation spawns PowerShell, which must not stall resolve(). Idempotent
   * and cheap when nothing changed: no syscall, no process spawn.
   *
   * Roots that exist but cannot be reclaimed (e.g. no longer owner-writable)
   * move to `pendingRevoke` and are retried on the next reconcile; roots that
   * no longer exist are dropped from the accounting (no ACE there). After a
   * successful reclaim the surviving grants are RE-APPLIED: stripping a
   * revoked root also removes the inherited ACE copies that still-granted
   * ancestors had contributed to its subtree, and Windows re-propagates an
   * inheritable ACE only when the granting directory's DACL is rewritten.
   * @param workspaceRoot - the canonical workspace root the ACEs belong to.
   */
  async _reconcileNow(workspaceRoot) {
    if (acl === null) return // non-Windows: nothing is materialized
    const record = this._manifestFor(workspaceRoot)
    const sid = acl.workspaceWriteSid(canonicalPath(workspaceRoot))
    record.sid = sid
    const grantSet = this._granted.get(workspaceRoot)
    const stamp = new Date().toISOString()
    let dirty = this._manifest.needsWriteBack === true // v1 file migrated on load

    // 0) Exclusion sweep: an excluded entry that never reached 'granted' may
    //    still carry a PARTIAL ACE from the failed attempt, so it goes through
    //    pendingRevoke (the retry decides) instead of being archived blind.
    for (const entry of [...record.roots]) {
      if (entry.excluded && entry.status !== 'granted') {
        enterPendingRevoke(record, {
          path: entry.path,
          fromPatterns: entry.fromPatterns ?? [],
          origin: 'excluded',
          error: entry.error ?? null,
          attempts: 1,
          lastAttemptAt: stamp,
        })
        removeRootEntry(record, entry.path)
        dirty = true
      }
    }

    // The wanted set is the workspace-level merge: global patterns plus the
    // directories of every session recorded against this root, so a
    // session-granted root materializes (and is reclaimed) under the
    // workspace SID that actually carries its ACE.
    const wanted = this.expandRoots(this._mergedPatternsForWorkspace(workspaceRoot))
    // A truncated expansion is NOT the full wanted set: revoking what it did
    // not see would strip ACEs the config still covers (and the panel would
    // flip to revoked for directories the user never touched).
    const expansionTruncated = this._expansionTruncated === true
    const wantedKeys = new Set(wanted.map(comparablePath))
    // Only a workspace-write session may gain ACEs (see _writeRoots). Compared
    // by canonical spelling: callers may pass an unaligned root spelling.
    const mayGrant = [...this._writeRoots].some((root) => comparablePath(root) === comparablePath(workspaceRoot))

    // A failed root the config no longer covers can never be retried (a retry
    // needs a current pattern), so it would linger as a dead row forever.
    // Route it through pendingRevoke instead of dropping it outright: a partial
    // ACE from the failed grant must still be stripped if it exists.
    // A TRUNCATED expansion is not the full wanted set: a directory the user
    // just re-added could look uncovered and lose its ACE for one pass.
    for (const entry of expansionTruncated ? [] : [...record.roots]) {
      if (entry.status !== 'failed' || entry.excluded) continue
      if (wantedKeys.has(comparablePath(entry.path))) continue
      enterPendingRevoke(record, {
        path: entry.path,
        fromPatterns: entry.fromPatterns ?? [],
        origin: 'config-removed',
        error: entry.error ?? null,
        attempts: 1,
        lastAttemptAt: stamp,
      })
      removeRootEntry(record, entry.path)
      dirty = true
    }

    // 1) Cancel obsolete pending revokes: the config re-covered the path and
    //    the exclusion is lifted — the standing ACE is wanted again.
    for (const entry of [...record.pendingRevoke]) {
      const stillExcluded = entry.origin === 'excluded'
        || rootEntryAt(record, entry.path)?.excluded === true
      if (wantedKeys.has(comparablePath(entry.path)) && !stillExcluded) {
        dropPendingRevoke(record, entry.path)
        const restored = ensureRootEntry(record, entry.path)
        // NOT 'granted': the strip is per directory, so the root's own ACE may
        // already be gone while a descendant failed. Staying out of the
        // skip-set makes diffGrantedV2/_ensureGrants materialize it again in
        // this same pass; claiming granted would silently lose the grant.
        restored.status = 'failed'
        restored.error = 're-materialization required after a cancelled revoke'
        restored.excluded = false
        dirty = true
      }
    }

    // 2) Retry pending revocations (one batched PowerShell pass).
    if (record.pendingRevoke.length > 0) {
      const paths = record.pendingRevoke.map((entry) => entry.path)
      let result = null
      try {
        result = await this._revokeAces(paths, sid)
      } catch (error) {
        const message = error?.message ?? String(error)
        for (const entry of record.pendingRevoke) {
          entry.attempts += 1
          entry.lastAttemptAt = stamp
          entry.error = message
        }
        this._warn(`retry of pending revocations failed: ${message}`)
        dirty = true
      }
      for (const entry of result ? [...record.pendingRevoke] : []) {
        const failure = result.failed.find((item) => pathUnderDirectory(entry.path, item.path))
        const missing = result.missing.some((item) => comparablePath(item) === comparablePath(entry.path))
        if (missing) {
          dropPendingRevoke(record, entry.path) // dir gone — no ACE survives it; drop from accounting
        } else if (failure) {
          entry.attempts += 1
          entry.lastAttemptAt = stamp
          entry.error = failure.error ?? 'unknown'
        } else {
          dropPendingRevoke(record, entry.path)
          // Only a user exclusion is archived (restore needs that record). A
          // root removed because the Config no longer covers it is not a
          // revocation: its record is simply gone.
          if (entry.origin === 'excluded') {
            pushHistory(record, { path: entry.path, revokedAt: stamp, origin: entry.origin, fromPatterns: entry.fromPatterns })
          }
        }
        dirty = true
      }
    }

    // 3) Refresh the audit mirror of which patterns currently cover each root.
    refreshFromPatterns(record, this._patternRoots(workspaceRoot))

    // v2 之前物化的根没有 grantedAt（迁移不伪造未知时间）；首次被 v2 对账确认
    // 仍被当前配置覆盖时补记确认时间，面板时间列不再长期显示「—」。
    for (const entry of record.roots) {
      if (entry.status === 'granted' && !entry.excluded && entry.grantedAt === null
        && wantedKeys.has(comparablePath(entry.path))) {
        entry.grantedAt = stamp
        dirty = true
      }
    }

    const diff = diffGrantedV2(record, wanted)
    const toAdd = diff.toAdd
    const toRemove = expansionTruncated ? [] : diff.toRemove
    if (expansionTruncated) {
      this._warn('pattern expansion was truncated: skipping reclaims this pass; narrow the patterns to restore exact accounting')
    }
    if (toRemove.length > 0) {
      // A thrown primitive must not abort the pass: the roots are recorded for
      // retry and the rest of the reconcile (grants, persist) still runs.
      let result = null
      try {
        result = await this._revokeAces(toRemove, sid)
      } catch (error) {
        const message = error?.message ?? String(error)
        for (const root of toRemove) {
          const entry = rootEntryAt(record, root)
          grantSet.delete(comparablePath(root))
          enterPendingRevoke(record, {
            path: root,
            fromPatterns: entry?.fromPatterns ?? [],
            origin: entry?.excluded ? 'excluded' : 'config-removed',
            error: message,
            attempts: 1,
            lastAttemptAt: stamp,
          })
          removeRootEntry(record, root)
        }
        dirty = true
        this._warn(`reclaim batch failed (recorded in pendingRevoke, retry on next reconcile): ${message}`)
      }
      for (const root of result ? toRemove : []) {
        const entry = rootEntryAt(record, root)
        const failure = result.failed.find((item) => pathUnderDirectory(root, item.path))
        const missing = result.missing.some((item) => comparablePath(item) === comparablePath(root))
        grantSet.delete(comparablePath(root))
        if (failure) {
          enterPendingRevoke(record, {
            path: root,
            fromPatterns: entry?.fromPatterns ?? [],
            origin: entry?.excluded ? 'excluded' : 'config-removed',
            error: failure.error ?? 'unknown',
            attempts: 1,
            lastAttemptAt: stamp,
          })
          removeRootEntry(record, root) // 无处挂靠：记录离开 roots，由下次对账重试
          this._warn(`reclaim of "${root}" deferred (recorded in pendingRevoke, retry on next reconcile): ${failure.error ?? 'unknown'}`)
        } else if (missing) {
          removeRootEntry(record, root) // 目录已不存在——按既有语义从记账剔除
        } else if (entry?.excluded) {
          moveRootToHistory(record, root, 'excluded', stamp)
        } else {
          // The Config no longer covers this root: delete its record instead of
          // archiving it as a user revocation (the panel would otherwise show
          // 已撤销 with a restore action for something the user never revoked).
          removeRootEntry(record, root)
        }
        dirty = true
      }
      const survivors = wanted.filter((root) => grantSet.has(comparablePath(root)))
      // A read-only session may RECLAIM ACEs but must never materialize new
      // write access: the file fence alone does not bind shell subprocesses.
      if (mayGrant && survivors.length > 0) this._ensureGrants(workspaceRoot, survivors, { force: true })
    }
    if (mayGrant && toAdd.length > 0) this._ensureGrants(workspaceRoot, toAdd)
    // Persist the reconciled state (additions from `_ensureGrants` above,
    // removals/history moves from this pass, and any v1→v2 migration from
    // load) so the manifest always mirrors the actual OS ACE state —
    // including a pure-revocation pass where no grant ran.
    // A failed save keeps the workspace in _pendingPersist: retry it here even
    // when this pass changed nothing else.
    if (dirty || this._pendingPersist.has(workspaceRoot)) this._persistGranted(workspaceRoot)
  }

  /**
   * Register the command allow-list gate (`tools/pre-execute` listener) and
   * the escalation auto-approval gate (`approval/request` answerer). Rules are
   * read live from {@link _currentCommands} — this row's Config — so a
   * settings save reaches them through the Loader's reconcile → re-apply path.
   * Registration waits for `ctx.tools`, then belongs to the injected child
   * fiber through `scope.effect`, so a reload disposes the previous listeners
   * instead of stacking a duplicate (a duplicate would fail the activation).
   */
  _registerCommandGate(ctx) {
    try {
      ctx.inject(['tools'], (scope) => {
        // The catch must live INSIDE the callback: a throw here escapes
        // ctx.inject (the outer try/catch never sees it) and would abort the
        // constructor, leaving the plugin pending — degrade to a warning.
        try {
          const getRuleSource = () => this._currentCommands()
          // The gates call getContext(session): the arrow MUST forward the
          // argument, otherwise the session branch of _commandContext never
          // runs and session-only directories fall outside the scope judgement.
          const getContext = (session) => this._commandContext(session)
          const shared = {
            getRuleSource,
            getContext,
            callStore: this._callStore,
            audit: this._audit,
            // Official Auto review sessions delegate the whole command decision
            // to the official per-call LLM reviewer (preset.mjs probe; absent
            // service or probe failure = not Auto = exact current behavior).
            isAutoSession: (session) => isAutoSession(ctx, session),
          }
          // An array of disposers (an iterable effect) keeps the arrow's lexical
          // `this`: a generator body would run with cordis's fiber as `this`.
          scope.effect(() => [
            applyCommandGate(scope, shared),
            applyApprovalGate(scope, { ...shared, proposals: this._proposals }),
          ], 'sandbox:allowlist-gates')
        } catch (error) {
          this._warn(`command gate registration skipped: ${String(error)}`)
        }
      })
    } catch (error) {
      this._warn(`command gate registration skipped: ${String(error)}`)
    }
  }

  /**
   * Resolution context handed to the decision engine: which roots count as
   * "inside" for path arguments, the compiled noRead rules (so a command that
   * references a protected path is never auto-escalated — the wider mode also
   * lifts the read fence), and the package-script expander.
   * @param session - the calling session: the root set is then the session's
   *   own workspace plus its merged authorized roots (global + session), so a
   *   command writing into a session-only directory stays in scope. Absent
   *   (agentless / instance-root callers) the instance root and its global
   *   roots apply, exactly as before.
   * @returns the context object (see command-decision.mjs).
   */
  _commandContext(session) {
    if (session === undefined) {
      return {
        roots: [this._workspaceRoot, ...this._effectiveRoots()],
        cwd: this._workspaceRoot,
        mode: this.defaultMode,
        canonicalize: canonicalLenient,
        noRead: (path) => this._noReadHit(path),
        expandScript: this._scriptExpander,
      }
    }
    // Compute the session's workspace root directly (mirroring the base
    // class's resolution: workingDirectory service → session header cwd →
    // instance root) WITHOUT calling this.resolve({ session }): resolve runs
    // the full base path including the mode-projection lookup, and this
    // context is a pure read that must never depend on that state. The
    // merged roots are then the same values the fence enforces (resolve
    // merges identically), so the gate's "in scope" judgement never
    // disagrees with the sandbox.
    const cwd = this.ctx.get('workingDirectory')?.get(session) ?? session.header?.cwd ?? this._workspaceRoot
    const roots = this._effectiveRoots(cwd, this._mergedPatterns(session))
    return {
      roots: [cwd, ...roots],
      cwd,
      mode: this._sessionMode(session),
      canonicalize: canonicalLenient,
      noRead: (path) => this._noReadHit(path),
      expandScript: (program, rest, tool) => this._scriptExpanderFor(cwd)(program, rest, tool),
    }
  }

  /**
   * The compiled noRead rules for read-side consumers (the fs fence), without
   * running `resolve()`: that runs the alignment and may materialize ACEs,
   * i.e. a READ would write to disk. danger-full-access drops the rules,
   * mirroring the resolved policy.
   * @returns the compiled rule list.
   */
  peekNoReadRules() {
    if (this.defaultMode === 'danger-full-access') return []
    return this._noReadCompiled()
  }

  /**
   * The package-script expander for one workspace root, cached per root (bounded
   * FIFO). The instance root's expander is the constructor's.
   * @param workspaceRoot - the workspace the command runs in.
   * @returns `(program, rest, tool) => string | null`.
   */
  _scriptExpanderFor(workspaceRoot) {
    const key = comparablePath(workspaceRoot)
    const hit = this._scriptExpanders.get(key)
    if (hit !== undefined) return hit
    const expander = makeScriptExpander({ workspaceRoot, onWarn: (message) => this._warn(message) })
    this._scriptExpanders.set(key, expander)
    while (this._scriptExpanders.size > 16) {
      const oldest = this._scriptExpanders.keys().next().value
      this._scriptExpanders.delete(oldest)
    }
    return expander
  }

  /**
   * Effective sandbox mode for one session: the per-session override when
   * there is one, else the deployment default. Mirrors the base class's
   * projection without running `resolve()` (whose alignment/grants side
   * effects must not be triggered by a pure context read).
   * @param session - the resolving session (or `undefined`).
   * @returns the mode string.
   */
  _sessionMode(session) {
    if (session === undefined) return this.defaultMode
    try {
      // The BASE resolve is a cheap projection (per-session override, else the
      // deployment default) with no side effects; this subclass's override is
      // bypassed on purpose, so the alignment/grants work never runs here.
      return super.resolve({ session }).mode
    } catch {
      return this.defaultMode
    }
  }

  /**
   * Winning noRead restriction for one path, or `null`. Mirrors the read
   * gate's enablement: under `danger-full-access` the rules are dropped from
   * the resolved policy, so they must not influence the escalation decision
   * either.
   * @param path - a path-like token from a command.
   * @returns `{ pattern, action }` or `null`.
   */
  _noReadHit(path) {
    // Anchored on the DEPLOYMENT default mode: a session that is stricter than
    // the default does not re-enable the rules here (documented limitation, see
    // the permission-rules guide). danger-full-access is the explicit trust
    // escape hatch, mirroring the write fence.
    if (this.defaultMode === 'danger-full-access') return null
    const compiled = this._noReadCompiled()
    if (compiled.length === 0) return null
    return resolveNoRead(compiled, path)
  }

  /**
   * Model-facing context listing the rules the user keeps approving by hand,
   * so the agent can offer to add them instead of re-triggering the same
   * prompt. Rendered only when at least one proposal exists. Registered as an
   * effect (see {@link _registerTrustedRootsContext}).
   */
  _registerProposalContext(ctx) {
    try {
      ctx.inject(['systemPrompt'], (scope) => {
        // inner catch: a throw here escapes ctx.inject and would leave the plugin pending
        try {
          scope.effect(() => scope.systemPrompt.context({
            name: 'sandbox:allowlistProposals',
            order: contextOrderFor(scope.systemPrompt, 3),
            text: () => {
              const proposals = this._proposals.proposals()
              if (proposals.length === 0) return ''
              return `sandbox-allowlist rule proposals (commands the user keeps approving by hand; suggest adding these in 设置 → 沙箱授权 → 命令规则, do not assume they are allowed): ${proposals.map((proposal) => describeProposal(proposal)).join('; ')}.`
            },
          }), 'sandbox:allowlist-proposals-context')
        } catch (error) {
          this._warn(`proposal context registration skipped: ${String(error)}`)
        }
      })
    } catch (error) {
      this._warn(`proposal context registration skipped: ${String(error)}`)
    }
  }

  /**
   * Register the read-restriction gate (`tools/pre-execute` deny/ask for the
   * read / read_image / edit tools). Rules are read live from
   * {@link _currentNoRead}; the gate is inert while the deployment default
   * mode is `danger-full-access` (the "trust everything" escape hatch).
   */
  _registerReadGate(ctx) {
    try {
      ctx.inject(['tools'], (scope) => {
        // inner catch: a throw here escapes ctx.inject and would leave the plugin pending
        try {
          scope.effect(
            () => applyReadGate(scope, {
              // Share this service's compilation cache instead of letting the
              // gate serialize and compile the same rules a second time.
              getCompiled: () => this._noReadCompiled(),
              isEnabled: () => this.defaultMode !== 'danger-full-access',
            }),
            'sandbox:allowlist-read-gate',
          )
        } catch (error) {
          this._warn(`read gate registration skipped: ${String(error)}`)
        }
      })
    } catch (error) {
      this._warn(`read gate registration skipped: ${String(error)}`)
    }
  }

  /**
   * Expand pattern lists into concrete canonical writable roots.
   * @param patterns - the patterns to expand (defaults to the merged list
   *   for the instance root: global Config `allowedDirs` only).
   */
  expandRoots(patterns = this._currentPatterns()) {
    const now = Date.now()
    const key = JSON.stringify(patterns)
    const hit = this._cache.get(key)
    if (hit !== undefined && now - hit.at < this.expandTtlMs) {
      this._cache.delete(key) // refresh LRU order
      this._cache.set(key, hit)
      // Reported per call: the reconcile must know whether this snapshot is
      // the FULL wanted set before it revokes anything.
      this._expansionTruncated = hit.truncated === true
      // A copy: callers assign this to policy.extraRoots and may sort it in
      // place, which must never reorder the cached snapshot.
      return [...hit.roots]
    }
    const roots = []
    const problems = []
    let truncated = false
    for (const pattern of patterns) {
      try {
        roots.push(...expandTrustedRoots(pattern, {
          // A capped expansion silently shrinks the grant set: fold it into the
          // same warn/strict channel as an expansion error.
          onTruncated: (limit) => {
            truncated = true
            problems.push(`${pattern}: matched more than ${limit} directories (truncated)`)
          },
        }))
      } catch (error) {
        problems.push(`${pattern}: ${String(error?.message ?? error)}`)
      }
    }
    if (problems.length > 0) {
      const message = `sandbox-allowlist: pattern expansion failed: ${problems.join('; ')}`
      if (this.strict) throw new Error(message)
      this._warn(message)
    }
    const unique = [...new Set(roots)]
    this._expansionTruncated = truncated
    this._cache.set(key, { at: now, roots: unique, truncated })
    while (this._cache.size > EXPAND_CACHE_LIMIT) {
      const oldest = this._cache.keys().next().value
      this._cache.delete(oldest)
    }
    return [...unique]
  }

  /**
   * Roots that are BOTH covered by the current Config patterns AND not excluded
   * by the runtime revocation list — the single computation point every
   * enforcement consumer must use. Exclusion outranks pattern coverage: a
   * revoked root keeps its config pattern (the settings page and the panel's
   * `_patternRoots` audit mirror still show it — restore depends on that) but
   * stops being writable through the resolved policy, mirroring how
   * `_ensureGrants` already skips excluded roots on the ACL side. Without this
   * filter a panel revoke would gate sandboxed child processes (ACL) while the
   * built-in write/edit tools rode `extraRoots` past the fence.
   *
   * Read-only on the manifest (no `workspaceRecord` insert): this runs on every
   * resolve() and prompt rebuild, and a `_manifestFor` call here would create
   * empty records for arbitrary session workspaces — throwaway keys that would
   * leak into the panel's workspace dropdown.
   * @param workspaceRoot - the workspace key whose exclusion registry applies
   *   (the session-resolved root on the resolve path; the instance root for
   *   the command gate and the model-facing context).
   * @returns canonical config-covered roots minus the excluded ones.
   */
  _effectiveRoots(workspaceRoot = this._workspaceRoot, patterns = this._currentPatterns()) {
    const roots = this.expandRoots(patterns)
    if (this._manifest === null) this._manifest = loadManifest(this._manifestFile)
    // Match the record by comparable path, not exact spelling: the caller's
    // root can be canonicalized differently from the manifest key, and a miss
    // would silently drop the exclusion (the merged count would overstate).
    let record = this._manifest.workspaces[workspaceRoot]
    if (record === undefined) {
      const key = comparablePath(workspaceRoot)
      const match = Object.keys(this._manifest.workspaces).find((root) => comparablePath(root) === key)
      if (match !== undefined) record = this._manifest.workspaces[match]
    }
    if (!record || typeof record !== 'object') return roots
    return roots.filter((root) => !isExcludedPath(record, root))
  }

  resolve(request = {}) {
    const policy = super.resolve(request)
    const session = request.session
    // Read once and shared with the sidecar check below: _sessionPatterns
    // validates the id and reads the persisted list, so resolving it twice
    // per resolution would repeat that work for nothing.
    const sessionPatterns = this._sessionPatterns(session)
    const patterns = this._mergedPatterns(session, sessionPatterns)
    // One canonical key for every manifest/grant lookup: a second spelling of the
    // same workspace would otherwise create a duplicate manifest record and
    // split the wanted set (see _alignWorkspace).
    const workspaceKey = alignmentKey(policy.workspaceRoot)
    if (policy.mode === 'workspace-write') this._writeRoots.add(workspaceKey)
    if (policy.mode === 'workspace-write' && patterns.length > 0) {
      // Exclusion-filtered: a panel-revoked root must not ride the fence
      // (parity with the ACL side, which `_ensureGrants` already enforces).
      const roots = this._effectiveRoots(workspaceKey, patterns)
      if (roots.length > 0) {
        policy.extraRoots = roots
        if (acl !== null) this._ensureGrants(workspaceKey, roots)
      }
    }
    // Remember which workspace root this session's grants live under so the
    // ACL reconcile can collect the session's patterns per workspace. Only
    // sessions that actually carry directories get a record; a session with
    // none keeps no sidecar entry (its resolution is the global list alone).
    if (session !== undefined && sessionPatterns.length > 0) {
      this._rememberSessionWorkspace(session, workspaceKey)
    }
    // noRead rules ride the resolved policy so every enforcing consumer (the
    // fs fence in fs.mjs, the pre-execute gate) reads the SAME current list.
    // danger-full-access is the explicit "trust everything" escape hatch and
    // opts the call out of the read restriction, mirroring the mutation fence.
    if (policy.mode !== 'danger-full-access') {
      const rules = this._noReadCompiled()
      if (rules.length > 0) policy.noReadRules = rules
    }
    // The Config is the only rule source, so the first resolve() already
    // carries the effective rules: run the startup reconcile once against
    // them. It repairs state left by a crash between a config change and the
    // previous reconcile, and it is also the path that materializes/recovers
    // ACEs after the Loader re-applied this plugin with a merged config.
    if (acl !== null && !this._startupReconciled) {
      this._startupReconciled = true
      // Seed the throttle: this pass already aligns the resolving workspace.
      // Same key form as _alignWorkspace, or the seed would miss.
      this._alignedAt.set(workspaceKey, Date.now())
      // One-shot and fire-and-forget: the reclaim path spawns PowerShell
      // (seconds on large subtrees) and must not stall resolve(). The
      // instance reconciles exactly once, so no second run can race this one.
      this._reconcile(workspaceKey).catch((error) => {
        this._warn(`startup reconcile failed: ${String(error?.message ?? error)}`)
      })
    }
    return policy
  }

  /**
   * Suppress the host's auto-generated page for this entry: the package ships
   * its own client section (lib/client.js), so an automatic page would render
   * the same three fields twice. `auto` defaults to true, so a deployment
   * without a client half keeps the generated page.
   */
  _registerSettingsPresentation(ctx) {
    try {
      ctx.inject(['settings'], (scope) => {
        // inner catch: a throw here escapes ctx.inject and would leave the plugin pending
        try {
          scope.effect(
            () => scope.settings.configure({ auto: false }),
            'sandbox:allowlist-settings-presentation',
          )
        } catch (error) {
          this._warn(`settings presentation skipped: ${String(error)}`)
        }
      })
    } catch (error) {
      this._warn(`settings presentation skipped: ${String(error)}`)
    }
  }

  /**
   * Register the session-facing state routes (read view + revoke/restore rpc,
   * see state-routes.mjs). Thin wiring only: the module owns the degradation
   * contract (connection-free compositions degrade to no-op) and every
   * registration is an effect, so a reload disposes the previous round.
   */
  _registerStateRoutes(ctx) {
    try {
      applyStateRoutes(ctx, this)
    } catch (error) {
      this._warn(`state routes registration skipped: ${String(error)}`)
    }
  }

  /**
   * Materialize the workspace write SID's ACE on every allowed root (win32).
   * @param workspaceRoot - the canonical workspace root.
   * @param roots - the directories to grant.
   * @param options - `{ force?: boolean }` — re-apply even when the runtime
   *   set already lists the root. A DACL rewrite is what makes Windows
   *   re-propagate the inheritable ACE to the existing subtree (used by the
   *   reconcile after a revoke restored stale inherited copies).
   */
  _ensureGrants(workspaceRoot, roots, { force = false } = {}) {
    const record = this._manifestFor(workspaceRoot)
    let grant = this._grants.get(workspaceRoot)
    if (grant === undefined) {
      const sid = acl.workspaceWriteSid(canonicalPath(workspaceRoot))
      grant = acl.AclWriteGrant.create(sid)
      this._grants.set(workspaceRoot, grant)
    }
    const granted = this._granted.get(workspaceRoot)
    let persisted = false
    for (const root of roots) {
      // 排除优先于覆盖关系：无论几条 pattern 覆盖都不授权、不建条目（含撤销
      // 成功后仅在 history 留排除记录的路径——否则会重新物化、排除失效）。
      if (isExcludedPath(record, root)) continue
      const entry = ensureRootEntry(record, root)
      if (entry.excluded) continue
      if (!force && granted.has(comparablePath(root))) continue // exact-ACE skip without the syscall
      try {
        grant.add(root, true) // standing → persist with the cross-session reuse cache
        granted.add(comparablePath(root))
        entry.status = 'granted'
        entry.grantedAt = new Date().toISOString()
        entry.error = null
        entry.errorAt = null
        entry.attempts = 0
        persisted = true
      } catch (error) {
        const message = String(error?.message ?? error)
        // The dominant failure (Win32 5, ERROR_ACCESS_DENIED) means the current
        // token cannot rewrite the directory's DACL — typically a directory
        // whose DACL only carries inherited Authenticated-Users Modify ACEs
        // (no explicit Full control for the user, no owner-rights path). The
        // ACE and the manifest entry never materialize, so SAY SO with the
        // exact repair instead of a bare error the user cannot act on.
        // 告警只在状态/原因变化时打一次：failed 根不在 skip-set 内、每次 resolve
        // 都会重试，逐次告警只会刷屏（告警去重）。首次失败（或原因变化）也落盘。
        const firstOrChanged = entry.status !== 'failed' || entry.error !== message
        entry.status = 'failed'
        entry.error = message
        entry.errorAt = new Date().toISOString()
        entry.attempts += 1
        if (firstOrChanged) {
          persisted = true
          this._warn(
            `cannot grant write on "${root}": ${message} — `
            + `the directory's DACL is not writable by the current token, so the workspace write SID was NOT materialized `
            + `and this entry stays inert. Fix once (elevated terminal, inherits to the whole subtree): `
            + `icacls "${root}" /grant "%USERNAME%:(OI)(CI)F" /T — then re-save the settings or restart.`,
          )
        }
      }
    }
    // A runtime grant must be reflected in the durable manifest immediately,
    // not only on the one-shot startup reconcile — otherwise grants.json lags
    // the actual OS ACE state until the next restart/reload, and a revoke
    // of a never-recorded root cannot be reclaimed on the next reconcile.
    if (persisted) this._persistGranted(workspaceRoot)
  }

  /**
   * Persist the workspace record to the durable manifest (the atomic save
   * under the same guard as the reconcile's). The runtime state is the single
   * source of truth for what actually happened, so writing it out after every
   * change keeps grants.json in lockstep with the OS state instead of
   * deferring to the next instance restart. Best-effort: a failed sidecar
   * write must never block the sandbox (warn only; the next reconcile
   * rewrites it).
   * @param workspaceRoot - the canonical workspace root whose record to save.
   * @returns `true` when the sidecar was written, `false` when it failed.
   */
  _persistGranted(workspaceRoot) {
    if (this._manifest === null) this._manifest = loadManifest(this._manifestFile)
    const record = workspaceRecord(this._manifest, workspaceRoot)
    // The durable exclusion registry counts as content: pruning a record that
    // still carries an exclusion would silently lift a user's revocation on
    // the next resolve (the registry is what survives history eviction).
    if (record.roots.length === 0 && record.pendingRevoke.length === 0 && record.history.length === 0
      && (Array.isArray(record.excluded) ? record.excluded.length : 0) === 0) {
      delete this._manifest.workspaces[workspaceRoot]
    } else {
      if (acl !== null) record.sid = acl.workspaceWriteSid(canonicalPath(workspaceRoot))
      record.updatedAt = new Date().toISOString()
    }
    try {
      saveManifest(this._manifestFile, this._manifest)
      this._pendingPersist.delete(workspaceRoot)
      return true
    } catch (error) {
      // Remember the workspace: the next reconcile retries the save instead of
      // leaving the OS ACE and the manifest permanently out of step (an ACE
      // with no record is never reclaimed).
      this._pendingPersist.add(workspaceRoot)
      this._warn(`cannot persist grants manifest (${this._manifestFile}), retrying on the next reconcile: ${String(error?.message ?? error)}`)
      return false
    }
  }

  /**
   * Per-pattern live expansion (the `fromPatterns` audit mirror's source). A
   * malformed or too-broad pattern contributes nothing — expandRoots already
   * reports it on the resolve path.
   * @param workspaceRoot - optional workspace root: when given, the mirror
   *   covers the workspace-level merge (global patterns plus the session
   *   directories recorded against that root), so session-granted roots
   *   name their covering patterns in the panel.
   */
  _patternRoots(workspaceRoot) {
    const patterns = workspaceRoot === undefined ? this._currentPatterns() : this._mergedPatternsForWorkspace(workspaceRoot)
    // Called on every panel poll and every reconcile, each entry costing a real
    // directory walk: reuse the expansion TTL cache exactly like expandRoots.
    // The key is the pattern list alone, so equal lists share one snapshot.
    const key = JSON.stringify(patterns)
    const now = Date.now()
    const hit = this._patternRootsCache.get(key)
    if (hit !== undefined && now - hit.at < this.expandTtlMs) {
      this._patternRootsCache.delete(key) // refresh LRU order
      this._patternRootsCache.set(key, hit)
      return hit.value
    }
    const list = []
    for (const pattern of patterns) {
      try {
        list.push({ pattern, roots: expandTrustedRoots(pattern) })
      } catch {
        // no coverage contribution from a pattern that cannot expand
      }
    }
    this._patternRootsCache.set(key, { at: now, value: list })
    while (this._patternRootsCache.size > EXPAND_CACHE_LIMIT) {
      const oldest = this._patternRootsCache.keys().next().value
      this._patternRootsCache.delete(oldest)
    }
    return list
  }

  /**
   * Exclude / re-include one root — the runtime revocation list. Deliberately
   * NOT a Config field: exclusion is derived runtime state that lives only in
   * the manifest sidecar (the settings page stays the only config surface).
   * `true` triggers the reconcile that strips the ACE (success → history,
   * failure → pendingRevoke, retry next reconcile); `false` lifts the
   * exclusion so the next covered reconcile re-materializes the root (fresh
   * grantedAt).
   * @returns `{ ok: true, done }` with the reconcile tail promise, or
   *   `{ ok: false, error }` when no manifest record matches.
   */
  setRootExcluded(workspaceRoot, rootPath, excluded) {
    const record = this._manifestFor(workspaceRoot)
    const kick = () => {
      // Persist the intent BEFORE the reconcile: if the ACL pass throws, the
      // in-memory exclusion would otherwise be lost on restart and the
      // revoked directory would be materialized again (the exact failure the
      // exclusion exists to prevent). A FAILED persist aborts too: stripping
      // the ACE while the exclusion is not on disk is the same divergence,
      // just discovered later.
      if (!this._persistGranted(workspaceRoot)) {
        return { ok: false, error: `cannot persist the exclusion state for "${workspaceRoot}"` }
      }
      return {
        ok: true,
        done: this._reconcile(workspaceRoot).catch((error) => {
          this._warn(`exclusion reconcile failed: ${String(error?.message ?? error)}`)
        }),
      }
    }
    const entry = rootEntryAt(record, rootPath)
    if (entry !== undefined) {
      entry.excluded = excluded === true
      // Keep the durable registry in step: it is what survives the FIFO
      // eviction of `history`.
      if (excluded === true) markExcluded(record, entry.path)
      else unmarkExcluded(record, entry.path)
      return kick()
    }
    if (excluded !== true) {
      // The record left `roots` when the revocation completed or failed:
      // restore acts on the pendingRevoke / history copies instead.
      const key = comparablePath(rootPath)
      const pending = record.pendingRevoke.find((item) => comparablePath(item.path) === key)
      if (pending !== undefined && pending.origin === 'excluded') {
        pending.origin = 'config-removed' // exclusion lifted; the strip continues only while uncovered
        unmarkExcluded(record, pending.path)
        return kick()
      }
      const historyIndex = record.history.findLastIndex((item) => item.origin === 'excluded' && comparablePath(item.path) === key)
      // The registry outlives the FIFO-capped history: a path whose audit entry
      // was evicted must still be restorable.
      const registryHit = (Array.isArray(record.excluded) ? record.excluded : []).some((entry) => comparablePath(entry) === key)
      if (historyIndex >= 0 || registryHit) {
        // Coverage is judged against the merged pattern set of the workspace the
        // grants are recorded under (global + this session's directories), the
        // same set retryGrant uses: a session-only directory is covered by the
        // session layer alone, so the global list alone would wrongly refuse
        // to re-materialize a revoked session directory.
        const patterns = workspaceRoot === undefined ? this._currentPatterns() : this._mergedPatternsForWorkspace(workspaceRoot)
        const covered = this.expandRoots(patterns).some((root) => comparablePath(root) === key)
        if (!covered) return { ok: false, error: `no current pattern covers "${rootPath}" — nothing to re-materialize` }
        if (historyIndex >= 0) record.history.splice(historyIndex, 1) // restore consumes the exclusion record
        unmarkExcluded(record, rootPath)
        return kick()
      }
    }
    return { ok: false, error: `no manifest record for "${rootPath}"` }
  }

  /**
   * 全量视图形态：所有工作区的切片 + 本实例的工作区根。运行期记账按工作区
   * 分键（各工作区 SID 独立、撤销史互不相干），面板据此提供工作区切换，
   * 不再固定展示本实例配置的那个工作区。
   */
  manifestSliceAll() {
    if (this._manifest === null) this._manifest = loadManifest(this._manifestFile)
    const workspaces = {}
    for (const [root, record] of Object.entries(this._manifest.workspaces)) {
      workspaces[root] = JSON.parse(JSON.stringify({
        sid: record.sid,
        updatedAt: record.updatedAt,
        roots: record.roots,
        pendingRevoke: record.pendingRevoke,
        history: record.history,
        excluded: record.excluded,
      }))
    }
    // Key the placeholder canonically and reuse an existing record under any
    // spelling: a raw instance-root key would add a second empty slice to the
    // panel's workspace picker.
    const currentKey = alignmentKey(this._workspaceRoot) ?? ''
    if (currentKey.length > 0 && !Object.prototype.hasOwnProperty.call(workspaces, currentKey)) {
      const existing = Object.keys(workspaces).find((root) => comparablePath(root) === comparablePath(currentKey))
      if (existing === undefined) workspaces[currentKey] = emptyWorkspaceRecord()
    }
    return { current: currentKey, workspaces }
  }

  /**
   * Manual re-grant of one root (the panel's 重试授权 action for failed
   * rows): the automatic grant failed (typically ERROR_ACCESS_DENIED on the
   * directory's DACL), the user repaired the ACL out of band, and this
   * retries the materialization immediately instead of waiting for the next
   * resolve. Guarded: the path must be covered by the current patterns
   * (granting outside the config would be revoked by the next reconcile).
   * @returns `{ ok: true, status, error }` — status/error read back from the
   *   record after the attempt ('granted' or 'failed' + the failure reason).
   */
  retryGrant(workspaceRoot, rootPath) {
    if (acl === null) return { ok: false, error: 'ACE materialization applies to Windows only' }
    // Coverage is judged against the merged pattern set of the workspace the
    // grants are recorded under (global + this session's directories): a
    // session-only directory is covered by the session layer alone, so the
    // global list alone would wrongly report it uncovered.
    const patterns = workspaceRoot === undefined ? this._currentPatterns() : this._mergedPatternsForWorkspace(workspaceRoot)
    const covered = this.expandRoots(patterns).some((root) => comparablePath(root) === comparablePath(rootPath))
    if (!covered) return { ok: false, error: `no current pattern covers "${rootPath}"` }
    // Same invariant as the reconcile: a read-only session never materializes
    // write ACEs, not even through an explicit retry.
    const targetWorkspace = workspaceRoot ?? this._workspaceRoot
    const mayGrant = [...this._writeRoots].some((root) => comparablePath(root) === comparablePath(targetWorkspace))
    if (!mayGrant) return { ok: false, error: 'this workspace has no workspace-write session, so write access is not materialized' }
    const record = this._manifestFor(workspaceRoot)
    if (isExcludedPath(record, rootPath)) return { ok: false, error: `"${rootPath}" is excluded — restore it first` }
    ensureRootEntry(record, rootPath)
    this._ensureGrants(workspaceRoot, [rootPath], { force: true })
    const entry = rootEntryAt(record, rootPath)
    return { ok: true, status: entry?.status ?? null, error: entry?.error ?? null }
  }

  /**
   * The per-session directory view for the session panel: the session's own
   * patterns, the workspace root they resolve under, the merged pattern list
   * (global + session) and the count of roots that merge actually expands to
   * after exclusions are applied (a revoked root is filtered out, matching what
   * the sandbox really enforces). Pure read: no manifest writes, no reconcile.
   * @param sessionId - the session id to view (validated; invalid → empty view
   *   reflecting the GLOBAL layer only, anchored at the instance root).
   * @param sessionCwd - optional caller-supplied session workspace root: when
   *   the sidecar has no recorded mapping yet, it anchors the merged-count
   *   computation to the session's actual workspace instead of the instance
   *   root, so the panel never overstates or understates the effective set.
   * @returns `{ sessionId, dirs, workspaceRoot, mergedPatterns, mergedCount }`.
   */
  sessionDirsView(sessionId, sessionCwd) {
    const valid = isValidSessionId(sessionId)
    const dirs = valid ? getSessionDirs(this._sessionDirsData(), sessionId) : []
    const record = valid ? this._sessionDirsData().sessions[sessionId] : undefined
    // An invalid id has no session layer to anchor: fall back to the instance
    // root so the merged count cannot look session-aware while dirs is empty.
    const workspaceRoot = valid
      ? (record && typeof record.workspaceRoot === 'string' ? record.workspaceRoot : (typeof sessionCwd === 'string' && sessionCwd.length > 0 ? sessionCwd : null))
      : null
    const merged = valid ? this._mergedPatterns({ id: sessionId }) : this._currentPatterns()
    const roots = this._effectiveRoots(workspaceRoot ?? this._workspaceRoot, merged)
    return {
      sessionId: valid ? sessionId : '',
      dirs,
      workspaceRoot,
      mergedPatterns: merged,
      mergedCount: roots.length,
    }
  }

  /**
   * Save one session's directory list (the panel's 保存 action). Validates
   * the session id, normalizes the list (session-dirs.mjs) and persists the
   * sidecar. When the session already resolved under a known workspace root,
   * the ACL reconcile for that root is kicked so the new directories
   * materialize (and removed ones are reclaimed) without waiting for the
   * next resolve. Returns the refreshed view.
   * @param sessionId - the session id to save for.
   * @param dirs - the new pattern list.
   * @param workspaceRoot - the workspace root to record the mapping under
   *   (the session's cwd; omitted → keep the stored mapping).
   * @returns `{ ok: true, view }` or `{ ok: false, error }`.
   */
  setSessionDirs(sessionId, dirs, workspaceRoot) {
    if (!isValidSessionId(sessionId)) return { ok: false, error: `invalid session id: ${JSON.stringify(sessionId)}` }
    // Refuse an over-long list instead of silently keeping the first
    // MAX_SESSION_DIRS entries: the panel would otherwise report success for a
    // list the sandbox never fully authorized.
    // Validate the shape server-side as well as in the panel: an entry that
    // cannot expand would be stored, reported as saved and then silently
    // skipped, which is worse than a clear refusal.
    if (Array.isArray(dirs)) {
      for (const entry of dirs) {
        const issue = dirPatternIssue(entry)
        if (issue !== null) return { ok: false, error: `invalid directory pattern ${JSON.stringify(entry)}: ${issue}` }
        // A POSIX-style absolute path is not a usable root on Windows (it
        // resolves against the current drive), and expansion refuses it:
        // refuse at save time instead of storing a never-effective entry.
        if (process.platform === 'win32' && typeof entry === 'string' && /^[\\/](?![\\/])/u.test(entry.trim())) {
          return { ok: false, error: `invalid directory pattern ${JSON.stringify(entry)}: on Windows use a drive-letter path (e.g. "D:\\opt\\tools")` }
        }
      }
    }
    // Count the entries that would actually be stored (trimmed, non-blank,
    // deduplicated): duplicates must never trigger the refusal.
    const uniqueCount = Array.isArray(dirs)
      ? new Set(dirs
        .filter((entry) => typeof entry === 'string' && entry.trim().length > 0)
        .map((entry) => comparablePath(entry.trim()))).size
      : 0
    if (uniqueCount > MAX_SESSION_DIRS) {
      return { ok: false, error: `too many directories (${uniqueCount} after dedupe, limit ${MAX_SESSION_DIRS})` }
    }
    const data = this._sessionDirsData()
    // Snapshot the record before mutating: storeSessionDirs rewrites the
    // in-memory sidecar, and a later persist failure must NOT leave the
    // process carrying an unpersisted authorization (fail-open). On save
    // error the snapshot is restored so memory and disk stay consistent.
    const previous = data.sessions[sessionId]
    const hadRecord = previous !== undefined
    const previousRoot = hadRecord && typeof previous.workspaceRoot === 'string' ? previous.workspaceRoot : null
    let record
    try {
      record = storeSessionDirs(data, sessionId, dirs, workspaceRoot)
    } catch (error) {
      return { ok: false, error: String(error?.message ?? error) }
    }
    // An empty list is no authorization at all: drop the record instead of
    // keeping an empty shell, so the sidecar does not accumulate one entry per
    // session that was ever configured (removeSessionRecord's production
    // caller). The reconcile still targets the root the ACEs were materialized
    // under, so clearing reclaims them.
    let reconcileRoot = record.workspaceRoot
    if (record.dirs.length === 0) {
      removeSessionRecord(data, sessionId)
      reconcileRoot = previousRoot
    }
    try {
      saveSessionDirs(this._sessionDirsFile, data)
    } catch (error) {
      // Roll back the in-memory change: the authorization must not take effect
      // in this process when it never reached the disk. defineSessionRecord
      // takes the session MAP, so pass data.sessions (not data) or the
      // unpersisted authorization stays in the map (fail-open).
      if (hadRecord) defineSessionRecord(data.sessions, sessionId, previous)
      else delete data.sessions[sessionId]
      return { ok: false, error: `cannot persist session dirs (${this._sessionDirsFile}): ${String(error?.message ?? error)}` }
    }
    // Kick the reconcile for the workspace the grants belong to so the ACL
    // side mirrors the new list immediately; fire-and-forget, warn only.
    // This runs even when the list is now EMPTY: clearing a session's
    // directories must reclaim the ACEs already materialized for them, and
    // the reconcile's wanted-set diff removes roots the session no longer
    // covers. The kick targets the stored workspace root (the root the ACEs
    // were materialized under): a session with no recorded mapping has no
    // root the grants could be accounted against, so there is nothing to
    // reconcile here — the mapping is recorded on the next resolve, and the
    // reconcile for that root follows from it.
    // Keys go through alignmentKey: the manifest is keyed by canonical roots, so a
    // second spelling would create a duplicate record and split the wanted set.
    if (acl !== null && reconcileRoot !== null) {
      this._reconcile(alignmentKey(reconcileRoot)).catch((error) => {
        this._warn(`session dirs reconcile failed: ${String(error?.message ?? error)}`)
      })
    }
    // The session may have moved to another workspace since its ACEs were
    // materialized: reclaim the old root too, or the previous workspace's SID
    // keeps write access it no longer covers (same semantics as
    // _rememberSessionWorkspace).
    if (acl !== null && previousRoot !== null && comparablePath(previousRoot) !== comparablePath(reconcileRoot)) {
      this._reconcile(alignmentKey(previousRoot)).catch((error) => {
        this._warn(`session dirs reconcile failed for the previous workspace: ${String(error?.message ?? error)}`)
      })
    }
    // Anchor the view to the workspace the list belonged to: after a clear the
    // record is gone, so without the hint the merged count would be computed
    // against the instance root instead of the session's workspace.
    return { ok: true, view: this.sessionDirsView(sessionId, workspaceRoot ?? previousRoot ?? undefined) }
  }

  _disposeGrants() {
    for (const grant of this._grants.values()) {
      try {
        grant.dispose() // standing ACEs stay; SID allocations are freed
      } catch (error) {
        this._warn(`grant cleanup failed: ${String(error?.message ?? error)}`)
      }
    }
    this._grants.clear()
    this._granted.clear()
  }

  /** Extra model-facing context so the agent knows allowed roots are
   * writable. The section is a CORRECTION, not an announcement: the stock
   * `sandbox:policy` text (inherited from the swapped row's base class) pins
   * the workspace-write boundary to the session workspace, and the stock
   * renderer is module-private, so the wider boundary can only be stated in
   * an appended section. The text always renders the pattern summary
   * (renderRootsContext, issue #13). `context()` hands back the disposer
   * that removes the section, so it is registered as an effect: a reload
   * must not leave the old section behind (a duplicate name would fail the
   * next activation). */
  _registerTrustedRootsContext(ctx) {
    try {
      ctx.inject(['systemPrompt'], (scope) => {
        // inner catch: a throw here escapes ctx.inject and would leave the plugin pending
        try {
          scope.effect(() => scope.systemPrompt.context({
            name: 'sandbox:allowlist',
            order: contextOrderFor(scope.systemPrompt, 1),
            text: (context) => {
              const session = context.agent?.session
              if (session === undefined) return ''
              // Per-session view: the session's own directories merge with
              // the global list, and the count reflects what this session
              // actually resolves (exclusions included). The resolved policy
              // is the same object the enforcing consumers see, so the
              // announcement can never disagree with the fence.
              const policy = this.resolve({ session })
              // The user is working in this workspace: bring the ACL side in
              // line with the current Config (the Config alone changes no ACE).
              this._alignWorkspace(policy.workspaceRoot)
              const patterns = this._mergedPatterns(session)
              return renderRootsContext({ patterns, roots: Array.isArray(policy.extraRoots) ? policy.extraRoots : [] })
            },
          }), 'sandbox:allowlist-roots-context')
        } catch (error) {
          this._warn(`trusted-roots context registration skipped: ${String(error)}`)
        }
      })
    } catch (error) {
      this._warn(`system-prompt context registration skipped: ${String(error)}`)
    }
  }

  /** Extra model-facing context telling the agent which reads are restricted,
   * so it does not thrash on denied files and knows ask-rule reads need the
   * user's approval. Registered as an effect (see
   * {@link _registerTrustedRootsContext}). */
  _registerNoReadContext(ctx) {
    try {
      ctx.inject(['systemPrompt'], (scope) => {
        // inner catch: a throw here escapes ctx.inject and would leave the plugin pending
        try {
          scope.effect(() => scope.systemPrompt.context({
            name: 'sandbox:noRead',
            order: contextOrderFor(scope.systemPrompt, 2),
            text: (context) => {
              const session = context.agent?.session
              if (session === undefined) return ''
              // The explicit trust escape hatch drops the rules everywhere else
              // (fs fence, read gate, escalation), so the model must not be told
              // a restriction exists that is not enforced.
              if (this.defaultMode === 'danger-full-access') return ''
              const rules = this._noReadCompiled()
              if (rules.length === 0) return ''
              const deny = rules.filter((rule) => rule.action === 'deny').map((rule) => rule.pattern)
              const ask = rules.filter((rule) => rule.action === 'ask').map((rule) => rule.pattern)
              const parts = []
              if (deny.length > 0) {
                parts.push(`file reads are DENIED for names matching ${JSON.stringify(deny)} — do not attempt them; tell the user instead`)
              }
              if (ask.length > 0) {
                parts.push(`file reads for names matching ${JSON.stringify(ask)} require the user's approval (ask — reading them without approval will be refused)`)
              }
              return `sandbox-allowlist read restrictions: ${parts.join('; ')}.`
            },
          }), 'sandbox:allowlist-noread-context')
        } catch (error) {
          this._warn(`noRead context registration skipped: ${String(error)}`)
        }
      })
    } catch (error) {
      this._warn(`system-prompt context registration skipped: ${String(error)}`)
    }
  }

  _warn(message) {
    try {
      this.ctx.logger?.warn?.(`sandbox-allowlist: ${message}`)
    } catch {
      // logger unavailable — a broken logger must never break the sandbox
    }
  }
}

export default AllowlistPolicyService
