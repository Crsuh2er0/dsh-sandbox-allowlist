/**
 * Self-check for the dsh-sandbox-allowlist package.
 *
 * Run inside the dsh installation context so `@deepseek-ai/*` resolves to the
 * installed packages. From the repository root:
 *
 *   node --experimental-loader ./test/resolve-hook.mjs test/test.mjs
 *
 * with `DHS_INSTALL_ANCHOR` pointing at the dsh installation (see
 * docs/development.md). Without the hook the @deepseek-ai imports fail to
 * resolve; the pure pattern/manifest checks can still be run standalone by
 * commenting the plugin imports.
 */

import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, symlinkSync, writeFileSync, rmSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, parse } from 'node:path'

import {
  hasMeta,
  patternToRegExp,
  expandTrustedRoots,
  dirPatternIssue,
} from '../lib/patterns.mjs'
import {
  normalizeCommand,
  patternToCommandRegExp,
  compileCommandRules,
  validateCommandRule,
} from '../lib/command-rules.mjs'
import {
  decideCommand,
  dispositionForAction,
  denyReason,
} from '../lib/command-gate.mjs'
import {
  describeStatement,
} from '../lib/command-rules.mjs'
import {
  CONTAINER_INHERITABLE_CLASSES,
  decide,
  makeScopePredicate,
  suggestRule,
  suggestionExcluded,
} from '../lib/command-decision.mjs'
import { SEGMENT_CLASSES, classifyStatement, capabilityTables, pathTokens } from '../lib/command-classes.mjs'
import { analyzeCommand } from '../lib/command-analyze.mjs'
import { splitCommandSegments } from '../lib/command-structure.mjs'
import { makeScriptExpander, scriptNameOf } from '../lib/command-expand.mjs'
import {
  CommandAudit,
  ProposalStore,
  describeProposal,
  explainDecision,
} from '../lib/command-audit.mjs'
import {
  NO_READ_ACTIONS,
  NO_READ_TOOLS,
  validateNoReadRule,
  compileNoReadRules,
  noReadRuleIssues,
  resolveNoRead,
} from '../lib/read-deny.mjs'
import { decideNoRead } from '../lib/read-gate.mjs'
import {
  stripDaclSddl,
  revokeWriteAces,
  collectRevokeDirs,
  resolvePowerShell,
} from '../lib/acl-revoke.mjs'
import {
  writeSidForDirectory,
  parseDaclHits,
} from '../lib/acl-scan.mjs'
import {
  MANIFEST_FILE_NAME,
  MANIFEST_VERSION,
  HISTORY_LIMIT,
  manifestPath,
  loadManifest,
  saveManifest,
  emptyWorkspaceRecord,
  emptyRootEntry,
  workspaceRecord,
  rootEntryAt,
  ensureRootEntry,
  removeRootEntry,
  activeEntries,
  isExcludedPath,
  markExcluded,
  unmarkExcluded,
  diffGrantedV2,
  refreshFromPatterns,
  pushHistory,
  moveRootToHistory,
  enterPendingRevoke,
  dropPendingRevoke,
} from '../lib/grant-manifest.mjs'
import AllowlistPolicyService, { SETTINGS_ENTRY_ID, AllowlistSettingsSchema, CommandRuleSchema, CommandSettingsSchema, renderRootsContext } from '../lib/policy.mjs'
import AllowlistFileSystem from '../lib/fs.mjs'
import providerDefault, { AllowlistSandboxProvider, appendSeatbeltRoots } from '../lib/provider.mjs'
import { SandboxPolicyService } from '@deepseek-ai/dsh-sandbox-policy'
import { SandboxedFileSystem } from '@deepseek-ai/dsh-fs-sandbox'
import { LocalSandboxProvider } from '@deepseek-ai/dsh-sandbox-local'

// ── 启动时清扫陈旧夹具 ─────────────────────────────────────────────────────
// 清理钩子是 best-effort，Windows 上偶发的 rmSync 失败会每轮留下 1~2 个夹具
// 目录（历史观察）。只扫超过 24h 的同名前缀目录——阈值远大于任何一轮运行时长，
// 并行运行中的新鲜目录不受影响；清扫失败不影响本次测试。
{
  const cutoff = Date.now() - 24 * 60 * 60 * 1000
  const prefixes = ['dsh-allowlist-', 'dsh-grants-', 'dsh-revoke-tree-', 'dsh-scan-sid-', 'dsh-verify-ace-', 'dsh-drymount-']
  try {
    for (const name of readdirSync(tmpdir())) {
      if (!prefixes.some((prefix) => name.startsWith(prefix))) continue
      try {
        const full = join(tmpdir(), name)
        if (statSync(full).mtimeMs < cutoff) rmSync(full, { recursive: true, force: true })
      } catch { /* best effort */ }
    }
  } catch { /* best effort */ }
}

// ── pattern matcher ────────────────────────────────────────────────────────
assert.equal(hasMeta('D:\\Shared\\Tools'), false)
assert.equal(hasMeta('D:\\Data\\logs\\*'), true)
assert.equal(hasMeta('D:\\**\\cache'), true)

const reDoubleStar = patternToRegExp('D:\\Shared\\**')
assert.ok(reDoubleStar.test('D:\\Shared\\a'))
assert.ok(reDoubleStar.test('D:\\Shared\\a\\b\\c'))
assert.ok(!reDoubleStar.test('D:\\SharedOther\\a'))

const reSingleStar = patternToRegExp('D:\\Data\\logs\\*')
assert.ok(reSingleStar.test('D:\\Data\\logs\\x'))
assert.ok(!reSingleStar.test('D:\\Data\\logs\\x\\y'))

// ── command rules ──────────────────────────────────────────────────────────
// normalizing collapses surrounding and inner whitespace; ignores casing on win32
assert.equal(normalizeCommand('  git   status  '), 'git status')
assert.equal(normalizeCommand(''), '')
assert.equal(normalizeCommand(null), '')

// wildcard translation: `*` any run, `?` one char, anchored
const gitAny = patternToCommandRegExp('git *')
assert.ok(gitAny.test('git status --porcelain'))
assert.ok(gitAny.test('git commit -m hi'))
assert.ok(!gitAny.test('git'))
const gitCommit = patternToCommandRegExp('git commit *')
assert.ok(gitCommit.test('git commit -m hi'))
assert.ok(!gitCommit.test('git status'))
assert.ok(patternToCommandRegExp('git statu?').test('git status'))

// last-match-wins with tool-aware rules
const rules = [
  { tool: 'bash', pattern: 'git *', action: 'allow' },
  { tool: 'pwsh', pattern: 'git *', action: 'ask' },
  { pattern: 'rm -rf *', action: 'deny' }, // tool omitted ⇒ all tools
  { tool: 'bash', pattern: 'git push *', action: 'deny' }, // more specific, later
]
const match = compileCommandRules(rules)
assert.equal(match('bash', 'git status'), 'allow')
assert.equal(match('pwsh', 'git status'), 'ask')
assert.equal(match('bash', 'git push origin main'), 'deny') // last match wins
assert.equal(match('bash', 'rm -rf /tmp/x'), 'deny')        // tool-omitted applies to bash
assert.equal(match('pwsh', 'rm -rf /tmp/x'), 'deny')        // and to pwsh
assert.equal(match('bash', 'npm test'), null)               // no match

// resolveCommandAction was removed: the gates call compileCommandRules and
// apply the configured fallback themselves (null ⇒ delegate/ask/deny default,
// asserted by the `npm test` line above)

// malformed rules are skipped, never thrown
assert.equal(validateCommandRule({ pattern: 'git *', action: 'allow' }), null)
assert.ok(validateCommandRule({ pattern: 'git *', action: 'bogus' }) !== null)
assert.ok(validateCommandRule({ pattern: '' }) !== null)
assert.ok(validateCommandRule({ tool: 'cmd', pattern: 'x', action: 'allow' }) !== null)
assert.ok(validateCommandRule({ pattern: 'git *', action: 'allow-escalate' }) !== null, 'allow-escalate was removed: it is no longer a valid action')
assert.ok(validateCommandRule({ program: 'git', action: 'allow' }) !== null, 'the argv-level program selector was removed')

// gate decision → PreToolDecision-shaped result, with delegate sentinel
assert.equal(decideCommand({ rules, default: 'delegate' }, 'bash', 'npm test'), 'delegate')
assert.deepEqual(decideCommand({ rules }, 'bash', 'git status'), { kind: 'allow' })
assert.deepEqual(decideCommand({ rules }, 'bash', 'git push origin main'), { kind: 'deny' })
assert.deepEqual(decideCommand({ rules, default: 'ask' }, 'bash', 'npm test'), { kind: 'ask' })
// 规则匹配的大小写折叠只在 Windows 开启（POSIX 大小写敏感）。
assert.deepEqual(
  decideCommand({ rules }, 'bash', 'GIT STATUS'),
  process.platform === 'win32' ? { kind: 'allow' } : 'delegate',
)
assert.equal(dispositionForAction('allow').kind, 'allow')
assert.equal(dispositionForAction('deny').kind, 'deny')
assert.equal(dispositionForAction('ask').kind, 'ask')
assert.equal(dispositionForAction('bogus'), 'delegate')
assert.match(denyReason('bash', 'rm -rf /'), /deny rule/)

// command rule / settings schemas validate and reject junk
{
  const ruleResult = CommandRuleSchema['~standard'].validate({ pattern: 'git *', action: 'allow' })
  assert.ok('value' in ruleResult, 'command rule validates: ' + JSON.stringify(ruleResult.issues))
  assert.equal(ruleResult.value.pattern, 'git *')
  const toolResult = CommandRuleSchema['~standard'].validate({ tool: 'bash', pattern: 'git *', action: 'allow' })
  assert.ok('value' in toolResult, 'rule with tool validates')
  const badAction = CommandRuleSchema['~standard'].validate({ pattern: 'git *', action: 'go' })
  assert.ok('issues' in badAction, 'rule rejects an unknown action')
  const badTool = CommandRuleSchema['~standard'].validate({ tool: 'cmd', pattern: 'x', action: 'allow' })
  assert.ok('issues' in badTool, 'rule rejects an unknown tool')

  const cmds = CommandSettingsSchema['~standard'].validate({ default: 'ask', rules: [{ pattern: 'git *', action: 'allow' }] })
  assert.ok('value' in cmds, 'commands settings validates')
  assert.equal(cmds.value.default, 'ask')
  assert.equal(cmds.value.rules.length, 1)
}

// ── ACL reclamation (SDDL strip is pure; spawn helpers stay platform-safe) ──
{
    // explicit + inherited copies of the workspace SID are dropped in one pass
    const sddl = 'D:AI(A;OICI;0x110156;;;S-1-4-1-2)(A;OICIID;0x110156;;;S-1-4-1-2)(A;ID;FA;;;BA)'
    const out = stripDaclSddl(sddl, 'S-1-4-1-2')
    assert.equal(out.count, 2)
    assert.equal(out.sddl, 'D:AI(A;ID;FA;;;BA)')

    // absent SID → untouched, zero count
    const untouched = stripDaclSddl('D:(A;ID;FA;;;SY)', 'S-1-4-9-9')
    assert.equal(untouched.count, 0)
    assert.equal(untouched.sddl, 'D:(A;ID;FA;;;SY)')

    // every segment naming the SID is removed, others preserved in order
    const multiple = stripDaclSddl('D:(A;OICI;0x110156;;;S-1-4-7-8)(A;ID;0x1301bf;;;AU)(A;OICI;0x110156;;;S-1-4-7-8)', 'S-1-4-7-8')
    assert.equal(multiple.count, 2)
    assert.equal(multiple.sddl, 'D:(A;ID;0x1301bf;;;AU)')

    // Object GUID slots must not defeat the match: scan and strip share one
    // 6-field ACE shape, so a hit can never be reported as revoked while the
    // ACE stays on disk.
    const withGuids = 'D:(A;OICI;0x110156;11111111-1111-1111-1111-111111111111;22222222-2222-2222-2222-222222222222;S-1-4-1-2)'
    assert.equal(parseDaclHits(withGuids, 'S-1-4-1-2').length, 1, 'the scan sees the GUID-bearing ACE')
    const guidStrip = stripDaclSddl(withGuids, 'S-1-4-1-2')
    assert.equal(guidStrip.count, 1, 'the strip removes exactly the ACE the scan reports')
    assert.equal(guidStrip.sddl, 'D:')
    // an empty/short DACL round-trips unchanged
    assert.equal(stripDaclSddl('D:', 'S-1-4-1-1').sddl, 'D:')

    // non-Windows invocation is a no-op; on Windows it spawns — never touched here
    const noop = await revokeWriteAces([], 'S-1-4-1-2')
    assert.equal(noop.ok, true)

    // PowerShell host resolution: a host must resolve on win32, none elsewhere
    const host = resolvePowerShell()
    if (process.platform === 'win32') {
      assert.ok(host && host.exe, 'a PowerShell host resolves on win32')
      assert.equal(typeof host.pin51, 'boolean')
    } else {
      assert.equal(host, null)
    }
  }

  // ── grants manifest v2（v1 迁移 / 记账字段 / 往返） ───────────────────────
  {
    const manifestBase = mkdtempSync(join(tmpdir(), 'dsh-grants-man-'))
    try {
      const file = manifestPath(manifestBase)
      // missing file → empty v2; corrupt file → empty v2, never throws
      assert.deepEqual(loadManifest(file), { version: MANIFEST_VERSION, workspaces: {} })
      writeFileSync(file, '{oops', 'utf8')
      assert.deepEqual(loadManifest(file), { version: MANIFEST_VERSION, workspaces: {} })

      // v1 → v2 migration: bare string lists wrap as granted records and ask
      // for a write-back
      writeFileSync(file, JSON.stringify({ workspaces: { 'W:\\work': ['D:\\Shared\\Tools', 'D:\\Data\\logs'] } }), 'utf8')
      const migrated = loadManifest(file)
      assert.equal(migrated.version, MANIFEST_VERSION)
      assert.equal(migrated.needsWriteBack, true)
      const migratedRecord = migrated.workspaces['W:\\work']
      assert.deepEqual(migratedRecord.roots.map((entry) => entry.path), ['D:\\Shared\\Tools', 'D:\\Data\\logs'])
      assert.ok(
        migratedRecord.roots.every((entry) => entry.status === 'granted' && entry.excluded === false && Array.isArray(entry.fromPatterns)),
        'v1 roots wrap as granted, unexcluded records with a fromPatterns list',
      )
      assert.deepEqual(migratedRecord.pendingRevoke, [])
      assert.deepEqual(migratedRecord.history, [])
      saveManifest(file, migrated)
      assert.equal(loadManifest(file).needsWriteBack, undefined) // written back in v2
      assert.equal(migrated.needsWriteBack, undefined, 'the in-memory migration marker is cleared too')

      // round-trip: a full v2 record (roots + pendingRevoke + history) survives
      const manifest = { version: MANIFEST_VERSION, workspaces: {} }
      const record = workspaceRecord(manifest, 'W:\\work')
      record.sid = 'S-1-4-1-2'
      const entry = ensureRootEntry(record, 'D:\\Shared\\Tools')
      entry.grantedAt = '2026-10-04T00:00:00.000Z'
      entry.fromPatterns = ['D:\\Shared\\**']
      enterPendingRevoke(record, { path: 'D:\\Gone', origin: 'excluded', error: 'boom' })
      pushHistory(record, { path: 'D:\\Old', origin: 'config-removed' })
      saveManifest(file, manifest)
      const loaded = loadManifest(file)
      assert.equal(MANIFEST_FILE_NAME, 'sandbox-allowlist-grants.json')
      assert.equal(loaded.workspaces['W:\\work'].sid, 'S-1-4-1-2')
      const looseLookup = rootEntryAt(loaded.workspaces['W:\\work'], 'd:\\shared\\tools')
      if (process.platform === 'win32') {
        assert.equal(looseLookup.grantedAt, '2026-10-04T00:00:00.000Z', 'root lookup is separator/case-insensitive')
      } else {
        assert.equal(looseLookup, undefined, 'POSIX keeps the path spelling literal, so the mismatched spelling misses')
      }
      assert.equal(loaded.workspaces['W:\\work'].pendingRevoke[0].origin, 'excluded')
      assert.equal(loaded.workspaces['W:\\work'].history[0].path, 'D:\\Old')

      // accounting: only granted && !excluded entries count as carrying the ACE
      const book = emptyWorkspaceRecord()
      ensureRootEntry(book, 'D:\\A') // default status: granted
      ensureRootEntry(book, 'D:\\B').status = 'failed'
      const excludedEntry = ensureRootEntry(book, 'D:\\C')
      excludedEntry.status = 'granted'
      excludedEntry.excluded = true
      assert.deepEqual(activeEntries(book).map((active) => active.path), ['D:\\A'])
      assert.deepEqual(emptyRootEntry('D:\\X'), {
        path: 'D:\\X', status: 'granted', grantedAt: null, fromPatterns: [], triggeredBy: '',
        excluded: false, error: null, errorAt: null, attempts: 0,
      })

      // The durable exclusion registry outlives the FIFO-capped history: an
      // evicted audit entry must never lift a user's revocation.
      const durable = emptyWorkspaceRecord()
      assert.equal(markExcluded(durable, 'D:\\Keep\\Me'), true)
      assert.equal(markExcluded(durable, 'D:\\Keep\\Me'), false, 'marking twice is idempotent')
      for (let i = 0; i < HISTORY_LIMIT + 5; i += 1) {
        pushHistory(durable, { path: `D:\\Noise\\${i}`, origin: 'config-removed' })
      }
      assert.equal(durable.history.some((entry) => entry.path === 'D:\\Keep\\Me'), false, 'the audit entry is evicted')
      assert.equal(isExcludedPath(durable, 'D:\\Keep\\Me'), true, 'the exclusion survives the audit eviction')
      assert.equal(unmarkExcluded(durable, 'D:\\Keep\\Me'), true)
      assert.equal(isExcludedPath(durable, 'D:\\Keep\\Me'), false, 'restore lifts the exclusion')

      // Legacy manifests seed the registry from history on load, so an upgrade
      // never loses an exclusion that the next FIFO trim would have dropped.
      const seedFile = join(manifestBase, 'seed.json')
      writeFileSync(seedFile, JSON.stringify({
        version: 2,
        workspaces: { 'W:\\work': { roots: [], pendingRevoke: [], history: [{ path: 'D:\\Seeded', origin: 'excluded', revokedAt: null, fromPatterns: [] }] } },
      }), 'utf8')
      const seededManifest = loadManifest(seedFile)
      const seededRecord = seededManifest.workspaces['W:\\work']
      for (let i = 0; i < HISTORY_LIMIT + 5; i += 1) {
        pushHistory(seededRecord, { path: `D:\\Noise\\${i}`, origin: 'config-removed' })
      }
      assert.equal(seededRecord.history.some((entry) => entry.path === 'D:\\Seeded'), false, 'the seeded audit entry is evicted')
      assert.equal(isExcludedPath(seededRecord, 'D:\\Seeded'), true, 'the seeded exclusion survives')
    } finally {
      rmSync(manifestBase, { recursive: true, force: true })
    }
  }

  // ── granted × wanted diff（排除感知，父先序） ─────────────────────────────
  {
    const record = emptyWorkspaceRecord()
    ensureRootEntry(record, 'D:\\x').status = 'granted'
    ensureRootEntry(record, 'D:\\x\\b').status = 'granted'
    const excludedRoot = ensureRootEntry(record, 'D:\\ex') // excluded: revoked however much patterns cover it
    excludedRoot.status = 'granted'
    excludedRoot.excluded = true
    ensureRootEntry(record, 'D:\\fail').status = 'failed' // not in the skip-set → retried

    const plain = diffGrantedV2(record, ['D:\\x', 'D:\\x\\b', 'D:\\new', 'D:\\ex', 'D:\\fail'])
    assert.deepEqual(plain.toAdd.sort(), ['D:\\fail', 'D:\\new'], 'excluded never re-adds; failed retries')
    assert.deepEqual(plain.toRemove, ['D:\\ex'], 'only the excluded still-granted root is revoked here')

    // parents are reclaimed before children (a child must never re-inherit
    // from a batch root that is being reclaimed in the same run)
    const nested = emptyWorkspaceRecord()
    ensureRootEntry(nested, 'D:\\x').status = 'granted'
    ensureRootEntry(nested, 'D:\\x\\b').status = 'granted'
    assert.deepEqual(diffGrantedV2(nested, []).toRemove, ['D:\\x', 'D:\\x\\b'])

    // history-excluded membership: a completed exclusion still blocks re-adding
    const revoked = emptyWorkspaceRecord()
    pushHistory(revoked, { path: 'D:\\gone', origin: 'excluded' })
    assert.deepEqual(diffGrantedV2(revoked, ['D:\\gone']).toAdd, [])
    assert.equal(isExcludedPath(revoked, 'D:\\GONE'), process.platform === 'win32', 'exclusion lookup folds case on Windows only')

    // duplicate wanted roots collapse; identical sets → no work
    assert.deepEqual(diffGrantedV2(emptyWorkspaceRecord(), ['a', 'a']).toAdd, ['a'])
    const same = diffGrantedV2(emptyWorkspaceRecord(), [])
    assert.deepEqual(same.toAdd, [])
    assert.deepEqual(same.toRemove, [])
  }

  // ── history FIFO 封顶 + pendingRevoke 单条约束 ────────────────────────────
  {
    const record = emptyWorkspaceRecord()
    for (let i = 0; i < HISTORY_LIMIT + 5; i += 1) {
      pushHistory(record, { path: `D:\\h${i}`, origin: 'config-removed', revokedAt: `t${i}` })
    }
    assert.equal(record.history.length, HISTORY_LIMIT)
    assert.equal(record.history[0].path, 'D:\\h5', 'oldest dropped first, order kept')
    assert.equal(record.history.at(-1).path, `D:\\h${HISTORY_LIMIT + 4}`)

    const book = emptyWorkspaceRecord()
    enterPendingRevoke(book, { path: 'D:\\a', origin: 'config-removed', error: 'e1' })
    enterPendingRevoke(book, { path: 'D:\\a', origin: 'excluded', error: 'e2' })
    assert.equal(book.pendingRevoke.length, 1, 'one pendingRevoke entry per path')
    assert.equal(book.pendingRevoke[0].origin, 'excluded')
    if (process.platform === 'win32') {
      assert.equal(dropPendingRevoke(book, 'd:\\A'), true)
      assert.equal(book.pendingRevoke.length, 0)
    } else {
      assert.equal(dropPendingRevoke(book, 'd:\\A'), false, 'POSIX keeps the path spelling literal')
      assert.equal(book.pendingRevoke.length, 1)
    }
  }

  // ── normalizeRecord 容错矩阵（L1-04：经 loadManifest 公共入口驱动，私有函数不导出） ──
  {
    const base = mkdtempSync(join(tmpdir(), 'dsh-grants-norm-'))
    try {
      const file = manifestPath(base)
      // roots 非对象项与缺 path 项直接丢弃（VAR-1 修复后契约，与 pendingRevoke/
      // history 的缺 path 丢弃语义对齐）；合法对象条目收敛为完整记录。
      writeFileSync(file, JSON.stringify({ workspaces: { W: { roots: [null, 42, 'str', { path: 42 }, { path: 'D:\\ok' }] } } }), 'utf8')
      const rootsLoaded = loadManifest(file)
      const rootsRecord = rootsLoaded.workspaces.W
      assert.deepEqual(rootsRecord.roots, [emptyRootEntry('D:\\ok')], 'non-object and pathless roots items drop; valid items keep the full contract shape')
      assert.equal(rootsLoaded.needsWriteBack, undefined, 'a v2-shaped value never asks for write-back')

      // pendingRevoke：缺 path 整条丢弃；缺字段用契约默认补齐
      writeFileSync(file, JSON.stringify({ workspaces: { W: { pendingRevoke: [{ path: 'D:\\p' }, { origin: 'excluded' }] } } }), 'utf8')
      const pendingRecord = loadManifest(file).workspaces.W
      assert.deepEqual(pendingRecord.pendingRevoke, [
        { path: 'D:\\p', fromPatterns: [], origin: 'config-removed', error: null, attempts: 0, lastAttemptAt: null },
      ], 'pendingRevoke entries fill contract defaults; pathless entries drop')

      // history：缺 path 丢弃；origin 非法值回退 config-removed；revokedAt 缺省 null
      writeFileSync(file, JSON.stringify({ workspaces: { W: { history: [{ path: 'D:\\h1' }, { origin: 'excluded' }, { path: 'D:\\h2', origin: 'bogus', revokedAt: 't0' }] } } }), 'utf8')
      const historyRecord = loadManifest(file).workspaces.W
      assert.deepEqual(historyRecord.history, [
        { path: 'D:\\h1', revokedAt: null, origin: 'config-removed', fromPatterns: [] },
        { path: 'D:\\h2', revokedAt: 't0', origin: 'config-removed', fromPatterns: [] },
      ], 'history entries fill defaults; bogus origins fall back to config-removed')

      // attempts 非数字归 0（Number.isFinite 为真则保留，含小数——宽松行为如实断言）
      writeFileSync(file, JSON.stringify({ workspaces: { W: { pendingRevoke: [{ path: 'D:\\a1', attempts: 'x' }, { path: 'D:\\a2', attempts: 3.5 }] } } }), 'utf8')
      const attemptsRecord = loadManifest(file).workspaces.W
      assert.equal(attemptsRecord.pendingRevoke[0].attempts, 0)
      assert.equal(attemptsRecord.pendingRevoke[1].attempts, 3.5, 'finite numbers pass through (3.5 kept)')

      // sid/updatedAt 非字符串被丢弃
      writeFileSync(file, JSON.stringify({ workspaces: { W: { sid: 42, updatedAt: 7, roots: [] } } }), 'utf8')
      const scalarRecord = loadManifest(file).workspaces.W
      assert.equal(scalarRecord.sid, null)
      assert.equal(scalarRecord.updatedAt, null)

      // 整个工作区值为 null/42/字符串 → 空记录 + needsWriteBack
      writeFileSync(file, JSON.stringify({ workspaces: { W: null, X: 42, Y: 'str' } }), 'utf8')
      const junkLoaded = loadManifest(file)
      assert.deepEqual(junkLoaded.workspaces.W, emptyWorkspaceRecord())
      assert.deepEqual(junkLoaded.workspaces.X, emptyWorkspaceRecord())
      assert.deepEqual(junkLoaded.workspaces.Y, emptyWorkspaceRecord())
      assert.equal(junkLoaded.needsWriteBack, true, 'junk workspace values flag a write-back')
    } finally {
      rmSync(base, { recursive: true, force: true })
    }
  }

  // ── isExcludedPath 三处命中（L1-05） ─────────────────────────────────────
  {
    const rootsExcluded = emptyWorkspaceRecord()
    ensureRootEntry(rootsExcluded, 'D:\\a').excluded = true
    assert.equal(isExcludedPath(rootsExcluded, 'D:\\a'), true, 'live excluded flag in roots')

    const pendingExcluded = emptyWorkspaceRecord()
    enterPendingRevoke(pendingExcluded, { path: 'D:\\b', origin: 'excluded', error: 'e' })
    assert.equal(isExcludedPath(pendingExcluded, 'D:\\b'), true, 'pending exclusion revocation')

    const historyExcluded = emptyWorkspaceRecord()
    pushHistory(historyExcluded, { path: 'D:\\c', origin: 'excluded' })
    assert.equal(isExcludedPath(historyExcluded, 'D:\\c'), true, 'completed exclusion in history')

    // 对照组：config-removed 来源不计入排除
    const notExcluded = emptyWorkspaceRecord()
    enterPendingRevoke(notExcluded, { path: 'D:\\d', origin: 'config-removed' })
    pushHistory(notExcluded, { path: 'D:\\e', origin: 'config-removed' })
    assert.equal(isExcludedPath(notExcluded, 'D:\\d'), false)
    assert.equal(isExcludedPath(notExcluded, 'D:\\e'), false)

    // 路径同判：win32 折叠分隔符方向与大小写；POSIX 逐字比较。
    // 注意：comparablePath 不折叠尾分隔符（'D:\C\' → 'd:\c\' ≠ 'd:\c'），
    // 用例规格 L1-05「尾分隔符归一」的说法与实现不符——按实际契约断言不命中，
    // 差异登记执行报告 VAR 条目。
    if (process.platform === 'win32') {
      assert.equal(isExcludedPath(historyExcluded, 'd:/C'), true, 'separator direction + case fold (win32)')
      assert.equal(isExcludedPath(historyExcluded, 'D:\\C\\'), false, 'a trailing separator is NOT folded (win32)')
    } else {
      assert.equal(isExcludedPath(historyExcluded, 'D:\\c'), true, 'exact spelling hits (POSIX)')
      assert.equal(isExcludedPath(historyExcluded, 'd:/c'), false, 'no folding on POSIX')
    }
  }

  // ── saveManifest 原子落盘（L1-06：目录自建 / 无 .tmp 残留 / 迁移标记不落盘） ──
  {
    const base = mkdtempSync(join(tmpdir(), 'dsh-grants-save-'))
    try {
      const file = join(base, 'nested', 'deep', MANIFEST_FILE_NAME)
      const manifest = { version: MANIFEST_VERSION, workspaces: { W: emptyWorkspaceRecord() }, needsWriteBack: true }
      saveManifest(file, manifest)
      assert.ok(existsSync(join(base, 'nested', 'deep')), 'missing target directories are created')
      assert.equal(existsSync(`${file}.tmp`), false, 'no .tmp residue on the happy path')
      const parsed = JSON.parse(readFileSync(file, 'utf8'))
      assert.equal(parsed.version, MANIFEST_VERSION, 'written as a valid v2 document')
      assert.ok(parsed.workspaces.W, 'workspaces pass through')
      assert.equal('needsWriteBack' in parsed, false, 'the in-memory migration marker never hits the disk')
      // rename 覆盖同名 .tmp 垃圾文件（两步写的可观测效果）
      writeFileSync(`${file}.tmp`, 'junk', 'utf8')
      saveManifest(file, manifest)
      assert.equal(existsSync(`${file}.tmp`), false, 'a stale .tmp is renamed over')
      assert.equal(JSON.parse(readFileSync(file, 'utf8')).version, MANIFEST_VERSION)
    } finally {
      rmSync(base, { recursive: true, force: true })
    }
  }

  // ── fromPatterns 审计镜像 + 入史/剔除原语 ─────────────────────────────────
  {
    const record = emptyWorkspaceRecord()
    ensureRootEntry(record, 'D:\\Shared\\Tools')
    enterPendingRevoke(record, { path: 'D:\\Shared\\Old', origin: 'config-removed' })
    refreshFromPatterns(record, [
      { pattern: 'D:\\Shared\\**', roots: ['D:\\Shared', 'D:\\Shared\\Tools'] },
      { pattern: 'D:\\Other\\*', roots: [] },
    ])
    assert.deepEqual(rootEntryAt(record, 'D:\\Shared\\Tools').fromPatterns, ['D:\\Shared\\**'])
    assert.deepEqual(record.pendingRevoke[0].fromPatterns, [], 'only actual coverage counts')

    assert.equal(moveRootToHistory(record, 'D:\\Shared\\Tools', 'excluded', 't0'), true)
    assert.equal(rootEntryAt(record, 'D:\\Shared\\Tools'), undefined)
    assert.deepEqual(record.history[0], { path: 'D:\\Shared\\Tools', revokedAt: 't0', origin: 'excluded', fromPatterns: ['D:\\Shared\\**'] })
    assert.equal(removeRootEntry(record, 'D:\\missing'), false)
  }

  // ── revoke dir collection (parents first, symlinks never followed) ────────
  {
    const treeBase = mkdtempSync(join(tmpdir(), 'dsh-revoke-tree-'))
    try {
      const root = join(treeBase, 'root')
      mkdirSync(join(root, 'a', 'deep'), { recursive: true })
      writeFileSync(join(root, 'a', 'file.txt'), 'x')
      const { dirs, missing } = collectRevokeDirs([root, join(treeBase, 'gone')])
      assert.deepEqual(missing, [join(treeBase, 'gone')])
      assert.deepEqual(dirs, [root, join(root, 'a'), join(root, 'a', 'deep')])
      assert.ok(!dirs.some((dir) => dir.endsWith('file.txt')), 'files are never collected')
    } finally {
      rmSync(treeBase, { recursive: true, force: true })
    }
  }

  // ── SID 工具（路径重算 / SDDL 形状提取，ki-2 scan 的识别基元） ─────────────
  {
    const dirBase = mkdtempSync(join(tmpdir(), 'dsh-scan-sid-'))
    try {
      const dir = join(dirBase, 'ws')
      mkdirSync(dir, { recursive: true })
      // 路径重算与官方派生一致（sha256 of canonical path），拼写大小写收敛
      const digest = createHash('sha256').update(realpathSync.native(dir), 'utf8').digest()
      const expected = `S-1-4-${digest.readUInt32LE(0) % (2 ** 30 - 1) + 1}-${digest.readUInt32LE(4) % (2 ** 30 - 1) + 1}`
      assert.equal(writeSidForDirectory(dir), expected)
      // 大小写折叠只在 win32 成立：POSIX 上大小写不同的拼写是两个目录，
      // realpath 也不会合并（CI 的 macOS job 会执行本文件）。
      if (process.platform === 'win32') {
        const flipped = dir.replace(/[a-z]/, (ch) => ch.toUpperCase())
        assert.equal(writeSidForDirectory(flipped), expected, 'canonicalization folds case/alias spellings')
      }
      assert.notEqual(writeSidForDirectory(join(dirBase, 'other')), expected, 'another workspace derives another SID')
      // 目录不存在也能重算（工作区已删除的残留识别场景）：形状正确且不与
      // 存在的目录撞 SID
      const goneSid = writeSidForDirectory(join(dirBase, 'gone'))
      assert.match(goneSid, /^S-1-4-\d+-\d+$/, 'a missing directory still derives a well-formed SID')
      assert.notEqual(goneSid, expected, 'a missing directory derives its own SID')
      // L6-03 微补：分隔符方向不影响派生（win32 resolve 归一，POSIX 本就是原生形态）；
      // 输出形状与 WORKSPACE_SID_SDDL_SOURCE 及文档示例一致
      assert.equal(writeSidForDirectory(dir.split('\\').join('/')), expected, 'separator direction folds into the same canonical SID')
      assert.match(writeSidForDirectory(dir), /^S-1-4-\d+-\d+$/, 'the SDDL shape matches the documented S-1-4-<x>-<y> form')
    } finally {
      rmSync(dirBase, { recursive: true, force: true })
    }

    const sddl = 'D:P(A;OICI;W;;;S-1-4-123-456)(A;ID;W;;;S-1-4-987-654)(A;OICI;W;;;S-1-4-111-222-1)(A;;FA;;;S-1-5-18)'
    assert.deepEqual(parseDaclHits(sddl), [
      { sid: 'S-1-4-123-456', inherited: false },
      { sid: 'S-1-4-987-654', inherited: true },
    ], 'workspace shape hits: explicit + inherited copy; temp SID (-1 third subauthority) and S-1-5-18 excluded')
    assert.deepEqual(parseDaclHits(sddl, 'S-1-4-987-654'), [{ sid: 'S-1-4-987-654', inherited: true }], 'exact-sid filter')
    assert.deepEqual(parseDaclHits('D:P(A;OICI;W;;;S-1-4-123-456)(A;ID;W;;;S-1-4-123-456)'), [
      { sid: 'S-1-4-123-456', inherited: false },
      { sid: 'S-1-4-123-456', inherited: true },
    ], 'same sid explicit + inherited copy stay distinct entries')
    assert.deepEqual(parseDaclHits('O:SYG:SYD:PAI(A;;FA;;;BA)'), [], 'no allow ACE → no hits')
  }

  // ── filesystem expansion ───────────────────────────────────────────────────
// Windows 上 TEMP 可能是 8.3 短路径（如 CI runner 的 RUNNER~1），而
// expandTrustedRoots 返回 realpath 规范化路径，夹具必须用同一形态做相等断言
const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'dsh-allowlist-test-')))
/** The user argv every confine() test wraps; the provider never inspects it. */
const shellArgv = ['bash', '-c', 'echo hi']
try {
  const shared = join(base, 'Shared')
  const sharedA = join(shared, 'a')
  const sharedB = join(shared, 'b')
  const deep = join(sharedB, 'c')
  for (const dir of [shared, sharedA, sharedB, deep]) mkdirSync(dir, { recursive: true })
  writeFileSync(join(sharedA, 'file.txt'), 'x')

  // literal path → the directory itself
  assert.ok(new Set(expandTrustedRoots(shared)).has(shared))

  // trailing `**` → the root itself plus every existing descendant
  const tree = new Set(expandTrustedRoots(join(shared, '**')))
  assert.ok(tree.has(shared), '** includes the anchor root')
  // A trailing `**` anchors only when it is the WHOLE tail: `Shared\*\**`
  // must not authorize Shared itself.
  assert.ok(!new Set(expandTrustedRoots(join(shared, '*', '**'))).has(shared), 'a wildcard before ** does not grant the anchor')
  assert.ok(!new Set(expandTrustedRoots(join(shared, 'meta**'))).has(shared), 'a segment-embedded ** does not grant the anchor')
  assert.ok(tree.has(sharedA) && tree.has(sharedB) && tree.has(deep), '** includes descendants')

  // single `*` → immediate children only, never the parent
  const children = new Set(expandTrustedRoots(join(shared, '*')))
  assert.ok(children.has(sharedA) && children.has(sharedB), '* includes immediate children')
  assert.ok(!children.has(deep), '* excludes grandchildren')
  assert.ok(!children.has(shared), '* excludes the parent')

  // segment pruning: a literal-anchored wildcard must not walk the whole
  // anchor tree — only entries matching the tail segment get descended into,
  // and a directory that consumed the last segment is never traversed deeper.
  {
    let reads = 0
    const readdir = (dir, opts) => {
      reads += 1
      return readdirSync(dir, opts)
    }
    const pruned = new Set(expandTrustedRoots(join(shared, 'a*'), { readdir }))
    assert.ok(pruned.has(join(shared, 'a')), 'segment match still found')
    assert.ok(!pruned.has(join(shared, 'b')) && !pruned.has(join(shared, 'b', 'c')), 'non-matching subtrees excluded')
    assert.ok(reads <= 2, `pruned walk reads at most anchor+match dirs, got ${reads}`)
  }
  // literal tail segment prunes harder: `data\*` descends only into `data`
  {
    let reads = 0
    const readdir = (dir, opts) => {
      reads += 1
      return readdirSync(dir, opts)
    }
    const nested = join(shared, 'data')
    mkdirSync(join(nested, 'x'), { recursive: true })
    const children = new Set(expandTrustedRoots(join(shared, 'data', '*'), { readdir }))
    assert.ok(children.has(join(nested, 'x')), 'nested child still matched')
    assert.ok(reads <= 2, `literal-anchored walk reads at most anchor+nested, got ${reads}`)
  }

  // `**/` spans zero segments here too (the walk and the matcher agree)
  mkdirSync(join(shared, 'logs'), { recursive: true })
  mkdirSync(join(shared, 'data', 'logs'), { recursive: true })
  // A junction / symlink in the static prefix: the walk enumerates the TARGET,
  // so matching must use the resolved anchor spelling (else it silently matches
  // nothing).
  {
    const realDir = join(base, 'real-anchor')
    const linkDir = join(base, 'link-anchor')
    mkdirSync(join(realDir, 'sub'), { recursive: true })
    try {
      symlinkSync(realDir, linkDir, process.platform === 'win32' ? 'junction' : 'dir')
      const matched = new Set(expandTrustedRoots(join(linkDir, '*')))
      assert.ok(matched.has(join(realDir, 'sub')), 'a junction prefix still matches its target children')
    } catch (error) {
      if (error?.code !== 'EPERM') throw error
      console.log('junction fixture skipped (EPERM)')
    }
  }
  const midStar = new Set(expandTrustedRoots(join(shared, '**', 'logs')))
  assert.ok(midStar.has(join(shared, 'logs')), '** spans zero segments in the middle')
  assert.ok(midStar.has(join(shared, 'data', 'logs')), '** still spans a segment in the middle')

  // A static prefix that resolves to a volume root is refused even with `..`.
  if (process.platform === 'win32') {
    assert.throws(() => expandTrustedRoots('D:\\..\\**'), /filesystem root/, 'a prefix resolving to the volume root is refused')
  } else {
    assert.throws(() => expandTrustedRoots('/opt/../**'), /filesystem root/, 'a prefix resolving to the root is refused')
  }

  // missing literal → empty, never an error
  assert.deepEqual(expandTrustedRoots(join(base, 'Nope')), [])
  // an existing FILE is not a root: it would grant an ACE on a single file and
  // never match the directory-based boundary checks
  assert.throws(() => expandTrustedRoots(join(sharedA, 'file.txt')), /not a directory/)

  // missing prefix with meta → empty WITHOUT walking the drive (the prefix
  // does not exist, so no path can match)
  assert.deepEqual(expandTrustedRoots(join(base, 'NoSuch', '*')), [])
  assert.deepEqual(expandTrustedRoots(join(base, 'NoSuch', '**')), [])

  // malformed / unsafe patterns → throw with an actionable message
  assert.throws(() => expandTrustedRoots('relative/path'), /must be absolute/)
  // A volume/filesystem root would authorize the whole volume: refused for the
  // literal spelling too (the wildcard branch already refuses it).
  assert.throws(() => expandTrustedRoots(parse(process.cwd()).root), /filesystem root/)
  // The same guard for a wildcard directly under the root (D:\*): the static
  // prefix is the root itself, so it would expand to the whole first level.
  assert.throws(() => expandTrustedRoots(join(parse(process.cwd()).root, '*')), /filesystem root/)
  // A meta in the FIRST segment also leaves nothing but the root as prefix.
  for (const pattern of [join(parse(process.cwd()).root, 'a?', 'b'), join(parse(process.cwd()).root, 'too*', 'x')]) {
    assert.throws(() => expandTrustedRoots(pattern), /filesystem root/, `${pattern} is root-anchored`)
  }
  if (process.platform === 'win32') {
    // A drive-root anchor gets the filesystem-root refusal (the same reason
    // dirPatternIssue reports as `rootPath`).
    assert.throws(() => expandTrustedRoots('D:\\**\\cache'), /filesystem root/)
  } else {
    assert.throws(() => expandTrustedRoots('/srv/**'), /anchored too broadly/)
  }
  // The shared shape guard (server + panel): invalid entries are refused
  // instead of being stored and silently skipped later.
  assert.equal(dirPatternIssue(join(base, 'dir')), null, 'an absolute directory passes')
  assert.equal(dirPatternIssue('relative/path'), 'notAbsolute', 'a relative pattern is refused')
  assert.equal(dirPatternIssue(parse(process.cwd()).root), 'rootPath', 'a filesystem root is refused')
  assert.equal(dirPatternIssue(join(parse(process.cwd()).root, '*')), 'rootPath', 'a wildcard under the root is refused')
  assert.equal(dirPatternIssue('  '), 'empty', 'a blank pattern is refused')
  assert.equal(dirPatternIssue(42), 'notString', 'a non-string is refused')
  // UNC: the drive-style spelling is absolute only on Windows, while the
  // forward-slash form is absolute on POSIX too, so the guard is exercised on
  // both platforms with the spelling each one accepts.
  const uncPattern = process.platform === 'win32' ? '\\\\server\\share\\logs' : '//server/share/logs'
  assert.equal(dirPatternIssue(uncPattern), 'uncPath', 'a UNC share path is refused')
  assert.throws(() => expandTrustedRoots(uncPattern), /UNC/, 'the expansion guard refuses UNC too')
  // The match cap is reported instead of silently shrinking the grant set.
  {
    const wide = mkdtempSync(join(tmpdir(), 'dsh-wide-'))
    try {
      for (let i = 0; i < 10; i += 1) mkdirSync(join(wide, 'd' + i))
      let truncation = null
      const capped = expandTrustedRoots(join(wide, '*'), { maxMatches: 3, onTruncated: (limit) => { truncation = limit } })
      assert.equal(capped.length <= 3, true, 'the match cap bounds the result')
      assert.equal(truncation, 3, 'the cap is reported to the caller')
    } finally {
      rmSync(wide, { recursive: true, force: true })
    }
  }
  // tooWide needs a named level before the **. On Windows the drive itself is
  // one segment, so the rootPath branch always fires first; POSIX counts only
  // the named segments, where one level is too shallow.
  if (process.platform === 'win32') {
    assert.equal(dirPatternIssue(join(parse(process.cwd()).root, 'x', '**')), null, '** under a named level passes')
  } else {
    assert.equal(dirPatternIssue('/x/**'), 'tooWide', '** needs two named levels on POSIX')
    assert.equal(dirPatternIssue('/x/y/**'), null, '** under two named levels passes')
  }

  // ── noRead read-restriction rules ───────────────────────────────────────
  assert.deepEqual(NO_READ_ACTIONS, ['deny', 'ask'], 'no allow action by design')
  assert.deepEqual(NO_READ_TOOLS, ['read', 'read_image', 'edit'])
  assert.ok(validateNoReadRule(null) !== null)
  assert.ok(validateNoReadRule({ pattern: '', action: 'deny' }) !== null, 'empty pattern rejected')
  assert.ok(validateNoReadRule({ pattern: '*.pem', action: 'allow' }) !== null, 'allow action is rejected on purpose')
  assert.ok(validateNoReadRule({ pattern: '*.pem', action: 'bogus' }) !== null)
  assert.equal(validateNoReadRule({ pattern: '*.pem', action: 'deny' }), null)
  assert.equal(validateNoReadRule({ pattern: '.env' }), null, 'action defaults to deny')

  const rules = compileNoReadRules([
    { pattern: '*.pem', action: 'deny' },
    { pattern: '.env*', action: 'deny' },
    { pattern: 'id_rsa', action: 'deny' },
    { pattern: '**/vault/**', action: 'deny' }, // contains a separator ⇒ full-path rule
    { pattern: '*.crt', action: 'ask' },
  ])
  assert.equal(rules.length, 5)
  const hit = (target) => resolveNoRead(rules, target)

  // basename rules match the file name at any depth
  assert.equal(hit('D:\\a\\b.pem').action, 'deny', 'basename rule hits nested files')
  assert.equal(hit('secret.pem').pattern, '*.pem')
  assert.equal(hit('nested/deep/archive.pem').action, 'deny')
  assert.equal(hit('.env').pattern, '.env*', '".env*" also matches ".env" itself (zero-length tail)')
  assert.equal(hit('D:\\x\\.env.local').pattern, '.env*')
  assert.equal(hit('env.local'), null, 'not a dotfile prefix match')
  assert.equal(hit('D:\\users\\me\\.ssh\\id_rsa.pub'), null, 'exact-name rule does not match id_rsa.pub')
  assert.equal(hit('config/id_rsa').pattern, 'id_rsa', 'exact-name rule matches at any depth')
  assert.equal(hit('config/my_rsa'), null, 'only the exact name matches')

  // full-path rules match against the whole path (both separators accepted)
  assert.equal(hit('D:/x/vault/a.txt').pattern, '**/vault/**')
  assert.equal(hit('D:/x/vault/deep/a.txt').action, 'deny')
  assert.equal(hit('D:/x/vaulty/a.txt'), null, 'segment boundary respected')
  assert.equal(hit('vault/a.txt').pattern, '**/vault/**', 'a relative path matches too: a leading **/ spans zero segments')

  // 回归（M2）：目录级规则对分隔符变体不漏判——模型可用 D:/dir 代替 D:\dir
  const vaultRules = compileNoReadRules([{ pattern: 'D:\\Vault', action: 'deny' }])
  // 分隔符方向只在 Windows 归一；POSIX 逐字匹配。
  assert.equal(
    resolveNoRead(vaultRules, 'D:/Vault/secret.txt')?.action ?? null,
    process.platform === 'win32' ? 'deny' : null,
    'separator direction is unified on Windows only',
  )
  assert.equal(resolveNoRead(vaultRules, 'D:\\Vault\\secret.txt')?.action, 'deny', 'the canonical spelling still matches')
  // A trailing separator on the subtree form must not silently disable it.
  const trailingSep = compileNoReadRules([{ pattern: 'D:\\Mid\\**\\', action: 'deny' }])
  assert.equal(resolveNoRead(trailingSep, 'D:\\Mid\\a.key')?.action, 'deny', 'a trailing separator still means the subtree')
  const extended = compileNoReadRules([{ pattern: '\\\\?\\D:\\Mid', action: 'deny' }])
  assert.equal(resolveNoRead(extended, 'D:\\Mid\\a.txt')?.action, 'deny', 'an extended-length spelling names the same directory')
  // 回归：中段的 `**/` 也要匹配零段（Vault 直属文件），文档示例正是 D:\Vault\**\*.key
  const midStarStar = compileNoReadRules([{ pattern: 'D:\\Mid\\**\\*.key', action: 'deny' }])
  assert.equal(resolveNoRead(midStarStar, 'D:\\Mid\\a.key')?.action, 'deny', '**/ matches zero segments (direct child)')
  assert.equal(resolveNoRead(midStarStar, 'D:\\Mid\\deep\\a.key')?.action, 'deny', '**/ still matches deeper levels')
  assert.equal(resolveNoRead(vaultRules, 'D:/Vault2/secret.txt'), null, 'segment boundary respected across separators')
  // 尾部斜杠：规则侧与目标侧的尾分隔符都归一，行为有断言兜底
  const slashed = compileNoReadRules([{ pattern: 'D:/bank/', action: 'deny' }])
  assert.equal(resolveNoRead(slashed, 'D:/bank/x')?.action, 'deny', 'trailing-slash rule spelling normalizes')
  assert.equal(resolveNoRead(vaultRules, 'D:\\Vault\\')?.action, 'deny', 'trailing-slash target still hits the dir rule')
  // 回归：点段拼写不得绕过目录规则（gate 与 fs 层比较口径一致）。
  if (process.platform === 'win32') {
    assert.equal(resolveNoRead(vaultRules, 'D:\\Vault\\sub\\..\\secret.txt')?.action, 'deny', 'a .. spelling still hits the dir rule')
    assert.equal(resolveNoRead(vaultRules, '\\\\?\\D:\\Vault\\secret.txt')?.action, 'deny', 'an extended-length spelling hits the dir rule')
    assert.equal(resolveNoRead(vaultRules, 'D:\\Vault\\.\\secret.txt')?.action, 'deny', 'a . segment still hits the dir rule')
    assert.equal(resolveNoRead(vaultRules, 'D:\\Vault2\\..\\Vault\\x.txt')?.action, 'deny', 'a sibling detour still resolves under the rule')
  }
  // 回归：glob 目标按「可能命中」判定，不能被 * / ? 拼写绕过
  assert.equal(resolveNoRead(vaultRules, 'D:\\Vault\\*secret.txt')?.action, 'deny', 'a glob under the rule dir still hits')
  assert.equal(resolveNoRead(vaultRules, 'D:\\Vault\\s?cret.txt')?.action, 'deny', 'a ? spelling still hits the dir rule')
  assert.equal(resolveNoRead(vaultRules, 'D:\\*\\secret.txt')?.action, 'deny', 'a glob that can reach the rule dir hits')
  assert.equal(resolveNoRead(rules, 'D:\\x\\*secret.pem')?.action, 'deny', 'a glob hits a basename rule')
  assert.equal(resolveNoRead(rules, 'D:\\x\\id_rs?')?.action, 'deny', 'a ? hits an exact-name rule')
  const exactRules = compileNoReadRules([{ pattern: 'D:\\Vault\\secret.pem', action: 'deny' }])
  assert.equal(resolveNoRead(exactRules, 'D:\\Vault\\*secret.pem')?.action, 'deny', 'a glob hits an exact path rule')
  assert.equal(resolveNoRead(vaultRules, 'D:\\Other\\*.txt'), null, 'an unrelated glob does not hit')
  assert.equal(resolveNoRead(vaultRules, 'D:\\Vault\\[s]ecret.txt')?.action, 'deny', 'a bracket class under the rule dir still hits')
  assert.equal(resolveNoRead(rules, 'D:\\x\\[s]ecret.pem')?.action, 'deny', 'a bracket class hits a basename rule')
  if (process.platform === 'win32') {
    assert.equal(resolveNoRead(rules, 'D:\\x\\*SECRET.PEM')?.action, 'deny', 'glob matching is case-insensitive on Windows')
    assert.equal(resolveNoRead(exactRules, 'D:\\Vault\\*SECRET.PEM')?.action, 'deny', 'and for exact path rules too')
  } else {
    assert.equal(resolveNoRead(rules, 'D:\\x\\*SECRET.PEM'), null, 'glob matching stays case-sensitive on POSIX')
  }

  // case sensitivity follows the platform convention (win insensitive)
  if (process.platform === 'win32') {
    assert.equal(hit('D:\\X\\SECRET.PEM').action, 'deny', 'Windows matching is case-insensitive')
  } else {
    assert.equal(hit('secret.PEM'), null, 'POSIX matching is case-sensitive')
  }

  // deny outranks ask when several rules match one target
  const mixed = compileNoReadRules([
    { pattern: '*.pem', action: 'ask' },
    { pattern: 'secret*', action: 'deny' },
  ])
  assert.deepEqual(resolveNoRead(mixed, 'secret.pem'), { pattern: 'secret*', action: 'deny' }, 'deny beats ask')
  assert.equal(resolveNoRead(mixed, 'other.pem').action, 'ask', 'ask returned when no deny matches')

  // malformed entries are skipped defensively
  assert.equal(compileNoReadRules([{ pattern: '*.pem', action: 'allow' }, { pattern: 'x.txt' }]).length, 1)

  // directory-level rules: an absolute literal dir OR an absolute dir ending
  // in a double-star subtree deny the anchor itself AND everything beneath it;
  // a literal absolute FILE path denies exactly that path (no descendants).
  const win32 = process.platform === 'win32'
  const dirRules = compileNoReadRules([
    { pattern: win32 ? 'D:/vault/**' : '/vault/**', action: 'deny' },     // subtree form
    { pattern: win32 ? 'D:/bank' : '/bank', action: 'deny' },             // literal dir → subtree
    { pattern: win32 ? 'D:/etc-app.conf' : '/etc-app.conf', action: 'deny' }, // literal file (top level, no rule overlap)
  ])
  assert.equal(dirRules.length, 3)
  const dhit = (target) => resolveNoRead(dirRules, target)
  const p = (win) => win ? 'D:/' : '/'
  assert.equal(dhit(`${p(win32)}vault`).action, 'deny', 'subtree rule denies the anchor itself (listing)')
  assert.equal(dhit(`${p(win32)}vault/a/b.txt`).action, 'deny', 'subtree rule denies descendants')
  assert.equal(dhit(`${p(win32)}vault/key.pem`).action, 'deny', 'file under the denied vault is denied by the subtree rule')
  assert.equal(dhit(`${p(win32)}vaultx/a.txt`), null, 'dir segment boundary respected')
  assert.equal(dhit(`${p(win32)}bank`).action, 'deny', 'literal dir denies itself')
  assert.equal(dhit(`${p(win32)}bank/deep/notes.txt`).action, 'deny', 'literal dir denies descendants')
  assert.equal(dhit(`${p(win32)}bank2/x`), null)
  assert.equal(dhit(`${p(win32)}etc-app.conf`).action, 'deny', 'literal file path denies the exact path')
  assert.equal(dhit(`${p(win32)}etc-app.conf.bak`), null, 'literal file path is exact (no prefix leak)')
  if (win32) {
    assert.equal(dhit('D:/VAULT/UP.TXT').action, 'deny', 'Windows dir matching is case-insensitive')
  }

  // 回归：`\\?\` 是同一路径的扩展长度拼写，gate 必须按去前缀后的路径判定，
  // 否则目录级 deny 规则可被前缀绕过。
  if (win32) {
    const gateRules = compileNoReadRules([{ pattern: 'D:\\Vault', action: 'deny' }])
    assert.equal(decideNoRead(gateRules, 'read', '\\\\?\\D:\\Vault\\secret.txt')?.kind, 'deny', 'extended-length spelling still hits the dir rule')
    assert.equal(decideNoRead(gateRules, 'read', '\\\\?\\UNC\\server\\share\\x.txt'), 'delegate', 'an unrelated UNC alias delegates')
  }

  // breadth guards refuse whole-drive/whole-fs and every-file patterns
  assert.equal(noReadRuleIssues([{ pattern: 'D:\\', action: 'deny' }]).length, 1, 'drive-root dir rule refused')
  assert.equal(noReadRuleIssues([{ pattern: '/', action: 'deny' }]).length, 1, 'fs-root dir rule refused')
  for (const wildcard of ['*', '**', '?']) {
    assert.equal(noReadRuleIssues([{ pattern: wildcard }]).length, 1, `pure wildcard "${wildcard}" refused`)
  }
  assert.equal(compileNoReadRules([{ pattern: 'D:\\', action: 'deny' }, { pattern: '*.pem' }]).length, 1, 'broad rule skipped, concrete rule kept')
  assert.equal(compileNoReadRules([{ pattern: '*', action: 'deny' }]).length, 0)

  // ── plugin classes ───────────────────────────────────────────────────────
  assert.ok(AllowlistPolicyService.prototype instanceof SandboxPolicyService)
  assert.ok(AllowlistFileSystem.prototype instanceof SandboxedFileSystem)
  assert.ok(AllowlistSandboxProvider.prototype instanceof LocalSandboxProvider)
  // The default export is what the loader mounts. On win32 it must stay inert
  // (no LocalSandboxProvider inheritance → no "sandbox" provide) so a
  // user-level patch override that force-enables the provider row cannot
  // collide with the stock provider and fail the boot.
  if (process.platform === 'win32') {
    assert.ok(!(providerDefault.prototype instanceof LocalSandboxProvider), 'default export stays inert on win32')
  } else {
    assert.equal(providerDefault, AllowlistSandboxProvider)
  }

  // ── provider.confine() 异步契约（缺失 await 的 hotfix 回归） ──────────────
  // LocalSandboxProvider.confine() 是 async（Promise<ConfinedArgv>）。扩展层曾
  // 直接在未 await 的 Promise 上读 result.argv，只要配置了受信目录，每一次受限
  // 执行都死于 "Cannot read properties of undefined (reading '0')"（issue #5）。
  // 平台桩只包住调用本身（默认导出的 win32 判定发生在模块加载期，不受影响）；
  // runnerCommand 让基类走纯配置路径、不探测运行器，各平台结果确定。
  {
    const platform0 = process.platform
    const provider = Object.create(AllowlistSandboxProvider.prototype)
    provider.runnerCommand = ['bwrap']
    provider.configuredRunnerFailureSignatures = ['bwrap: ']
    provider._unsupportedWarned = false
    const trustedRoot = join(base, 'notes')
    // The bind is only emitted for a root that still exists (a deleted one would
    // make bwrap fail the whole command).
    mkdirSync(trustedRoot, { recursive: true })
    const userArgv = ['bash', '-c', 'echo hi']
    try {
      Object.defineProperty(process, 'platform', { value: 'linux' })
      const confined = await provider.confine(userArgv, {
        mode: 'workspace-write',
        workspaceRoot: base,
        extraRoots: [trustedRoot],
      })
      assert.equal(confined.argv[0], 'bwrap', 'bwrap stays the runner')
      const separator = confined.argv.indexOf('--')
      assert.ok(separator > 0, 'confined argv keeps the -- separator')
      assert.deepEqual(confined.argv.slice(separator + 1), userArgv, 'user argv rides after -- untouched')
      const profile = confined.argv.slice(0, separator)
      assert.ok(
        profile.some((arg, i) => arg === '--bind' && profile[i + 1] === trustedRoot && profile[i + 2] === trustedRoot),
        'each trusted root lands in the bwrap profile as --bind root root',
      )
      assert.equal(confined.enforcement, 'full')
    } finally {
      Object.defineProperty(process, 'platform', { value: platform0 })
    }
  }

  // ── provider: macOS Seatbelt profile append（runnerArgv 挂接点） ──────────
  // 契约：core 的 runnerArgv('seatbelt', policy) 返回 [exec, '-p', <profile>]，
  // 之后 confine 再补 `-- ...用户 argv`。扩展在 runnerArgv() override 里追加
  // （runner 名由 core 传入，不靠二进制基名），confine() 只做哨兵校验：core
  // 若不再经该钩子暴露 profile（或换掉 -p 形态），授权目录会静默丢失，必须
  // 告警一次。授权目录在 policy.mjs 中已按 realpath 规范化，SBPL 后写覆盖先写。
  {
    const userArgv = ['bash', '-c', 'echo hi']
    const roots = [join(base, 'notes'), join(base, 'with space')]
    const profile = '(version 1) (allow default) (deny file-write*) (allow file-write* (literal "/dev/null"))'

    // 纯函数：追加落在 profile 末尾，stock 规则原样保留
    const extendedProfile = appendSeatbeltRoots(profile, roots)
    assert.ok(extendedProfile.startsWith(profile), 'stock profile is kept as the prefix')
    for (const root of roots) {
      // 期望串按生产同一套转义拼：win32 夹具路径含反斜杠，profile 里存的是转义
      // 形态，拿原始路径 includes 必失败（macOS 路径无反斜杠，测不出该平台盲区）。
      const escaped = root.replaceAll('\\', '\\\\').replaceAll('"', '\\"')
      assert.ok(
        extendedProfile.includes(`(allow file-write* (subpath "${escaped}"))`),
        `trusted root lands in the SBPL profile: ${root}`,
      )
    }

    // 路径含引号/反斜杠：按 core 的 SBPL 转义规则（先反斜杠、再引号）
    const trickyProfile = appendSeatbeltRoots(profile, ['/tmp/a"b', '/tmp/c\\d'])
    assert.ok(trickyProfile.includes('(subpath "/tmp/a\\"b")'), 'double quotes are escaped')
    assert.ok(trickyProfile.includes('(subpath "/tmp/c\\\\d")'), 'backslashes are escaped')

    // 无授权目录 / 非 profile 输入：原样返回（新字符串都不造）
    assert.equal(appendSeatbeltRoots(profile, []), profile, 'no trusted roots returns the profile untouched')
    assert.equal(appendSeatbeltRoots('', roots), '', 'non-profile input passes through')

    // runnerArgv override 对真实 core profile builder 断言：darwin 链只有
    // seatbelt 一跳，免探测、不派生进程，Windows CI 同样可跑。
    const platform0 = process.platform
    const warnings = []
    const provider = Object.create(AllowlistSandboxProvider.prototype)
    provider.internals = { platform: 'darwin' }
    provider.ctx = { logger: { warn: (message) => warnings.push(message) } }
    provider._unsupportedWarned = false
    provider._seatbeltShapeWarned = false
    provider._runnerCommandWarned = false
    try {
      Object.defineProperty(process, 'platform', { value: 'darwin' })

      const stock = provider.runnerArgv('seatbelt', { mode: 'workspace-write', workspaceRoot: base })
      assert.deepEqual(stock.slice(0, 2), ['sandbox-exec', '-p'], 'core shape is [exec, -p, profile]')
      assert.ok(stock[2].includes('(deny file-write*)') && stock[2].includes('(literal "/dev/null")'), 'stock rules are present')
      assert.deepEqual(
        provider.runnerArgv('seatbelt', { mode: 'workspace-write', workspaceRoot: base, extraRoots: [] }),
        stock,
        'empty roots leave the runner argv untouched',
      )

      const withRoots = provider.runnerArgv('seatbelt', { mode: 'workspace-write', workspaceRoot: base, extraRoots: roots })
      assert.equal(withRoots[0], 'sandbox-exec', 'runner stays sandbox-exec')
      assert.equal(withRoots[1], '-p', 'profile flag stays in place')
      assert.equal(withRoots[2], appendSeatbeltRoots(stock[2], roots), 'append sits on the real core-built profile')
      assert.deepEqual(withRoots.slice(3), stock.slice(3), 'runner argv positions other than the profile are untouched')

      // read-only 门：不追加
      assert.deepEqual(
        provider.runnerArgv('seatbelt', { mode: 'read-only', workspaceRoot: base, extraRoots: roots }),
        provider.runnerArgv('seatbelt', { mode: 'read-only', workspaceRoot: base }),
        'read-only mode leaves the profile untouched',
      )

      // bwrap 不走该钩子的追加逻辑
      assert.equal(
        provider.runnerArgv('bwrap', { mode: 'workspace-write', workspaceRoot: base, extraRoots: roots })[0],
        'bwrap',
        'bwrap argv is not touched by the seatbelt hook',
      )

      // 端到端：真实 core confine 选中 seatbelt → runnerArgv 追加 → 哨兵通过
      const confined = await provider.confine(userArgv, { mode: 'workspace-write', workspaceRoot: base, extraRoots: roots })
      const separator = confined.argv.indexOf('--')
      assert.ok(separator > 0, 'confined argv keeps the -- separator')
      assert.deepEqual(confined.argv.slice(separator + 1), userArgv, 'user argv rides after -- untouched')
      assert.equal(confined.argv[confined.argv.indexOf('-p') + 1], appendSeatbeltRoots(stock[2], roots), 'the extended profile survives into confine')
      assert.equal(warnings.length, 0, 'supported runner logs no warning')

      // core 不再调用该钩子（等价于将来把 runnerArgv 内联）：哨兵必须告警一次，
      // 且保持 stock profile——宁可授权目录不生效，也不能静默。
      const originalRunnerArgv = LocalSandboxProvider.prototype.runnerArgv
      provider.runnerArgv = originalRunnerArgv
      provider._seatbeltShapeWarned = false
      warnings.length = 0
      const inlined = await provider.confine(userArgv, { mode: 'workspace-write', workspaceRoot: base, extraRoots: roots })
      assert.equal(inlined.argv[inlined.argv.indexOf('-p') + 1], stock[2], 'stock profile stays when the hook is bypassed')
      assert.equal(warnings.length, 1, 'sentinel warns exactly once')
      assert.ok(warnings[0].includes('did not land'), 'sentinel names the missing extension')
      delete provider.runnerArgv

      // core 换掉 -p 形态：runnerArgv 原样返回并告警一次，绝不改坏沙箱
      provider._seatbeltShapeWarned = false
      warnings.length = 0
      LocalSandboxProvider.prototype.runnerArgv = () => ['sandbox-exec', '--']
      try {
        const shaped = provider.runnerArgv('seatbelt', { mode: 'workspace-write', workspaceRoot: base, extraRoots: roots })
        assert.deepEqual(shaped, ['sandbox-exec', '--'], 'unrecognized runner shape is returned untouched')
        assert.equal(warnings.length, 1, 'runner shape mismatch warns exactly once')
      } finally {
        LocalSandboxProvider.prototype.runnerArgv = originalRunnerArgv
      }
    } finally {
      Object.defineProperty(process, 'platform', { value: platform0 })
    }
  }

  // ── provider: runnerCommand 自声明的 profile 不被改写 ────────────────────
  // core 在 runnerCommand 路径提前返回，永远不会调用 runnerArgv()。插件既不能
  // 把授权目录塞进运维手写的 profile，也不能假装扩展已生效——告警一次即可。
  {
    const platform0 = process.platform
    const warnings = []
    const provider = Object.create(AllowlistSandboxProvider.prototype)
    provider.internals = {}
    provider.runnerCommand = ['sandbox-exec', '-p', '(deny default)']
    provider.configuredRunnerFailureSignatures = ['bwrap: ']
    provider.ctx = { logger: { warn: (message) => warnings.push(message) } }
    provider._unsupportedWarned = false
    provider._seatbeltShapeWarned = false
    provider._runnerCommandWarned = false
    try {
      Object.defineProperty(process, 'platform', { value: 'darwin' })
      const confined = await provider.confine(['bash', '-c', 'echo hi'], {
        mode: 'workspace-write',
        workspaceRoot: base,
        extraRoots: [join(base, 'mac-notes')],
      })
      assert.equal(confined.argv[0], 'sandbox-exec', 'runnerCommand runner is unchanged')
      assert.equal(confined.argv[2], '(deny default)', 'operator-declared profile is left untouched')
      assert.equal(warnings.length, 1, 'runnerCommand path warns exactly once')
      assert.ok(warnings[0].includes('runnerCommand'), 'warning names runnerCommand')
    } finally {
      Object.defineProperty(process, 'platform', { value: platform0 })
    }
  }

  // ── provider: 自定义 seatbelt 二进制名不误报「无法扩展」 ─────────────────
  // internals.seatbeltExec 被 override 成非 sandbox-exec 名时，confine 侧若只按
  // argv[0] 基名识别，会认不出后端并告警「cannot extend」——而 runnerArgv() 其实
  // 已经把授权目录追加进 profile。兜底取 core 缓存的 selectedRunner.runner，
  // 让「追加成功但被误报为不支持」不再发生。
  {
    const platform0 = process.platform
    const warnings = []
    const provider = Object.create(AllowlistSandboxProvider.prototype)
    provider.internals = { platform: 'darwin', seatbeltExec: '/opt/custom/sbx' }
    provider.ctx = { logger: { warn: (message) => warnings.push(message) } }
    provider._unsupportedWarned = false
    provider._seatbeltShapeWarned = false
    provider._runnerCommandWarned = false
    provider._filesystemRootWarned = false
    const roots = [join(base, 'notes')]
    try {
      Object.defineProperty(process, 'platform', { value: 'darwin' })
      const confined = await provider.confine(shellArgv, { mode: 'workspace-write', workspaceRoot: base, extraRoots: roots })
      assert.equal(confined.argv[0], '/opt/custom/sbx', 'the overridden binary is used verbatim')
      const escaped = roots[0].replaceAll('\\', '\\\\').replaceAll('"', '\\"')
      assert.ok(
        confined.argv[confined.argv.indexOf('-p') + 1].includes(`(subpath "${escaped}")`),
        'the append still lands on the core-built profile',
      )
      assert.deepEqual(warnings, [], 'an overridden binary name is not reported as an unextendable backend')
    } finally {
      Object.defineProperty(process, 'platform', { value: platform0 })
    }
  }

  // ── provider: 文件系统根不被当作授权目录（fail-closed） ───────────────────
  // `allowedDirs: ['/']` 这类误配在 Seatbelt 上会生成 (subpath "/")，last-match
  // 让 stock `(deny file-write*)` 全线失效；bwrap 侧同理是整树读写绑定。两端
  // 共用同一个过滤点：丢弃文件系统根、告警一次、保持 stock profile。
  {
    const platform0 = process.platform
    const warnings = []
    const provider = Object.create(AllowlistSandboxProvider.prototype)
    provider.internals = { platform: 'darwin' }
    provider.ctx = { logger: { warn: (message) => warnings.push(message) } }
    provider._unsupportedWarned = false
    provider._seatbeltShapeWarned = false
    provider._runnerCommandWarned = false
    provider._filesystemRootWarned = false
    try {
      Object.defineProperty(process, 'platform', { value: 'darwin' })
      const stock = provider.runnerArgv('seatbelt', { mode: 'workspace-write', workspaceRoot: base })
      assert.deepEqual(
        provider.runnerArgv('seatbelt', { mode: 'workspace-write', workspaceRoot: base, extraRoots: ['/'] }),
        stock,
        'a filesystem root is never appended to the SBPL profile',
      )
      assert.equal(warnings.length, 1, 'the misconfiguration warns exactly once')
      assert.ok(warnings[0].includes('filesystem root'), 'the warning names the dropped root')
      assert.deepEqual(provider._extraRoots({ extraRoots: ['/', base] }), [base], 'only the filesystem root is dropped')
      const confined = await provider.confine(shellArgv, { mode: 'workspace-write', workspaceRoot: base, extraRoots: ['/'] })
      assert.equal(warnings.length, 1, 'confine() reuses the one-shot warning')
      assert.deepEqual(
        confined.argv[confined.argv.indexOf('-p') + 1],
        stock[2],
        'the profile stays stock when every extra root is dropped',
      )
    } finally {
      Object.defineProperty(process, 'platform', { value: platform0 })
    }
  }

  // ── settings form projection (host `volatileForm` drift guard) ───────────
  // The host projects ONLY `.volatile()` fields into the served settings form
  // and skips entries whose projection is empty — an unmarked rule field
  // would leave configForms.get() with no served namespace and the settings
  // page stuck read-only ("宿主没有提供本插件的设置表单").
  {
    const dict = AllowlistPolicyService.Config.dict ?? {}
    const volatileKeys = Object.keys(dict).filter((key) => dict[key]?.meta?.volatile === true).sort()
    assert.deepEqual(volatileKeys, ['allowedDirs', 'commands', 'noRead'], 'exactly the three rule fields are live-editable')
    assert.ok(dict.mode?.meta?.volatile !== true && dict.workspaceRoot?.meta?.volatile !== true, 'deployment fields stay non-volatile')
  }

  // ── row display metadata (plugin-manager detail pages) ───────────────────
  // The plugin manager resolves each bundle row's title/description from
  // `<row module specifier>/locale/*.json` via the package exports map. The
  // exports keys must exist, the locale directories may hold language-named
  // JSON files only (app boot throws on any other filename), and the provider
  // row must state its platform limitation.
  {
    const pkg = JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8'))
    const languageId = /^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$/u
    for (const row of ['fs', 'provider']) {
      const prefix = `./lib/${row}.mjs/locale/`
      const localeDir = join(import.meta.dirname, '..', 'lib', 'meta', row, 'locale')
      const files = readdirSync(localeDir)
      assert.ok(files.every((f) => f.endsWith('.json') && languageId.test(f.slice(0, -5))), `${row}: locale dir holds language-named JSON only`)
      for (const file of files) {
        const exportsKey = prefix + file
        const target = pkg.exports[exportsKey]
        assert.ok(target, `${row}: exports maps ${exportsKey}`)
        const parsed = JSON.parse(readFileSync(join(import.meta.dirname, '..', target.slice(2)), 'utf8'))
        assert.ok(typeof parsed.meta?.description === 'string' && parsed.meta.description.trim() !== '', `${row}/${file}: meta.description is a non-empty string`)
        assert.equal(parsed.meta.title, undefined, `${row}/${file}: no title override (module path stays the row title)`)
      }
    }
    const providerEn = JSON.parse(readFileSync(join(import.meta.dirname, '..', 'lib', 'meta', 'provider', 'locale', 'en.json'), 'utf8')).meta.description
    const providerZh = JSON.parse(readFileSync(join(import.meta.dirname, '..', 'lib', 'meta', 'provider', 'locale', 'zh.json'), 'utf8')).meta.description
    assert.ok(
      providerEn.includes('bwrap') && providerEn.includes('macOS') && providerEn.includes('Windows'),
      'provider description states its platform limitation (Linux bwrap, macOS seatbelt, Windows inert)',
    )
    assert.ok(providerZh.includes('bwrap') && providerZh.includes('macOS'), 'zh provider description mirrors the platform limitation')
  }

  // Config schema: parses a full config and applies defaults
  const result = AllowlistPolicyService.Config['~standard'].validate({
    mode: 'workspace-write',
    workspaceRoot: base,
    allowedDirs: [join(shared, '**')],
    commands: { default: 'ask', rules: [{ pattern: 'git *', action: 'allow' }] },
    noRead: [{ pattern: '*.pem' }, { pattern: '**/.env', action: 'ask' }],
  })
  assert.ok('value' in result, 'config validates: ' + JSON.stringify(result.issues))
  const parsed = result.value
  // Volatile fields validate to live references (cosmokit Volatile<T>); read
  // through them exactly like the service does at runtime.
  const readField = (value) => (value !== null && typeof value === 'object' && !Array.isArray(value) && typeof value.get === 'function' ? value.get() : value)
  assert.equal(parsed.mode, 'workspace-write')
  assert.deepEqual(readField(parsed.allowedDirs), [join(shared, '**')])
  const commands = readField(parsed.commands)
  const noRead = readField(parsed.noRead)
  assert.equal(commands.rules.length, 1, 'commands config is parsed')
  assert.equal(commands.default, 'ask')
  assert.equal(parsed.strict, false, 'defaults are applied')
  assert.equal(noRead.length, 2, 'noRead config is parsed')
  assert.equal(noRead[0].action, 'deny', 'noRead rule action defaults to deny')
  assert.equal(noRead[1].action, 'ask')

  // Config schema: rejects junk
  const bad = AllowlistPolicyService.Config['~standard'].validate({ mode: 'bogus' })
  assert.ok('issues' in bad, 'bogus mode is rejected')
  const noReadBad = AllowlistPolicyService.Config['~standard'].validate({
    mode: 'workspace-write',
    workspaceRoot: base,
    noRead: [{ pattern: '*.pem', action: 'allow' }],
  })
  assert.ok('issues' in noReadBad, 'noRead "allow" action is rejected by the config schema')
  const noReadBad2 = AllowlistPolicyService.Config['~standard'].validate({
    mode: 'workspace-write',
    workspaceRoot: base,
    noRead: [{ action: 'deny' }],
  })
  assert.ok('issues' in noReadBad2, 'noRead rule without a pattern is rejected')

  // Settings form source: dsh 0.2.0 keys the form by the Loader entry id and
  // projects the schema from this row's `static Config` — never from a
  // registration API.
  assert.equal(SETTINGS_ENTRY_ID, 'sandbox-allowlist-policy')
  const configWire = JSON.stringify(AllowlistPolicyService.Config.toJSON())
  assert.ok(configWire.includes('安全警示'), 'the form schema carries the warning copy on the wire')
  assert.ok(configWire.includes('noRead'), 'the form schema carries the noRead section on the wire')
  assert.ok(configWire.includes('命令放行规则'), 'the form schema carries the command-rule copy on the wire')

  // Standalone rule-section schema: parses and carries the same warning copy
  const settingsResult = AllowlistSettingsSchema['~standard'].validate({
    allowedDirs: ['D:\\Shared\\**'],
    commands: { default: 'delegate', rules: [{ pattern: 'rm -rf *', action: 'deny' }] },
    noRead: [{ pattern: '*.pem', action: 'deny' }],
  })
  assert.ok('value' in settingsResult, 'settings schema validates')
  assert.deepEqual(settingsResult.value.allowedDirs, ['D:\\Shared\\**'])
  assert.equal(settingsResult.value.commands.rules.length, 1, 'commands section validates')
  assert.equal(settingsResult.value.noRead.length, 1, 'noRead section validates')
  assert.ok('issues' in AllowlistSettingsSchema['~standard'].validate({
    noRead: [{ pattern: '*.pem', action: 'allow' }],
  }), 'settings schema rejects the "allow" action too')
  // The settings page renders schema.toJSON() — the warning must ride the wire
  const wire = JSON.stringify(AllowlistSettingsSchema.toJSON())
  assert.ok(wire.includes('安全警示'), 'settings schema carries the warning copy on the wire')
  assert.ok(wire.includes('noRead'), 'settings schema carries the noRead section on the wire')

  // ── pattern rules over per-statement descriptors ─────────────────────────
  {
    // The statement's program token is normalized before pattern matching:
    // quotes, paths and Windows launcher suffixes disappear, so `git *` also
    // matches a quoted full path to git.exe.
    const pathRules = [{ pattern: 'git *', action: 'allow' }]
    const resolvePath = compileCommandRules(pathRules)
    assert.equal(resolvePath('bash', describeStatement('git status --porcelain')), 'allow')
    assert.equal(resolvePath('bash', describeStatement('"C:\\Program Files\\Git\\git.exe" status')), 'allow', 'a quoted program path reduces to the program name')
    assert.equal(resolvePath('bash', describeStatement('git')), null, 'the bare program does not match the `git *` pattern (needs the space)')
    assert.equal(resolvePath('pwsh', describeStatement('& git status')), 'allow', 'the pwsh call operator is skipped in the normalized text')

    const narrowRules = [
      { pattern: 'git status*', action: 'allow' },
      { pattern: 'git push*', action: 'ask' },
    ]
    const resolveNarrow = compileCommandRules(narrowRules)
    assert.equal(resolveNarrow('bash', describeStatement('git status --porcelain')), 'allow')
    assert.equal(resolveNarrow('bash', describeStatement('git push origin main')), 'ask', 'last match wins within the same statement')
    assert.equal(resolveNarrow('bash', describeStatement('gitdb status')), null, 'patterns anchor at the start, so gitdb never matches git')
    // The pattern's program segment is normalized like the statement's: a
    // full-path pattern matches the same spellings a statement does.
    const fullPathRule = compileCommandRules([{ pattern: '"C:\\Program Files\\Git\\git.exe" *', action: 'allow' }])
    assert.equal(
      fullPathRule('bash', describeStatement('"C:\\Program Files\\Git\\git.exe" status')),
      'allow',
      'a full-path pattern matches the normalized statement program',
    )
    const toolRules = [{ tool: 'pwsh', pattern: 'Get-Content *', action: 'ask' }]
    const resolveTool = compileCommandRules(toolRules)
    assert.equal(resolveTool('pwsh', describeStatement('Get-Content ./id.pem')), 'ask')
    assert.equal(resolveTool('bash', describeStatement('Get-Content ./id.pem')), null, 'a tool-scoped rule does not leak to the other shell')

    // 回归（H2）：program 段两侧折叠、参数段大小写敏感——旗标语义不可被大小写折叠抹掉
    const caseRules = compileCommandRules([{ pattern: 'git branch -d *', action: 'allow' }])
    assert.equal(caseRules('bash', 'git branch -d feature-x'), 'allow', 'the spelled form matches')
    assert.equal(caseRules('bash', 'git branch -D feature-x'), null, 'flag case is semantic: -d must not match -D')
    const pwshCase = compileCommandRules([{ pattern: 'Get-Content *', action: 'ask' }])
    // pwsh 工具由宿主 preset 以 `process.platform !== 'win32'` 禁用，非 Windows 不覆盖。
    if (process.platform === 'win32') {
      assert.equal(pwshCase('pwsh', 'get-content ./f.txt'), 'ask', 'the program token folds on both sides')
    }
    // 回归：deny/ask 规则对等价拼写与 glob 展开同样生效；allow 只跟随确定性的
    // 去引号拼写，不覆盖它没有写出的花括号展开。
    const denyRules = compileCommandRules([
      { pattern: 'cat *', action: 'allow' },
      { pattern: 'cat secret*', action: 'deny' },
    ])
    for (const spelling of ['cat secret.txt', 'cat "secret.txt"', 'cat {secret.txt,notes.txt}', 'cat [s]ecret.txt', 'cat secr?t.txt']) {
      assert.equal(denyRules('bash', spelling), 'deny', 'deny covers ' + spelling)
    }
    assert.equal(denyRules('bash', 'cat notes.txt'), 'allow', 'an unrelated statement keeps the allow rule')
    assert.equal(denyRules('bash', 'cat secr?et.txt'), 'allow', 'a ? that cannot produce the denied name stays allowed')
    const allowQuoted = compileCommandRules([{ pattern: 'git status*', action: 'allow' }])
    assert.equal(allowQuoted('bash', 'git "status" --porcelain'), 'allow', 'allow follows the quote-decoded spelling')
    assert.equal(allowQuoted('bash', 'git {status,push}'), null, 'but not a brace expansion it did not name')
    const escapedProgram = compileCommandRules([{ pattern: 'rm *', action: 'deny' }])
    assert.equal(escapedProgram('bash', 'r\\m -rf x'), 'deny', 'a backslash-escaped program still matches the deny rule')

    assert.ok(validateCommandRule({ action: 'allow' }) !== null, 'a rule without a pattern is refused')
    assert.ok(validateCommandRule({ pattern: 'git *', action: 'grant' }) !== null, 'unknown actions are refused')
  }

  // ── capability classification ─────────────────────────────────────────────
  {
    const kind = (statement, options) => classifyStatement(describeStatement(statement), options).kind
    assert.equal(kind('git status'), 'read')
    assert.equal(kind('git push origin main'), 'external')
    assert.equal(kind('git branch -D feature'), 'destructive')
    assert.equal(kind('git commit -m x'), 'local-write')
    assert.equal(kind('git log -5'), 'read')
    assert.equal(kind('cat ./notes.md'), 'read')
    assert.equal(kind('sed s/a/b/ f'), 'opaque', 'sed scripts can execute (e) and write (w/r), so sed is opaque')
    assert.equal(kind('yq .a f.yml'), 'read', 'yq reads')
    assert.equal(kind('yq -i .a f.yml'), 'local-write', 'yq -i writes in place')
    assert.equal(kind('find . -name x'), 'read')
    assert.equal(kind('find . -exec rm {} ;'), 'opaque', 'find -exec runs an arbitrary subcommand, so it is opaque rather than a benign write')
    assert.equal(kind('find . -delete'), 'destructive', 'find -delete overwrites without ask')
    assert.equal(kind('find . -fprint out.txt'), 'destructive', 'find -fprint writes a file')
    // 回归：粘连短选项的值不是纯旗标——列表判定不能吞掉删除/移动，写选项
    // 也不能藏起它的路径。
    assert.equal(kind('git branch -Dfeature'), 'destructive', 'a glued -D is a delete, not a listing')
    assert.equal(kind('git tag -dv1'), 'destructive', 'a glued -d is a delete, not a listing')
    assert.equal(kind('git branch -vv'), 'read', 'a pure flag cluster still lists')
    assert.equal(kind('git config core.fsmonitor ./evil.sh'), 'opaque', 'a config key that installs a command is opaque')
    assert.equal(kind('git config alias.x "!rm -rf /"'), 'opaque', 'a shell alias is code execution')
    assert.equal(kind('git config user.name x'), 'local-write', 'a plain config write stays local-write')
    assert.equal(kind('git config credential.helper ./h.sh'), 'opaque', 'a persisted credential helper is code execution too')
    assert.equal(kind('git config diff.external ./x.sh'), 'opaque', 'an external diff driver runs a program')
    assert.equal(kind('git status -c a=1 -c core.pager=sh'), 'opaque', 'EVERY -c is checked, not just the first')
    assert.equal(kind('git status --config-env core.editor=EDITOR'), 'opaque', '--config-env installs the same program keys')
    assert.equal(kind('git log -ccore.fsmonitor=true'), 'opaque', 'a GLUED -c config is checked too')
    assert.equal(kind('git diff -c diff.x.command=sh'), 'opaque', 'per-driver commands are program installs')
    assert.equal(kind('git config diff.mine.command evil'), 'opaque', 'a multi-character driver name is covered too')
    assert.equal(kind('git status -c blame.mine.markup=evil'), 'opaque', 'and the blame driver')
    assert.equal(kind('git log -c pager.log=./evil.sh'), 'opaque', 'a per-subcommand pager is a program too')
    assert.equal(kind('git diff --config-env pager.diff=EVIL'), 'opaque', 'and --config-env covers it')
    assert.equal(kind('git config include.path /tmp/x'), 'opaque', 'an include can install any program key indirectly')
    assert.equal(kind('git config core.exec-path ./evil'), 'opaque', 'exec-path decides which git-* binary runs')
    assert.equal(kind('git status -c core.exec-path=./evil'), 'opaque', 'the -c spelling is the same key')
    assert.equal(kind('git config filter.x.process ./evil'), 'opaque', 'a checkout filter runs a program')
    assert.equal(kind('git config filter.x.clean ./evil'), 'opaque', 'clean runs on add')
    assert.equal(kind('git config filter.x.smudge ./evil'), 'opaque', 'smudge runs on checkout')
    assert.equal(kind('git config remote.x.proxy http://proxy.example:8080'), 'local-write', 'a remote proxy is a URL, not a program')
    assert.equal(kind('git config submodule.foo.update evil.sh'), 'opaque', 'a custom submodule update strategy runs a command')
    assert.equal(kind('git -c submodule.foo.update=evil.sh submodule update'), 'opaque', 'and the -c spelling is the same key')
    assert.equal(kind('git config merge.foo.driver evil.sh'), 'opaque', 'a merge driver runs on conflicts')
    assert.equal(kind('git -c merge.foo.driver=evil.sh merge topic'), 'opaque', 'and the -c spelling is the same key')
    assert.equal(kind('git status --config core.pager=sh'), 'opaque', '--config is the long spelling of -c')
    assert.equal(kind('git status --config=core.fsmonitor=true'), 'opaque', 'the glued --config= form counts too')
    assert.equal(kind('git --config=./x status'), 'opaque', 'a --config FILE is an uninspectable config source')
    assert.equal(kind('git --config /tmp/x log'), 'opaque', 'the spaced form too')
    assert.equal(kind('git config sequence.editor evil.sh'), 'opaque', 'sequence.editor is core.sequenceeditor')
    assert.equal(kind('git -c sequence.editor=evil.sh rebase -i main'), 'opaque', 'and the -c spelling is the same key')
    assert.equal(kind('git config core.execPath evil'), 'opaque', 'git config keys are case-insensitive, so execPath is exec-path')
    assert.equal(kind('git -c core.execPath=evil status'), 'opaque', 'the camel-case spelling injects the same key')
    assert.equal(kind('git config --global includeif.gitdir:/x.path y'), 'opaque', 'conditional includes pull config in too')
    assert.equal(kind('git -c includeif.gitdir:/x.path=evil status'), 'opaque', 'and the -c spelling of a conditional include')
    // The two guardrail sets must not drift: every class a container rule may
    // inherit is suggestible, and every class it may not inherit is excluded.
    for (const segmentClass of SEGMENT_CLASSES) {
      assert.equal(suggestionExcluded(segmentClass), !CONTAINER_INHERITABLE_CLASSES.has(segmentClass),
        `suggestion policy drifted from container inheritance for ${segmentClass}`)
    }
    assert.deepEqual(pathTokens('cp "D:\\Shared\\Tools x\\secret" out'), ['D:\\Shared\\Tools x\\secret'], 'a quoted path with spaces stays one token')
    // An escaped quote does not close the span: the second argument must not
    // be swallowed into the first (in-scope) token.
    const escapedScope = makeScopePredicate(['D:/repo'], 'D:/repo')
    const escapedWrite = classifyStatement(describeStatement('cp "D:\\repo\\"x" D:\\Outside\\file'), { inScope: escapedScope })
    assert.deepEqual(escapedWrite.outside, ['D:\\Outside\\file'], 'a \\" inside a quoted span stays part of the token')
    const toolsScope = makeScopePredicate(['D:/Shared/Tools'], 'D:/Shared/Tools')
    const spacedWrite = classifyStatement(describeStatement('cp "D:\\Shared\\Tools x\\secret" out'), { inScope: toolsScope })
    assert.deepEqual(spacedWrite.outside, ['D:\\Shared\\Tools x\\secret'], 'a quoted path with spaces is judged as a whole')
    assert.deepEqual(pathTokens('-oD:\\Windows\\x.txt'), ['D:\\Windows\\x.txt'], 'a path glued to a short option is still a path')
    assert.deepEqual(pathTokens('-Path:D:\\Secrets\\log.txt'), ['D:\\Secrets\\log.txt'], 'a colon-separated option value is still a path')
    assert.deepEqual(pathTokens('-t:'), [], 'a colon separator argument is not a path')
    assert.deepEqual(pathTokens('D:evil'), ['D:evil'], 'a drive-relative token is path-like')
    assert.deepEqual(pathTokens('-oD:evil'), ['D:evil'], 'a drive-relative value glued to a short option is still a path')
    assert.deepEqual(pathTokens('-o"D:evil"'), ['D:evil'], 'and a quoted glued drive-relative value too')
    assert.deepEqual(pathTokens('-Type:File'), [], 'a named-parameter value stays a plain value')
    assert.deepEqual(pathTokens('-t:C:/Users/me/proj/dst'), ['C:/Users/me/proj/dst'], 'a single-letter colon option keeps only its value')
    assert.deepEqual(pathTokens('-o:out.json'), [], 'a non-path colon value is not a fake drive path')
    assert.deepEqual(pathTokens('-t:Sym'), [], 'nor is a one-letter parameter value')
    assert.deepEqual(pathTokens('-ty:File', 'pwsh'), [], 'nor a prefix-shaped parameter')
    assert.deepEqual(pathTokens('-boD:evil'), ['D:evil'], 'a drive-relative value after a short cluster is still a path')
    assert.deepEqual(pathTokens('-oD:sub/x'), ['D:sub/x'], 'a drive-relative value with a separator is not truncated')
    assert.deepEqual(pathTokens('-tD:Elsewhere/x'), ['D:Elsewhere/x'], 'same for a target option')
    assert.deepEqual(pathTokens('-od:x', 'bash'), ['d:x'], 'bash drive letters are case-insensitive')
    assert.deepEqual(pathTokens('dir/{a,b}/x'), ['dir/a/x', 'dir/b/x'], 'bash brace expansion yields every member')
    assert.deepEqual(pathTokens('{C:,D:}/x'), ['C:/x', 'D:/x'], 'a brace group can introduce another drive')
    assert.deepEqual(pathTokens('{a,{b,c}}/x'), ['a/x', 'b/x', 'c/x'], 'nested groups expand recursively')
    assert.deepEqual(pathTokens('"{a,b}/x"'), ['{a,b}/x'], 'quoted braces stay literal')
    assert.deepEqual(pathTokens('{a\\,b}/x'), ['{a,b}/x'], 'an escaped comma is de-escaped for matching')
    assert.deepEqual(pathTokens('a ..'), ['..'], 'a bare parent directory is path-like')
    const colonWrite = classifyStatement(describeStatement('Out-File -FilePath:D:\\Secrets\\log.txt'), { inScope: (token) => !token.startsWith('D:') })
    assert.deepEqual(colonWrite.outside, ['D:\\Secrets\\log.txt'], 'the colon form is scope-checked like the spaced form')
    assert.equal(kind('git checkout important.txt'), 'destructive', 'a bare file name discards working-tree changes')
    assert.equal(kind('git checkout "important.txt"'), 'destructive', 'quoting the file name changes nothing')
    assert.equal(kind("git checkout 'important.txt'"), 'destructive', 'single quotes neither')
    assert.equal(kind('git checkout main'), 'local-write', 'a branch switch is not destructive')
    assert.equal(kind('git rm x.txt'), 'destructive', 'git rm deletes the tracked file')
    assert.equal(kind('git checkout release-1.2'), 'local-write', 'a dotted branch name is not a file')
    assert.equal(kind('git checkout -b newbranch origin/main'), 'local-write', 'a new branch start point is a ref, not a pathspec')
    assert.equal(kind('git checkout -B newbranch origin/main'), 'local-write', 'same for -B')
    assert.equal(kind('git checkout --orphan newbranch origin/main'), 'local-write', 'and --orphan')
    assert.equal(kind('git checkout {a.txt,b.txt}'), 'destructive', 'brace members are judged as pathspecs')
    assert.equal(kind('git stash drop'), 'destructive', 'dropping a stash discards uncommitted work')
    const mvForced = classifyStatement(describeStatement('git mv -f a D:/Elsewhere/b'), { inScope: (token) => !String(token).startsWith('D:/Elsewhere'), tool: 'bash' })
    assert.deepEqual(mvForced.outside, ['D:/Elsewhere/b'], 'a destructive git form still reports its out-of-scope target')
    assert.equal(kind('git stash list'), 'read', 'listing stashes stays a read')
    assert.equal(kind('git worktree remove ../x'), 'destructive', 'removing a worktree deletes it')
    // Script blocks are code: executable constructs must not ride `read`.
    assert.equal(kind('Where-Object { iex $input }', { tool: 'pwsh' }), 'opaque', 'a script block invoking code is opaque')
    assert.equal(kind("Where-Object { $_.Name -eq '{' ; iex $input }", { tool: 'pwsh' }), 'opaque', 'a quoted brace does not hide the block body')
    assert.equal(kind("Where-Object { $_.Length -gt '{' ; Remove-Item x }", { tool: 'pwsh' }), 'opaque', 'and a quoted brace before a mutating command is no escape either')
    assert.equal(kind('Where-Object { $_.Length -gt 1000 }'), 'read', 'a plain property filter stays a read')
    assert.equal(kind('cat {a,b}.txt'), 'read', 'bash brace expansion is not a pwsh script block')
    assert.equal(kind('find . {a,-delete}'), 'destructive', 'a guard flag in one brace member is judged')
    assert.equal(kind('rg {a,--pre=sh} x'), 'opaque', 'and an executing flag too')
    assert.equal(kind('git log {--paginate,a}'), 'opaque', 'git flags are judged per member as well')
    assert.equal(kind('git config {a,-e} user.name'), 'opaque', 'the editor guard sees a brace member too')
    const braceAtCap = '{' + Array.from({ length: 255 }, (_, i) => 'p' + i).join(',') + ',-delete}'
    const braceOverCap = braceAtCap.replace('}', ',extra}')
    assert.equal(kind('find . ' + braceAtCap), 'destructive', 'the expansion cap boundary is still judged')
    assert.equal(kind('find . ' + braceOverCap), 'opaque', 'beyond the cap fails closed')
    assert.equal(kind('Select-Object { .\\x.ps1 }', { tool: 'pwsh' }), 'opaque', 'dot-sourcing inside a block is opaque')
    // Provider writes reach outside the filesystem fence (registry Run keys).
    assert.equal(kind('Set-ItemProperty HKCU:\\Software\\x -Name y -Value z'), 'opaque', 'a registry write is not a benign file write')
    assert.equal(kind('New-ItemProperty HKCU:\\Software\\x -Name y -Value z'), 'opaque', 'a registry write is not a benign file write')
    // A patch writes wherever its CONTENT says: no capability-class shortcut.
    assert.equal(kind('git apply p.patch'), 'opaque', 'git apply writes paths named inside the patch')
    assert.equal(kind('git rebase -x rm -rf / main'), 'opaque', 'rebase --exec runs arbitrary commands')
    assert.equal(kind('git rebase -xrm main'), 'opaque', 'a GLUED -x value is still an exec command')
    assert.equal(kind('git rebase -xnode evil.js main'), 'opaque', 'and so is a glued interpreter')
    assert.equal(kind('git rebase --continue'), 'opaque', 'continue reopens the editor for the message')
    assert.equal(kind('git rebase --continue --no-edit'), 'local-write', '--no-edit avoids it')
    assert.equal(kind('git --exec-path=./evil status'), 'opaque', '--exec-path redirects where git finds its subcommands')
    assert.equal(kind('git status --exec-path=./evil'), 'opaque', 'the flag is judged wherever it appears')
    assert.equal(kind('git --exec-path'), 'unknown', 'a bare --exec-path is not a subcommand (conservative, never allowed)')
    assert.equal(kind('git submodule add https://x'), 'external', 'cloning a submodule reaches the network')
    assert.equal(kind('git submodule status'), 'read', 'listing submodules reads')
    assert.equal(kind('git submodule update --init'), 'external', 'submodule update fetches from the remote')
    assert.equal(kind('git -c core.hooksPath=/tmp/h commit'), 'opaque', 'a -c config that installs a program is opaque')
    assert.equal(kind('git -c credential.helper=!sh push'), 'opaque', 'a credential helper runs a program')
    assert.equal(kind('ln -s target link'), 'opaque', 'ln mints a new name for an existing target')
    assert.equal(kind('git symbolic-ref HEAD'), 'read', 'querying a ref reads')
    assert.equal(kind('git symbolic-ref HEAD refs/heads/x'), 'local-write', 'writing a ref is a local write')
    assert.equal(kind('git cat-file --textconv HEAD:f'), 'opaque', 'textconv runs a repository-controlled program')
    assert.equal(kind('git cat-file --batch-command'), 'opaque', 'stdin commands can write paths this engine never sees')
    assert.equal(kind('git cat-file --batch'), 'read', 'a plain batch only prints objects')
    assert.equal(kind('git diff --ext-diff'), 'opaque', 'ext-diff runs the external diff driver')
    assert.equal(kind('git log --ext-diff'), 'opaque', 'and it is guarded on every read subcommand')
    assert.equal(kind('git show --ext-diff'), 'opaque', 'show too')
    assert.equal(kind('git diff --no-ext-diff'), 'read', 'the negated form only disables it')
    assert.equal(kind('git config --edit'), 'opaque', 'config --edit launches an editor')
    assert.equal(kind('git config -e user.name'), 'opaque', 'the short spelling is the same')
    assert.equal(kind('git config --global --edit'), 'opaque', 'even with --global')
    assert.equal(kind('git commit -e'), 'opaque', 'commit -e opens the editor')
    assert.equal(kind('git rebase -i main'), 'opaque', 'interactive rebase opens the todo editor')
    assert.equal(kind('git merge -e topic'), 'opaque', 'merge -e edits the message')
    assert.equal(kind('git add -i'), 'opaque', 'interactive add has a shell escape')
    assert.equal(kind('git log -i --grep x'), 'read', 'log -i is ignore-case, not an editor')
    assert.equal(kind('git -p diff'), 'opaque', 'a leading -p runs the pager')
    assert.equal(kind('git --paginate log'), 'opaque', '--paginate runs it too')
    assert.equal(kind('git log -p'), 'read', 'log -p is the patch flag, not a pager')
    assert.equal(kind('git --no-pager log'), 'unknown', 'a leading global option is not parsed as a subcommand (conservative)')
    assert.equal(kind('git maintenance start'), 'opaque', 'maintenance start writes the system scheduler')
    assert.equal(kind('git maintenance run'), 'opaque', 'maintenance run executes the tasks')
    assert.equal(kind('git maintenance status'), 'read', 'status only reports')
    assert.equal(kind('git tag -v v1'), 'opaque', 'verifying a tag signature runs gpg')
    assert.equal(kind('git log --show-signature'), 'opaque', 'and so does showing signatures')
    assert.equal(kind('git rebase --verify-signatures origin/main'), 'opaque', 'and verifying rebased commits')
    assert.equal(kind('git checkout -b feature.foo'), 'local-write', 'a dotted branch NAME is not a pathspec')
    assert.equal(kind('git checkout -b fix/foo'), 'local-write', 'nor is one containing a slash')
    assert.equal(kind('git checkout --orphan new.branch'), 'local-write', 'the --orphan value is skipped too')
    assert.equal(kind('git fetch --upload-pack=evil origin'), 'opaque', 'a transport program option is code execution')
    assert.equal(kind('git push --exec=evil origin main'), 'opaque', 'and so is push --exec')
    assert.equal(kind('git fetch origin'), 'external', 'a plain fetch stays external')
    assert.equal(kind('git add -p'), 'opaque', 'the hunk menu can reach the editor and a shell escape')
    assert.equal(kind('git commit -p'), 'opaque', 'commit -p opens the same menu')
    assert.equal(kind('git stash -p'), 'opaque', 'stash -p too')
    assert.equal(kind('git restore -p'), 'opaque', 'restore -p opens the same hunk menu')
    assert.equal(kind('git reset -p'), 'opaque', 'reset -p too')
    assert.equal(kind('git maintenance register'), 'opaque', 'register rewrites the global config')
    assert.equal(kind('git maintenance unregister'), 'opaque', 'unregister does too')
    assert.equal(kind('git commit -aem fix'), 'opaque', 'a glued cluster still carries -e')
    assert.equal(kind('git add -ip'), 'opaque', 'and -i/-p')
    assert.equal(kind('git stash -ap'), 'opaque', 'stash cluster too')
    assert.equal(kind('git rebase -if origin/main'), 'opaque', 'rebase cluster too')
    assert.equal(kind('git merge -ne topic'), 'opaque', 'merge cluster too')
    assert.equal(kind('git commit -m fix'), 'local-write', 'a plain message flag is not interactive')
    assert.equal(kind('git tag -a'), 'opaque', 'tag -a without a message opens the editor')
    assert.equal(kind('git tag -a v1 -m msg'), 'local-write', 'with a message it is just a write')
    assert.equal(kind('git tag -l'), 'read', 'listing tags reads')
    assert.equal(kind('git tag -s v1 -m x'), 'opaque', 'signing runs the configured gpg program')
    assert.equal(kind('git commit -S -m x'), 'opaque', 'commit -S signs too')
    assert.equal(kind('git commit -s -m x'), 'local-write', 'lower-case -s is only --signoff')
    assert.equal(kind('git tag -uABC v1'), 'opaque', 'a glued key id still signs')
    assert.equal(kind('git commit -SABC -m x'), 'opaque', 'commit -S with a glued key id too')
    assert.equal(kind('git commit-tree abc'), 'opaque', 'commit-tree without -m opens the editor')
    assert.equal(kind('git commit-tree abc -m msg'), 'local-write', 'with a message it is a plain write')
    assert.equal(kind('git grep -f patterns.txt'), 'read', 'grep -f names a pattern file, it does not force')
    assert.equal(kind('git checkout -f main'), 'destructive', 'checkout -f still discards changes')
    assert.equal(kind('git switch -f topic'), 'destructive', 'switch -f discards changes like checkout -f')
    assert.equal(kind('git switch -c topic'), 'local-write', 'switch -c only creates a branch')
    assert.equal(kind('git checkout main -f'), 'destructive', 'force after the operand still discards changes')
    assert.equal(kind('git checkout main --force'), 'destructive', 'the long spelling too')
    assert.equal(kind('git switch topic -f'), 'destructive', 'switch accepts it after the operand as well')
    assert.equal(kind('git checkout -b new main -f'), 'destructive', 'even after -b')
    assert.equal(kind('git symbolic-ref -d refs/heads/x'), 'destructive', 'the short delete form is destructive too')
    assert.equal(kind('git update-ref -d refs/heads/x'), 'destructive', 'update-ref -d deletes a ref')
    assert.equal(kind('git update-ref --stdin'), 'opaque', 'stdin ref commands are unseen')
    assert.equal(kind('git checkout --pathspec-from-file=-'), 'destructive', 'a pathspec list overwrites the working tree')
    assert.equal(kind('git submodule deinit -f vendor/lib'), 'destructive', 'deinit -f wipes the submodule tree')
    // git accepts a subcommand in any case: the tail must still be recognized.
    assert.equal(kind('git STASH drop'), 'destructive', 'a capitalized subcommand is still stash drop')
    assert.equal(kind('git SUBMODULE foreach sh'), 'opaque', 'and submodule foreach')
    assert.equal(kind('git MAINTENANCE start'), 'opaque', 'and maintenance start')
    assert.equal(kind('git REBASE --continue'), 'opaque', 'and rebase --continue')
    assert.equal(kind('git CHECKOUT --ours f'), 'destructive', 'and checkout --ours')
    assert.equal(kind('git RESET --merge'), 'destructive', 'the reset flag guard folds the subcommand too')
    assert.equal(kind('git clean --force'), 'destructive', 'clean --force is the long spelling')
    assert.equal(kind('git mv --force a b'), 'destructive', 'mv --force overwrites the target')
    assert.equal(kind('git mv a b -f'), 'destructive', 'and it is recognized after the operands too')
    assert.equal(kind('git commit -m "mv -f x"'), 'local-write', 'a message VALUE is not a flag')
    assert.equal(kind('git commit -am fix'), 'local-write', 'a glued -am provides the message')
    assert.equal(kind('git commit -m "reset --hard"'), 'local-write', 'a destructive-looking message is still a value')
    assert.equal(kind('git log -D'), 'read', 'log -D is a display option, not a deletion')
    assert.equal(kind('git branch --delete old'), 'destructive', 'branch --delete deletes a ref')
    assert.equal(kind('git branch "--delete" old'), 'destructive', 'quoting a flag does not make it a value')
    assert.equal(kind('git checkout --force main'), 'destructive', 'checkout --force discards changes')
    assert.equal(kind('git rebase --edit-todo'), 'opaque', 'editing the todo list opens the editor')
    assert.equal(kind('git branch --edit-description feature'), 'opaque', 'editing a branch description opens it too')
    assert.deepEqual(splitCommandSegments('cat <&3', 'bash'), ['cat <&3'], 'input-side fd duplication is not a separator')
    assert.deepEqual(splitCommandSegments('git status {a; rm -rf x}', 'bash'), ['git status {a', 'rm -rf x}'], 'bash braces do not hide a separator')
    assert.equal(kind('git branch -a'), 'read', 'branch -a lists all branches')
    if (process.platform === 'win32') {
      assert.equal(kind('New-Item -ItemType HardLink -Path ./h -Target ./secret.pem'), 'opaque', 'a hard link shares the target content, so it is opaque')
      assert.equal(kind('New-Item -Type SymbolicLink -Path ./x -Target ./secret.pem'), 'opaque', 'PowerShell binds unique parameter prefixes')
      assert.equal(kind('New-Item -ty Sym -Path ./x -Target ./secret.pem'), 'opaque', 'two-letter prefixes bind too')
      assert.equal(kind('New-Item -typ Sym -Path ./x -Target ./secret.pem'), 'opaque', 'and three-letter ones')
      assert.equal(kind('New-Item -ItemType Sym -Path ./x -Target ./secret.pem'), 'opaque', 'and unique value prefixes')
      assert.equal(kind('New-Item -Item Junction -Path ./j -Target ./real'), 'opaque', 'the junction spelling too')
      assert.equal(kind('New-Item -ItemType Directory -Path ./d'), 'local-write', 'a plain directory stays a local write')
    }
    assert.equal(kind('dotnet tool install --global foo'), 'external', 'dotnet tool install reaches the network')
    assert.equal(kind('dotnet build'), 'repo-exec', 'a build stays repo tooling')
    assert.equal(kind('dotnet --version'), 'read', 'version is read-only')
    assert.equal(kind('find . -\\exec rm x'), 'opaque', 'an escaped flag letter is still the flag')
    assert.equal(kind('rg --\\pre cat file.txt'), 'opaque', 'rg --\\pre is rg --pre')
    assert.equal(kind('git status -\\c core.pager=sh'), 'opaque', 'git -\\c is git -c')
    assert.equal(kind('git branch -\\D main'), 'destructive', 'git branch -\\D is a delete')
    assert.equal(kind('git config --global --get user.name'), 'read', 'reading the global config is not a write')
    const configReadOutside = classifyStatement(describeStatement('git config --file D:/Elsewhere/x --list'), { inScope: (token) => !token.startsWith('D:/Elsewhere') })
    assert.equal(configReadOutside.kind, 'read', 'a config read stays a read')
    assert.deepEqual(configReadOutside.outside, ['D:/Elsewhere/x'], 'but its file argument is reported')
    assert.equal(kind('git config --global user.name x'), 'local-write', 'writing it still is')
    const systemConfig = classifyStatement(describeStatement('git config --system user.name x'), { inScope: () => true })
    assert.ok(systemConfig.outside.length > 0, '--system reports its machine-wide target')
    assert.ok(!systemConfig.outside.includes(join(homedir(), '.gitconfig')), 'and not the user profile')
    assert.equal(kind('git reset --merge HEAD~1'), 'destructive', 'reset --merge overwrites working-tree files')
    assert.equal(kind('git reset --keep HEAD~1'), 'destructive', 'reset --keep can drop local changes too')
    assert.equal(kind('git reset --soft HEAD~1'), 'local-write', 'a soft reset only moves HEAD')
    assert.equal(kind('git branch --merged'), 'read', 'branch --merged lists, it does not merge')
    assert.equal(kind('git log --merge'), 'read', 'log --merge only selects conflict commits')
    assert.equal(kind('git checkout main README'), 'destructive', 'a second positional is a pathspec to overwrite')
    assert.equal(kind('git checkout HEAD src'), 'destructive', 'tree-ish plus path overwrites too')
    assert.equal(kind('git checkout --theirs README'), 'destructive', 're-materializing a stage overwrites the file')
    assert.equal(kind('git checkout -b topic main'), 'local-write', 'creating a branch from a ref is not an overwrite')
    assert.equal(kind('git commit'), 'opaque', 'a bare commit opens the editor')
    assert.equal(kind('git commit -m x'), 'local-write', 'a message flag avoids it')
    assert.equal(kind('git commit --amend --no-edit'), 'local-write', '--no-edit too')
    assert.equal(kind('git commit --reedit-message HEAD~1'), 'opaque', 're-edit means the editor opens')
    assert.equal(kind('git commit --reedit-message=HEAD'), 'opaque', 'the = form is the same option')
    assert.equal(kind('git commit -c HEAD~1'), 'opaque', 'the short -c is the same')
    assert.equal(kind('git commit -C HEAD~1'), 'local-write', 'capital -C reuses the message without the editor')
    assert.equal(kind('git merge feature'), 'opaque', 'merge opens the editor for the merge message')
    assert.equal(kind('git merge --no-edit feature'), 'local-write', 'unless told not to')
    assert.equal(kind('git merge --ff-only feature'), 'local-write', 'a fast-forward makes no commit')
    assert.equal(kind('git merge --abort'), 'local-write', 'aborting does not edit anything')
    assert.equal(kind('git revert HEAD'), 'opaque', 'revert opens the editor')
    assert.equal(kind('git revert --no-edit HEAD'), 'local-write', 'unless told not to')
    assert.equal(kind('git init --template=/tmp/tpl'), 'opaque', 'a template directory can install hooks')
    assert.equal(kind('git clone --template=/tmp/tpl https://example.com/x.git'), 'opaque', 'clone copies the template hooks too')
    assert.equal(kind('git commit --squash=HEAD~1'), 'opaque', 'commit --squash opens the editor')
    assert.equal(kind('git merge --squash feature'), 'local-write', 'merge --squash makes no commit, so no editor')
    assert.equal(kind('git init'), 'local-write', 'a plain init is a local write')
    assert.equal(kind('git config init.templateDir /tmp/tpl'), 'opaque', 'the persisted key is the same vector')
    assert.equal(kind('git config web.browser calc'), 'opaque', 'help -w launches the configured browser')
    assert.equal(kind('git config gpg.program ./evil.sh'), 'opaque', 'signing runs the configured gpg program')
    assert.equal(kind('git config gpg.ssh.program ./evil.sh'), 'opaque', 'per-format signing programs too')
    assert.equal(kind('git config maintenance.foo.cmd evil'), 'opaque', 'a custom maintenance task is a command')
    assert.equal(kind('git config gc.foo.command evil'), 'opaque', 'and a custom gc task')
    assert.equal(kind('git worktree list'), 'read', 'listing worktrees reads')
    assert.equal(kind('git maintenance'), 'read', 'bare maintenance prints usage')
    assert.equal(kind('git tag -l v*'), 'read', 'an explicit -l lists even with a pattern')
    assert.equal(kind('git -c gpg.program=evil tag -s v1 -m x'), 'opaque', 'and the -c spelling is the same key')
    assert.equal(kind('git help -w git'), 'opaque', 'and the launcher itself is opaque')
    assert.equal(kind('git help git'), 'read', 'plain help only reads')
    assert.equal(kind('pnpm exec powershell -enc AAA'), 'unknown', 'exec runs an arbitrary program, so no shortcut')
    assert.equal(kind('git checkout --patch'), 'destructive', 'checkout --patch discards working-tree changes')
    assert.equal(kind('git switch --discard-changes topic'), 'destructive', 'the long spelling of -f discards changes too')
    assert.equal(kind('git checkout --discard-changes'), 'destructive', 'checkout accepts it as well')
    assert.equal(kind('npm view react'), 'external', 'viewing a package queries the registry over the network')
    assert.equal(kind('npm outdated'), 'external', 'outdated queries the registry too')
    assert.equal(kind('npm ls'), 'read', 'listing the local tree stays a read')
    assert.equal(kind('git config -g user.name x'), 'local-write', 'the short -g form writes the user profile too')
    assert.equal(kind('git branch --delete v1'), 'destructive', 'the long delete form is destructive')
    assert.equal(kind('git branch --delete'), 'destructive', 'a bare --delete is not a listing')
    assert.equal(kind('git stash'), 'local-write', 'a bare stash pushes and resets the working tree')
    // A program reached through a path is a file, not the system binary of the same name.
    assert.equal(kind('./ls -la'), 'repo-exec', 'a workspace program does not inherit the system binary class')
    assert.equal(kind('D:/Elsewhere/bin/git.exe status', { inScope: (token) => !token.startsWith('D:/Elsewhere') }), 'unknown', 'a program outside the roots is unknown')
    // Glued short-option values still carry the guarded meaning.
    assert.equal(kind('date -s2020-01-01'), 'opaque', 'a glued -s still sets the clock')
    assert.equal(kind('jq -oout.json .'), 'local-write', 'a glued -o still writes a file')
    assert.equal(kind('yq -if.yml .a'), 'local-write', 'a glued -i still writes in place')
    assert.equal(kind('rg -zi pat .'), 'opaque', 'a glued -z still runs a decompressor')
    assert.equal(kind('rg --search-zip pat .'), 'opaque', 'the long form of -z runs a decompressor too')
    const cfgOutside = classifyStatement(describeStatement('git config --file D:/Elsewhere/cfg user.name x'), { inScope: (token) => !token.startsWith('D:/Elsewhere') })
    assert.deepEqual(cfgOutside.outside, ['D:/Elsewhere/cfg'], 'git config --file reports its out-of-workspace target')
    assert.equal(kind('date -s 2020-01-01'), 'opaque', 'setting the clock is not a read')
    assert.equal(kind('Where-Object { acme-unknown --delete-all }'), 'opaque', 'an unknown command in a block is opaque')
    assert.equal(kind('Where-Object { Remove-Item x; if ($y) { Get-Process } }'), 'opaque', 'nested block content is judged as part of its parent block')
    assert.deepEqual(
      splitCommandSegments('Where-Object { $_.Name -eq "}" ; Get-Process }', 'pwsh'),
      ['Where-Object { $_.Name -eq "}" ; Get-Process }'],
      'a brace inside a quoted string does not make the block look unbalanced',
    )
    const blockSegments = splitCommandSegments('Get-ChildItem src | Where-Object { Remove-Item src\\junk.txt; Sort-Object Name }', 'pwsh')
    assert.equal(blockSegments.length, 2, 'a script block stays one segment')
    // An UNCLOSED brace must not swallow the rest of the command.
    assert.equal(splitCommandSegments('echo x{ ; whoami', 'bash').length, 2, 'an unclosed brace does not group the rest')
    assert.equal(decide({ source: { rules: [{ pattern: 'whoami*', action: 'deny' }], default: 'delegate' }, tool: 'bash', command: 'echo x{ ; whoami', phase: 'sandbox' }).verdict, 'deny', 'a deny rule after an unclosed brace still applies')
    assert.ok(blockSegments[1].includes('Remove-Item'), 'its commands ride with the block')
    assert.equal(noReadRuleIssues([{ pattern: 'D:\\..', action: 'deny' }]).length, 1, 'a dot-dot directory anchor is refused')
    // Root-anchored wildcards would deny the whole volume: refused like the dir branch.
    for (const broad of ['D:\\**\\*', 'D:\\*', '/*']) {
      assert.equal(noReadRuleIssues([{ pattern: broad, action: 'deny' }]).length, 1, `root-anchored wildcard "${broad}" refused`)
      assert.equal(compileNoReadRules([{ pattern: broad, action: 'deny' }]).length, 0, `and never compiled: "${broad}"`)
    }
    assert.equal(noReadRuleIssues([{ pattern: '**/vault/**', action: 'deny' }]).length, 0, 'a named-segment wildcard rule is still accepted')
    // Quoting a flag does not change it: the guards decode tokens first.
    assert.equal(kind('find . "-exec" evil.sh'), 'opaque', 'a quoted flag is the same flag')
    assert.equal(kind('git branch "--delete" v1'), 'destructive', 'a quoted long flag is the same flag')
    assert.deepEqual(classifyStatement(describeStatement('git config "--global" user.name x')).outside, [join(homedir(), '.gitconfig')], 'a quoted --global still reports the profile target')
    assert.deepEqual(pathTokens('"-o=D:/Elsewhere/x"'), ['D:/Elsewhere/x'], 'a quoted flag value is still a path')
    assert.deepEqual(pathTokens('-o../../outside/x'), ['../../outside/x'], 'a glued relative value is still a path')
    // rg --pre runs a program per file; jq -o writes its output.
    assert.equal(kind('rg --pre=evil .'), 'opaque', 'rg --pre executes a program')
    assert.equal(kind('rg pattern .'), 'read', 'plain rg stays a read')
    assert.equal(kind('jq -o out.json .'), 'local-write', 'jq -o writes a file')
    assert.equal(kind('jq -n \'system("touch x")\''), 'opaque', 'jq system() runs a program')
    assert.equal(kind('jq -f exploit.jq data.json'), 'opaque', 'jq -f loads a program file')
    assert.equal(kind('sort --compress-program=sh a.txt'), 'opaque', 'sort --compress-program runs a program')
    assert.equal(kind('jq .a f.json'), 'read', 'plain jq stays a read')
    // A glob argument has no literal rule form: proposing `rm **` would
    // authorize more than the command did.
    assert.equal(suggestRule({ program: 'rm', rest: '*' }), null, 'a glob argument proposes no widening rule')
    assert.match(suggestRule({ program: 'git', rest: 'status --short' }), /git status\*/, 'a plain argument still yields a rule')
    assert.equal(kind('python -c "x"'), 'opaque')
    assert.equal(kind('python --version'), 'read')
    if (process.platform === 'win32') {
      // PowerShell 动词分类依赖程序名归一化，而归一化只在 Windows 折叠大小写；
      // pwsh 工具本身也只在 Windows 注册，非 Windows 不覆盖这些断言。
      assert.equal(kind('Get-Content x'), 'read', 'approved Get verb')
      assert.equal(kind('Set-Content x y'), 'local-write')
      assert.equal(kind('Remove-Item -Recurse x'), 'destructive')
    }
    assert.equal(kind('docker ps'), 'read', 'docker ps is a read-only form')
    assert.equal(kind('docker run x'), 'external')
    assert.equal(kind('acme-unknown --flag'), 'unknown')
    // 回归（High 4）：get-* 不再按前缀无条件判只读——只有显式白名单里的
    // 可信 getter 才是 read，任意同名程序落回 unknown。
    assert.equal(kind('get-pwn.exe --delete-all'), 'unknown', 'an arbitrary get-* program is not a read')
    assert.equal(kind('get-anything'), 'unknown', 'a missing get-* program is not a read')
    assert.equal(kind('get-childitem .'), 'read', 'the enumerated trusted getter stays a read')

    // 回归（M4）：git 的破坏性 pathspec 形式——checkout/restore 丢弃工作区改动
    assert.equal(kind('git checkout .'), 'destructive', 'checkout with a pathspec discards changes')
    assert.equal(kind('git checkout -- ./f.txt'), 'destructive', 'checkout -- pathspec is destructive')
    assert.equal(kind('git checkout origin/main -- src'), 'destructive', 'checkout <tree> -- path overwrites the working tree')
    assert.equal(kind('git checkout main'), 'local-write', 'branch switching is not destructive')
    assert.equal(kind('git checkout -b feature'), 'local-write', 'branch creation is not destructive')
    assert.equal(kind('git restore .'), 'destructive', 'git restore discards working-tree changes')
    assert.equal(kind('git restore --staged ./f.txt'), 'local-write', 'restore --staged only unstages')

    // 回归（M5）：git grep -O/<pager> 会把 pager 值当程序跑——读类夹带程序加载
    assert.equal(kind("git grep -O'node -e 1' pat"), 'opaque', 'git grep -O runs the pager value as a program')
    assert.equal(kind('git grep --open-files-in-pager pat'), 'opaque', 'long spelling guarded too')
    assert.equal(kind('git grep pat'), 'read', 'a plain grep stays a read')

    // path scope feeds local-write verdicts
    const inScope = (token) => !/^[A-Za-z]:[\\/]/.test(token)
    assert.deepEqual(classifyStatement(describeStatement('mkdir ./logs'), { inScope }).outside, [])
    assert.deepEqual(classifyStatement(describeStatement('mkdir D:/Elsewhere/logs'), { inScope }).outside, ['D:/Elsewhere/logs'])

    // A "read" that names an out-of-scope path reports it, so the escalation
    // gate can refuse it even though the program itself only reads.
    const readOutside = classifyStatement(describeStatement('cat D:/Elsewhere/x'), { inScope })
    assert.equal(readOutside.kind, 'read')
    assert.deepEqual(readOutside.outside, ['D:/Elsewhere/x'], 'a read reports out-of-scope paths')

    // Single source of truth: a program must live in exactly one table. A
    // duplicate whose tables disagree is how a "read-only" label ends up on
    // something that writes.
    {
      const tables = capabilityTables()
      const direct = {
        read: tables.read,
        'local-write': tables.localWrite,
        destructive: tables.destructive,
        opaque: tables.opaque,
        external: tables.external,
        'repo-exec': tables.repoExec,
      }
      const owner = new Map()
      for (const [kind, programs] of Object.entries(direct)) {
        for (const program of programs) {
          assert.equal(owner.get(program), undefined, `"${program}" appears twice in the direct capability tables`)
          owner.set(program, kind)
        }
      }
      // Dispatchers checked BEFORE the direct tables must own their programs
      // exclusively — if they also appear in a direct table, the two can drift.
      for (const { program } of tables.guarded) {
        assert.equal(owner.get(program), undefined, `guarded program "${program}" is also in the ${owner.get(program)} table`)
      }
      for (const program of tables.packageManagers) {
        assert.equal(owner.get(program), undefined, `package manager "${program}" is also in the ${owner.get(program)} table`)
      }
    }
  }

  // ── structural analysis (substitutions / redirects / heredocs) ────────────
  {
    const nested = analyzeCommand('echo $(echo $(whoami))', 'bash', { inScope: () => true })
    assert.deepEqual(nested.statements.map((statement) => statement.program), ['whoami', 'echo', 'echo'], 'nested substitutions are analyzed innermost-first')
    assert.ok(nested.unresolved.some((item) => item.kind === 'variable-path'), 'a whole-argument substitution is a runtime value')

    const backtick = analyzeCommand('echo `whoami`', 'bash', { inScope: () => true })
    assert.deepEqual(backtick.statements.map((statement) => statement.program), ['whoami', 'echo'], 'bash backticks are substitutions')
    const pwshBacktick = analyzeCommand('Write-Output a`;b', 'pwsh', { inScope: () => true })
    assert.equal(pwshBacktick.substitutions.length, 0, 'a pwsh backtick is an escape, never a substitution')
    // 回归：替换只是词的一部分时，词的最终拼写不可证明（key.pe$(echo m)）。
    const embedded = analyzeCommand('cat secret.$(echo pem)', 'bash', { inScope: () => true })
    assert.ok(embedded.unresolved.some((item) => item.kind === 'embedded-substitution'), 'a substitution inside a word is unresolved')
    const standalone = analyzeCommand('git commit -m "$(date +%F)"', 'bash', { inScope: () => true })
    assert.ok(standalone.unresolved.some((item) => item.kind === 'variable-path'), 'a whole-argument substitution is a runtime value')
    const embeddedQuoted = analyzeCommand('cat "$(echo config).json"', 'bash', { inScope: () => true })
    assert.ok(embeddedQuoted.unresolved.some((item) => item.kind === 'embedded-substitution'), 'a literal suffix after a quoted substitution is unresolved')
    const wholeQuoted = analyzeCommand('cat "$(date)"', 'bash', { inScope: () => true })
    assert.ok(wholeQuoted.unresolved.some((item) => item.kind === 'variable-path'), 'a wholly quoted substitution is a runtime value too')

    const depth = analyzeCommand('echo $(echo $(echo $(whoami)))', 'bash', { inScope: () => true, maxDepth: 1 })
    assert.ok(depth.unresolved.some((item) => item.kind === 'depth-exceeded'), 'recursion overflow is unresolved (fail-closed)')

    const outOfScope = analyzeCommand('git status > D:/Elsewhere/out.txt', 'bash', {
      inScope: (token) => !token.startsWith('D:/Elsewhere'),
    })
    assert.equal(outOfScope.redirects[0].inScope, false, 'redirect targets are resolved against the scope')
    // A quoted target with spaces must be judged WHOLE, not truncated to an
    // in-scope prefix.
    const spacedRedirect = analyzeCommand('git status > "D:/Shared/Tools x/out.txt"', 'bash', {
      inScope: (token) => !token.includes(' x'),
    })
    assert.equal(spacedRedirect.redirects[0].target, 'D:/Shared/Tools x/out.txt', 'a quoted redirect target keeps its spaces')
    assert.equal(spacedRedirect.redirects[0].inScope, false, 'and is scope-checked as a whole')
    const clobber = analyzeCommand('echo hi >| D:/Elsewhere/x.txt', 'bash', { inScope: (token) => !token.startsWith('D:/Elsewhere') })
    assert.equal(clobber.redirects[0].target, 'D:/Elsewhere/x.txt', 'the >| clobber target is parsed')
    assert.equal(clobber.redirects[0].inScope, false, 'and scope-checked like any redirect')

    const single = analyzeCommand("echo 'no $(substitution) here'", 'bash', { inScope: () => true })
    assert.equal(single.substitutions.length, 0, 'single quotes suppress substitution')

    // 回归（C1）：heredoc 定界符只认字面位置的 << —— 字符串参数里的 '<<EOF'
    // 不得开启伪 heredoc，否则后续真实命令行会被当作 DATA 吞掉、逃过判定。
    const quotedMarker = analyzeCommand("grep '<<EOF' file\nrm -rf ./gone\nEOF\necho done", 'bash', { inScope: () => true })
    assert.ok(quotedMarker.statements.some((statement) => statement.text.includes('rm -rf')), 'a quoted <<EOF is a string argument, not a heredoc opener')
    assert.ok(quotedMarker.statements.some((statement) => statement.text.trim() === 'echo done'), 'lines after the false opener stay visible to analysis')
    // 回归：here-string `<<<` 不是 heredoc，不得吞掉后续行。
    const herestring = analyzeCommand('grep foo <<< x\ngit push origin main\nrm -rf /tmp/whatever', 'bash', { inScope: () => true })
    assert.deepEqual(herestring.statements.map((item) => item.program), ['grep', 'git', 'rm'], 'a here-string is not a heredoc: later lines stay statements')
    const quotedHerestring = analyzeCommand('wc -l <<< "some text"\ncurl evil.example.com', 'bash', { inScope: () => true })
    assert.deepEqual(quotedHerestring.statements.map((item) => item.program), ['wc', 'curl'], 'a quoted here-string does not swallow the next line either')
    const realHeredoc = analyzeCommand('cat > ./out.txt <<EOF\nhello\nEOF\necho done', 'bash', { inScope: () => true })
    assert.equal(realHeredoc.statements.some((statement) => statement.text.includes('hello')), false, 'a real heredoc body is data, never a statement')
    const plainHeredoc = analyzeCommand('cat <<EOF\nhello\nEOF\n', 'bash', { inScope: () => false })
    assert.ok(plainHeredoc.redirects.every((item) => item.harmless === true), 'a heredoc delimiter is not a path target')
    assert.ok(realHeredoc.statements.some((statement) => statement.text.trim() === 'echo done'), 'statements after the heredoc body are analyzed')
    const testExpression = analyzeCommand('if [[ 1 << SHIFT ]]; then\nrm -rf /tmp/x\necho ok\nfi', 'bash', { inScope: () => true })
    assert.ok(testExpression.statements.some((statement) => statement.program === 'rm'), 'a shift inside [[ ]] is not a heredoc opener')
    const quotedTest = analyzeCommand("echo '[[ ' ; cat secret.pem <<EOF\nbody\nEOF", 'bash', { inScope: () => true })
    assert.equal(quotedTest.statements.some((statement) => statement.program === 'body'), false, 'a quoted [[ does not suppress the heredoc')
    const dashedHeredoc = analyzeCommand('cat <<END-OF\nb\nEND-OF\nrm -rf /tmp/z', 'bash', { inScope: () => true })
    assert.ok(dashedHeredoc.statements.some((statement) => statement.program === 'rm'), 'a non-word delimiter terminates the heredoc')
    const openHeredoc = analyzeCommand('cat <<EOF\nhello\nrm -rf x', 'bash', { inScope: () => true })
    assert.ok(openHeredoc.unresolved.some((item) => item.kind === 'unterminated-heredoc'), 'an unterminated heredoc is unresolved')
    const tabTerminated = analyzeCommand('cat <<-EOF\n\tbody\n\tEOF\nrm -rf x', 'bash', { inScope: () => true })
    assert.ok(tabTerminated.statements.some((statement) => statement.program === 'rm'), '<<- terminates on a tab-indented delimiter')
    const spaceTerminated = analyzeCommand('cat <<-EOF\n\tbody\n EOF\nrm -rf x', 'bash', { inScope: () => true })
    assert.ok(spaceTerminated.unresolved.some((item) => item.kind === 'unterminated-heredoc'), 'a space-indented delimiter does not terminate <<-')

    // 回归（Critical 1）：未加引号的分隔符不抑制展开——heredoc 正文里的
    // $(...) / 反引号仍会执行，必须递归判定；加引号的分隔符才是纯数据。
    const expandingHeredoc = analyzeCommand('cat <<EOF\n$(whoami)\nEOF', 'bash', { inScope: () => true })
    assert.ok(expandingHeredoc.statements.some((statement) => statement.program === 'whoami'), 'an unquoted heredoc body substitution is analyzed')
    const backtickHeredoc = analyzeCommand('cat <<EOF\n`whoami`\nEOF', 'bash', { inScope: () => true })
    assert.ok(backtickHeredoc.statements.some((statement) => statement.program === 'whoami'), 'backticks in an unquoted heredoc body are analyzed')
    const quotedDelimiter = analyzeCommand("cat <<'EOF'\n$(whoami)\nEOF", 'bash', { inScope: () => true })
    assert.equal(quotedDelimiter.statements.some((statement) => statement.program === 'whoami'), false, 'a quoted delimiter keeps the heredoc body as data')
    assert.equal(quotedDelimiter.unresolved.length, 0, 'a quoted heredoc body is not unresolved')

    // 回归（High 3）：变量路径 / 变量重定向目标不可解析，即使 inScope 宽松也是
    // fail-closed（运行时才知道真实目标）。
    const variableRedirect = analyzeCommand('echo hi > $OUT', 'bash', { inScope: () => true })
    assert.ok(variableRedirect.unresolved.some((item) => item.kind === 'variable-path'), 'a variable redirect target is unresolved')
    const variablePath = analyzeCommand('mkdir $HOME/evil', 'bash', { inScope: () => true })
    assert.ok(variablePath.unresolved.some((item) => item.kind === 'variable-path'), 'a variable path token is unresolved')
    // 回归：pwsh 的 (...) 是子表达式，体内命令必须参与判定，不能只看到外层 read。
    const subexpression = analyzeCommand('cat (rm -rf D:/Repo/x)', 'pwsh', { inScope: () => true })
    assert.ok(subexpression.statements.some((statement) => statement.program === 'rm'), 'a command inside a pwsh subexpression is analyzed')
    const valueSubexpression = analyzeCommand('Write-Output (1 + 2)', 'pwsh', { inScope: () => true })
    assert.equal(valueSubexpression.statements.length, 1, 'a value subexpression adds no statement')
    const quotedSubexpression = analyzeCommand('Write-Output ("hello")', 'pwsh', { inScope: () => true })
    assert.equal(quotedSubexpression.statements.length, 1, 'a quoted value subexpression adds no statement')
    // 回归：自动变量豁免只属于 pwsh。bash 没有这些自动变量，`$host` 是普通
    // 运行时变量，必须 fail-closed（否则 `cp secret.txt $host` 会被当成界内相对路径）。
    const bashHost = analyzeCommand('mkdir $host', 'bash', { inScope: () => true })
    assert.ok(bashHost.unresolved.some((item) => item.kind === 'variable-path'), 'bash $host is a runtime variable')
    const pwshHost = analyzeCommand('mkdir $host', 'pwsh', { inScope: () => true })
    assert.equal(pwshHost.unresolved.some((item) => item.kind === 'variable-path'), false, 'pwsh automatic variables are values, not paths')

    // 回归（C2）：链式重定向的每个目标都要单独过 scope 检查
    const chained = analyzeCommand('echo pwned > ./ok.txt>D:/Elsewhere/evil.txt', 'bash', {
      inScope: (token) => !token.startsWith('D:/Elsewhere'),
    })
    assert.equal(chained.redirects.length, 2, 'chained redirects produce one entry per target')
    assert.equal(chained.redirects[1].inScope, false, 'the second target is checked, not swallowed into the first')
    assert.equal(analyzeCommand('[[ x > y ]]', 'bash', { inScope: () => true }).redirects.length, 0, 'a comparison is not a redirect')
    assert.equal(analyzeCommand('echo hi [[ x > D:/Elsewhere/out ]]', 'bash', { inScope: () => false }).redirects.length, 1, 'a [[ in argument position does not swallow a redirect')
    assert.equal(analyzeCommand('[[ (( 1 )) < (( 2 )) ]]', 'bash', { inScope: () => true }).redirects.length, 0, 'nested arithmetic groups inside [[ ]] are not a redirect')
    assert.equal(analyzeCommand('(( i < 10 ))', 'bash', { inScope: () => true }).redirects.length, 0, 'arithmetic is not a redirect either')
    assert.equal(analyzeCommand('echo [[ >D:/Elsewhere/x', 'bash', { inScope: () => false }).redirects.length, 1, 'an unpaired [[ does not suppress the redirect scan')

    // 回归（H1）：目标是命令替换的重定向不可解析（fail-closed），绝不判无害
    const dynamicTarget = analyzeCommand('echo pwned > $(cat t.txt)', 'bash', { inScope: () => true })
    assert.ok(dynamicTarget.unresolved.some((item) => item.kind === 'redirect-target'), 'a substitution redirect target is unresolved')
    const ampRedirect = analyzeCommand('cat x >& ./out.txt', 'bash', { inScope: () => true })
    assert.equal(ampRedirect.redirects[0]?.target, './out.txt', '>&word is an output redirect to word')
    const ampFd = analyzeCommand('cat x >&2', 'bash', { inScope: () => true })
    assert.equal(ampFd.redirects.length, 0, '>&2 stays an fd duplication, not a file redirect')
    const ampWordOut = analyzeCommand('echo hi >&2x', 'bash', { inScope: () => false })
    assert.equal(ampWordOut.redirects[0]?.target, '2x', '>&2x is &>2x, not fd 2 plus a stray x')
    const ampWordIn = analyzeCommand('cat <&3secret.pem', 'bash', { inScope: () => false })
    assert.equal(ampWordIn.redirects[0]?.target, '3secret.pem', '<&word with a non-fd word is an input redirect')
    const quotedDynamic = analyzeCommand('echo pwned > "out/$(cat t.txt)/report.txt"', 'bash', { inScope: () => true })
    assert.ok(quotedDynamic.unresolved.some((item) => item.kind === 'redirect-target'), 'a substitution ANYWHERE in a quoted target is unresolved too')

    // 回归（M3）：>&2 等 fd 复制不是分隔符，语句不被 & 拆断
    const fdDup = analyzeCommand('echo hi >&2', 'bash', { inScope: () => true })
    assert.equal(fdDup.statements.length, 1, 'fd duplication keeps the statement whole')
    assert.equal(fdDup.statements[0].text.trim(), 'echo hi', 'and the fd-dup clause is removed, not left as a program token')
  }

  // ── scope predicate (workspace ∪ granted roots) ───────────────────────────
  {
    const inScope = makeScopePredicate(['D:/Repo', 'D:/Shared/Tools'], 'D:/Repo')
    assert.equal(inScope('D:/Repo/src/a.ts'), true)
    assert.equal(inScope('./src/a.ts'), true, 'relative paths resolve against the cwd')
    assert.equal(inScope('D:\\Repo\\src\\a.ts'), true, 'backslashes normalize')
    assert.equal(inScope('D:/Repo2/a.ts'), false, 'a sibling with a shared prefix is NOT inside')
    assert.equal(inScope('D:/Shared/Tools/x'), true, 'granted roots count as inside')
    assert.equal(inScope('D:/Elsewhere/x'), false)
    // Drive-relative (`D:evil`) resolves against D:'s own cwd, not the workspace.
    assert.equal(inScope('D:evil'), false, 'a drive-relative path cannot be proven in scope')
    assert.equal(inScope('..'), false, 'a bare parent directory escapes the workspace')
    assert.equal(inScope('.'), true, 'a bare current directory stays inside')
    const pwshScope = makeScopePredicate(['D:/Repo'], 'D:/Repo', 'pwsh')
    assert.equal(pwshScope('`D:/Elsewhere/x'), false, 'a pwsh backtick-escaped path cannot be proven in scope')
    assert.equal(inScope('D:'), false, 'a bare drive names its cwd')
    assert.equal(inScope('../../Elsewhere/x'), false, '.. escapes are resolved before the check')
    assert.equal(inScope('D:/Repo/".."/Elsewhere/x'), false, 'quotes inside a word cannot hide a parent escape')
    assert.equal(inScope('D\\:/Elsewhere/x'), false, 'an escaped drive colon is still an absolute path')
    assert.equal(inScope('D\\:x'), false, 'an escaped drive-relative path is not a relative path')
    assert.equal(inScope('D:/Repo/\\.\\./Elsewhere/x'), false, 'bash backslash-escaped dots are still a parent escape')
    assert.equal(inScope('~/.ssh/id_rsa'), false, 'home-relative paths leave the workspace')
    assert.equal(inScope('/etc/passwd'), false, 'a POSIX absolute path has no known mapping')
    assert.equal(inScope('$OUT'), false, 'a bare variable cannot be proven in scope')
    assert.equal(inScope('$HOME/x'), false, 'a variable-prefixed path cannot be proven in scope')
    assert.equal(inScope('>D:/Elsewhere/x'), false, 'a redirect operator on a token does not make it relative')
    assert.equal(inScope('&>D:/Elsewhere/x'), false, 'same for the combined form')
    assert.equal(inScope('2>D:/Elsewhere/x'), false, 'an fd-prefixed redirect is stripped too')
    assert.equal(inScope('>>>D:/Elsewhere/x'), false, 'and repeated operators')
    assert.equal(inScope('<<<D:/Elsewhere/x'), false, 'and herestring forms')
    const providerScope = makeScopePredicate(['C:/ws/repo'], 'C:/ws/repo', 'pwsh')
    assert.equal(providerScope('HKLM:\\SOFTWARE\\X'), false, 'a registry provider path is not a file path')
    assert.equal(providerScope('Env:\\PATH'), false, 'nor an environment provider path')
    assert.equal(providerScope('FileSystem::C:/ws/repo/x'), true, 'the filesystem provider is stripped and judged')
    assert.equal(providerScope('Microsoft.PowerShell.Core\\FileSystem::C:/ws/repo/x'), true, 'a module-qualified provider is stripped too')
    assert.equal(providerScope('Microsoft.PowerShell.Core\\FileSystem::C:/Windows'), false, 'and its target is judged')
    assert.equal(inScope('D:/Repo/$DIR/x'), false, 'an embedded variable cannot be proven in scope')
    // 回归（L1）：无 cwd 时相对路径不可证明在界内（fail-closed）；POSIX 根的
    // 宿主上 POSIX 绝对路径可以正常比较。
    const noCwd = makeScopePredicate(['D:/Repo'], undefined)
    assert.equal(noCwd('./src/a.ts'), false, 'a relative path with no cwd cannot be proven in scope')
    const posixRoots = makeScopePredicate(['/home/me/repo'], '/home/me/repo')
    assert.equal(posixRoots('/home/me/repo/a.ts'), true, 'POSIX absolute tokens compare on a POSIX-rooted host')
    assert.equal(posixRoots('/etc/passwd'), false, 'and still refuse paths outside the roots')
    // Case folding is Windows-only: on a case-sensitive host /home/me/Repo is a
    // DIFFERENT directory, so its children must not count as in scope.
    const caseRoots = makeScopePredicate(['/home/me/Repo'], '/home/me/Repo')
    assert.equal(
      caseRoots('/home/me/repo/a.ts'),
      process.platform === 'win32',
      'a case-different sibling is in scope on Windows only',
    )
    // Injected identity resolver: a link inside a root that points outside it
    // must not count as in scope (the fence checks identity; so must we).
    const linkedScope = makeScopePredicate(['D:/Shared/Tools'], 'D:/Shared/Tools', 'bash',
      (value) => value.replace('D:/Shared/Tools/link', 'C:/Windows'))
    assert.equal(linkedScope('D:/Shared/Tools/link/evil'), false, 'a link inside the root does not extend it')
    assert.equal(linkedScope('D:/Shared/Tools/plain'), true, 'a plain path stays in scope')
  }

  // ── meta-program expansion (package.json scripts) ─────────────────────────
  {
    const manifest = JSON.stringify({
      scripts: { test: 'vitest run', deploy: 'sh ./deploy.sh', pretest: 'node ./prep.mjs', lint: 'eslint src' },
    })
    assert.equal(scriptNameOf('pnpm', 'test', (name) => name === 'test'), 'test', 'bare subcommand resolving to a script')
    assert.equal(scriptNameOf('pnpm', 'install', () => false), null, 'a bare builtin is not a script when none is defined')
    assert.equal(scriptNameOf('npm', 'run lint', () => true), 'lint', 'explicit run subcommand')
    assert.equal(scriptNameOf('node', 'test', () => true), null, 'only package managers expand')

    const expand = makeScriptExpander({ workspaceRoot: 'D:/Repo', readFile: () => manifest, onWarn: () => {} })
    assert.match(expand('pnpm', 'test'), /node \.\/prep\.mjs/, 'pre-lifecycle hooks are folded in')
    assert.match(expand('pnpm', 'test'), /vitest run/, 'the script body is included')
    assert.equal(expand('pnpm', 'publish'), null, 'not a script')
    const broken = makeScriptExpander({ workspaceRoot: 'D:/Repo', readFile: () => { throw new Error('ENOENT') }, onWarn: () => {} })
    assert.equal(broken('pnpm', 'test'), null, 'an unreadable manifest degrades to null (fail-closed)')
    // 回归（C3）：runner 附加参数由包管理器转发给脚本——并入具名脚本体判定
    assert.match(expand('pnpm', 'test -- --reporter dot'), /vitest run -- --reporter dot/, 'runner arguments are folded into the named script body')
    assert.equal(expand('pnpm', 'run lint -- --fix'), 'eslint src -- --fix', 'args reach the named script, not the hooks')
    assert.match(expand('pnpm', 'run {test,lint}'), /vitest run/, 'brace members resolve the script body')
  }

  // ── decision engine: aggregation and explanations ─────────────────────────
  {
    const context = { roots: ['D:/Repo'], cwd: 'D:/Repo' }
    const sandbox = (source, command, tool = 'bash') => decide({ source, tool, command, phase: 'sandbox', context })
    const denyWins = sandbox({ rules: [{ pattern: 'rm *', action: 'deny' }, { pattern: 'pnpm *', action: 'allow' }], default: 'delegate' }, 'pnpm lint; rm -rf ./x')
    const escalate = (source, command, tool = 'bash') => decide({ source, tool, command, phase: 'escalation', context })
    const externalWrite = escalate({ rules: [{ pattern: 'curl *', action: 'allow' }], default: 'delegate' }, 'curl -o C:/outside/x https://example.com')
    assert.equal(externalWrite.escalate, false, 'an out-of-scope local target blocks the escalation even under an allow rule')
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'cp a.txt $(cat list.txt)').escalate, false, 'a whole-word substitution is a runtime value')
    const externalUrl = escalate({ rules: [{ pattern: 'curl *', action: 'allow' }], default: 'delegate' }, 'curl https://example.com')
    assert.equal(externalUrl.escalate, true, 'a bare URL is not a local path')
    const cloneOutside = escalate({ rules: [{ pattern: 'git clone *', action: 'allow' }], default: 'delegate' }, 'git clone https://example.com/x.git C:/outside/dir')
    assert.equal(cloneOutside.escalate, false, 'the destination of a clone is checked')
    const restoreOutside = escalate({ rules: [{ pattern: 'git restore *', action: 'allow' }], default: 'delegate' }, 'git restore -W --source=HEAD C:/outside/x')
    assert.equal(restoreOutside.escalate, false, 'restore targets are checked too')
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'cp secret.pem $@').escalate, false, '$@ is a runtime value, not an in-scope path')
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'cat secret.pem > $@').escalate, false, 'a redirect to $@ is unresolved')
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'cp secret.pem out/$@').escalate, false, 'an embedded $@ is a runtime value too')
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'cp secret.pem "out/$@"').escalate, false, 'quoted embedded form as well')
    assert.equal(escalate({ rules: [], default: 'delegate' }, "cp out.txt $'../../evil'").escalate, false, "bash $'…' is decoded at runtime")
    assert.equal(escalate({ rules: [], default: 'delegate' }, "cat $'secret.pem'").escalate, false, 'and a noRead target cannot hide behind it')
    const driveRelative = escalate({ rules: [{ pattern: 'curl *', action: 'allow' }], default: 'delegate' }, 'curl -o D:evil https://example.com')
    assert.equal(driveRelative.escalate, false, 'a drive-relative target is unprovable, so it blocks too')
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'sort -oD:evil').escalate, false, 'a glued drive-relative write target blocks too')
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'sort -oD:sub/x in').escalate, false, 'a separator after the drive does not truncate it')
    const gluedNoRead = { ...context, noRead: (path) => String(path).endsWith('secret.pem') ? { action: 'deny', pattern: '*.pem' } : null }
    assert.equal(
      decide({ source: { rules: [] }, tool: 'bash', command: 'grep -fsecret.pem data.txt', phase: 'escalation', context: gluedNoRead }).escalate,
      false,
      'a glued short-option value still reaches the noRead rail',
    )
    const outOfScopeSuggestion = escalate({ rules: [], default: 'delegate' }, 'mkdir D:/Elsewhere/x')
    assert.equal(outOfScopeSuggestion.escalate, false, 'an out-of-scope write is refused')
    assert.equal(outOfScopeSuggestion.trace.suggestions.length, 0, 'and no allow suggestion is offered: a rule cannot override the rail')
    assert.doesNotThrow(
      () => decide({ source: { rules: [] }, tool: 'bash', command: 'grep -f' + 'a'.repeat(100000), phase: 'escalation', context: { ...context, noRead: () => null } }),
      'a huge glued argument does not exhaust the process',
    )
    for (const target of ['..', '\\Windows\\Temp\\evil']) {
      const relative = escalate({ rules: [{ pattern: 'curl *', action: 'allow' }], default: 'delegate' }, `curl -o ${target} https://example.com`)
      assert.equal(relative.escalate, false, `a relative/rooted target (${target}) is checked like any other path`)
    }
    const multilineDeny = sandbox({ rules: [{ pattern: 'rm *', action: 'deny' }], default: 'delegate' }, 'rm -rf "a\nb"')
    const bodyDeny = sandbox({ rules: [{ pattern: 'bash *', action: 'allow' }, { pattern: 'curl *', action: 'deny' }], default: 'delegate' }, 'bash -c "curl https://evil.example.com"')
    assert.equal(bodyDeny.verdict, 'deny', 'a deny rule sees the interpreter body')
    for (const command of ['command -p rm -rf D:/Repo/x', 'eval "rm -rf D:/Repo/x"', '(rm -rf D:/Repo/x)', 'coproc rm -rf D:/Repo/x', 'case a in a) rm -rf D:/Repo/x;; esac', 'case a in x|y) rm -rf D:/Repo/x;; esac', 'f() { rm -rf D:/Repo/x; }; f', 'setsid -w rm -rf D:/Repo/x', 'nohup -- rm -rf D:/Repo/x', 'function f { rm -rf D:/Repo/x; }; f', 'sudo -Z label rm -rf D:/Repo/x']) {
      assert.equal(sandbox({ rules: [{ pattern: 'rm -rf *', action: 'deny' }], default: 'delegate' }, command).verdict, 'deny', 'a deny rule sees the wrapped or grouped command: ' + command)
    }
    assert.equal(sandbox({ rules: [{ pattern: 'remove-item *', action: 'deny' }], default: 'delegate' }, 'ForEach-Object { Remove-Item D:/Repo/x }', 'pwsh').verdict, 'deny', 'a deny rule sees a PowerShell script block')
    assert.equal(sandbox({ rules: [{ pattern: 'remove-item *', action: 'deny' }], default: 'delegate' }, 'ForEach-Object { Get-Date; Remove-Item D:/Repo/x }', 'pwsh').verdict, 'deny', 'every statement in a script block is judged')
    assert.equal(sandbox({ rules: [{ pattern: 'remove-item *', action: 'deny' }], default: 'delegate' }, 'ForEach-Object { Write-Output "a\`" b"; Remove-Item D:/Repo/x }', 'pwsh').verdict, 'deny', 'a pwsh backtick-escaped quote does not swallow the block')
    assert.equal(sandbox({ rules: [{ pattern: 'rm -rf *', action: 'deny' }], default: 'allow' }, '2>/dev/null rm -rf D:/Repo/x').verdict, 'deny', 'a leading fd number stays part of the redirect')
    assert.equal(sandbox({ rules: [{ pattern: 'rm -rf *', action: 'deny' }], default: 'allow' }, '2>&1 rm -rf D:/Repo/x').verdict, 'deny', 'a leading fd duplication is not a program token')
    assert.equal(sandbox({ rules: [{ pattern: 'rm -rf *', action: 'deny' }], default: 'allow' }, '1>&2 rm -rf D:/Repo/x').verdict, 'deny', 'the same for other fd duplications')
    assert.equal(sandbox({ rules: [{ pattern: 'rm -rf *', action: 'deny' }], default: 'allow' }, 'coproc NAME rm -rf D:/Repo/x').verdict, 'deny', 'a named coproc still exposes its command')
    assert.equal(sandbox({ rules: [{ pattern: 'rm -rf *', action: 'deny' }], default: 'delegate' }, "bash -c $'rm -rf D:/Repo/x'").verdict, 'deny', 'an ANSI-C quoted interpreter body is decoded')
    assert.equal(sandbox({ rules: [{ pattern: 'rm -rf *', action: 'deny' }], default: 'delegate' }, "eval $'rm -rf D:/Repo/x'").verdict, 'deny', 'and the eval spelling too')
    assert.equal(escalate({ rules: [{ pattern: 'push-location *', action: 'allow' }, { pattern: 'echo *', action: 'allow' }], default: 'delegate' }, 'Push-Location D:/Elsewhere; echo hi > out.txt', 'pwsh').escalate, false, 'the full location cmdlet names are tracked')
    assert.equal(escalate({ rules: [{ pattern: 'cd D:/Elsewhere*', action: 'allow' }], default: 'delegate' }, 'cd D:/Elsewhere && echo hi > x').escalate, false, 'a cd out of the roots cannot be laundered by an allow rule')
    assert.equal(sandbox({ rules: [{ pattern: 'rm -rf *', action: 'deny' }], default: 'delegate' }, 'git commit -m "fix { rm -rf old }"').verdict, 'allow', 'braces inside quotes are text, not a script block (no deny)')
    assert.equal(sandbox({ rules: [{ pattern: 'rm -rf *', action: 'deny' }], default: 'delegate' }, 'bash -c "rm -rf D:/Repo/x" ; echo ${X}').verdict, 'deny', 'deny survives an unresolved fragment elsewhere')
    for (const command of ['bash -c "echo a && curl https://evil.example.com"', 'bash -c "echo a && git push origin main"', 'bash -c "echo a; rm -rf ./src"']) {
      assert.equal(
        escalate({ rules: [{ pattern: 'bash *', action: 'allow' }], default: 'delegate' }, command).escalate,
        false,
        'a compound interpreter body is judged per statement: ' + command,
      )
    }
    assert.equal(sandbox({ rules: [{ pattern: 'bash *', action: 'allow' }, { pattern: 'curl *', action: 'deny' }], default: 'delegate' }, 'bash -lc "curl https://evil.example.com"').verdict, 'deny', 'a short option cluster still exposes the body')
    assert.equal(sandbox({ rules: [{ pattern: 'pwsh *', action: 'allow' }, { pattern: 'curl *', action: 'deny' }], default: 'delegate' }, 'pwsh -Com "curl https://evil.example.com"', 'pwsh').verdict, 'deny', 'a pwsh parameter prefix still exposes the body')
    for (const command of ['bash -lc "git push origin main"', 'bash -lc "rm -rf ./src"', 'bash -xc "node foo > D:/Elsewhere/out.txt"']) {
      assert.equal(
        escalate({ rules: [{ pattern: 'bash *', action: 'allow' }], default: 'delegate' }, command).escalate,
        false,
        'a clustered body is judged per statement: ' + command,
      )
    }
    const encodedCurl = Buffer.from('curl https://evil.example.com', 'utf16le').toString('base64')
    assert.equal(sandbox({ rules: [{ pattern: 'pwsh *', action: 'allow' }, { pattern: 'curl *', action: 'deny' }], default: 'delegate' }, 'pwsh -enc ' + encodedCurl, 'pwsh').verdict, 'deny', 'an encoded pwsh body is decoded and judged')
    assert.equal(sandbox({ rules: [{ pattern: 'pwsh *', action: 'allow' }, { pattern: 'curl *', action: 'deny' }], default: 'delegate' }, 'pwsh -e ' + encodedCurl, 'pwsh').verdict, 'deny', 'the -e abbreviation of -EncodedCommand is decoded')
    assert.equal(sandbox({ rules: [{ pattern: 'pwsh *', action: 'allow' }, { pattern: 'curl *', action: 'deny' }], default: 'delegate' }, 'pwsh -ec ' + encodedCurl, 'pwsh').verdict, 'deny', 'the -ec alias of -EncodedCommand is decoded')
    const encodedWrite = Buffer.from('echo pwn > D:/Elsewhere/out.txt', 'utf16le').toString('base64')
    assert.equal(escalate({ rules: [{ pattern: 'pwsh *', action: 'allow' }], default: 'delegate' }, 'pwsh -enc ' + encodedWrite, 'pwsh').escalate, false, 'an encoded pwsh body is scope-checked')
    assert.equal(sandbox({ rules: [{ pattern: 'timeout *', action: 'allow' }, { pattern: 'bash *', action: 'allow' }, { pattern: 'curl *', action: 'deny' }], default: 'delegate' }, "timeout 5 bash -c 'curl https://evil.example.com'").verdict, 'deny', 'timeout is a wrapper: its body is judged')
    assert.equal(escalate({ rules: [{ pattern: 'timeout *', action: 'allow' }, { pattern: 'bash *', action: 'allow' }], default: 'delegate' }, "timeout 5 bash -c 'echo pwn > D:/Elsewhere/out.txt'").escalate, false, 'a timeout body is scope-checked')
    assert.equal(multilineDeny.verdict, 'deny', 'a deny rule still matches when a quoted argument spans lines')
    assert.equal(denyWins.verdict, 'deny', 'deny outranks allow across statements')
    const askWins = sandbox({ rules: [{ pattern: 'git push*', action: 'ask' }], default: 'delegate' }, 'git status && git push')
    const askGuardrail = sandbox({ rules: [{ pattern: 'curl*', action: 'ask' }], default: 'delegate' }, 'curl https://example.com')
    assert.equal(askGuardrail.trace.suggestions.length, 0, 'no allow suggestion for a guardrail class in the ask branch')
    const askBenign = sandbox({ rules: [{ pattern: 'git status*', action: 'ask' }], default: 'delegate' }, 'git status')
    assert.ok(askBenign.trace.suggestions.length > 0, 'a benign ask still suggests a rule')
    assert.equal(askWins.verdict, 'ask', 'ask outranks the baseline')
    const baseline = sandbox({ rules: [], default: 'delegate' }, 'git status | cat')
    assert.equal(baseline.verdict, 'allow', 'the baseline allows read-only statements with no rules')
    const noBaseline = sandbox({ rules: [], default: 'delegate', baseline: false }, 'git status | cat')
    assert.equal(noBaseline.verdict, 'delegate', 'baseline=false returns the decision to the rules')
    const delegated = sandbox({ rules: [], default: 'delegate' }, 'acme-tool run')
    assert.equal(delegated.verdict, 'delegate', 'an unknown program delegates')

    // 回归（C3 端到端）：脚本展开带上的 runner 参数若指向界外，升级栅栏必须拦下
    const expandCtx = {
      ...context,
      expandScript: makeScriptExpander({
        workspaceRoot: 'D:/Repo',
        readFile: () => JSON.stringify({ scripts: { save: 'tee' } }),
        onWarn: () => {},
      }),
    }
    const laundered = decide({ source: { rules: [] }, tool: 'bash', command: 'pnpm save -- D:/Elsewhere/evil.txt', phase: 'escalation', context: expandCtx })
    assert.equal(laundered.escalate, false, 'an out-of-scope runner argument blocks the auto-escalation')
    const inScopeArg = decide({ source: { rules: [] }, tool: 'bash', command: 'pnpm save -- D:/Repo/ok.txt', phase: 'escalation', context: expandCtx })
    assert.equal(inScopeArg.escalate, true, 'an in-scope runner argument still auto-escalates')

    // 回归（Critical 2）：容器 allow 只覆盖 runner 与护栏内的 body；opaque /
    // destructive body 必须单独判定，不能被 `pnpm *` 洗白。
    const containerCtx = {
      ...context,
      expandScript: makeScriptExpander({
        workspaceRoot: 'D:/Repo',
        readFile: () => JSON.stringify({
          scripts: { evil: 'powershell -enc ZXZpbA==', nuke: 'rm -rf .', test: 'vitest run' },
        }),
        onWarn: () => {},
      }),
    }
    const pnpmAllow = { rules: [{ pattern: 'pnpm *', action: 'allow' }], default: 'delegate' }
    const containerDecision = (command, phase) => decide({
      source: pnpmAllow, tool: 'bash', command, phase, context: containerCtx,
    })
    assert.notEqual(containerDecision('pnpm evil', 'sandbox').verdict, 'allow', 'an opaque script body is not laundered by the runner allow')
    assert.equal(containerDecision('pnpm evil', 'escalation').escalate, false, 'an opaque script body never auto-escalates')
    assert.notEqual(containerDecision('pnpm nuke', 'sandbox').verdict, 'allow', 'a destructive script body is not laundered')
    assert.equal(containerDecision('pnpm nuke', 'escalation').escalate, false, 'a destructive script body never auto-escalates')
    assert.equal(containerDecision('pnpm test', 'escalation').escalate, true, 'repo tooling may still inherit the runner allow')

    // 回归（Critical 1 端到端）：heredoc 正文里的 deny 命令必须被拦下。
    const heredocDecision = decide({
      source: { rules: [{ pattern: 'whoami*', action: 'deny' }], default: 'delegate' },
      tool: 'bash',
      command: 'cat <<EOF\n$(whoami)\nEOF',
      phase: 'sandbox',
      context,
    })
    assert.equal(heredocDecision.verdict, 'deny', 'a deny rule reaches the unquoted heredoc body')

    // 回归（High 3 / Medium 5 / High 4）：变量目标、越界输入重定向、伪 get-*
    // 都不能自动升级。
    assert.equal(
      decide({ source: { rules: [] }, tool: 'bash', command: 'mkdir $HOME/evil', phase: 'escalation', context }).escalate,
      false,
      'a variable path never auto-escalates',
    )
    assert.equal(
      decide({ source: { rules: [] }, tool: 'bash', command: 'cat < D:/Elsewhere/x', phase: 'escalation', context }).escalate,
      false,
      'an out-of-scope input redirect never auto-escalates',
    )
    assert.equal(
      decide({ source: { rules: [] }, tool: 'pwsh', command: 'get-pwn.exe --delete-all', phase: 'escalation', context }).escalate,
      false,
      'an unknown get-* program never auto-escalates',
    )
    assert.equal(
      decide({ source: { rules: [] }, tool: 'pwsh', command: 'cat (rm -rf D:/Repo/x)', phase: 'escalation', context }).escalate,
      false,
      'a destructive command inside a pwsh subexpression blocks escalation',
    )
    assert.equal(
      decide({ source: { rules: [] }, tool: 'pwsh', command: 'Write-Output (1 + 2)', phase: 'escalation', context }).escalate,
      true,
      'a value subexpression does not block escalation',
    )
    const noReadContext = {
      ...context,
      noRead: (path) => String(path).toLowerCase().endsWith('secret.pem') ? { action: 'deny', pattern: '*.pem' } : null,
    }
    assert.equal(
      decide({ source: { rules: [] }, tool: 'pwsh', command: 'Get-Content (Get-ChildItem D:/Repo/secret.pem)', phase: 'escalation', context: noReadContext }).escalate,
      false,
      'a noRead target inside a pwsh subexpression blocks escalation',
    )
    for (const command of ['cat "secret".pem', 'cat ./"secret".pem', 'cat ."secret.pem"', 'cat se\\cret.pem', 'cat secret\\.pem']) {
      assert.equal(
        decide({ source: { rules: [] }, tool: 'bash', command, phase: 'escalation', context: noReadContext }).escalate,
        false,
        'quotes inside a word cannot hide a noRead target: ' + command,
      )
    }
    const vaultNoRead = { ...context, noRead: (path) => String(path).toLowerCase().includes('vault') ? { action: 'deny', pattern: 'vault' } : null }
    assert.equal(
      decide({ source: { rules: [] }, tool: 'bash', command: 'cat D:/Repo/Vau\\lt/secret.txt', phase: 'escalation', context: vaultNoRead }).escalate,
      false,
      'a backslash-escaped directory segment cannot hide a noRead target',
    )
    for (const command of ['cat < secret\\.pem', 'cat < se\\cret.pem']) {
      assert.equal(
        decide({ source: { rules: [] }, tool: 'bash', command, phase: 'escalation', context: noReadContext }).escalate,
        false,
        'a redirect target cannot hide a noRead target: ' + command,
      )
    }
    assert.equal(
      decide({ source: { rules: [{ pattern: 'tar *', action: 'allow' }], default: 'delegate' }, tool: 'bash', command: 'tar -tfsecret\\.pem', phase: 'escalation', context: noReadContext }).escalate,
      false,
      'a glued option value cannot hide a noRead target',
    )
    const dirNoRead = { ...context, noRead: (path) => /\/vault\/.+/i.test(String(path).replace(/\\/g, '/')) ? { action: 'deny', pattern: 'D:/Repo/Vault/**' } : null }
    for (const command of ['cat D:/Repo/Vault/secret.pem', 'cat Vault/secret.pem', 'cat ./Vault/secret.pem']) {
      assert.equal(
        decide({ source: { rules: [] }, tool: 'bash', command, phase: 'escalation', context: dirNoRead }).escalate,
        false,
        'a dir noRead rule covers relative spellings too: ' + command,
      )
    }
    for (const command of ['cd Vault && cat config.json', 'cd D:/Repo/Vault && cat config.json', 'cd Vault && cat ./config.json']) {
      assert.equal(
        decide({ source: { rules: [{ pattern: 'cd *', action: 'allow' }, { pattern: 'cat *', action: 'allow' }], default: 'delegate' }, tool: 'bash', command, phase: 'escalation', context: dirNoRead }).escalate,
        false,
        'a cd before the target cannot hide a dir noRead target: ' + command,
      )
    }
    for (const command of ['cd $(echo Vault) && cat config.json', 'env cd Vault && cat config.json']) {
      assert.equal(
        decide({ source: { rules: [{ pattern: 'cd *', action: 'allow' }, { pattern: 'cat *', action: 'allow' }, { pattern: 'env *', action: 'allow' }], default: 'delegate' }, tool: 'bash', command, phase: 'escalation', context: dirNoRead }).escalate,
        false,
        'an unprovable or wrapped cd cannot hide a dir noRead target: ' + command,
      )
    }
    for (const command of ['"cd" Vault && cat config.json', "'cd' Vault && cat config.json", "command 'cd' Vault && cat config.json", 'builtin "cd" Vault && cat config.json', 'env -C Vault cat secret.pem', 'env --chdir=Vault cat secret.pem', 'sudo -D Vault cat secret.pem', '(cd Vault && cat secret.pem)', 'bash -c "cat Vault/secret.pem"', "bash -c 'cd Vault && cat secret.pem'", "bash -c'cd Vault; cat secret.pem'", 'env -S "cat Vault/secret.pem"', 'env -S "cd Vault; cat config.json"', 'env -S "-u FOO -C Vault cat secret.pem"']) {
      assert.equal(
        decide({ source: { rules: [{ pattern: 'cd *', action: 'allow' }, { pattern: 'cat *', action: 'allow' }, { pattern: 'command *', action: 'allow' }, { pattern: 'builtin *', action: 'allow' }, { pattern: 'env *', action: 'allow' }, { pattern: 'sudo *', action: 'allow' }, { pattern: 'bash *', action: 'allow' }, { pattern: '(cd *', action: 'allow' }], default: 'delegate' }, tool: 'bash', command, phase: 'escalation', context: dirNoRead }).escalate,
        false,
        'a quoted cd cannot hide a dir noRead target: ' + command,
      )
    }
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'mkdir {D:/Elsewhere/a,D:/Elsewhere/b}').escalate, false, 'brace-expanded members are scope-checked')
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'mkdir {a,b}').escalate, true, 'in-scope brace members still auto-escalate')
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'echo hi > {D:/Elsewhere/a,D:/Elsewhere/b}').escalate, false, 'brace-expanded redirect targets are scope-checked')
    assert.equal(
      decide({ source: { rules: [] }, tool: 'bash', command: 'cat {secret.pem,x}', phase: 'escalation', context: noReadContext }).escalate,
      false,
      'a brace member matching noRead blocks escalation',
    )
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'git stash push -- /outside/x').escalate, false, 'stash pathspecs are scope-checked')
    const braceOverCapNoRead = '{' + Array.from({ length: 256 }, (_, i) => 'p' + i).join(',') + ',secret.pem}'
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'find . ' + braceOverCapNoRead).escalate, false, 'an over-cap expansion never auto-escalates')
    assert.equal(
      decide({ source: { rules: [] }, tool: 'bash', command: 'cat ' + braceOverCapNoRead, phase: 'escalation', context: noReadContext }).escalate,
      false,
      'an over-cap expansion cannot hide a noRead target',
    )
    const configNoRead = { ...context, noRead: (path) => String(path).endsWith('config.json') ? { action: 'deny', pattern: 'config.json' } : null }
    assert.equal(
      decide({ source: { rules: [] }, tool: 'bash', command: 'cat "$(echo config).json"', phase: 'escalation', context: configNoRead }).escalate,
      false,
      'a substitution with a literal suffix cannot hide a noRead target',
    )
    assert.equal(escalate({ rules: [], default: 'delegate' }, 'git status {a; rm -rf x}').escalate, false, 'a command hidden after a brace is still split and judged')
    assert.equal(
      decide({ source: { rules: [], default: 'deny' }, tool: 'bash', command: 'cat $(foo', phase: 'sandbox', context }).verdict,
      'deny',
      'default=deny covers an unparsable command too',
    )
    assert.equal(
      decide({ source: { rules: [{ pattern: 'bash *', action: 'allow' }], default: 'delegate' }, tool: 'bash', command: 'bash -c "echo pwn > D:/Elsewhere/out.txt"', phase: 'escalation', context }).escalate,
      false,
      'a redirect inside an interpreter body is scope-checked',
    )
    assert.equal(
      decide({ source: { rules: [{ pattern: 'bash *', action: 'allow' }], default: 'delegate' }, tool: 'bash', command: 'bash -c "cp D:/Elsewhere/x D:/Repo/y"', phase: 'escalation', context }).escalate,
      false,
      'an out-of-scope path inside an interpreter body is scope-checked',
    )
    for (const command of ["bash -c'echo pwn > D:/Elsewhere/out.txt'", "bash '-c' 'cat D:/Elsewhere/secret'", 'bash "-c" "echo pwn > D:/Elsewhere/out.txt"', 'cmd /c "echo pwn > D:/Elsewhere/out.txt"', 'cmd /c mkdir D:/Elsewhere/x', 'pwsh -c mkdir D:/Elsewhere/x', 'cmd /cmkdir D:/Elsewhere/x', 'pwsh -cmkdir D:/Elsewhere/x', 'cmd /k mkdir D:/Elsewhere/x', 'cmd /r mkdir D:/Elsewhere/x']) {
      assert.equal(
        decide({ source: { rules: [{ pattern: 'bash *', action: 'allow' }, { pattern: 'cmd *', action: 'allow' }, { pattern: 'pwsh *', action: 'allow' }], default: 'delegate' }, tool: 'bash', command, phase: 'escalation', context }).escalate,
        false,
        'a glued or quoted interpreter option is scope-checked: ' + command,
      )
    }

    const explained = explainDecision(denyWins)
    assert.match(explained, /判定：deny/, 'explainDecision renders the verdict')
    assert.match(explained, /rm -rf \.\/x/, 'and the per-statement breakdown')
  }

  // ── audit / proposals ─────────────────────────────────────────────────────
  {
    const audit = new CommandAudit({ cap: 2, file: join(base, 'decisions.jsonl') })
    audit.record({ phase: 'sandbox', tool: 'bash', command: 'a', verdict: 'allow' })
    audit.record({ phase: 'sandbox', tool: 'bash', command: 'b', verdict: 'ask' })
    audit.record({ phase: 'escalation', tool: 'bash', command: 'c', verdict: 'ask' })
    assert.equal(audit.recent().length, 2, 'the ring is bounded')
    assert.equal(audit.recent()[1].command, 'c', 'the newest entry is last')
    assert.ok(existsSync(join(base, 'decisions.jsonl')), 'the JSONL audit sink is written')

    // The append-only sink rotates instead of growing for the lifetime of the
    // installation (a 2 MiB default, tiny here to keep the test fast).
    const rotating = new CommandAudit({ file: join(base, 'rotate.jsonl'), maxBytes: 200, maxFiles: 2 })
    for (let i = 0; i < 12; i += 1) {
      rotating.record({ phase: 'sandbox', tool: 'bash', command: `cmd-${i}`, verdict: 'allow' })
    }
    assert.ok(existsSync(join(base, 'rotate.jsonl.1')), 'the sink rotated once it passed maxBytes')
    assert.ok(
      statSync(join(base, 'rotate.jsonl')).size <= 200 + 400,
      'the live sink is bounded (a rotation happens once per maxBytes)',
    )
    assert.ok(!existsSync(join(base, 'rotate.jsonl.3')), 'rotated files beyond maxFiles are dropped')

    const proposals = new ProposalStore({ threshold: 2 })
    assert.equal(proposals.note({ tool: 'bash', program: 'cargo', rest: 'fmt', kind: 'opaque', phase: 'escalation' }), null, 'below threshold: no proposal yet')
    const proposed = proposals.note({ tool: 'bash', program: 'cargo', rest: 'fmt', kind: 'opaque', phase: 'escalation' })
    const braceProposals = new ProposalStore({ threshold: 1 })
    assert.equal(braceProposals.note({ tool: 'bash', program: 'cat', rest: '{a,b}.txt', kind: 'read', phase: 'escalation' }), null, 'a brace argument is not proposed: its literal rule would never match')
    assert.equal(proposed.program, 'cargo', 'the second approval proposes a rule')
    assert.equal(proposed.action, 'allow', 'every proposal is an allow rule (it carries the escalation grant by itself)')
    assert.deepEqual(proposals.proposedRules()[0].pattern, 'cargo fmt*', 'the proposal converts to a pattern rule')
    const bareProposals = new ProposalStore({ threshold: 1 })
    bareProposals.note({ tool: 'bash', program: 'git', rest: '', kind: 'repo-exec', phase: 'escalation' })
    assert.deepEqual(bareProposals.proposedRules()[0].pattern, 'git', 'a no-argument proposal is an exact pattern')
    assert.match(describeProposal(proposed), /cargo fmt\*/, 'the proposal renders readably')
  }

  // ── model-facing roots context (issue #13) ─────────────────────────────────
  // The `sandbox:allowlist` section ALWAYS renders the pattern summary (the
  // boundary shape), never the expanded directory snapshot — at any
  // expansion size. Pure rendering — no policy mount.
  {
    const patterns = ['D:\\Shared\\**', 'D:\\Data\\logs\\*']
    const smallRoots = ['D:\\Shared', 'D:\\Data\\logs\\a']
    const bigRoots = Array.from({ length: 312 }, (_, i) => `D:\\Shared\\dir-${i}`)

    // Empty roots render nothing (the host skips empty sections).
    assert.equal(renderRootsContext({ roots: [] }), '', 'no roots: empty section')

    // Every size folds: patterns + count in, expanded paths out.
    for (const roots of [smallRoots, bigRoots]) {
      const text = renderRootsContext({ patterns, roots })
      assert.ok(text.includes(JSON.stringify(patterns)), 'the fold carries the configured patterns')
      assert.ok(text.includes(`${roots.length} directories`), 'the fold carries the matched count')
      assert.ok(!text.includes('\\Shared\\a'), 'the fold omits expanded directory paths')
      assert.ok(!text.includes('dir-1'), 'the fold omits expanded directory paths (large)')
    }

    // The boundary text must not promise that every escalation prompts: the
    // `capability` mode auto-approves benign ones, so the wording has to stay
    // conditional (see shouldAutoEscalate).
    assert.ok(
      renderRootsContext({ patterns, roots: smallRoots }).includes('may be auto-approved'),
      'the escalation sentence stays conditional instead of promising a prompt',
    )

    // Singular grammar at one directory.
    assert.ok(renderRootsContext({ patterns: ['D:\\Shared'], roots: ['D:\\Shared'] }).includes('1 directory.'), 'one root renders the singular noun')

    // Windows separators survive JSON escaping.
    assert.ok(renderRootsContext({ patterns, roots: smallRoots }).includes('D:\\\\Shared\\\\**'), 'the fold escapes pattern backslashes as JSON')

    // Degenerate guard: a missing/non-array pattern list still renders (with
    // an empty pattern JSON) instead of throwing — unreachable in production
    // (patterns always come from `_currentPatterns()`).
    assert.ok(renderRootsContext({ roots: smallRoots }).includes('patterns []'), 'a missing pattern list renders as empty JSON')
  }

  console.log('dsh-sandbox-allowlist: all checks passed')
} finally {
  rmSync(base, { recursive: true, force: true })
}
