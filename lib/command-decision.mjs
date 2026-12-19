/**
 * The single decision engine shared by both gates.
 *
 * Before this module the two gates judged the same command differently: the
 * pre-execute gate aggregated per-segment rule matches, while the escalation
 * gate ran a separate "shape guard + full-segment allow + high-risk baseline"
 * gauntlet whose first two clauses rejected most real commands outright
 * (an internal review's §3, findings F1–F6; the rules are in
 * docs/guides/permission-rules.md). Both now call
 * {@link decide} with a different `phase`, so a compound command is analyzed
 * once, by one vocabulary, and every verdict carries a trace explaining
 * itself.
 *
 * Verdict semantics:
 *
 *   - `allow` — the call proceeds without a prompt. In the sandbox phase this
 *     is the "skip the approval" disposition; in the escalation phase it is
 *     additionally gated by {@link shouldAutoEscalate}. An `allow` RULE means
 *     both: the prompt is skipped AND the escalation for that shape is
 *     auto-approved (subject to the rails below).
 *   - `ask` — prompt the user.
 *   - `deny` — block.
 *
 * Aggregation is deny > ask > allow > default, where a statement is allowed
 * when EITHER a rule selects it with `allow`, OR the baseline (enabled by
 * default) classifies it as a benign capability (`read`, or a `local-write`
 * whose targets are all in scope). Anything else falls through to the
 * configured `default`, so a command the user has not described still behaves
 * exactly as the deployment did before this plugin existed.
 *
 * Three independent safety rails are worth naming because they are easy to
 * break while editing — and because a rule cannot override them:
 *
 *   1. Nothing about the analysis can widen a grant: unresolved structures
 *      (process substitution, unbalanced quotes, recursion overflow) and
 *      unknown programs only ever produce `ask`.
 *   2. An escalation is never auto-approved for a statement that touches a
 *      path outside the workspace ∪ granted roots (redirects included). The
 *      right way to authorize such a write is the sandbox allowedDirs list,
 *      not a command rule.
 *   3. An escalation is never auto-approved for a command that references a
 *      noRead-restricted path. `danger-full-access` (the mode an escalation
 *      grants) also lifts the read fence, so without this check a read-only
 *      statement could launder itself into an unrestricted read.
 *
 * An environment-variable prefix (`FOO=bar cmd`) is deliberately NOT a rail:
 * it only withholds the capability-baseline shortcut, never a rule the user
 * wrote explicitly.
 *
 * The module is pure: every impure input (scope predicates, noRead matching,
 * script expansion) arrives through `context`.
 *
 * @module dsh-sandbox-allowlist/command-decision
 */

import {
  COMMAND_ACTIONS,
  DEFAULT_ESCALATION_MODE,
  ESCALATION_MODES,
  compileCommandRules,
  describeStatement,
  ruleArgStable,
  wrapperStripped,
} from './command-rules.mjs'
import {
  AUTO_ALLOWED_IN_SANDBOX,
  AUTO_ESCALATABLE_CLASSES,
  SEGMENT_CLASSES,
  bashBraceMembers,
  classifyStatement,
  decodeArgumentText,
  isVariablePathToken,
  pathTokens,
  tokenizeArguments,
} from './command-classes.mjs'
import { analyzeCommand } from './command-analyze.mjs'
import { splitCommandSegments } from './command-structure.mjs'

/** The `default` sentinel meaning "hand the call to the next listener". */
export const DELEGATE = 'delegate'

/** Human-facing label for a capability class, used in explanations. */
const CLASS_LABELS = {
  read: '只读',
  'local-write': '写文件（路径受限）',
  'repo-exec': '运行仓库自身工具链',
  external: '跨机器/网络边界',
  opaque: '执行不可见代码',
  destructive: '删除或不可逆覆盖',
  unknown: '未在能力表中',
}

/**
 * Body classes a container (`pnpm run <script>`) `allow` rule may extend to.
 * The guardrail classes — `external`, `opaque`, `destructive`, `unknown` —
 * are deliberately absent: a rule on the runner must never launder an
 * arbitrary/destructive/unknown script body into an automatic grant.
 */
export const CONTAINER_INHERITABLE_CLASSES = new Set(['read', 'local-write', 'repo-exec'])

/**
 * Environment variables that make a command load or run another program
 * (preload libraries, interpreter options, git's own command hooks, editors).
 * An `allow` rule authorizes the command SHAPE; a prefix like this changes what
 * actually runs, so it never inherits the escalation grant.
 */
const ENV_CODE_INJECTION = new Set([
  'LD_PRELOAD', 'LD_LIBRARY_PATH', 'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH',
  'NODE_OPTIONS', 'NODE_PATH', 'PYTHONPATH', 'PYTHONSTARTUP', 'PERL5OPT', 'RUBYOPT',
  'BASH_ENV', 'ENV', 'PROMPT_COMMAND', 'EDITOR', 'VISUAL', 'PAGER', 'LESSOPEN',
  'GIT_SSH', 'GIT_SSH_COMMAND', 'GIT_EXEC_PATH', 'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_COUNT', 'GIT_ASKPASS', 'GIT_EDITOR', 'GIT_PAGER',
  'GIT_SEQUENCE_EDITOR', 'GIT_FSMONITOR', 'GIT_CONFIG', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM',
  'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'BROWSER', 'PYTHONHOME',
  'PATH', 'PATHEXT', 'JAVA_TOOL_OPTIONS', 'CLASSPATH', 'DOTNET_STARTUP_HOOKS',
])

/**
 * Normalize the effective rule source.
 * @param source - `{ rules?, default? }` or a raw settings section.
 * @returns `{ rules, defaultAction, escalation, baseline }` where
 *   `defaultAction` is one of `allow|ask|deny|delegate`.
 */
export function normalizeSource(source) {
  const rules = Array.isArray(source?.rules) ? source.rules : []
  const fallback = source?.default
  const defaultAction = COMMAND_ACTIONS.includes(fallback) || fallback === DELEGATE ? fallback : DELEGATE
  const escalation = ESCALATION_MODES.includes(source?.escalation) ? source.escalation : DEFAULT_ESCALATION_MODE
  const baseline = source?.baseline === undefined ? true : source.baseline === true
  return { rules, defaultAction, escalation, baseline }
}

/**
 * Whether the file sandbox (or a granted root) already covers a path token.
 * Relative tokens resolve against the command's working directory; without a
 * working directory they cannot be proven in scope and fail closed. POSIX
 * absolute tokens are comparable only when the roots themselves are POSIX
 * absolute (Linux/macOS host); on a Windows host a `/d/...`-style spelling
 * has no known mount mapping and fails closed.
 * @param token - a path-like token from the command.
 * @param roots - canonical roots that count as in scope (workspace first).
 * @param cwd - the working directory relative tokens resolve against.
 * @returns `true` when the path stays inside one of the roots.
 */
export function makeScopePredicate(roots, cwd, tool = 'bash', canonicalize = null) {
  // Case is folded on Windows only: on a case-sensitive host `/home/me/repo` is
  // NOT under `/home/me/Repo`, and treating it as such would auto-approve an
  // escalation for a statement touching a path outside the authorized roots.
  const fold = (value) => (process.platform === 'win32' ? value.toLowerCase() : value)
  const cleaned = (roots ?? [])
    .filter((root) => typeof root === 'string' && root.length > 0)
    .map((root) => fold(root.replace(/[\\/]+$/, '').replace(/\\/g, '/')))
  const posixHost = cleaned.some((root) => root.startsWith('/'))
  const base = typeof cwd === 'string' && cwd.length > 0 ? cwd.replace(/\\/g, '/').replace(/\/+$/, '') : ''
  // Optional identity resolver (injected by the policy service, which may
  // touch the filesystem): a link inside a root can point outside it, so the
  // lexical answer alone is not enough for an escalation decision.
  const canonicalOf = typeof canonicalize === 'function'
    ? (value) => fold(String(canonicalize(value)).replace(/\\/g, '/'))
    : null
  const canonicalRoots = canonicalOf === null ? [] : cleaned.map((root) => canonicalOf(root))
  const judge = (token) => {
    if (typeof token !== 'string' || token.length === 0) return false // nothing to prove in scope
    let value = token.replace(/^["']+|["']+$/g, '').replace(/\\/g, '/')
    // PowerShell provider paths (Registry:, Cert:, Env:, ...) are not files:
    // the file fence cannot govern them, so fail closed. FileSystem: is the
    // one provider that IS a filesystem path, so strip it and keep judging.
    if (tool === 'pwsh') {
      // A provider may carry its module name ('Microsoft.PowerShell.Core\FileSystem::C:\x').
      const provider = /^(?:[^/:]+\/)?([A-Za-z][A-Za-z0-9]+):{1,2}/u.exec(value)
      if (provider !== null) {
        if (provider[1].toLowerCase() !== 'filesystem') return false
        value = value.slice(provider[0].length)
      }
    }
    // A token that still carries a redirect operator ('>C:/x', '&>x') is a
    // path target whose operator the scanner did not remove: judge the path,
    // not the operator, or the relative-prefix rule would call it in scope.
    value = value.replace(/^(?:\d*(?:&>>?|>>?&?\|?|<<?&?))+/u, '')
    if (value.length === 0) return false
    // A variable target (`$OUT`, `${OUT}`, `$HOME/x`, a bash backtick) is
    // decided at runtime and cannot be proven in scope. Fail closed.
    if (isVariablePathToken(value, tool)) return false
    // A pwsh backtick is an escape we do not fully decode (`\`C:\x`): the
    // normalized spelling cannot be proven to be what will run. Fail closed.
    if (tool === 'pwsh' && value.includes('`')) return false
    if (value.startsWith('~')) return false // a home-relative path leaves the workspace
    // `D:evil` is drive-RELATIVE: Windows resolves it against D:'s own current
    // directory, not this workspace, so it can never be proven inside.
    if (/^[A-Za-z]:(?![\/])/.test(value)) return false
    if (/^[A-Za-z]:\//.test(value)) {
      // absolute (drive-qualified)
    } else if (value.startsWith('/')) {
      if (!posixHost) return false // POSIX absolute path with no POSIX root: unmappable
    } else {
      if (base.length === 0) return false // relative path, no cwd: not provably in scope
      value = `${base}/${value}`
    }
    const rooted = value.startsWith('/')
    const segments = []
    for (const part of value.split('/')) {
      if (part === '' || part === '.') continue
      if (part === '..') segments.pop()
      else segments.push(part)
    }
    // Keep the leading separator: dropping it would make `/repo/x` compare as
    // `repo/x` and never match the `/repo` root.
    const resolved = fold(`${rooted ? '/' : ''}${segments.join('/')}`)
    const inLexical = cleaned.some((root) => resolved === root || resolved.startsWith(`${root}/`))
    if (!inLexical) return false
    if (canonicalOf === null) return true
    const canonical = canonicalOf(value)
    return canonicalRoots.some((root) => canonical === root || canonical.startsWith(`${root}/`))
  }
  // The shell removes quotes and decodes escapes before using a word: every
  // spelling it could hand to the program must be in scope. A word is
  // rejected as soon as one spelling is (fail-closed).
  const spellings = (token) => {
    const raw = String(token)
    const stripped = raw.replace(/["']/g, '')
    // A backslash-escaped colon after a drive letter ('C\:/x') is 'C:/x'.
    const repaired = stripped.replace(/^([A-Za-z])[\\/]:[\\/]/u, '$1:/')
    // The shell drops a backslash before ':' or '/': 'D\:x' runs as 'D:x'
    // (drive-RELATIVE, resolved against D:'s own cwd), not as a relative path.
    const unescaped = raw.replace(/\\([:/])/gu, '$1')
    const list = [raw, stripped, repaired, unescaped]
    // bash treats a backslash as an escape, not a separator: '\.\.' is '..'.
    // When that decoding reveals a parent segment the literal spelling hid,
    // the escape must not launder an out-of-scope path as in-scope.
    if (tool === 'bash') {
      const decoded = decodeArgumentText(raw, tool)
      if (/(?:^|[\\/])\.\.(?:[\\/]|$)/u.test(decoded)) list.push(decoded)
    }
    return [...new Set(list)]
  }
  return (token) => {
    if (typeof token !== 'string' || token.length === 0) return false
    return spellings(token).every((spelling) => judge(spelling))
  }
}

/**
 * Whether one statement class is excluded from allow-rule suggestions: an
 * unknown program, or a class whose allow rule would widen the boundary.
 * Shared by the decision engine and the proposal store so they cannot drift.
 * @param kind - the capability class.
 * @returns `true` when no allow rule should be suggested.
 */
export function suggestionExcluded(kind) {
  // Same guardrail family as the container inheritance set: an allow rule for
  // one of these classes would widen the boundary it was meant to narrow.
  return kind === 'unknown' || kind === 'destructive' || kind === 'external' || kind === 'opaque'
}

/**
 * The allow-rule suggestion for one blocked statement, or null when no rule
 * could help: excluded classes (a rule would widen the boundary) and
 * out-of-scope paths (the rail overrides any rule).
 * @param statement - one analyzed statement.
 * @returns the suggestion text, or null.
 */
function suggestionFor(statement) {
  if (suggestionExcluded(statement.kind)) return null
  if (Array.isArray(statement.outside) && statement.outside.length > 0) return null
  return suggestRule(statement, 'allow')
}

/**
 * Candidate rule that would make this statement decidable, rendered the way
 * the settings page stores it. Used by the approval prompt so the user can
 * turn an interruption into a rule in one copy-paste.
 * @param statement - one analyzed statement.
 * @param action - the action to suggest.
 * @returns a one-line rule description such as `{ pattern: "node scripts/*", action: "allow" }`.
 */
export function suggestRule(statement, action = 'allow') {
  const program = statement?.program ?? ''
  if (program.length === 0) return null
  const rest = statement.rest ?? ''
  const firstArg = tokenizeArguments(rest)[0] ?? ''
  // One shared predicate with the proposal store: a glob, a flag-first
  // command or a brace-expanded argument has no stable literal rule form.
  if (!ruleArgStable(firstArg)) return null
  // No argument: an EXACT pattern (a `program*` rule would authorize every shape).
  const pattern = firstArg.length > 0 ? `${program} ${firstArg}*` : program
  return `{ pattern: "${pattern}", action: "${action}" }`
}

/**
 * Build a compact human explanation of a per-statement verdict.
 * @param statement - one analyzed statement.
 * @param action - the rule action that matched, or `null`.
 * @param allowedByBaseline - whether the baseline classified it as benign.
 * @returns a one-line string.
 */
function statementNote(statement, action, allowedByBaseline) {
  const kind = statement.kind ?? 'unknown'
  const label = CLASS_LABELS[kind] ?? kind
  if (action !== null) return `${statement.text} → 规则 ${action}`
  if (allowedByBaseline) return `${statement.text} → 基线放行（${label}）`
  return `${statement.text} → 未放行（${label}：${statement.why ?? ''}）`
}

/**
 * Decide what to do with one shell call.
 *
 * @param options - the decision input.
 * @param options.source - the effective rule source (see {@link normalizeSource}).
 * @param options.tool - the shell tool name (`bash`, `pwsh`).
 * @param options.command - the raw command string.
 * @param options.phase - `sandbox` (pre-execute) or `escalation`.
 * @param [options.context] - resolution context:
 *   `{ roots?: string[], cwd?: string, mode?: string,
 *      noRead?: (path) => (null|{action,pattern}),
 *      expandScript?: (program, rest, tool) => string|null, maxDepth?: number,
 *      sessionId?: string }`. `mode` is the session's effective sandbox mode:
 *   a `read-only` session never auto-escalates from the capability baseline.
 * @returns `{ verdict, escalate, reason, trace }` — `verdict` is
 *   `allow|ask|deny|delegate`, `escalate` answers the escalation question
 *   (always `false` in the sandbox phase).
 */
/** One-entry compiled-rule cache: the pre-execute gate and the escalation
 *  gate judge the same rule source, so the second one reuses the first
 *  compilation instead of rebuilding every pattern regex. */
let compiledCache = { key: null, resolve: null }
function compiledResolver(rules) {
  const key = JSON.stringify(rules)
  if (compiledCache.key === key && compiledCache.resolve !== null) return compiledCache.resolve
  const resolve = compileCommandRules(rules)
  compiledCache = { key, resolve }
  return resolve
}

export function decide(options) {
  const { source, tool, command, phase = 'sandbox', context = {} } = options ?? {}
  const { rules, defaultAction, escalation, baseline } = normalizeSource(source)
  const resolve = compiledResolver(rules)
  const inScope = typeof context.inScope === 'function'
    ? context.inScope
    : makeScopePredicate(context.roots ?? [], context.cwd, tool, context.canonicalize)
  const analysis = analyzeCommand(command, tool, {
    inScope,
    expandScript: context.expandScript,
    maxDepth: context.maxDepth,
  })
  // Interpreter / wrapper bodies are real commands: judge them as statements
  // too (a rule, the scope rail and the noRead rail must all see them).
  const bodyStatements = expandBodyStatements(analysis.statements, tool, inScope)
  const allStatements = bodyStatements.length === 0 ? analysis.statements : [...analysis.statements, ...bodyStatements]

  const trace = {
    phase,
    tool,
    command: typeof command === 'string' ? command : '',
    statements: [],
    redirects: analysis.redirects,
    unresolved: analysis.unresolved,
    notes: [],
    suggestions: [],
    escalationMode: escalation,
    baseline,
  }

  const deny = (reason) => ({ verdict: 'deny', escalate: false, reason, trace })
  const ask = (reason) => ({ verdict: 'ask', escalate: false, reason, trace })
  const allow = (reason) => ({ verdict: 'allow', escalate: false, reason, trace })
  const delegate = (reason) => ({ verdict: DELEGATE, escalate: false, reason, trace })

  if (analysis.unresolved.length > 0) {
    const kinds = [...new Set(analysis.unresolved.map((item) => item.kind))]
    trace.notes.push(`无法解析的结构：${kinds.join(', ')}`)
    // An explicit deny is the user's stated intent and must hold even when
    // part of the command cannot be parsed: fail-closed is not permission to
    // ignore a prohibition. Rules are resolved on the statements that WERE
    // parsed; unresolved only suppresses allow/baseline.
    const deniedStatement = allStatements.find((statement) => resolve(tool, statement) === 'deny')
    if (deniedStatement !== undefined) {
      const reason = `命令中包含被 deny 规则禁止的部分：${deniedStatement.text}`
      return phase === 'escalation'
        ? { verdict: DELEGATE, escalate: false, reason, trace }
        : deny(reason)
    }
    const reason = `存在无法解析的命令结构（${kinds.join(', ')}），需人工确认`
    return phase === 'escalation'
      ? { verdict: DELEGATE, escalate: false, reason, trace }
      : defaultAction === 'deny' ? deny(reason) : delegate(reason)
  }
  if (analysis.statements.length === 0) {
    return phase === 'escalation'
      ? { verdict: DELEGATE, escalate: false, reason: '命令为空，无法自动放行', trace }
      : delegate('空命令')
  }

  // ---- per-statement rule resolution
  //
  // A CONTAINER statement (`pnpm test` whose body was resolved from
  // package.json) is judged by the statements it expands to, not by its own
  // program name: that is the whole point of meta-program expansion, and
  // `effectiveOf` computes the container's class as the WORST of its
  // children. The container is nonetheless NEVER skipped in the aggregation:
  // its entry carries the merged out-of-scope paths (its own arguments
  // included, e.g. `pnpm save -- C:/outside`), which is exactly what the
  // escalation rails read — dropping the entry would make a runner argument
  // invisible to them. An explicit `deny`/`ask` on a body statement still
  // wins, because a more specific rule must never be silently overridden.
  const own = new Map()
  for (const statement of allStatements) {
    own.set(statement, resolve(tool, statement))
  }
  // A container's effective capability is the WORST of the statements it
  // expands to: `pnpm docs` is as safe as its body, `pnpm deploy` is as unsafe
  // as its body. Without this the container's own class (repo-exec) would
  // permanently mask a benign script body.
  const effectiveCache = new Map()
  const effectiveOf = (statement) => {
    const cached = effectiveCache.get(statement)
    if (cached !== undefined) return cached
    // A container's own class describes the RUNNER, not what runs; the body
    // defines the effective capability, so the container starts from the least
    // severe class and takes the worst of its children.
    let kind = statement.container === true ? SEGMENT_CLASSES[0] : statement.kind
    let outside = statement.outside ?? []
    let envPrefix = statement.envPrefix ?? null
    if (statement.container === true) {
      for (let i = statement.childrenStart; i < statement.childrenEnd; i += 1) {
        const child = effectiveOf(analysis.statements[i])
        if (SEGMENT_CLASSES.indexOf(child.kind) > SEGMENT_CLASSES.indexOf(kind)) kind = child.kind
        if (child.outside.length > 0) outside = outside.concat(child.outside)
        if (envPrefix === null) envPrefix = child.envPrefix
      }
    }
    const value = { kind, outside, envPrefix }
    effectiveCache.set(statement, value)
    return value
  }

  // A container's `allow` rule authorizes the RUNNER; it may extend to a body
  // statement only while that body stays inside the capability guardrails.
  // It is never inherited by an `opaque` / `destructive` / `unknown` /
  // `external` body (the `pnpm run evil` → `powershell -enc …` escalation),
  // by an out-of-scope target, or by an env-prefixed statement: those are
  // judged — and escalated — on their own merits. Without this restriction a
  // single `pnpm *` allow would launder arbitrary `package.json` code into a
  // machine-wide execution grant.
  const inheritedAction = new Map()
  for (const statement of allStatements) {
    if (statement.container !== true) continue
    const action = own.get(statement)
    if (action !== 'allow') continue
    for (let i = statement.childrenStart; i < statement.childrenEnd; i += 1) {
      const child = analysis.statements[i]
      if (own.get(child) !== null) continue
      const effective = effectiveOf(child)
      if (!CONTAINER_INHERITABLE_CLASSES.has(effective.kind)) continue
      if (effective.outside.length > 0) continue
      if (effective.envPrefix !== null) continue
      inheritedAction.set(child, action)
    }
  }

  const denied = []
  const asked = []
  const unmatched = []
  for (const statement of allStatements) {
    const action = own.get(statement) ?? inheritedAction.get(statement) ?? null
    const effective = effectiveOf(statement)
    const benignClass = AUTO_ALLOWED_IN_SANDBOX.has(effective.kind) && effective.outside.length === 0
    const baselineAllows = baseline && benignClass && effective.envPrefix === null
    const entry = {
      text: statement.text,
      program: statement.program,
      rest: statement.rest,
      kind: effective.kind,
      ownKind: statement.kind,
      action,
      baseline: baselineAllows,
      why: statement.why,
      envPrefix: effective.envPrefix,
      outside: effective.outside,
      source: statement.source,
      inherited: inheritedAction.has(statement),
      expandsTo: statement.container === true
        ? analysis.statements.slice(statement.childrenStart, statement.childrenEnd).map((child) => child.text)
        : undefined,
    }
    if (action === 'deny') denied.push(entry)
    else if (action === 'ask') asked.push(entry)
    else if (action === null && !baselineAllows) unmatched.push(entry)
    trace.statements.push({ ...entry, note: statementNote(statement, action, baselineAllows) })
  }

  // ---- sandbox phase: skip-the-prompt disposition
  if (phase !== 'escalation') {
    if (denied.length > 0) {
      return deny(`命令被 deny 规则拦截：${denied.map((entry) => entry.text).join(' ; ')}`)
    }
    if (asked.length > 0) {
      const suggestion = suggestionFor(asked[0])
      if (suggestion !== null) trace.suggestions.push(suggestion)
      return ask(`规则要求审批：${asked.map((entry) => entry.text).join(' ; ')}`)
    }
    if (unmatched.length === 0) {
      return allow('全部语句均已放行（规则命中或基线能力类）')
    }
    if (defaultAction === 'deny') return deny('存在未匹配规则的语句，default=deny')
    if (defaultAction === 'ask') return ask(`存在未匹配规则的语句：${unmatched.map((entry) => entry.text).join(' ; ')}`)
    if (defaultAction === 'allow') return allow('default=allow')
    return delegate(`未匹配规则的语句：${unmatched.map((entry) => entry.text).join(' ; ')}`)
  }

  // ---- escalation phase: may this run OUTSIDE the sandbox?
  const refusal = shouldAutoEscalate({
    mode: escalation,
    baseline,
    denied,
    asked,
    statements: trace.statements,
    redirects: analysis.redirects,
    paths: analysis.paths,
    substitutions: analysis.substitutions,
    inScope,
    context,
    tool,
  })
  if (refusal !== null) {
    trace.notes.push(refusal)
    for (const entry of trace.statements) {
      // 建议只为「读懂了形状」的语句生成：unknown（pwsh 赋值、管道残留、不在能力
      // 表中的程序）给不出有意义的 pattern；destructive / external / opaque 更不该
      // 被建议成整族 allow（那会把窄拦截变成宽放行）。对未知程序主动建议放行也与
      // fail-closed 姿态矛盾（重复人工批准仍会经 ProposalStore 进入提案上下文）。
      if (entry.escalatable !== false) continue
      const suggestion = suggestionFor(entry)
      if (suggestion !== null && !trace.suggestions.includes(suggestion)) trace.suggestions.push(suggestion)
    }
    return { verdict: DELEGATE, escalate: false, reason: refusal, trace }
  }
  return { verdict: 'allow', escalate: true, reason: '全部语句均命中 allow 规则（含沙箱升级授权）或为良性能力类', trace }
}

/** Shells whose -c / -Command argument is itself a command line. */
const SCRIPT_PROGRAMS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'pwsh', 'powershell', 'cmd', 'cmd.exe'])

/**
 * Command bodies hidden inside one statement: the wrapper-stripped spellings
 * (env -S re-splits its argument) and a shell's -c / -Command argument.
 * @param statement - a statement descriptor.
 * @param tool - the shell tool.
 * @returns the body texts (possibly empty).
 */
function scriptBodies(statement, tool) {
  const bodies = wrapperStripped(statement.text)
  const program = statement.program.replace(/^[({]+/u, '').toLowerCase()
  if (!SCRIPT_PROGRAMS.has(program)) return bodies
  const tokens = tokenizeArguments(statement.rest, tool)
  const cmdShell = program === 'cmd' || program === 'cmd.exe'
  const pwshShell = program === 'pwsh' || program === 'powershell'
  for (let index = 0; index < tokens.length; index += 1) {
    // Decode first: the shell accepts a quoted option token ('-c') and a
    // body glued to the option (-c"cmd", -cBODY, /cBODY) alike.
    const token = decodeArgumentText(tokens[index], tool)
    const tail = tokens.slice(index + 1)
    if (cmdShell) {
      if (/^\/[ckr]$/iu.test(token)) { if (tail.length > 0) bodies.push(tail.join(' ')); continue }
      const attached = /^\/[ckr](.+)$/iu.exec(token)
      if (attached !== null) bodies.push(tail.length > 0 ? attached[1] + ' ' + tail.join(' ') : attached[1])
      continue
    }
    if (pwshShell) {
      // PowerShell accepts any unambiguous prefix of -Command, and takes
      // the whole remaining line as the body.
      const lower = token.toLowerCase()
      const eq = lower.indexOf('=')
      const name = eq === -1 ? lower : lower.slice(0, eq)
      const attached = eq === -1 ? undefined : token.slice(eq + 1)
      const commandNames = ['-c', '-co', '-com', '-comm', '-comma', '-comman', '-command', '-commandwithargs']
      const otherNames = ['-configurationname', '-configurationfile', '-custompipename']
      if (commandNames.includes(name)) {
        if (attached !== undefined && attached.length > 0) bodies.push(tail.length > 0 ? attached + ' ' + tail.join(' ') : attached)
        else if (tail.length > 0) bodies.push(tail.join(' '))
      } else if (name === '-ec' || (name.startsWith('-e') && 'encodedcommand'.startsWith(name.slice(1)))) {
        // -EncodedCommand: base64 of UTF-16LE PowerShell source.
        const encoded = attached !== undefined && attached.length > 0 ? attached : tail[0]
        if (encoded !== undefined) {
          const decoded = Buffer.from(encoded, 'base64').toString('utf16le').replace(/\u0000/gu, '').trim()
          if (decoded.length > 0) bodies.push(decoded)
        }
      } else if (name.startsWith('-c') && !otherNames.some((other) => other.startsWith(name))) {
        // A glued body (-cmkdir): the -c prefix with the command attached.
        const glued = token.slice(2)
        if (glued.length > 0) bodies.push(tail.length > 0 ? glued + ' ' + tail.join(' ') : glued)
      }
      continue
    }
    // POSIX shells: the short option cluster may hold c anywhere (-lc, -xc).
    if (!/^-[^-]/u.test(token)) continue
    const cluster = token.slice(1)
    for (let ci = 0; ci < cluster.length; ci += 1) {
      const ch = cluster[ci]
      if (ch === 'c') {
        const attached = cluster.slice(ci + 1)
        if (attached.length > 0) bodies.push(attached)
        else if (tail.length > 0) bodies.push(tail[0])
        break
      }
      if (ch === 'o' || ch === 'O') break // takes a value: the rest belongs to it
    }
  }
  return bodies
}

/**
 * Statements hidden inside interpreter / wrapper bodies (bash -c, env -S):
 * each body is split into real statements and classified like a top-level
 * one, so rules, scope and noRead see what will actually run.
 * @param statements - the analyzed statements.
 * @param tool - the shell tool.
 * @param inScope - the scope predicate.
 * @returns the body statements (possibly empty).
 */
function expandBodyStatements(statements, tool, inScope) {
  const expanded = []
  const seen = new Set()
  const queue = [...(statements ?? [])]
  for (let index = 0; index < queue.length && expanded.length < 256; index += 1) {
    for (const body of scriptBodies(queue[index], tool)) {
      const text = body.trim()
      if (text.length === 0 || seen.has(text)) continue
      seen.add(text)
      // A fully quoted body is one shell argument (the inner command line):
      // decode it first. An unquoted wrapper spelling is itself a command
      // line, so keep its quotes for the inner shell to interpret.
      const lines = text.startsWith('"') || text.startsWith("'") ? [decodeArgumentText(text, tool).trim()] : [text]
      for (const line of lines) {
        if (line.length === 0) continue
        for (const segment of splitCommandSegments(line, tool)) {
          const descriptor = describeStatement(segment)
          if (descriptor === null || descriptor.normalized === '') continue
          const verdict = classifyStatement(descriptor, { inScope, tool })
          const statement = { ...descriptor, source: 'body', kind: verdict.kind, why: verdict.why, outside: verdict.outside }
          expanded.push(statement)
          if (expanded.length >= 256) break
          if (scriptBodies(statement, tool).length > 0) queue.push(statement)
        }
      }
    }
  }
  return expanded
}

/**
 * The directory a wrapper's own option switches to (env -C/--chdir,
 * sudo -D/--chdir), or null when the spelling carries none. The spelling
 * starts with the wrapper's options because wrapperStripped produced it.
 * @param text - a wrapper-stripped spelling.
 * @returns the target spelling, or null.
 */
function wrapperChdir(text) {
  const match = /^(-{1,2}[^ \t]+)(?:[ \t]+([^ \t]+))?/u.exec(String(text))
  if (match === null) return null
  const option = match[1]
  const next = match[2] ?? null
  if (option === '--chdir' || option === '-C' || option === '-D') return next
  const attached = /^--chdir=(.*)$/u.exec(option)
  if (attached !== null) return attached[1]
  if (/^-[^-]/u.test(option)) {
    const index = option.search(/[CD]/u)
    if (index > 0) {
      const glued = option.slice(index + 1)
      return glued.length > 0 ? glued : next
    }
  }
  return null
}

/**
 * The escalation-specific gate: may this command be auto-approved to run with
 * a wider mode (i.e. outside the file/process sandbox)?
 *
 * The order below IS the semantics — rails come before rules:
 *
 *   1. `escalation: never` disables auto-approval entirely;
 *   2. any deny/ask rule hit blocks it (the stricter rule wins);
 *   3. any statement or redirect — input OR output — naming a path outside
 *      the workspace ∪ granted roots blocks it (authorize the DIRECTORY
 *      instead). An input redirect outside the roots is a read the wider mode
 *      would allow anywhere, so it gets the same treatment as a write;
 *   4. any statement referencing a noRead target blocks it (the wider mode
 *      would lift the read fence);
 *   5. per statement: a rule `allow` ⇒ escalatable (the rule includes the
 *      escalation grant); otherwise the capability baseline (a benign class
 *      with no env prefix) ⇒ escalatable; otherwise not.
 *
 * @param input - `{ mode, baseline?, denied, asked, statements, redirects, paths, context }`.
 *   `baseline` (default true) enables the capability-class shortcut; with it
 *   off, only explicit `allow` rules can auto-approve.
 * @returns a refusal reason, or `null` when the escalation may be auto-approved.
 */
export function shouldAutoEscalate(input) {
  const { mode, denied, asked, statements, redirects, paths, substitutions = [], inScope, context, tool = 'bash' } = input
  const baseline = input.baseline !== false
  if (mode === 'never') return '升级自动放行已关闭（escalation: never）'
  if (denied.length > 0) return `deny 规则命中，不得自动放行升级：${denied.map((entry) => entry.text).join(' ; ')}`
  if (asked.length > 0) return `ask 规则命中，需人工确认：${asked.map((entry) => entry.text).join(' ; ')}`


  const cwds = new Set()
  const initialCwd = typeof context.cwd === 'string' ? context.cwd.replace(/\\/g, '/').replace(/\/+$/, '') : ''
  if (initialCwd.length > 0) cwds.add(initialCwd)
  let currentCwd = initialCwd
  let cwdUnknown = false
  const scopeCheck = typeof inScope === 'function'
    ? inScope
    : makeScopePredicate(context.roots ?? [], context.cwd, tool, context.canonicalize)
  let escapedCwd = null
  for (const statement of statements ?? []) {
    // Track a directory change so later statements resolve against it too.
    // The program is normalized already (quotes, path and launcher suffix
    // removed), so use it first; a wrapper (env/sudo/time) hides the real
    // cd, so the stripped spelling is the fallback. Any substitution makes
    // the target unprovable (its body is replaced by a placeholder).
    const cdLike = /^(?:cd|pushd|set-location|sl|chdir|push-location)$/u.test(statement.program.replace(/^[({]+/u, ''))
    const cdText = cdLike
      ? null
      : [statement.text, ...wrapperStripped(statement.text)]
        // The wrapper spelling may still carry quotes or escapes: decode
        // before matching, exactly like the program token is normalized.
        .map((text) => decodeArgumentText(text, tool))
        .find((text) => /^(?:cd|pushd|set-location|sl|chdir|push-location)(?:[ \t]|$)/iu.test(text))
    if (statement.program === 'popd' || statement.program === 'pop-location') cwdUnknown = true
    if (cdLike || cdText !== undefined) {
      const cdRest = cdLike ? statement.rest : cdText.replace(/^(?:cd|pushd|set-location|sl|chdir|push-location)(?:[ \t]+|$)/iu, '')
      const cdToken = tokenizeArguments(cdRest, tool).find((token) => token.length > 0 && !token.startsWith('-'))
      const cdTarget = cdToken === undefined ? '' : cdToken.replace(/^["']+|["']+$/g, '').replace(/[;&|]+$/u, '')
      if (substitutions.length > 0 || cdTarget.length === 0 || cdTarget === '-' || cdTarget.startsWith('~') || isVariablePathToken(cdTarget, tool)) cwdUnknown = true
      else if (currentCwd.length > 0) {
        if (!scopeCheck(cdTarget)) escapedCwd = cdTarget
        currentCwd = /^(?:[A-Za-z]:[\\/]|[\\/])/u.test(cdTarget) ? cdTarget : currentCwd + '/' + cdTarget
        cwds.add(currentCwd)
      }
    }
    // Wrapper chdir options (env -C/--chdir, sudo -D/--chdir) change the
    // directory the rest of the wrapper runs in, exactly like cd.
    for (const text of wrapperStripped(statement.text)) {
      const chdir = wrapperChdir(text)
      if (chdir === null) continue
      const chdirTarget = chdir.replace(/^["']+|["']+$/g, '')
      if (substitutions.length > 0 || chdirTarget.length === 0 || chdirTarget.startsWith('~') || isVariablePathToken(chdirTarget, tool)) cwdUnknown = true
      else if (currentCwd.length > 0) {
        if (!scopeCheck(chdirTarget)) escapedCwd = chdirTarget
        currentCwd = /^(?:[A-Za-z]:[\\/]|[\\/])/u.test(chdirTarget) ? chdirTarget : currentCwd + '/' + chdirTarget
        cwds.add(currentCwd)
      }
    }
  }
  // cd and wrapper chdir change where later statements run: a target that
  // leaves the roots is an out-of-scope move no allow rule may cover.
  if (escapedCwd !== null) {
    return `命令切换到工作区与授权目录之外的目录（${escapedCwd}），不自动放行升级`
  }
  if (cwdUnknown) {
    const relativeTarget = (statements ?? []).some((statement) => tokenizeArguments(statement.rest, tool)
      .some((token) => token.length > 0 && !token.startsWith('-') && !/^(?:[A-Za-z]:[\\/]|[\\/]|~|\$)/u.test(token)))
    if (relativeTarget) return '命令改变了工作目录且目标无法静态证明，相对路径无法证明在界内，不自动放行升级'
  }
  const outOfScopeRedirect = (redirects ?? []).find((item) => item.harmless !== true && item.unresolved !== true && item.inScope === false)
  if (outOfScopeRedirect !== undefined) {
    const direction = outOfScopeRedirect.direction === 'in' ? '读取' : '写入'
    return `重定向目标落在工作区与授权目录之外（${direction} ${outOfScopeRedirect.target}），不自动放行升级`
  }

  if (typeof context?.noRead === 'function') {
    const hits = new Set()
    // `paths` only carries path-SHAPED tokens (a drive, separator or variable),
    // so a bare file name like `cat secret.pem` never reaches it — yet a
    // file-name noRead rule matches exactly that spelling by basename. Scan the
    // argument words too (flags skipped): a false positive only costs the
    // automatic escalation, never a wrong grant.
    const candidates = new Set(paths ?? [])
    for (const statement of statements ?? []) {
      // The same extraction the scope check uses: it knows glued/colon forms
      // (`jq -oD:\Secrets\out.json`) that a naive split would mangle.
      for (const path of pathTokens(statement.rest, tool)) candidates.add(path)
      for (const token of tokenizeArguments(statement.rest, tool)) {
        if (token.length === 0) continue
        // `-Path:x` / `--file=x` carry the value after a separator: judge the
        // value, not the flag spelling (a bare name there is still a target).
        let word = token
        if (word.startsWith('-')) {
          const eq = word.indexOf('=')
          const colon = /^-[A-Za-z][A-Za-z-]*:(.+)$/u.exec(word)
          if (eq > 0) word = word.slice(eq + 1)
          else if (colon !== null) word = colon[1]
          else {
            // '-fsecret.pem': we cannot know where the option cluster ends, so
            // every suffix is a possible value (a false positive only costs one
            // prompt, never a wrong grant). Bound the work: a huge argument must
            // not build quadratic suffixes and exhaust the host process.
            const cluster = word.slice(1)
            for (let cut = 0; cut < Math.min(cluster.length, 64); cut += 1) {
              const suffix = cluster.slice(cut)
              if (suffix.length > 4096) continue
              candidates.add(suffix)
            }
            continue
          }
        }
        const unquoted = word.replace(/^["']+|["']+$/g, '')
        if (unquoted.length === 0 || unquoted.startsWith('-')) continue
        candidates.add(unquoted)
        // Quotes may sit inside a word ('."env"', 'id"_rsa"'): the shell
        // concatenates the parts, so check the fully unquoted spelling too.
        const bare = unquoted.replace(/["']/g, '')
        if (bare !== unquoted && bare.length > 0) candidates.add(bare)
        // bash removes backslash escapes before using a word ('se\cret.pem'
        // reads secret.pem), so the decoded spelling must reach the noRead
        // rail too. Quote context matters: decode, do not blindly unescape.
        if (tool === 'bash') {
          const decodedWord = decodeArgumentText(word, tool)
          if (decodedWord.length > 0 && !decodedWord.startsWith('-')) candidates.add(decodedWord)
        }
        // bash expands '{a,b}' before running: each member is a real target.
        if (tool === 'bash') {
          for (const member of bashBraceMembers(unquoted).members) {
            const bare = member.replace(/^["']+|["']+$/g, '')
            if (bare.length > 0) candidates.add(bare)
          }
        }
        // pwsh backtick-escapes are not decoded here: check the de-escaped
        // spelling too, or a trailing backtick hides the basename match.
        const deescaped = unquoted.replace(/`/g, '')
        if (deescaped !== unquoted && deescaped.length > 0) candidates.add(deescaped)
      }
    }
    if (cwdUnknown && [...candidates].some((path) => !/^(?:[A-Za-z]:[\\/]|[\\/]|~)/u.test(path))) {
      return 'cd 改变了工作目录且目标无法静态证明，相对路径无法对照禁读规则，不自动放行升级'
    }
    // A subshell keeps its parentheses on the segment text ("cat x)"), so
    // strip trailing grouping punctuation before judging the target.
    for (const candidate of [...candidates]) {
      const grouped = candidate.replace(/[)}]+$/u, '')
      if (grouped.length > 0 && grouped !== candidate) candidates.add(grouped)
    }
    for (const path of candidates) {
      // The shell decodes escapes before opening a target: 'secret\.pem'
      // reads secret.pem. Candidates arrive from several extractors (redirect
      // targets, glued option suffixes, argument words), so decode here once
      // instead of re-teaching every producer.
      const spellings = new Set([path])
      if (tool === 'bash') {
        const decodedPath = decodeArgumentText(path, tool)
        if (decodedPath.length > 0) spellings.add(decodedPath)
      }
      // A dir noRead rule is anchored at an absolute path: a relative token
      // names the same file only after resolving against the command cwd.
      for (const spelling of [...spellings]) {
        if (/^(?:[A-Za-z]:[\\/]|[\\/]|~|\$)/u.test(spelling)) continue
        for (const cwd of cwds) spellings.add(`${cwd}/${spelling}`)
      }
      for (const spelling of spellings) {
        const hit = context.noRead(spelling)
        if (hit !== null && hit !== undefined) hits.add(`${spelling}${hit.pattern !== undefined ? ` (禁读规则 ${hit.pattern})` : ''}`)
      }
    }
    if (hits.size > 0) return `命令引用了禁读目标，升级会解除读取限制，不自动放行：${[...hits].join(' ; ')}`
  }

  const blocked = []
  for (const statement of statements ?? []) {
    // rail: out-of-scope paths override any rule — the way to authorize a
    // write outside the workspace is the sandbox allowedDirs list, which makes
    // the command legal inside the sandbox in the first place.
    if (statement.outside !== undefined && statement.outside.length > 0) {
      markEscalatable(statement, false, `引用了工作区与授权目录之外的路径（${statement.outside[0]}）`)
      blocked.push(statement)
      continue
    }
    if (statement.action === 'allow') {
      // An env prefix that loads code defeats the rule's intent: `allow`
      // covers the command shape, not a swapped-in executable.
      const injected = (Array.isArray(statement.envPrefix) ? statement.envPrefix : [])
        .map((item) => String(item).split('=')[0].toUpperCase())
        .filter((name) => ENV_CODE_INJECTION.has(name))
      if (injected.length > 0) {
        markEscalatable(statement, false, `环境变量 ${injected[0]} 可以注入要执行的程序`)
        blocked.push(statement)
        continue
      }
      markEscalatable(statement, true, '规则 allow（含沙箱升级授权）')
      continue
    }
    // In a read-only session the sandbox refuses every write: auto-approving
    // the escalation from the capability baseline would silently turn that
    // mode into an unsandboxed one. Explicit `allow` rules still authorize.
    const baselineUsable = context?.mode !== 'read-only'
    const benign = baseline
      && baselineUsable
      && AUTO_ESCALATABLE_CLASSES.has(statement.kind)
      && (statement.envPrefix === null || statement.envPrefix === undefined)
    markEscalatable(statement, benign, benign ? '良性能力类' : `能力类 ${statement.kind} 未命中 allow 规则`)
    if (!benign) blocked.push(statement)
  }
  if (blocked.length > 0) {
    const first = blocked[0]
    const label = CLASS_LABELS[first.kind] ?? first.kind
    // Keyed on the parsed outside list, not on a substring of the reason text:
    // the reason now says 「工作区与授权目录之外」, so a 「越界」 match never fired.
    const outOfScope = Array.isArray(first.outside) && first.outside.length > 0
    // allow 规则建议不进 reason：它由 trace.suggestions 承载、在审批解释的建议
    // 区唯一出现（原 reason 内嵌一份、解释块再列一份，同一建议弹框里出现两次）。
    return `语句「${first.text}」不可自动升级（${first.escalateWhy ?? label}）`
      // A path that the file sandbox already governs is a better thing to
      // authorize than a command shape — granting the directory means the
      // command never gets denied, so no escalation is ever requested.
      + (outOfScope
        ? `；若该目录可信，更推荐把它加入「沙箱授权 → 授权目录」（${first.outside[0]}），这样命令根本不会被沙箱拒绝`
        : '')
  }
  return null
}

/**
 * Record why one statement is or is not escalatable (for the trace).
 * @param statement - the trace entry.
 * @param escalatable - the verdict.
 * @param why - the explanation.
 */
function markEscalatable(statement, escalatable, why) {
  statement.escalatable = escalatable
  statement.escalateWhy = why
}

/** Re-exported so callers do not need to import the rules module directly. */
export { SEGMENT_CLASSES }
