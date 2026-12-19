/**
 * Capability classification for one shell statement.
 *
 * The allow-list's original vocabulary was "whole-string pattern → action",
 * which forces the user to enumerate every command the agent might ever emit
 * (and PowerShell pipelines made that hopeless: `Tee-Object`, `Where-Object`,
 * `ConvertFrom-Json` …). This module replaces the enumeration with a
 * classification of what an invocation *does*:
 *
 *   - `read`        — observes state; no writes, no process spawning.
 *   - `local-write` — writes, but only through its path arguments; harmless
 *                     when every target stays inside the workspace ∪ granted
 *                     roots (the file sandbox governs exactly that boundary).
 *   - `repo-exec`   — runs the repository's own tooling (test runners, build
 *                     tools, package-script runners). Executes workspace code,
 *                     so it is NOT auto-escalatable unless an `allow` rule
 *                     covers it — see finding F5 in the compound-command
 *                     review (docs/guides/permission-rules.md).
 *   - `external`    — leaves the machine/session boundary: network, registry
 *                     publish, cluster/cloud mutation.
 *   - `opaque`      — its real behaviour is code this engine cannot see
 *                     (interpreters, `env`, `xargs`, `Invoke-Expression`, …).
 *   - `destructive` — removes or irreversibly overwrites.
 *   - `unknown`     — not in any table. ALWAYS treated as the most restrictive
 *                     outcome: never auto-approved, and it is what the
 *                     "unknown ⇒ ask" rule is built on.
 *
 * Two deliberate properties keep this table from becoming a liability:
 *
 *   1. It is small and conservative. Only programs that are argument-independent
 *      readers live in the `read` table; every dual-personality program
 *      (`sed -i`, `find -exec`, `sort -o`, `git branch -D`) carries an explicit
 *      guard. A coarse entry silently widens the sandbox, so when in doubt the
 *      entry is left out and the program stays `unknown`.
 *   2. `unknown` is not "deny" — it falls back to a human prompt with a reason,
 *      so a missing entry costs one approval, never a silent grant.
 *
 * PowerShell's `get-*` verb is NOT accepted wholesale: the approved-verb
 * convention is a naming rule, not a capability proof, so any executable can
 * call itself `get-*` (`get-pwn.exe --delete-all`). Instead, the trusted
 * getters are enumerated in {@link READ_PROGRAMS}; every other `get-*` falls
 * through to `unknown` and therefore needs an explicit rule or a prompt.
 *
 * This module is pure and side-effect free so it can be unit-tested without a
 * running dsh / cordis context.
 *
 * @module dsh-sandbox-allowlist/command-classes
 */

import { homedir } from 'node:os'
import { join } from 'node:path'
import { escapeCharFor, splitCommandSegments } from './command-structure.mjs'

/** Statement capability classes, least to most dangerous. */
export const SEGMENT_CLASSES = [
  'read',
  'local-write',
  'repo-exec',
  'external',
  'opaque',
  'destructive',
  'unknown',
]

/**
 * Classes whose statements may be auto-approved while still inside the
 * sandbox (no rule needed): observing state, or writing through arguments the
 * file sandbox already governs.
 */
export const AUTO_ALLOWED_IN_SANDBOX = new Set(['read', 'local-write'])

/**
 * Classes that may be auto-approved for a sandbox ESCALATION (the command
 * would run outside the sandbox). `local-write` qualifies only when every
 * target is in scope — the decision engine enforces that.
 */
export const AUTO_ESCALATABLE_CLASSES = new Set(['read', 'local-write'])

// ---------------------------------------------------------------- read table

/**
 * Programs that only observe state. Argument-independent by construction:
 * anything with a write/exec mode lives in {@link GUARDED_PROGRAMS} instead and
 * is deliberately NOT repeated here — one fact, one place, so the two tables
 * can never drift into disagreeing about the same program.
 */
const READ_PROGRAMS = new Set([
  // POSIX / coreutils readers
  'ls', 'dir', 'pwd', 'cat', 'head', 'tail', 'wc', 'cut', 'tr', 'uniq',
  'grep', 'basename', 'dirname', 'realpath', 'readlink',
  'stat', 'file', 'du', 'df', 'tree', 'which', 'where', 'whoami', 'hostname',
  'id', 'groups', 'printenv', 'true', 'false', 'test', 'seq', 'nl', 'od',
  'strings', 'sha256sum', 'md5sum', 'cksum', 'cal', 'uname',
  // stdout-only writers
  'echo', 'printf', 'write-output', 'write-host', 'out-string',
  // PowerShell observers
  'get-childitem', 'get-content', 'get-item', 'get-itemproperty', 'get-command',
  'get-member', 'get-date', 'get-location', 'get-help', 'get-history',
  'get-variable', 'get-process', 'get-service', 'get-module', 'get-alias',
  'get-host', 'get-psprovider', 'get-culture', 'get-random', 'get-filehash',
  'get-itempropertyvalue', 'get-ciminstance', 'get-wmiobject', 'get-eventlog',
  'get-winevent', 'get-counter', 'get-volume', 'get-disk', 'get-partition',
  'get-netipaddress', 'get-netadapter', 'get-nettcpconnection', 'get-dnsclient',
  'get-localuser', 'get-localgroup', 'get-smbshare',
  'test-path', 'resolve-path', 'join-path', 'split-path', 'convert-path',
  'convertfrom-json', 'convertfrom-csv', 'convertfrom-xml', 'convertfrom-string',
  'convertto-json', 'convertto-csv', 'convertto-xml', 'convertto-html',
  'compare-object', 'measure-object', 'group-object', 'sort-object',
  'select-object', 'select-string', 'where-object', 'format-table',
  'format-list', 'format-wide', 'format-custom', 'out-host', 'out-default',
  'get-acl', 'show-markdown',
])

/**
 * Dual-personality programs: a reader unless a specific flag turns it into a
 * writer or an executor. `deny` wins over the base class; `readOnly` (a
 * positive allow-list of argument forms) narrows a program further.
 *
 * `sed` is deliberately NOT here: a sed script can execute a command (`e`) and
 * write files (`w`/`r`), and telling those apart requires parsing the script —
 * exactly the "false confidence" this table must avoid. It lives in
 * {@link OPAQUE_PROGRAMS} instead, so a sed pipeline costs one approval
 * (or an `allow` rule) rather than riding a `read` label.
 */
// `find` carries two very different mutating flags. -exec/-ok run an arbitrary
// subcommand, so the statement is opaque, not a write; the output flags only
// write files, which is the destructive family (they overwrite without ask).
// Lumping them together would label `find -exec curl ...` as a benign
// local-write, i.e. auto-approved and auto-escalatable.
const FIND_EXEC_FLAG = /(^|[ \t])-(exec|execdir|ok|okdir)([ \t]|$)/

const GUARDED_PROGRAMS = new Map([
  ['find', {
    base: 'read',
    deny: /(^|[ \t])-(exec|execdir|ok|okdir|delete|fprint|fprintf|fls)/,
    denyKind: (rest) => (FIND_EXEC_FLAG.test(rest) ? 'opaque' : 'destructive'),
  }],
  // `-oFILE` / `-o FILE` / `--output=FILE`: the glued short form is the trap —
  // a value-boundary regex would miss `-oD:\\x` and the statement stays `read`.
  // `rg --pre <program>` runs that program on every file and `-z` shells out
  // to a decompressor: both execute code the engine cannot see.
  ['rg', { base: 'read', deny: /(^|[ \t])(--pre([= \t]|$)|--search-zip([= \t]|$)|-[^- \t]*z)/, denyKind: () => 'opaque' }],
  // `date -s` sets the system clock: a privileged state change, not a read.
  ['date', { base: 'read', deny: /(^|[ \t])(-[^- \t]*s|--set([ \t=]|$))/, denyKind: () => 'opaque' }],
  // `jq -o/--output-file` writes its output to a path.
  // jq runs code: 'system(...)' spawns a program, '-f'/'-L' load a program file.
  // '-o/--output-file' only writes, so the two shapes get different classes.
  ['jq', {
    base: 'read',
    deny: /(^|[ \t])(-[^- \t]*[ofL]|--(output-file|from-file|library-path)([= \t]|$)|system[ \t]*\()/,
    denyKind: (rest) => (/(^|[ \t])-[^- \t]*[fL]|--(from-file|library-path)([= \t]|$)|system[ \t]*\(/.test(rest) ? 'opaque' : 'local-write'),
  }],
  // sort --compress-program runs the named program.
  ['sort', {
    base: 'read',
    deny: /(^|[ \t])(-[^- \t]*o|--output(=|[ \t]|$)|--compress-program([= \t]|$))/,
    denyKind: (rest) => (/(^|[ \t])--compress-program([= \t]|$)/.test(rest) ? 'opaque' : 'local-write'),
  }],
  ['yq', { base: 'read', deny: /(^|[ \t])(-[^- \t]*i|--in-?place([ \t]|$))/ }],
  ['tee', { base: 'local-write' }],
  ['xargs', { base: 'opaque' }],
  ['awk', { base: 'opaque' }],
  ['gawk', { base: 'opaque' }],
  ['node', { base: 'opaque', readOnly: /^([ \t]*)(--version|-v|--help|-h)[ \t]*$/ }],
  ['nodejs', { base: 'opaque', readOnly: /^([ \t]*)(--version|-v|--help|-h)[ \t]*$/ }],
  ['python', { base: 'opaque', readOnly: /^([ \t]*)(--version|-V|--help|-h)[ \t]*$/ }],
  ['python3', { base: 'opaque', readOnly: /^([ \t]*)(--version|-V|--help|-h)[ \t]*$/ }],
  ['dotnet', { base: 'repo-exec', readOnly: /^([ \t]*)(--version|--info|--list-sdks)[ \t]*$/ }],
  ['docker', { base: 'external', readOnly: /^([ \t]*)(ps|images|version|info)([ \t]|$)/ }],
  // `get` / `describe` / `logs` read REMOTE state (secrets included) and cross the
  // machine boundary, so they stay external: only the local version/config reads
  // are narrowed to read.
  ['kubectl', { base: 'external', readOnly: /^([ \t]*)(version|config[ \t]+view)([ \t]|$)/ }],
  // New-Item -ItemType HardLink/SymbolicLink/Junction mints a new name for an
  // existing target, exactly like ln/mklink (a name-based read rule cannot
  // see through it); plain files/directories stay local writes.
  ['new-item', {
    base: 'local-write',
    // PowerShell binds UNIQUE prefixes (`-Type`, `-Item`, `Sym`), so both the
    // parameter name and the value are matched by prefix.
    deny: /(^|[ \t])-(i[a-z]*|ty[a-z]*)([:= \t]+)["']?(s[a-z]*|h[a-z]*|j[a-z]*|l[a-z]*)/i,
    denyKind: () => 'opaque',
  }],
])

// -------------------------------------------------------- local-write table

/** Programs that write through their path arguments only. */
const LOCAL_WRITE_PROGRAMS = new Set([
  'mkdir', 'touch', 'cp', 'mv', 'install', 'chmod', 'chown',
  'set-content', 'add-content', 'out-file', 'copy-item',
  'move-item', 'rename-item',
  'tee-object', 'export-csv', 'export-clixml', 'start-transcript',
])

/** Programs that remove or irreversibly overwrite. */
const DESTRUCTIVE_PROGRAMS = new Set([
  'rm', 'rmdir', 'del', 'erase', 'remove-item', 'clear-content', 'truncate',
  'shred', 'dd', 'format', 'diskpart', 'shutdown', 'restart-computer',
  'stop-computer', 'stop-process', 'stop-service', 'kill', 'killall',
  'remove-itemproperty', 'unlink',
])

/**
 * Programs that run the repository's own tooling: test runners, bundlers,
 * linters, generators. They execute workspace code, so they are NOT
 * auto-escalatable on their own — but when reached THROUGH a resolved package
 * script (see command-expand.mjs) the script body is judged instead, which is
 * how `pnpm test` becomes decidable on its merits.
 */
const REPO_EXEC_PROGRAMS = new Set([
  'vitest', 'jest', 'mocha', 'ava', 'tap', 'node-test', 'karma', 'jasmine',
  'tsc', 'eslint', 'prettier', 'stylelint', 'oxlint', 'biome',
  'vite', 'webpack', 'rollup', 'esbuild', 'tsdown', 'tsup', 'parcel', 'rspack',
  'rimraf', 'cross-env', 'concurrently', 'nodemon', 'pm2', 'serve', 'http-server',
  'next', 'nuxt', 'astro', 'svelte-kit', 'remix', 'gatsby',
  'playwright', 'cypress', 'puppeteer', 'storybook', 'lerna', 'nx', 'turbo',
  'husky', 'lint-staged', 'semantic-release', 'commitlint', 'changeset',
  'nest', 'ng', 'vue-cli-service', 'react-scripts', 'electron-builder',
])

/** Programs whose real behaviour is code from somewhere this engine cannot see. */
const OPAQUE_PROGRAMS = new Set([
  'bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'cmd', 'powershell', 'pwsh',
  'wsl', 'env', 'nohup', 'time', 'eval', 'exec', 'source',
  'iex', 'invoke-expression', 'invoke-command', 'start-process', 'start-job',
  'start-threadjob', 'foreach-object', 'invoke-item', 'call',
  // PowerShell provider cmdlets reach beyond the filesystem (registry Run keys,
  // certificates), which the file fence and the ACL layer cannot govern.
  'new-itemproperty', 'set-itemproperty', 'set-item',
  // `ln`/`mklink` mint new names for existing targets: a hard link shares the
  // outside file's content, and a link path defeats name-based read rules.
  'ln', 'mklink',
  'perl', 'ruby', 'php', 'lua', 'rscript', 'groovy', 'sed',
  'deno', 'bun', 'tsx', 'ts-node',
  'npx', 'bunx', 'pnpx', 'pipx', 'uvx',
  'make', 'nmake', 'gradle', 'gradlew', 'mvn', 'mvnw', 'ant', 'cmake',
  'cargo', 'rustc', 'go', 'javac', 'java', 'msbuild', 'msiexec', 'mshta',
  'rundll32', 'regsvr32', 'cscript', 'wscript', 'schtasks', 'wmic', 'reg',
  'sc', 'netsh', 'import-module', 'add-type', 'new-object',
])

/**
 * Programs that leave the machine / session boundary. Package managers
 * (`npm`/`pnpm`/`yarn`) and the programs with a read-only form
 * (`docker`/`kubectl`) are NOT listed here: they are dispatched earlier by
 * {@link PACKAGE_MANAGERS} / {@link GUARDED_PROGRAMS}, and duplicating them
 * would let the two tables drift apart. `capabilityTables()` plus the
 * single-source-of-truth assertion in `test/test.mjs` pins that.
 */
const EXTERNAL_PROGRAMS = new Set([
  'curl', 'wget', 'ssh', 'scp', 'sftp', 'rsync', 'telnet', 'nc', 'ncat',
  'invoke-webrequest', 'invoke-restmethod', 'invoke-sshcommand',
  // Publishing a local directory as a network share (or widening one) leaves
  // the machine boundary: the path argument is in scope but the exposure is not.
  'new-smbshare', 'grant-smbshareaccess',
  'docker-compose', 'podman', 'helm', 'terraform', 'tofu', 'ansible',
  'ansible-playbook', 'aws', 'gcloud', 'az', 'gh', 'glab', 'heroku',
  'serverless', 'sam', 'pulumi', 'vault', 'consul',
])

/**
 * Package managers: the subcommand decides. Local build/test subcommands are
 * `repo-exec` (they run the repository's own tooling); anything that installs,
 * publishes or otherwise reaches the network is `external`.
 */
const PACKAGE_MANAGERS = new Set(['npm', 'pnpm', 'yarn', 'pip', 'pip3', 'uv', 'poetry', 'nuget', 'choco', 'scoop', 'winget', 'apt', 'apt-get', 'brew'])

/** Package-manager subcommands that only consult local install metadata. */
const PM_READ_SUBCOMMANDS = new Set(['ls', 'list', 'why', 'root', 'bin', 'help', '--version', '-v'])

/** Package-manager subcommands that run the local project's tooling. */
// `exec` is NOT here: it runs an arbitrary program, not the repository's own
// tooling, so it stays unknown (an explicit rule is required).
const PM_LOCAL_SUBCOMMANDS = new Set(['run', 'run-script', 'test', 'lint', 'typecheck', 'build', 'start', 'serve', 'dev', 'format', 'check', 'coverage', 'bench'])

/** Package-manager subcommands that install/publish/otherwise touch the network. */
const PM_EXTERNAL_SUBCOMMANDS = new Set(['install', 'i', 'add', 'remove', 'rm', 'uninstall', 'update', 'up', 'upgrade', 'publish', 'audit', 'create', 'init', 'link', 'dedupe', 'prune', 'sync', 'dlx', 'download', 'deploy',
  // These query the registry over the network, not the local install.
  'view', 'info', 'outdated'])

/** git subcommands that only read. */
const GIT_READ_SUBCOMMANDS = new Set([
  'status', 'log', 'diff', 'show', 'rev-parse', 'rev-list', 'describe',
  'blame', 'ls-files', 'ls-tree', 'shortlog', 'whatchanged', 'grep',
  'cat-file', 'show-ref', 'for-each-ref', 'merge-base',
  'check-ignore', 'check-attr', 'count-objects', 'verify-pack', 'name-rev',
  'var', 'help', 'version',
])

/** git subcommands that mutate only the local repository (workspace-scoped). */
const GIT_LOCAL_WRITE_SUBCOMMANDS = new Set([
  'add', 'commit', 'checkout', 'switch', 'restore', 'stash', 'tag', 'init',
  'mv', 'rm', 'cherry-pick', 'merge', 'rebase', 'revert', 'apply', 'am',
  'update-ref', 'update-index', 'notes', 'worktree', 'submodule', 'sparse-checkout', 'symbolic-ref', 'reset',
  'gc', 'prune', 'repack', 'fsck', 'maintenance', 'rerere', 'commit-tree',
])

/** git subcommands that reach the network or rewrite published history. */
const GIT_EXTERNAL_SUBCOMMANDS = new Set([
  'push', 'pull', 'fetch', 'clone', 'remote', 'ls-remote',
  'request-pull', 'send-email', 'archive',
])

/** git subcommand flags/forms that make an otherwise-local subcommand destructive. */
// Subcommand names are folded by git itself (`git RESET` works), so the
// literals that precede their flags are case-insensitive; the FLAGS stay
// case-sensitive (`-D` deletes, `-d` does not).
const GIT_DESTRUCTIVE_PATTERN = /(^|[ \t])(--hard|--discard-changes|-D|--delete([ \t]|$))/
// Subcommand-scoped forms are anchored at the start: an argument VALUE
// (`git commit -m "mv -f x"`) must not be read as a flag of the command.
const GIT_DESTRUCTIVE_SUBCOMMAND = /^(clean[ \t]+(-[a-z]*[fdx]|--force)|reset[ \t]+--(hard|merge|keep)|switch[ \t]+(-[a-z]*f|--force)|mv[ \t]+(-[a-z]*f|--force))/

// One source for both entry points (`-c key=value` and a persisted `git config`
// write): keys whose value is a PROGRAM later git calls execute.
const GIT_CODE_CONFIG_KEY_SOURCE = 'core\\.(hookspath|fsmonitor|pager|editor|sequenceeditor|sshcommand|askpass|gitproxy|exec[-.]?path)'
  // `sequence.editor` is the modern spelling of core.sequenceeditor.
  + '|sequence\\.editor'
  // The template directory's hooks/ is copied into .git/hooks on init.
  + '|init\\.templatedir'
  // `git help -w` launches the configured browser.
  + '|web\\.browser|browser\\.[^.;]+\\.cmd'
  // Signing runs the configured gpg/ssh program (`gpg.<format>.program`).
  + '|gpg\\.(program|format)|gpg\\.[^.;]+\\.program'
  + '|alias\\.|credential(\\.|$)|protocol\\.|diff\\.external|difftool\\.|mergetool\\.'
  // Per-driver commands: git runs these too (`diff.<name>.command/textconv`,
  // `blame.<name>.markup`), so they belong to the same program-installing set.
  + '|diff\\.[^.;]+\\.(command|textconv)|blame\\.[^.;]+\\.markup'
  // Checkout filters run a program on every file git touches
  // (`filter.<driver>.process|clean|smudge`).
  + '|filter\\.[^.;]+\\.(process|clean|smudge)'
  // A non-keyword submodule update strategy is run as a shell command.
  + '|submodule\\.[^.;]+\\.update'
  // A merge driver is executed on conflicts (merge=<driver> in .gitattributes).
  + '|merge\\.[^.;]+\\.driver'
  // Custom maintenance / gc tasks are run as commands.
  + '|maintenance\\.[^.;]+\\.cmd|gc\\.[^.;]+\\.command'
  // An include pulls ANOTHER config file into every later git call: it can
  // install any program key indirectly.
  + '|include(if\\..*)?\\.path'
  // Per-subcommand pagers (`pager.log`, `pager.diff`): git runs them like core.pager.
  + '|pager\\.'
const GIT_CODE_CONFIG_KEYS = new RegExp(`^(${GIT_CODE_CONFIG_KEY_SOURCE})`, 'i')
const GIT_CODE_CONFIG_KEYS_INLINE = new RegExp(`(^|[ \\t])(${GIT_CODE_CONFIG_KEY_SOURCE})`, 'i')

// ------------------------------------------------------------- path handling

/** Token shapes that look like a filesystem path (used for scope checks). */
// A drive letter alone is path-ish: `D:evil` is a drive-RELATIVE path
// (D:'s current directory), which the scope check must see to fail closed.
const PATHISH = /^[A-Za-z]:|^[\\/~]|^\.{1,2}[\\/]/

/** Whether one token looks like a filesystem path (shared by pathTokens). */
const looksPath = (value) => PATHISH.test(value) || value.includes('/') || value.includes('\\') || value.includes('$')
  || value === '.' || value === '..' // a bare parent/current directory is a path too

/**
 * PowerShell automatic variables that are values, never filesystem targets.
 * `$HOME`, `$PWD`, `$env:…` and every other variable stay path-suspect.
 */
const AUTOMATIC_VARIABLES = new Set([
  '_', 'psitem', 'true', 'false', 'null', 'args', 'input', 'this', 'matches',
  'lastexitcode', 'error', 'host',
])

/**
 * Whether a path-like token depends on a shell variable that is expanded at
 * runtime. Such a target cannot be proven to stay inside the workspace ∪
 * granted roots, so the analyzer reports it as unresolved (fail-closed).
 *
 * Bash backticks are command substitutions, not variables; for `pwsh` the
 * backtick is the escape char and is therefore ignored here.
 * @param token - one path-like token.
 * @param tool - the shell dialect (`bash` / `pwsh`).
 * @returns `true` when the token contains a runtime variable.
 */
export function isVariablePathToken(token, tool = 'bash') {
  if (typeof token !== 'string' || token.length === 0) return false
  if (tool === 'bash' && token.includes('`')) return true
  // An unmodelled brace expansion ('{aa..cc}') is a runtime value too.
  if (tool === 'bash' && !bashBraceMembers(token).complete) return true
  if (!token.includes('$')) return false
  if (/\$\{/.test(token)) return true
  // bash ANSI-C / locale quoting (`$'…'`, `$"…"`) is decoded at runtime:
  // the raw spelling is not the path that will be used.
  if (/\$['"]/.test(token)) return true
  const exact = /^\$([A-Za-z_][A-Za-z0-9_:]*|\d+)$/.exec(token)
  if (exact !== null) {
    if (/^\d+$/.test(exact[1])) return true // $1 … $9 can be a destination path
    // The automatic-variable exemption is PowerShell-only: bash has no such
    // variables, so `$host` there is an ordinary runtime value (fail closed).
    return !(tool === 'pwsh' && AUTOMATIC_VARIABLES.has(exact[1].toLowerCase()))
  }
  // `$_.Property` is PowerShell pipeline member access (a filter value or a
  // property NAME), not a filesystem target of this statement.
  if (token.startsWith('$_.')) return false
  // Positional/special parameters (`$@`, `$*`, `$?`, `$!`, `$$`, `$#`, `$-`,
  // and pwsh's `$^`) are runtime values too: treating `$@` as a literal
  // relative path would make it look in-scope and wave the command through.
  if (/^\$[@*?!$#^-]/.test(token)) return true
  // A variable embedded in a path (`$HOME/x`, `C:/$DIR/x`, `prefix$name`,
  // `out/$@`).
  return /\$[A-Za-z0-9_{(]/.test(token) || /\$[@*?!$#^-]/.test(token)
}

/**
 * Split argument text into tokens WITHOUT breaking a quoted span: a path may
 * contain spaces (`"D:\\Shared\\Tools x\\secret"`), and splitting on
 * whitespace first would truncate it to an in-scope prefix.
 * @param rest - the argument text.
 * @param tool - shell dialect deciding the escape character (default `bash`).
 * @returns the raw tokens (quotes kept).
 */
export function tokenizeArguments(rest, tool = 'bash') {
  const escape = escapeCharFor(tool)
  const text = String(rest ?? '')
  const tokens = []
  let current = ''
  let quote = null
  for (let index = 0; index < text.length; index += 1) {
    const ch = text[index]
    // An escaped character belongs to the token (a \" does not close a quote):
    // ignoring this merged a later argument into an in-scope prefix.
    if (ch === escape && quote !== "'") {
      current += ch
      if (index + 1 < text.length) { current += text[index + 1]; index += 1 }
      continue
    }
    if (quote !== null) {
      current += ch
      if (ch === quote) quote = null
    } else if (ch === '"' || ch === "'") {
      quote = ch
      current += ch
    } else if (ch === ' ' || ch === '\t') {
      if (current.length > 0) { tokens.push(current); current = '' }
    } else {
      current += ch
    }
  }
  if (current.length > 0) tokens.push(current)
  return tokens
}

/**
 * Decode one ANSI-C escape (`$'…'`): the character(s) after a backslash.
 * @param source - the text.
 * @param at - index of the backslash.
 * @returns the decoded text and the index after the escape.
 */
function ansiCEscape(source, at) {
  const next = source[at + 1]
  const simple = { a: '\u0007', b: '\b', e: '\u001b', E: '\u001b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '\\': '\\', "'": "'", '"': '"', '?': '?' }
  if (next === undefined) return { text: '\\', end: at + 1 }
  if (simple[next] !== undefined) return { text: simple[next], end: at + 2 }
  if (next === 'x') {
    const hex = /^[0-9A-Fa-f]{1,2}/u.exec(source.slice(at + 2))
    if (hex !== null) return { text: String.fromCharCode(parseInt(hex[0], 16)), end: at + 2 + hex[0].length }
  }
  if (next === 'u' || next === 'U') {
    const size = next === 'u' ? 4 : 8
    const hex = /^[0-9A-Fa-f]+/u.exec(source.slice(at + 2))
    if (hex !== null && hex[0].length >= size) {
      const code = parseInt(hex[0].slice(0, size), 16)
      return { text: code <= 0x10ffff ? String.fromCodePoint(code) : '', end: at + 2 + size }
    }
  }
  if (/[0-7]/u.test(next)) {
    const octal = /^[0-7]{1,3}/u.exec(source.slice(at + 1))
    return { text: String.fromCharCode(parseInt(octal[0], 8)), end: at + 1 + octal[0].length }
  }
  if (next === 'c' && source[at + 2] !== undefined) {
    return { text: String.fromCharCode(source.charCodeAt(at + 2) & 0x1f), end: at + 3 }
  }
  return { text: '\\' + next, end: at + 2 }
}

/**
 * Decode argument text for FLAG matching: quotes are removed and an escape
 * character consumes the next character (outside single quotes), so `-\\exec`
 * is the same flag to this engine as `-exec`. Paths are NOT decoded: scope
 * checks keep the raw text and its own quote-aware tokenizer.
 * @param text - the argument text.
 * @param tool - shell dialect deciding the escape character.
 * @returns the decoded text.
 */
export function decodeArgumentText(text, tool = 'bash') {
  const escape = escapeCharFor(tool)
  const source = String(text ?? '')
  let out = ''
  let quote = null
  for (let index = 0; index < source.length; index += 1) {
    const ch = source[index]
    // ANSI-C quoting ($'…') is decoded by the shell before use.
    if (quote === null && ch === '$' && source[index + 1] === "'") {
      let cursor = index + 2
      let decoded = ''
      while (cursor < source.length && source[cursor] !== "'") {
        if (source[cursor] === '\\') {
          const escaped = ansiCEscape(source, cursor)
          decoded += escaped.text
          cursor = escaped.end
        } else {
          decoded += source[cursor]
          cursor += 1
        }
      }
      out += decoded
      index = cursor
      continue
    }
    if (ch === escape && quote !== "'") {
      if (index + 1 < source.length) { out += source[index + 1]; index += 1 }
      continue
    }
    if (quote !== null) {
      if (ch === quote) { quote = null; continue }
      out += ch
      continue
    }
    if (ch === '"' || ch === "'") { quote = ch; continue }
    out += ch
  }
  return out
}

/** Cap on the members one brace expansion may produce. */
const BRACE_EXPANSION_CAP = 256

/**
 * bash brace-expansion members of one token: '{a,b}/x' -> ['a/x', 'b/x'],
 * '{1..3}' -> ['1', '2', '3']. Quoted or escaped braces are literal, exactly
 * as bash treats them. The engine models comma groups and simple sequences;
 * anything else is reported as incomplete so callers can fail closed.
 * @param token - one argument token (quotes kept).
 * @param tool - shell dialect; anything but bash returns the token unchanged.
 * @returns members (the token itself when nothing expands) and whether every
 *   brace group was understood.
 */
export function bashBraceMembers(token, tool = 'bash') {
  if (tool !== 'bash') return { members: [String(token)], complete: true }
  const result = expandBraceToken(String(token), 0)
  // Quote removal runs after brace expansion: '\,' is a literal comma in the
  // final word, so judge the de-escaped spelling too.
  return { members: result.members.map((member) => member.replace(/\\([,{}])/gu, '$1')), complete: result.complete }
}

/**
 * Every spelling of one text under brace expansion (whitespace tokens expand
 * independently), capped.
 * @param text - the text to expand.
 * @param tool - shell dialect (only bash expands braces).
 * @returns the expanded spellings (the text itself when nothing expands).
 */
export function bashBraceVariants(text, tool = 'bash') {
  if (tool !== 'bash' || !String(text).includes('{')) return { variants: [String(text)], complete: true }
  const words = String(text).split(/([ \t]+)/)
  let variants = ['']
  let complete = true
  for (const word of words) {
    if (word.length === 0) continue
    if (/^[ \t]+$/.test(word)) {
      variants = variants.map((variant) => variant + word)
      continue
    }
    const expansion = bashBraceMembers(word, tool)
    if (!expansion.complete) complete = false
    const next = []
    let overflow = false
    for (const variant of variants) {
      for (const member of expansion.members) {
        if (next.length >= BRACE_EXPANSION_CAP) { overflow = true; break }
        next.push(variant + member)
      }
      if (overflow) break
    }
    if (overflow) complete = false
    variants = next
  }
  return { variants, complete }
}

/**
 * One recursive brace-expansion pass.
 * @param text - the token text.
 * @param depth - recursion guard.
 * @returns the expanded members and completeness.
 */
function expandBraceToken(text, depth) {
  if (depth > 8) return { members: [text], complete: false }
  let quote = null
  let open = -1
  let nesting = 0
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]
    if (quote !== null) {
      if (ch === '\\' && quote === '"') i += 1
      else if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") { quote = ch; continue }
    if (ch === '\\') { i += 1; continue }
    if (ch === '{') { if (nesting === 0) open = i; nesting += 1; continue }
    if (ch === '}' && nesting > 0) {
      nesting -= 1
      if (nesting !== 0) continue
      const parts = braceBodyParts(text.slice(open + 1, i))
      if (parts === 'unsupported') return { members: [text], complete: false }
      if (parts === null) { open = -1; continue }
      const prefix = text.slice(0, open)
      const suffix = text.slice(i + 1)
      const members = []
      let complete = true
      for (const part of parts) {
        const sub = expandBraceToken(prefix + part + suffix, depth + 1)
        members.push(...sub.members)
        if (!sub.complete) complete = false
        if (members.length > BRACE_EXPANSION_CAP) return { members: [text], complete: false }
      }
      return { members: [...new Set(members)], complete }
    }
  }
  return { members: [text], complete: true }
}

/**
 * Members of one brace body: a top-level comma group, or a simple sequence.
 * @param body - the text between '{' and '}'.
 * @returns the member strings, 'unsupported' for a brace form outside the
 *   model, or null when the braces are literal ('{a}').
 */
function braceBodyParts(body) {
  const parts = splitBraceMembers(body)
  if (parts.length > 1) return parts.length > BRACE_EXPANSION_CAP ? 'unsupported' : parts
  return braceSequence(body)
}

/**
 * Split a brace body at top-level commas (nested braces, quotes and escapes
 * are respected).
 * @param body - the brace body.
 * @returns the member strings (at least one).
 */
function splitBraceMembers(body) {
  const parts = []
  let current = ''
  let quote = null
  let nesting = 0
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i]
    if (quote !== null) {
      current += ch
      if (ch === '\\' && quote === '"') {
        i += 1
        if (i < body.length) current += body[i]
      } else if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") { quote = ch; current += ch; continue }
    if (ch === '\\') {
      current += ch
      i += 1
      if (i < body.length) current += body[i]
      continue
    }
    if (ch === '{') nesting += 1
    else if (ch === '}') nesting -= 1
    if (ch === ',' && nesting === 0) { parts.push(current); current = ''; continue }
    current += ch
  }
  parts.push(current)
  return parts
}

/**
 * Expand a simple sequence expression ('{1..3}', '{a..c}', optional step).
 * @param body - the brace body.
 * @returns the members, 'unsupported' when it looks like a sequence but is
 *   not one the engine models, or null when it is no sequence at all.
 */
function braceSequence(body) {
  const numeric = /^(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?$/.exec(body)
  if (numeric !== null) {
    const from = Number(numeric[1])
    const to = Number(numeric[2])
    if (!Number.isSafeInteger(from) || !Number.isSafeInteger(to)) return 'unsupported'
    const magnitude = numeric[3] === undefined ? 1 : Math.abs(Number(numeric[3]))
    if (!Number.isSafeInteger(magnitude) || magnitude === 0) return 'unsupported'
    const step = from <= to ? magnitude : -magnitude
    const padded = /^-?0\d/.test(numeric[1]) || /^-?0\d/.test(numeric[2])
    const width = Math.max(numeric[1].replace(/^-/, '').length, numeric[2].replace(/^-/, '').length)
    const members = []
    for (let value = from; step > 0 ? value <= to : value >= to; value += step) {
      const digits = String(Math.abs(value)).padStart(padded ? width : 0, '0')
      members.push((value < 0 ? '-' : '') + digits)
      if (members.length > BRACE_EXPANSION_CAP) return 'unsupported'
    }
    return members
  }
  const alpha = /^([A-Za-z])\.\.([A-Za-z])(?:\.\.(-?\d+))?$/.exec(body)
  if (alpha !== null) {
    const from = alpha[1].charCodeAt(0)
    const to = alpha[2].charCodeAt(0)
    const magnitude = alpha[3] === undefined ? 1 : Math.abs(Number(alpha[3]))
    if (!Number.isSafeInteger(magnitude) || magnitude === 0) return 'unsupported'
    const step = from <= to ? magnitude : -magnitude
    const members = []
    for (let code = from; step > 0 ? code <= to : code >= to; code += step) {
      members.push(String.fromCharCode(code))
      if (members.length > BRACE_EXPANSION_CAP) return 'unsupported'
    }
    return members
  }
  return body.includes('..') ? 'unsupported' : null
}

/**
 * Drive-relative value glued to short options (
 * '-oD:x', '-oD:sub/x', '-tD:Elsewhere/x'). The drive letter may follow
 * option letters, and the value may carry a separator.
 * @param token - one argument token.
 * @param tool - shell dialect.
 * @returns the match (capture 1 is the value) or null.
 */
function driveRelativeMatch(token, tool) {
  const absolute = /^-[a-z]*["']?([A-Z]:[^ \t:]+|[a-z]:[^ \t]*[\\/][^ \t]*)$/u.exec(token)
  if (absolute !== null) return absolute
  if (tool !== 'bash') return null
  // A lower-case drive needs at least one option letter before it: -od:x is
  // -o + d:x, while -o:out.json is the -o option with a plain value.
  return /^-[a-z]+["']?([a-z]:[^ \t:]+)$/u.exec(token)
}
/**
 * Extract the path-like tokens of an argument string, unquoting them.
 * @param rest - the argument text of a statement.
 * @param tool - shell dialect deciding the escape character (default `bash`).
 * @returns the path-like tokens (possibly empty).
 */
export function pathTokens(rest, tool = 'bash') {
  if (typeof rest !== 'string' || rest.length === 0) return []
  const tokens = tokenizeArguments(rest, tool)
  const found = []
  const pieces = []
  for (const rawToken of tokens) {
    if (rawToken.length === 0) continue
    // bash expands '{a,b}' before running: judge each member, not the spelling.
    pieces.push(...bashBraceMembers(rawToken, tool).members)
  }
  for (const rawToken of pieces) {
    if (rawToken.length === 0) continue
    // Unquote BEFORE the flag checks: `"-o=D:/x"` is the same flag as
    // `-o=D:/x`, and a quoted path keeps its inner spaces (the tokenizer never
    // split inside the quotes).
    let token = rawToken.replace(/^["']+|["']+$/g, '')
    // `--out=path` / `-Path:path` style flags carry the value after a separator.
    const separator = token.indexOf('=')
    if (token.startsWith('-') && separator > 0) token = token.slice(separator + 1)
    else if (token.startsWith('-')) {
      // A path glued to a short option is still a path: `sort -oD:\\x` writes
      // there and `git grep -O/tmp/pager` runs it. Keep only the value part,
      // and only when it really looks like a path (a glued `-m"fix x"` or
      // `-n10` stays a plain flag).
      // Drive-qualified value first (`-oD:\x` is -o + D:\x, not -oD + \x).
      const driveGlued = /^-[A-Za-z]*([A-Za-z]:[\\/][^ \t]*)/u.exec(token)
      // '-oD:x' / '-tD:x' / '-o"D:x"': a drive-RELATIVE value glued to a
      // short option. getopt hands the rest of the token to the option, so
      // 'D:x' is the value; without this the token is dropped and an
      // out-of-scope write looks local. One optional option letter is enough
      // to tell this from named parameters ('-Type:File' keeps 'File').
      const driveRelative = driveGlued === null ? driveRelativeMatch(token, tool) : null
      const driveRelativeValue = driveRelative === null ? '' : driveRelative[1].replace(/["']+$/u, '')
      // '-t:C:/x' is -t plus an absolute value, not drive t's 'C:/x'.
      const driveRelativeUsable = driveRelativeValue.length > 0
        && !/^[A-Za-z]:[\\/]/u.test(driveRelativeValue.slice(2))
        && looksPath(driveRelativeValue)
      // PowerShell also accepts `-Path:D:\x` (colon-separated value); the
      // value is only kept when it looks like a path, so `-t:` stays a plain
      // separator.
      const colon = driveGlued === null ? /^-[A-Za-z][A-Za-z-]*:(.+)$/u.exec(token) : null
      // Any other glued value (`-o../../outside/x`): strip the option letters
      // and keep the rest when it looks like a path (`-n10` does not).
      const glued = driveGlued === null && colon === null ? /^-[A-Za-z]+(.+)$/u.exec(token) : null
      if (driveGlued !== null) token = driveGlued[1]
      else if (driveRelativeUsable) token = driveRelativeValue
      else if (colon !== null && looksPath(colon[1])) token = colon[1]
      else if (glued !== null && looksPath(glued[1])) token = glued[1]
      else continue
    }
    const unquoted = token.replace(/^["']+|["']+$/g, '')
    if (unquoted.length === 0) continue
    if (looksPath(unquoted)) found.push(unquoted)
  }
  return found
}

// --------------------------------------------------------------- classifier

/**
 * The raw classification tables.
 *
 * Exported so the regression suite can assert the single-source-of-truth
 * invariant — every program lives in exactly one place — instead of trusting
 * review. A duplicate entry whose two tables disagree is exactly how a
 * "read-only" label ends up on something that writes (the `sed` entry this
 * refactor removed lived in two tables with different classes).
 *
 * @returns `{ read, localWrite, destructive, opaque, external, repoExec,
 *   guarded, packageManagers }` as plain arrays (`guarded` holds
 *   `{ program, base }` objects, the rest hold program names).
 */
export function capabilityTables() {
  return {
    read: [...READ_PROGRAMS],
    localWrite: [...LOCAL_WRITE_PROGRAMS],
    destructive: [...DESTRUCTIVE_PROGRAMS],
    opaque: [...OPAQUE_PROGRAMS],
    external: [...EXTERNAL_PROGRAMS],
    repoExec: [...REPO_EXEC_PROGRAMS],
    guarded: [...GUARDED_PROGRAMS.entries()].map(([program, spec]) => ({ program, base: spec.base })),
    packageManagers: [...PACKAGE_MANAGERS],
  }
}

/**
 * Contents of the TOP-LEVEL `{ … }` blocks of an argument string (balanced
 * scan, not a regex): a nested block must be judged as part of its parent.
 * @param text - the argument text.
 * @returns the block bodies (outermost first).
 */
function balancedBlockBodies(text) {
  const bodies = []
  let depth = 0
  let start = -1
  let quote = null
  const source = String(text ?? '')
  for (let index = 0; index < source.length; index += 1) {
    const ch = source[index]
    // A brace INSIDE a string is data ('{$_}'): without this the block never
    // balances and an executable body is never judged.
    if (quote !== null) {
      if (ch === quote) quote = null
      else if (quote === '"' && (ch === '\\' || ch === '`')) index += 1
      continue
    }
    if (ch === '"' || ch === "'") { quote = ch; continue }
    if (ch === '{') {
      if (depth === 0) start = index + 1
      depth += 1
    } else if (ch === '}' && depth > 0) {
      depth -= 1
      if (depth === 0 && start >= 0) {
        bodies.push(source.slice(start, index))
        start = -1
      }
    }
  }
  return bodies
}

/**
 * Whether one brace body is a plain bash brace-expansion list ('a,b', '1..3')
 * rather than a script block that could run code.
 * @param body - the text between '{' and '}'.
 * @returns true when it only lists expansion members.
 */
function isPlainBraceExpansion(body) {
  if (!body.includes(',') && !body.includes('..')) return false
  if (/[;|&\n]/.test(body)) return false
  if (body.includes('$(')) return false
  if (body.includes('`')) return false
  return true
}

/**
 * Whether a script-block argument (`Where-Object { … }`) carries executable
 * code. The classifier only sees text, so a block that names a mutating /
 * opaque program or an execution construct is treated as opaque: a plain
 * property filter (`{ $_.Length -gt 1000 }`) stays a read.
 * @param rest - the argument text.
 * @param tool - the shell dialect (bash brace expansion is not a block).
 * @returns `true` when some block looks executable.
 */
function scriptBlockExecutes(rest, tool = 'pwsh') {
  for (const body of balancedBlockBodies(rest)) {
    // bash '{a,b}' is brace expansion, not a script block: a plain expansion
    // list is skipped, while a body with separators or substitutions is still
    // judged as code (it may hide a command).
    if (tool === 'bash' && isPlainBraceExpansion(body)) continue
    // Call operator, dot-sourcing, dynamic invocation, .NET/method calls,
    // subexpressions.
    if (/(^|[^A-Za-z0-9_$])(&|iex\b|invoke-expression\b|\$\(|::)/iu.test(body)) return true
    if (/(^|[ \t;|])\.\s*[\\/]/u.test(body)) return true
    if (/[A-Za-z_][A-Za-z0-9_]*\s*\(/u.test(body)) return true
    // Quoted text is data, not a command: blank it before looking at words.
    const bare = body.replace(/'[^']*'|"[^"]*"/gu, ' ')
    for (const word of bare.split(/[ \t;|&(){},]+/u)) {
      if (word.length === 0) continue
      // Values, variables and operators are not commands.
      if (word.startsWith('$') || word.startsWith('-') || /^[0-9]/u.test(word)) continue
      const name = word.toLowerCase()
      if (DESTRUCTIVE_PROGRAMS.has(name) || OPAQUE_PROGRAMS.has(name) || EXTERNAL_PROGRAMS.has(name)
        || LOCAL_WRITE_PROGRAMS.has(name) || REPO_EXEC_PROGRAMS.has(name) || GUARDED_PROGRAMS.has(name)) return true
      if (READ_PROGRAMS.has(name)) continue
      // An identifier the engine does not know: in a PowerShell block it would
      // run as a command, so fail closed instead of assuming it is data.
      return true
    }
  }
  return false
}

/** A first word that is a VALUE, never a command name. */
const VALUE_HEAD = /^[$0-9"'@+\-*<>=!^,]/u

/**
 * Peel value wrappers off a segment head so '$(rm ...)' / '@(rm ...)' /
 * '((rm ...))' are judged by the command inside.
 * @param word - the first word of a segment.
 * @returns the innermost head.
 */
function commandHead(word) {
  let head = word
  for (let guard = 0; guard < 8; guard += 1) {
    if (head.startsWith('$(') || head.startsWith('@(')) head = head.slice(2)
    else if (head.startsWith('(')) head = head.slice(1)
    else break
  }
  return head
}

/**
 * First word of one segment. A quoted first token is returned whole: it is a
 * value, and VALUE_HEAD rejects it as a command name.
 * @param segment - one pipeline segment.
 * @returns the first word (possibly empty).
 */
function firstWord(segment) {
  const text = segment.trim()
  if (text.length === 0) return ''
  const quote = text[0]
  if (quote === '"' || quote === "'") {
    const end = text.indexOf(quote, 1)
    return end === -1 ? text : text.slice(0, end + 1)
  }
  return text.split(/[ \t]+/u)[0]
}

/**
 * Whether a pwsh parenthesized subexpression body has a command-like head:
 * '(rm -rf x)', '(Get-ChildItem secret.pem)', '($x | Remove-Item)'. Only the
 * FIRST word of each pipeline segment is judged (later words are arguments),
 * and value heads ('$x', '1 + 2', '"text"') run nothing.
 * @param body - the text between the parentheses.
 * @returns true when the body has a command-like head.
 */
export function parenBodyHasCommand(body) {
  const text = String(body ?? '')
  if (scriptBlockExecutes(text)) return true
  for (const segment of splitCommandSegments(text, 'pwsh')) {
    const head = commandHead(firstWord(segment))
    if (head.length === 0) continue
    if (VALUE_HEAD.test(head)) continue
    return true
  }
  return false
}

/**
 * Classify one statement.
 * @param descriptor - the statement descriptor (`{ program, rest, normalized }`).
 * @param options - `{ inScope?: (token: string) => boolean }`; when omitted,
 *   every path is treated as in scope (used by callers that only need the
 *   coarse class).
 * @returns `{ kind, why, outside }` — the capability class, a human-readable
 *   justification for the decision trace, and the out-of-scope path tokens
 *   found (empty for non-writing statements).
 */
export function classifyStatement(descriptor, options = {}) {
  const program = descriptor?.program ?? ''
  const rest = descriptor?.rest ?? ''
  const inScope = typeof options.inScope === 'function' ? options.inScope : () => true
  const tool = options.tool ?? 'bash'
  // bash expands braces before running: 'find . {a,-delete}' runs
  // 'find . a -delete'. Judge every member and keep the worst, so a guard is
  // never hidden in one spelling of the argument.
  if (tool === 'bash' && rest.includes('{')) {
    const expansion = bashBraceVariants(rest, tool)
    // A brace group too large to enumerate hides its members from every flag
    // guard: fail closed instead of judging the unexpanded spelling.
    if (!expansion.complete) return { kind: 'opaque', why: 'a brace expansion is too large to enumerate', outside: [] }
    if (expansion.variants.length > 1) {
      let worst = null
      const outside = []
      for (const variant of expansion.variants) {
        const verdict = classifyStatement({ ...descriptor, rest: variant }, options)
        outside.push(...verdict.outside)
        if (worst === null || SEGMENT_CLASSES.indexOf(verdict.kind) > SEGMENT_CLASSES.indexOf(worst.kind)) worst = verdict
      }
      return { ...worst, outside: [...new Set(outside)] }
    }
  }
  // Flag guards match against the DECODED text: `"-exec"` is the same flag to
  // the shell as `-exec`, and quoting must not hide it. Path scope keeps using
  // the original `rest` (its tokenizer understands quoted spans).
  const flags = decodeArgumentText(rest, tool)
  // The comparable name drops the directory part, so `./ls` or
  // `D:\Elsewhere\bin\git.exe` would inherit the class of the system binary
  // they merely share a name with. A program reached through a path is a FILE:
  // workspace code when inside, unjudgeable when outside.
  const rawProgram = typeof descriptor?.rawProgram === 'string' ? descriptor.rawProgram : ''
  if (rawProgram.length > 0 && (/[\\/]/u.test(rawProgram) || rawProgram.startsWith('.'))) {
    const cleaned = rawProgram.replace(/^["']+|["']+$/gu, '')
    // A token that is all escape characters names no program: fail closed
    // instead of calling it a workspace file.
    if (program.length === 0) {
      return { kind: 'unknown', why: `the program token "${cleaned}" ends in an escape and names no program`, outside: [] }
    }
    if (!inScope(cleaned)) {
      return { kind: 'unknown', why: `the program "${cleaned}" is outside the workspace and authorized roots`, outside: [cleaned] }
    }
    return { kind: 'repo-exec', why: `the program "${cleaned}" is a workspace file, not the system binary of the same name`, outside: [] }
  }
  if (program.length === 0) {
    return { kind: 'unknown', why: 'the statement has no program token', outside: [] }
  }

  // dotnet reaches the network for global-tool and package operations.
  if (program === 'dotnet'
    && /(^|[ \t])(tool[ \t]+(install|update|uninstall)|workload[ \t]+(install|update|uninstall)|nuget[ \t]+(push|add|install)|package[ \t]+(add|install))([ \t]|$)/i.test(rest)) {
    return { kind: 'external', why: 'dotnet installs or publishes packages over the network', outside: [] }
  }
  const guarded = GUARDED_PROGRAMS.get(program)
  if (guarded !== undefined) {
    if (guarded.readOnly !== undefined && guarded.readOnly.test(flags)) {
      return { kind: 'read', why: `${program} is invoked in a read-only form`, outside: [] }
    }
    if (guarded.deny !== undefined && guarded.deny.test(flags)) {
      const kind = typeof guarded.denyKind === 'function'
        ? guarded.denyKind(flags)
        : guarded.base === 'read' ? 'local-write' : guarded.base
      // An opaque downgrade runs code this engine cannot see: path-token scoping
      // would understate it, so no parsed outside list is reported.
      const outside = kind === 'opaque' ? [] : scopeCheck(rest, inScope, tool)
      return { kind, why: `${program} with a mutating/executing flag`, outside }
    }
    return { kind: guarded.base, why: `${program} classified as ${guarded.base}`, outside: scopeCheck(rest, inScope, tool) }
  }

  if (program === 'git') return classifyGit(rest, inScope, tool)
  if (PACKAGE_MANAGERS.has(program)) return classifyPackageManager(program, rest, inScope, tool)
  if (DESTRUCTIVE_PROGRAMS.has(program)) {
    return { kind: 'destructive', why: `${program} removes or irreversibly overwrites data`, outside: scopeCheck(rest, inScope, tool) }
  }
  if (OPAQUE_PROGRAMS.has(program)) {
    return { kind: 'opaque', why: `${program} executes code this engine cannot inspect`, outside: [] }
  }
  if (EXTERNAL_PROGRAMS.has(program)) {
    // A URL argument is not a path, but a real local target still is: report
    // it so an allow rule cannot carry a write out of the sandbox.
    return { kind: 'external', why: `${program} reaches outside the machine/session boundary`, outside: localScopeCheck(rest, inScope, tool) }
  }
  if (LOCAL_WRITE_PROGRAMS.has(program)) {
    return { kind: 'local-write', why: `${program} writes through its path arguments`, outside: scopeCheck(rest, inScope, tool) }
  }
  if (REPO_EXEC_PROGRAMS.has(program)) {
    return { kind: 'repo-exec', why: `${program} runs the repository's own tooling`, outside: [] }
  }
  if (READ_PROGRAMS.has(program)) {
    // A script block is code, not an argument: `Where-Object { iex $input }`
    // must not ride the benign read label into an auto-approved escalation.
    if (scriptBlockExecutes(rest, tool)) {
      return { kind: 'opaque', why: `${program} carries a script block that can execute code`, outside: [] }
    }
    // A "read" that NAMES a path outside the workspace is still scope-checked:
    // several readers have an output/argument position (`uniq in out`,
    // `tree -o file`, `git log --output=…`) and cannot be told apart from a
    // plain read without per-program argument parsing. Reporting the path lets
    // the escalation gate refuse it (and keeps the sandbox baseline off it),
    // at the cost of one approval in the rare case the path was only an input.
    return { kind: 'read', why: `${program} only reads`, outside: scopeCheck(rest, inScope, tool) }
  }
  return { kind: 'unknown', why: `${program} is not in any capability table`, outside: [] }
}

/**
 * Out-of-scope path tokens of a writing statement.
 * @param rest - the argument text.
 * @param inScope - the scope predicate.
 * @returns the tokens that resolve outside the workspace ∪ granted roots.
 */
/**
 * LOCAL path tokens: absolute, home-relative or parent-relative spellings.
 * Remote ones (`https://…`, `host:path`, `git@host:path`) are deliberately
 * skipped: an external command's URL argument is not a write target, and
 * reporting it would block every network escalation.
 * @param rest - the argument text.
 * @param tool - shell dialect.
 * @returns the local path tokens.
 */
function localPathTokens(rest, tool = 'bash') {
  return pathTokens(rest, tool).filter((token) => {
    const bare = token.replace(/^["']+|["']+$/gu, '')
    // A drive-RELATIVE spelling (`D:evil`), a bare `.`/`..`, or a single
    // separator (current-drive root) is local too: the scope predicate cannot
    // prove it inside, so it must reach the check. URLs and `host:path` start
    // with a letter that is not a drive letter, so they stay excluded.
    return /^(?:[A-Za-z]:|\\\\|\\|\/|~|\.\.?($|[\\/]))/u.test(bare)
  })
}

/** Out-of-scope LOCAL path tokens (for commands whose other arguments are URLs). */
function localScopeCheck(rest, inScope, tool = 'bash') {
  return localPathTokens(rest, tool).filter((token) => !inScope(token))
}

function scopeCheck(rest, inScope, tool = 'bash') {
  const outside = []
  for (const token of pathTokens(rest, tool)) {
    if (!inScope(token)) outside.push(token)
  }
  return outside
}

/**
 * Whether a short-option cluster carries one of `letters` (`-aem` is
 * `-a -e -m`). Without a per-subcommand option table a value glued to a valued
 * option (`-mfix`) is indistinguishable from more options, so a hit there errs
 * toward opaque: one approval, never a silent bypass.
 * @param flags - the argument text.
 * @param letters - the option letters to look for.
 * @returns `true` when some cluster contains one of them.
 */
function shortClusterHas(flags, letters) {
  for (const match of flags.matchAll(/(^|[ \t])-([a-zA-Z]+)/g)) {
    if ([...match[2]].some((ch) => letters.includes(ch))) return true
  }
  return false
}

/**
 * git: the subcommand decides, then the flags can escalate the class.
 * @param rest - the argument text after `git`.
 * @param inScope - the scope predicate for path arguments.
 * @returns `{ kind, why, outside }`.
 */
function classifyGit(rest, inScope, tool = 'bash') {
  const subcommand = rest.trim().split(/[ \t]+/)[0]?.toLowerCase() ?? ''
  if (subcommand.length === 0) return { kind: 'read', why: 'git with no subcommand prints usage', outside: [] }
  // Flag guards match the DECODED text (`git status "-c" core.pager=sh` is the
  // same as the bare spelling); path scoping keeps the original `rest`.
  // EVERY -c counts, not just the first: `git status -c a=1 -c core.pager=sh`
  // would otherwise ride the benign first key into an auto-approved escalation.
  // `-c[ \t]*`: the value may be GLUED to the flag (`-ccore.pager=sh`), which git
  // accepts exactly like `-c core.pager=sh`.
  const flags = decodeArgumentText(rest, tool)
  // `--exec-path[=<dir>]` changes where git looks for its subcommands, so the
  // next `git-*` it spawns comes from that directory (the CLI twin of
  // core.exec-path). A bare `--exec-path` only prints the current value.
  if (/(^|[ \t])--exec-path(=|[ \t]+\S)/.test(flags)) {
    return { kind: 'opaque', why: 'git is told to load its subcommands from another directory (--exec-path)', outside: [] }
  }
  // `--config` is the long spelling of `-c` (both take `key=value`).
  // The key is captured up to '=': a subsection may hold ':' or '/' (the
  // conditional-include form 'includeif.gitdir:/x.path'), and truncating it
  // would classify a program-installing config as merely unknown.
  const injectedKeys = [...flags.matchAll(/(^|[ \t])(?:-c|--config)[ \t=]*([^ \t=]+)=/gi)].map((match) => match[2])
  // A `--config` value that is not `key=value` names an external config source
  // (a file) this engine cannot inspect: treat it as opaque, not as a read.
  for (const match of flags.matchAll(/(^|[ \t])--config[ \t=]+(\S+)/gi)) {
    if (!match[2].includes('=')) {
      return { kind: 'opaque', why: 'git --config names a config source this engine cannot inspect', outside: [] }
    }
  }
  // `--config-env key=ENVVAR` is the same injection with the value from the
  // environment; an unparsable form is treated as opaque rather than guessed.
  let configEnvInjects = false
  for (const match of flags.matchAll(/(^|[ \t])--config-env(?:[= \t]+)(\S*)/gi)) {
    const key = match[2].split('=')[0]
    if (key.length === 0 || GIT_CODE_CONFIG_KEYS.test(key)) configEnvInjects = true
  }
  if (configEnvInjects || injectedKeys.some((key) => GIT_CODE_CONFIG_KEYS.test(key)) || /ext::/.test(flags)) {
    // `-c key=value` installs configuration for THIS invocation: a hooks path,
    // editor, pager, fsmonitor, credential helper or shell alias makes git run
    // a program the engine cannot see (the program token still says "git").
    // `ext::` is the same class through the transport.
    return { kind: 'opaque', why: 'git is configured to run an external program (-c / --config-env / ext:: transport)', outside: [] }
  }
  if (subcommand === 'config') {
    // `--edit` / `-e` launches the configured editor on the config file (a
    // program run, not a plain write), same class as `-c core.editor=...`.
    if (/(^|[ \t])(--edit|-[a-zA-Z]*e)/.test(flags)) {
      return { kind: 'opaque', why: 'git config launches an editor (--edit / -e)', outside: [] }
    }
    // Some config keys install a command that later git calls run (fsmonitor,
    // hooks, pager, editor, ssh command, shell aliases, transport helpers):
    // that is code execution, not a plain write of a config file.
    const injectsKey = GIT_CODE_CONFIG_KEYS_INLINE.test(flags)
    const transport = /ext::/.test(flags)
    if (injectsKey || transport) {
      return { kind: 'opaque', why: 'git config installs a command that later git invocations execute', outside: [] }
    }
    // `-g` is the short spelling of --global (it writes the same user profile file).
    const system = /(^|[ \t])--system([ \t]|$)/.test(flags)
    const globalFlag = /(^|[ \t])(--global|-[a-zA-Z]*g)([ \t]|$)/.test(flags)
    const reads = /(^|[ \t])(--get|--get-all|--list|-l|--get-regexp)([ \t]|$)/.test(flags)
    // A READ first: `git config --global --get user.name` reads the profile
    // file, it does not write it (the target is only an input).
    // `--file/-f/--blob` names a path even when reading: report it so a read of
    // an out-of-scope file cannot ride the capability baseline out of the sandbox.
    if (reads) return { kind: 'read', why: 'git config reads configuration', outside: scopeCheck(rest, inScope, tool) }
    if (globalFlag || system) {
      const targets = []
      if (globalFlag) {
        targets.push(join(homedir(), '.gitconfig'))
        // git reads $XDG_CONFIG_HOME/git/config too, so report it when set.
        if (typeof process.env.XDG_CONFIG_HOME === 'string' && process.env.XDG_CONFIG_HOME.length > 0) {
          targets.push(join(process.env.XDG_CONFIG_HOME, 'git', 'config'))
        }
      }
      // --system writes the machine-wide file, NOT the user profile: reporting
      // the wrong target would let an allowed home directory authorize it.
      if (system) {
        targets.push(process.platform === 'win32'
          ? join(process.env.PROGRAMDATA ?? 'C:/ProgramData', 'Git', 'config')
          : '/etc/gitconfig')
      }
      return { kind: 'local-write', why: 'git config writes a config file outside the workspace', outside: [...new Set([...targets, ...scopeCheck(rest, inScope, tool)])] }
    }
    // `--file/-f/--blob` writes a caller-chosen path: scope-check it like any
    // other write target (this branch sits before the generic destructive flag
    // check so `-f` is read as --file, not --force).
    return { kind: 'local-write', why: 'git config writes the repository configuration', outside: scopeCheck(rest, inScope, tool) }
  }
  // A pager is a program git runs: `--paginate` anywhere, and `-p` only in the
  // LEADING global position (`git log -p` is the patch flag, not a pager).
  if (/(^|[ \t])--paginate([ \t=]|$)/.test(flags) || /^[ \t]*-p([ \t]|$)/.test(flags)) {
    return { kind: 'opaque', why: 'git would run a pager program (--paginate / -p)', outside: [] }
  }
  // Transport options naming a program: git spawns it as the pack service
  // (local or remote side), like `-c core.sshCommand`.
  if (/(^|[ \t])--(upload-pack|receive-pack|exec|send-pack)([= \t]|$)/.test(flags)) {
    return { kind: 'opaque', why: 'git would run a caller-named transport program (--upload-pack / --receive-pack / --exec)', outside: [] }
  }
  // Editor / interactive forms hand over to core.editor, sequence.editor or
  // an interactive prompt with shell escapes (`rebase -i`, `add -i`).
  // `--reedit-message` is `-C` plus the editor: it always opens it.
  const editorForm = /(^|[ \t])(--edit[-a-z]*|--interactive|--reedit|--reedit-message)([ \t=]|$)/.test(flags) || shortClusterHas(flags, 'ei')
  // Its short form is `-c` (lower case; `-C` reuses the message WITHOUT the editor).
  const reeditForm = subcommand === 'commit' && shortClusterHas(flags, 'c')
  const editorSubcommand = ['commit', 'merge', 'rebase', 'cherry-pick', 'revert', 'am', 'tag', 'add', 'pull', 'stash', 'notes'].includes(subcommand)
  // Signing runs the configured gpg/ssh program (`tag -s`, `commit -S`; note
  // commit's lower-case -s is only --signoff).
  // The key id may be GLUED to the short option (`-u<keyid>`, `-S<keyid>`).
  const signingForm = subcommand === 'tag'
    ? /(^|[ \t])(--sign|-s([ \t]|$)|-[a-zA-Z]*u|--local-user)/.test(flags)
    : /(^|[ \t])(-[a-zA-Z]*S|--gpg-sign)/.test(flags)
  // VERIFYING a signature runs the same configured program (`tag -v`,
  // `log --show-signature`, `rebase --verify-signatures`).
  const verifySignature = (subcommand === 'tag' && /(^|[ \t])(--verify|-v)([ \t]|$)/.test(flags))
    || (['log', 'show', 'whatchanged'].includes(subcommand) && /(^|[ \t])--show-signature([ \t]|$)/.test(flags))
    || /(^|[ \t])--verify-signatures([ \t]|$)/.test(flags)
  if (verifySignature) {
    return { kind: 'opaque', why: `git ${subcommand} verifies a signature by running a configured program`, outside: [] }
  }
  if ((subcommand === 'tag' || subcommand === 'commit' || subcommand === 'merge' || subcommand === 'cherry-pick' || subcommand === 'revert') && signingForm) {
    return { kind: 'opaque', why: `git ${subcommand} signs its output by running a configured program`, outside: [] }
  }
  if (editorSubcommand && (editorForm || reeditForm)) {
    return { kind: 'opaque', why: `git ${subcommand} opens an editor or interactive prompt`, outside: [] }
  }
  // `-p/--patch` opens the hunk menu: it can reach the editor and a `!` shell
  // escape, like `-i`. Restricted to the subcommands where `-p` means patch
  // (`git log -p` is the patch OUTPUT flag and stays a read).
  if (['add', 'commit', 'stash', 'restore', 'reset'].includes(subcommand) && (/(^|[ \t])--patch([ \t]|$)/.test(flags) || shortClusterHas(flags, 'p'))) {
    return { kind: 'opaque', why: `git ${subcommand} -p opens an interactive hunk menu`, outside: [] }
  }
  // These write subcommands open the editor when no message source is given:
  // that runs core.editor, a program this engine cannot see (the same reason
  // `tag -a` without -m is opaque). `--ff-only` merges without a commit.
  const messageSubcommand = ['commit', 'merge', 'revert', 'cherry-pick', 'notes', 'commit-tree'].includes(subcommand)
  const messageProvided = /(^|[ \t])(-m|--message|-F|--file|-C|--reuse-message|--fixup|--squash|--no-edit|--ff-only|--abort|--skip|--quit|--dry-run)([= \t]|$)/.test(flags) || shortClusterHas(flags, 'm') // '-am' glues the message flag into a cluster
  // `commit --squash` still opens the editor (to extend the squashed message),
  // unlike `--fixup` and unlike `merge --squash` (which makes no commit).
  const squashEdits = subcommand === 'commit' && /(^|[ \t])--squash([= \t]|$)/.test(flags)
  if (messageSubcommand && (!messageProvided || squashEdits)) {
    return { kind: 'opaque', why: `git ${subcommand} opens the editor for its message`, outside: [] }
  }
  if (subcommand === 'init' || subcommand === 'clone') {
    const tail = flags.replace(new RegExp(`^${subcommand}`, 'i'), '').trim()
    // --template copies the template's hooks/ into .git/hooks: later git
    // commands run them (the CLI twin of init.templateDir). clone takes the
    // long form only (its -t is not --template).
    const templateFlag = subcommand === 'init'
      ? /(^|[ \t])(--template([= \t]|$)|-[a-zA-Z]*t)/
      : /(^|[ \t])--template([= \t]|$)/
    if (templateFlag.test(tail)) {
      return { kind: 'opaque', why: `git ${subcommand} copies a template directory that can install hooks`, outside: [] }
    }
  }
  // Fold the subcommand's case for the pattern only: git accepts `git RESET`,
  // while the FLAGS after it stay case-sensitive.
  const foldedFlags = flags.replace(/^([ \t]*)([A-Za-z][A-Za-z0-9-]*)/, (_, lead, name) => lead + name.toLowerCase())
  // checkout/switch/mv accept the force flag AFTER the operand
  // (`git checkout main -f`, `git mv a b -f`): a literal adjacency test would miss it.
  if ((subcommand === 'checkout' || subcommand === 'switch' || subcommand === 'mv')
    && /(^|[ \t])(-[a-z]*f|--force)([ \t]|$)/i.test(flags.replace(new RegExp(`^${subcommand}`, 'i'), ''))) {
    return { kind: 'destructive', why: `git ${subcommand} --force discards or overwrites working-tree content`, outside: scopeCheck(rest, inScope, tool) }
  }
  // A quoted argument is a VALUE, not a flag: 'git commit -m "reset --hard"'
  // is a commit. Read subcommands are exempt as well: 'git log -D' is a
  // display option, not a deletion.
  // Judge the RAW text with quoted spans blanked: decoding first would strip
  // the quotes and expose the message text as if it were flags.
  const flagText = String(rest ?? '').replace(/'([^']*)'|"([^"]*)"/g, (_, single, double) => {
    const value = single ?? double ?? ''
    // Quoting does not change git's argument parsing: a quoted token that is
    // itself a flag ('"--hard"') still is one. Only values are neutralized.
    return /^[ \t]*-/.test(value) ? value : ' '
  })
  const foldedText = flagText.replace(/^([ \t]*)([A-Za-z][A-Za-z0-9-]*)/, (_, lead, name) => lead + name.toLowerCase())
  if ((!GIT_READ_SUBCOMMANDS.has(subcommand) && GIT_DESTRUCTIVE_PATTERN.test(foldedText))
    || GIT_DESTRUCTIVE_SUBCOMMAND.test(foldedFlags)) {
    return { kind: 'destructive', why: `git ${subcommand} with a destructive flag`, outside: scopeCheck(rest, inScope, tool) }
  }

  if (subcommand === 'branch' || subcommand === 'tag') {
    const tail = flags.replace(new RegExp(`^${subcommand}`, 'i'), '').trim()
    // `-Dfeature` / `-dv1` / `-mmsg` glue a value onto a short option: the
    // pure-flag shape below would otherwise call a delete or a move a listing.
    // No boundary after the short cluster: `-Dfeature` / `-dv1` glue their value.
    const deletes = /(^|[ \t])(-[a-zA-Z]*[Dd]|--delete([ \t]|$))/.test(tail)
    // '--edit-description' opens the editor on the branch description.
    if (subcommand === 'branch' && /(^|[ \t])--edit[-a-z]*([ \t=]|$)/.test(tail)) {
      return { kind: 'opaque', why: 'git branch opens an editor for its description', outside: [] }
    }
    // `tag -a` creates an annotated tag: it is a write, and without -m it opens
    // the editor for the message.
    const annotates = subcommand === 'tag' && /(^|[ \t])-[a-zA-Z]*a/.test(tail)
    if (annotates && !/(^|[ \t])(-[a-zA-Z]*m|--message)([ \t]|$)/.test(tail)) {
      return { kind: 'opaque', why: 'git tag -a opens the editor for the tag message', outside: [] }
    }
    const mutating = deletes || annotates || /(^|[ \t])(-[a-zA-Z]*(m|M|c|C|u|f)|--(force|move|copy|set-upstream-to|unset-upstream)([ \t]|$))/.test(tail)
    // A listing carries ONLY flags: a bare ref name means create/move/delete.
    // An explicit `-l/--list` makes it a listing even with a pattern argument.
    const tokens = tail.split(/[ \t]+/).filter((token) => token.length > 0)
    const listed = /(^|[ \t])(--list|-l)([ \t]|$)/.test(tail)
    const listing = !mutating && (listed || tokens.every((token) => token.startsWith('-')))
    if (listing) return { kind: 'read', why: `git ${subcommand} lists refs`, outside: [] }
    if (deletes) return { kind: 'destructive', why: `git ${subcommand} deletes refs`, outside: [] }
    return { kind: 'local-write', why: `git ${subcommand} creates or moves a ref`, outside: [] }
  }
  if (subcommand === 'rebase') {
    const tail = flags.replace(/^rebase/i, '').trim()
    // `-x/--exec <cmd>` runs a shell command once per commit: code this engine
    // cannot inspect (same reasoning as find -exec and sed's e command).
    // No boundary after `-x`: the command may be GLUED to the short option
    // (`-xrm main`), exactly like branch's `-Dfeature`.
    if (/(^|[ \t])(-[a-zA-Z]*x|--exec([ \t=]|$))/.test(tail)) {
      return { kind: 'opaque', why: 'git rebase --exec runs arbitrary commands', outside: [] }
    }
    // `rebase --continue` reopens the editor for the commit message unless
    // --no-edit is given (the other --continue forms go through the message guard).
    if (/(^|[ \t])--continue([ \t]|$)/.test(tail) && !/(^|[ \t])--no-edit([ \t]|$)/.test(tail)) {
      return { kind: 'opaque', why: 'git rebase --continue opens the editor for the commit message', outside: [] }
    }
  }
  if (subcommand === 'submodule') {
    const tail = flags.replace(/^submodule/i, '').trim()
    const action = tail.split(/[ \t]+/)[0]?.toLowerCase() ?? ''
    if (action === 'foreach') return { kind: 'opaque', why: 'git submodule foreach runs a shell command per submodule', outside: [] }
    // `update` clones/fetches the recorded commits even without --remote.
    if (action === 'add' || action === 'update' || action === 'clone') {
      return { kind: 'external', why: 'git submodule fetches from a remote repository', outside: [] }
    }
    if (action === '' || action === 'status' || action === 'summary') {
      return { kind: 'read', why: 'git submodule lists state', outside: [] }
    }
    // `deinit -f` wipes the submodule's working tree.
    if (action === 'deinit' && /(^|[ \t])-f([ \t]|$)/.test(tail)) {
      return { kind: 'destructive', why: 'git submodule deinit -f removes the submodule working tree', outside: [] }
    }
  }
  if (subcommand === 'maintenance') {
    const action = flags.replace(/^maintenance/i, '').trim().split(/[ \t]+/)[0]?.toLowerCase() ?? ''
    if (action === '') return { kind: 'read', why: 'git maintenance with no action prints usage', outside: [] }
    // start/stop write the system scheduler, register/unregister rewrite the
    // user's global config, run executes the tasks now.
    if (action === 'start' || action === 'stop' || action === 'run' || action === 'register' || action === 'unregister') {
      return { kind: 'opaque', why: `git maintenance ${action} changes system scheduler state or runs tasks`, outside: [] }
    }
    if (action === 'status' || action === 'is-enabled') {
      return { kind: 'read', why: 'git maintenance reports scheduler state', outside: [] }
    }
  }
  if (subcommand === 'stash') {
    const tail = flags.replace(/^stash/i, '').trim()
    if (/^(list|show)([ \t]|$)/.test(tail)) return { kind: 'read', why: 'git stash lists entries', outside: scopeCheck(rest, inScope, tool) }
    // A bare `git stash` is `stash push`: it writes a stash entry AND resets the
    // working tree, so it is a mutation (the empty tail is not a listing).
    // drop/clear discard uncommitted work; pop/apply can overwrite working-tree
    // files. None of them is a plain local write.
    if (/^(drop|clear|pop|apply)([ \t]|$)/.test(tail)) return { kind: 'destructive', why: 'git stash discards or overwrites uncommitted work', outside: scopeCheck(rest, inScope, tool) }
    // 'stash push -- <path>' resets the named paths' working-tree changes: the
    // pathspec is a write target and must clear the scope rail like checkout's.
    return { kind: 'local-write', why: 'git stash mutates the local repository', outside: scopeCheck(rest, inScope, tool) }
  }
  if (subcommand === 'worktree') {
    const tail = flags.replace(/^worktree/i, '').trim()
    if (/^list([ \t]|$)/.test(tail)) return { kind: 'read', why: 'git worktree list only reads', outside: [] }
    // remove/prune delete a whole working tree; move relocates it.
    if (/^(remove|prune|move)([ \t]|$)/.test(tail)) return { kind: 'destructive', why: `git worktree ${tail.split(/[ \t]+/)[0]} deletes or moves a working tree`, outside: scopeCheck(rest, inScope, tool) }
  }
  if (subcommand === 'checkout') {
    // `git checkout <branch>` moves HEAD (local-write), but the pathspec
    // forms discard working-tree changes irreversibly: `checkout .`,
    // `checkout ..`, `checkout -- <path>`, `checkout <tree-ish> -- <path>`,
    // and the interactive `checkout -p`.
    const tail = flags.replace(/^checkout/i, '').trim()
    // `--ours` / `--theirs` / `--conflict` re-materialize a merge stage over the
    // working-tree file, exactly like `git restore` does (same destructive class).
    const discard = /^(\.\.?([ \t]|$)|--([ \t]|$)|--(patch|force)([ \t]|$)|--pathspec-from-file([= \t]|$)|-[a-z]*[pf]([ \t]|$))/i.test(tail)
      || /[ \t]--([ \t]|$)/.test(tail)
      || /(^|[ \t])--(ours|theirs|conflict)([= \t]|$)/.test(tail)
    // `git checkout <tree-ish> <path>` (no `--`) overwrites that path from the
    // tree: a SECOND positional argument is always a pathspec, because checkout
    // takes at most one ref. The value of -b/-B/--orphan is not positional.
    const tokens = tail.split(/[ \t]+/).filter((token) => token.length > 0)
    const positionalsOf = (list) => {
      const found = []
      let creating = false
      for (let index = 0; index < list.length; index += 1) {
        const token = list[index]
        if (token === '-b' || token === '-B' || token === '--orphan') {
          creating = true
          index += 1 // its value is the new branch name
          continue
        }
        if (/^-(b|B)\S/u.test(token) || /^--orphan=./u.test(token)) {
          creating = true // glued value: a following positional is the start point
          continue
        }
        if (token.startsWith('-')) continue
        // After a create form the first positional is the start point (a ref),
        // not a pathspec: 'checkout -b new origin/main' switches branches.
        if (creating) { creating = false; continue }
        found.push(token)
      }
      return found
    }
    const positionals = positionalsOf(tokens)
    const treeOverwrite = positionals.length >= 2
    // `git checkout <file>` (no `./`, no `--`) discards that file's working
    // changes exactly like the explicit pathspec form: a token carrying a file
    // extension or a backslash separator is a path, not a branch name.
    // A dot followed by digits is a version-like ref (`v1.2.3`, `release-1.2`),
    // not a file extension, so it stays a branch switch.
    // Judged on the RAW text: the decoded form of `D:\file` is `D:file`
    // (bash eats the backslash), which would stop looking like a path.
    const rawTail = rest.replace(/^checkout/i, '').trim()
    // Same skip of -b/-B/--orphan values as the positional scan above: a new
    // branch NAMED `feature.foo` is not a pathspec.
    const rawTokens = rawTail.split(/[ \t]+/).filter((token) => token.length > 0)
    const rawPositionals = positionalsOf(rawTokens)
    // A quoted path is still a path: "notes.md" discards exactly like
    // notes.md. Strip the outer quotes before the shape test (the raw text
    // keeps its backslashes, so it is not decoded).
    const pathLike = rawPositionals.some((token) => bashBraceMembers(token, tool).members.some((member) => {
      const bare = member.replace(/^["']+|["']+$/g, '')
      return bare.startsWith('.') || bare.includes('/') || bare.includes('\\') || /\.[A-Za-z][A-Za-z0-9]*$/.test(bare)
    }))
    if (discard || treeOverwrite || pathLike) return { kind: 'destructive', why: 'git checkout discards working-tree changes for the named pathspec', outside: scopeCheck(rest, inScope, tool) }
    // fall through: branch switching stays local-write via the table
  }
  if (subcommand === 'symbolic-ref') {
    const tail = flags.replace(/^symbolic-ref/i, '').trim()
    // `-d` deletes the ref, exactly like the long `--delete` caught above.
    if (/(^|[ \t])-[a-zA-Z]*d([ \t]|$)/.test(tail)) {
      return { kind: 'destructive', why: 'git symbolic-ref -d deletes a ref', outside: [] }
    }
    // Query forms (`symbolic-ref HEAD`, `--short`, `-q`) only read; a second
    // positional argument writes the ref (the --delete form is caught above).
    const positional = tail.split(/[ \t]+/).filter((token) => token.length > 0 && !token.startsWith('-'))
    if (positional.length < 2) return { kind: 'read', why: 'git symbolic-ref queries a ref', outside: [] }
  }
  if (subcommand === 'apply' || subcommand === 'am') {
    // The write targets are named INSIDE the patch (`--- a/../../etc/x`), which
    // the path-token scope check cannot see: no capability-class shortcut.
    return { kind: 'opaque', why: `git ${subcommand} writes paths named inside the patch`, outside: [] }
  }
  if (subcommand === 'rm') {
    return { kind: 'destructive', why: 'git rm removes tracked files from the working tree', outside: scopeCheck(rest, inScope, tool) }
  }
  if (subcommand === 'restore') {
    // `git restore <pathspec>` overwrites working-tree files from the index
    // or a source tree — irreversible. Only a --staged-only invocation
    // (no --worktree) merely unstages.
    const tail = flags.replace(/^restore/i, '').trim()
    if (tail.length === 0) return { kind: 'read', why: 'git restore prints usage', outside: [] }
    const stagedOnly = /(^|[ \t])(--staged|-S)([ \t]|$)/.test(tail) && !/(^|[ \t])(--worktree|-W)([ \t]|$)/.test(tail)
    if (stagedOnly) return { kind: 'local-write', why: 'git restore --staged only unstages', outside: scopeCheck(rest, inScope, tool) }
    return { kind: 'destructive', why: 'git restore overwrites working-tree files irreversibly', outside: scopeCheck(rest, inScope, tool) }
  }
  if (subcommand === 'remote' && /^remote([ \t]+(-v|--verbose))?[ \t]*$/.test(flags)) {
    return { kind: 'read', why: 'git remote lists remotes', outside: [] }
  }
  if (GIT_EXTERNAL_SUBCOMMANDS.has(subcommand)) {
    return { kind: 'external', why: `git ${subcommand} reaches the network or published history`, outside: localScopeCheck(rest, inScope, tool) }
  }
  if (GIT_READ_SUBCOMMANDS.has(subcommand)) {
    // `git help -w` launches the configured web browser.
    if (subcommand === 'help' && /(^|[ \t])(-w|--web)([ \t]|$)/.test(flags)) {
      return { kind: 'opaque', why: 'git help -w launches a browser program', outside: [] }
    }
    // `git grep -O<pager>` / `--open-files-in-pager` makes git run the pager
    // value through the shell — a "read" that loads a program.
    if (/(^|[ \t])-O\S*/.test(flags) || /(^|[ \t])--open-files-in-pager([ \t]|=|$)/.test(flags)) {
      return { kind: 'opaque', why: 'git would run a pager as a program (-O / --open-files-in-pager)', outside: [] }
    }
    // `git cat-file --textconv/--filters` runs the diff/textconv driver named in
    // .gitattributes (repository-controlled program), like the pager above.
    // `--ext-diff` runs the external diff driver named in .gitattributes;
    // `--batch-command` / `--batch-checkout` read commands from stdin that can
    // write working-tree paths this engine never sees.
    if (/(^|[ \t])(--(textconv|filters|ext-diff)|--batch-(command|checkout))([ \t=]|$)/.test(flags)) {
      return { kind: 'opaque', why: 'git would run a textconv/filter/ext-diff program (--textconv / --filters / --ext-diff)', outside: [] }
    }
    // `git log --output=<file>` and friends name a path even though the
    // subcommand reads: report it so the escalation gate can refuse.
    return { kind: 'read', why: `git ${subcommand} reads`, outside: scopeCheck(rest, inScope, tool) }
  }
  if (subcommand === 'update-ref') {
    const tail = flags.replace(/^update-ref/i, '').trim()
    // `--stdin` carries ref updates (including deletions) this engine cannot see.
    if (/(^|[ \t])--stdin([ \t]|$)/.test(tail)) {
      return { kind: 'opaque', why: 'git update-ref --stdin takes unseen ref commands', outside: [] }
    }
    if (/(^|[ \t])-[a-zA-Z]*d([ \t]|$)/.test(tail)) {
      return { kind: 'destructive', why: 'git update-ref -d deletes a ref', outside: [] }
    }
  }
  if (GIT_LOCAL_WRITE_SUBCOMMANDS.has(subcommand)) {
    return { kind: 'local-write', why: `git ${subcommand} mutates the local repository`, outside: scopeCheck(rest, inScope, tool) }
  }
  return { kind: 'unknown', why: `git ${subcommand} is neither a known read nor a known local mutation`, outside: [] }
}

/**
 * Package managers: classify by subcommand. Unknown subcommands stay `unknown`
 * so a new package-manager feature can never be auto-approved by accident.
 * @param program - the package-manager program name.
 * @param rest - the argument text after the program.
 * @returns `{ kind, why, outside }`.
 */
function classifyPackageManager(program, rest, inScope, tool = 'bash') {
  const subcommand = rest.trim().split(/[ \t]+/)[0]?.toLowerCase() ?? ''
  if (subcommand.length === 0) return { kind: 'read', why: `${program} with no subcommand prints usage`, outside: [] }
  // EVERY branch reports the statement's own path tokens: a runner's extra
  // arguments (`pnpm test -- --save -- C:/outside`) are passed through to
  // what actually executes, so the escalation rails must see an out-of-scope
  // one even when the statement ends up inside a container whose effective
  // class is the (benign) body's.
  const outside = scopeCheck(rest, inScope, tool)
  if (PM_READ_SUBCOMMANDS.has(subcommand)) {
    return { kind: 'read', why: `${program} ${subcommand} only reads`, outside }
  }
  if (PM_LOCAL_SUBCOMMANDS.has(subcommand)) {
    return { kind: 'repo-exec', why: `${program} ${subcommand} runs the repository's own tooling`, outside }
  }
  if (PM_EXTERNAL_SUBCOMMANDS.has(subcommand)) {
    return { kind: 'external', why: `${program} ${subcommand} installs, publishes or otherwise reaches the network`, outside }
  }
  return { kind: 'unknown', why: `${program} ${subcommand} is not a known subcommand`, outside }
}
