/**
 * Command allow-list rule engine for DSH shell tools (`bash`, `pwsh`).
 *
 * A rule binds an optional tool name to a command `pattern` and an action; the
 * LAST matching rule wins. The pattern is an opencode/Claude-Code style glob
 * over the whole normalized statement (`git *`, `git status*`, `rm -rf *`).
 *
 * A compound command is split into statements first (command-structure.mjs)
 * and each statement is judged on its own, so `pattern: 'git status*'` allows
 * `git status && git push` only for the first half. Program spelling is
 * normalized away BEFORE matching: the statement's first token is reduced to
 * its bare program name (quotes, directory part and Windows launcher suffixes
 * stripped), so `pattern: 'git *'` also matches
 * `"C:\Program Files\Git\git.exe" status`. The program token is matched
 * case-insensitively on both sides on Windows only (pattern and statement fold
 * it there; POSIX is case-sensitive); argument case is always significant, so
 * `git branch -d *` never matches `git branch -D`.
 *
 * A DENY/ASK rule is a prohibition, so it also matches equivalent spellings
 * of the statement: the quote-decoded text, every bash brace member combination,
 * and any glob spelling whose expansion could equal the pattern (intersection).
 * An ALLOW rule is a grant: it matches the literal text or its deterministic
 * quote-decoded spelling, never an expansion the user did not name.
 *
 * Actions:
 *   - `allow` — run without the approval prompt, and a sandbox ESCALATION
 *     (the retry that would run the command outside the sandbox, e.g. with
 *     `danger-full-access`) for this shape is auto-approved too. One grant,
 *     one meaning: the paths a rule cannot override (unresolved structures,
 *     out-of-scope writes, noRead targets) stay gated by the decision engine.
 *   - `ask`   — force the approval prompt.
 *   - `deny`  — block the command.
 *
 * Vocabulary:
 *   - tool     — optional shell tool the rule applies to (`bash`, `pwsh`).
 *                Omitted ⇒ applies to every shell tool.
 *   - pattern  — whole-statement glob; `*` matches any run of characters,
 *                `?` exactly one. Everything else is literal.
 *
 * This module is pure and side-effect free so it can be unit-tested without a
 * running dsh / cordis context.
 *
 * @module dsh-sandbox-allowlist/command-rules
 */

import { bashBraceVariants, decodeArgumentText } from './command-classes.mjs'
import { splitCommandSegments } from './command-structure.mjs'

/** The shell tools this allow-list operates on. */
export const SHELL_TOOLS = ['bash', 'pwsh']

/** Valid rule actions. */
export const COMMAND_ACTIONS = ['allow', 'ask', 'deny']

/** How an escalation may be auto-approved (settings `commands.escalation`).
 * A value outside this list (an older config, a typo) falls back to
 * 'capability' where it is read. */
export const ESCALATION_MODES = ['capability', 'never']

/** Default escalation mode: benign capability classes plus explicit grants. */
export const DEFAULT_ESCALATION_MODE = 'capability'

/** Windows folds case for program names and command text; POSIX does not. */
const CASE_INSENSITIVE = process.platform === 'win32'

const ACTION_SET = new Set(COMMAND_ACTIONS)

/**
 * Whether one argument is a stable literal prefix a rule may be suggested
 * from: no glob, no bash brace expansion, not a flag.
 * @param firstArg - the first argument token.
 * @returns true when a rule suggestion may use it.
 */
export function ruleArgStable(firstArg) {
  const value = typeof firstArg === 'string' ? firstArg : ''
  // A glob cannot be expressed literally by a glob rule (suggesting it would
  // WIDEN the command), so propose nothing.
  if (/[*?]/.test(value)) return false
  // A flag-first command has no narrow prefix to propose: 'rm*' / 'git*'
  // would authorize every shape of the program, not the blocked one.
  if (value.startsWith('-')) return false
  // bash expands braces before running: the literal spelling never matches.
  if (/\{[^{}]*(,|\.\.)[^{}]*\}/.test(value.replace(/'[^']*'|"[^"]*"/g, ''))) return false
  return true
}

/** Cap on the variants one statement may produce (quotes + brace members). */
const VARIANT_CAP = 256

/** bash reserved words and wrapper programs that run the rest as a command. */
const BASH_WRAPPER_HEADS = new Set([
  'if', 'then', 'elif', 'else', 'fi', 'for', 'while', 'until', 'do', 'done',
  'case', 'esac', 'select', 'function', 'time', 'command', 'builtin', 'exec',
  'nohup', 'env', 'sudo', 'timeout', 'nice', 'setsid', 'stdbuf', 'xargs', 'eval', 'coproc', 'case',
  '!', '{', '}', '(', ')',
])

/** Options of wrapper programs that consume the next token as their value. */
const WRAPPER_OPTION_VALUES = {
  sudo: new Set(['-u', '--user', '-g', '--group', '-p', '--prompt', '-C', '--close-from', '-h', '--host', '-r', '--role', '-t', '--type', '-T', '--command-timeout', '-U', '--other-user', '-D', '--chdir', '-R', '--chroot']),
  env: new Set(['-u', '--unset', '-C', '--chdir']),
  time: new Set(['-f', '--format', '-o', '--output']),
  exec: new Set(['-a']),
  // Empty (not missing): the option parser must still skip their flags.
  command: new Set(),
  builtin: new Set(),
  coproc: new Set(['-v', '--name']),
  setsid: new Set(),
  nohup: new Set(),
  timeout: new Set(['-s', '--signal', '-k', '--kill-after']),
  nice: new Set(['-n', '--adjustment']),
  stdbuf: new Set(['-i', '-o', '-e', '--input', '--output', '--error']),
  xargs: new Set(['-a', '--arg-file', '-d', '--delimiter', '-E', '-I', '--replace', '-L', '--max-lines', '-n', '--max-args', '-P', '--max-procs', '-s', '--max-chars', '--process-slot-var']),
}

/** Positional arguments a wrapper takes before the command it runs. */
const WRAPPER_POSITIONAL = { timeout: 1 }

/**
 * Spellings of one statement with leading bash wrapper words (and FOO=bar
 * assignments) removed, so a deny rule still sees the command they run.
 * @param text - the normalized statement.
 * @returns the progressively stripped spellings (empty when nothing strips).
 */
export function wrapperStripped(text) {
  const stripped = []
  const seenSplits = new Set()
  let rest = String(text).trim()
  let values
  let pending = 0
  for (;;) {
    const assignment = /^[A-Za-z_][A-Za-z0-9_]*=[^ \t]*[ \t]+/u.exec(rest)
    if (assignment !== null) {
      rest = rest.slice(assignment[0].length)
      if (rest.length > 0) stripped.push(rest)
      continue
    }
    // A wrapper positional (timeout DURATION) sits between the options and
    // the command: skip it so the command stays visible.
    if (pending > 0 && rest.length > 0 && !rest.startsWith('-')) {
      const positional = /^[^ \t]+[ \t]*/u.exec(rest)
      if (positional !== null) {
        rest = rest.slice(positional[0].length)
        pending -= 1
        if (rest.length === 0) break
        stripped.push(rest)
        continue
      }
    }
    // A case arm left over after '|' segmentation ('y) cmd'): the pattern
    // list ends at ')', and what follows is the command.
    const casePattern = /^[^ \t)]*\)[ \t]*/u.exec(rest)
    if (casePattern !== null && !rest.startsWith(')')) {
      rest = rest.slice(casePattern[0].length)
      if (rest.length === 0) break
      stripped.push(rest)
      continue
    }
    const word = /^([A-Za-z_][A-Za-z0-9_-]*)(?:[ \t]+|$)/u.exec(rest)
    // Grouping punctuation may be glued to the command: "(rm -rf x)".
    const punct = /^([{}!()])[ \t]*/u.exec(rest)
    const name = word !== null ? word[1].toLowerCase() : punct !== null ? punct[1] : null
    if (name === null || !BASH_WRAPPER_HEADS.has(name)) {
      // A function definition prefix ("f() {") runs its body as a command.
      const functionDef = /^[A-Za-z_][A-Za-z0-9_]*\(\)[ \t]*\{?[ \t]*/u.exec(rest)
      if (functionDef !== null) {
        rest = rest.slice(functionDef[0].length)
        if (rest.length === 0) break
        stripped.push(rest)
        continue
      }
      // A non-wrapper word only stops the strip; a pending wrapper
      // positional still needs its options handled below.
      if (pending === 0 && values === undefined) break
    } else {
      rest = rest.slice(word !== null ? word[0].length : punct[0].length)
      values = WRAPPER_OPTION_VALUES[name]
      pending = WRAPPER_POSITIONAL[name] ?? 0
      // 'function f { ... }' (keyword form): strip the name and brace.
      if (name === 'function') {
        const declared = /^[A-Za-z_][A-Za-z0-9_-]*[ \t]*(?:\(\))?[ \t]*\{?[ \t]*/u.exec(rest)
        if (declared !== null) {
          rest = rest.slice(declared[0].length)
          if (rest.length === 0) break
          stripped.push(rest)
          continue
        }
      }
      // 'coproc NAME cmd': the name is a positional, not the program.
      if (name === 'coproc') {
        const named = /^[A-Za-z_][A-Za-z0-9_]*[ \t]+(.+)$/u.exec(rest)
        if (named !== null) stripped.push(named[1])
      }
      // A case arm runs the commands after "pattern)".
      if (name === 'case') {
        const close = rest.indexOf(')')
        if (close !== -1) {
          rest = rest.slice(close + 1).trimStart()
          if (rest.length === 0) break
          stripped.push(rest)
          continue
        }
      }
      if (rest.length === 0) break
      stripped.push(rest)
      // eval re-parses its argument as a command line.
      if (name === 'eval') {
        const evaluated = decodeArgumentText(rest, 'bash').trim()
        if (evaluated.length > 0 && evaluated !== rest) stripped.push(evaluated, ...wrapperStripped(evaluated))
      }
      continue
    }
    // Skip a wrapper's own options (and the values they consume) so the
    // command it runs is what remains: 'sudo -u root rm x' still shows 'rm x'.
    const option = values === undefined ? null : /^(-{1,2}[^ \t]+)([ \t]+|$)/u.exec(rest)
    if (option === null) break
    rest = rest.slice(option[0].length)
    // env -S re-splits its argument into a real command line: keep what it
    // runs visible instead of consuming it as one opaque option value. The
    // argument may be glued (-SCMD), attached with = (--split-string=CMD),
    // or ride a short option cluster (-iSCMD): parse the cluster in order,
    // and stop at a value-taking short option before S (its value wins).
    let split = null
    let valueTaken = false
    const longSplit = /^--split-string(?:=(.*))?$/u.exec(option[1])
    if (longSplit !== null) split = longSplit[1] ?? ''
    else if (/^-[^-]/u.test(option[1])) {
      const cluster = option[1].slice(1)
      const shortValues = new Set([...(values ?? [])].filter((entry) => /^-[A-Za-z]$/u.test(entry)).map((entry) => entry[1]))
      for (let index = 0; index < cluster.length; index += 1) {
        const ch = cluster[index]
        if (ch === 'S') { split = cluster.slice(index + 1); break }
        if (shortValues.has(ch)) {
          if (index === cluster.length - 1 && rest.length > 0) {
            const value = /^[^ \t]+[ \t]*/u.exec(rest)
            if (value !== null) { rest = rest.slice(value[0].length); valueTaken = true }
          }
          break
        }
      }
    }
    if (split !== null) {
      const attached = split.length > 0 ? split + (rest.length > 0 ? ' ' + rest : '') : rest
      const line = decodeArgumentText(attached, 'bash').trim()
      if (line.length > 0) {
        stripped.push(line)
        // Continue inside THIS wrapper context so the option table still
        // applies to the re-split line (env -S "-u FOO whoami").
        if (!seenSplits.has(line)) {
          seenSplits.add(line)
          rest = line
          continue
        }
      }
      break
    }
    if (!valueTaken && values.has(option[1]) && rest.length > 0) {
      const value = /^[^ \t]+[ \t]*/u.exec(rest)
      if (value !== null) rest = rest.slice(value[0].length)
    }
    // An unknown option may still take a value: expose what follows it too,
    // or 'sudo -Z label rm x' never shows 'rm x' (deny would silently miss).
    if (!valueTaken && !values.has(option[1])) {
      const skipped = /^[^ \t]+[ \t]*/u.exec(rest)
      if (skipped !== null) {
        const after = rest.slice(skipped[0].length)
        if (after.length > 0) stripped.push(after)
      }
    }
    if (rest.length === 0) break
    stripped.push(rest)
  }
  return stripped
}

/**
 * Spellings one statement can take before the shell runs it: the literal text,
 * its quote-decoded form, and (bash) every brace member combination. Used only
 * to widen deny/ask matching; allow rules keep matching the literal text so a
 * grant never covers a shape the user did not write.
 * @param descriptor - the statement descriptor.
 * @param tool - the shell tool.
 * @returns the quote-decoded spelling and the variant texts (literal first).
 */
function statementVariants(descriptor, tool) {
  const variants = [descriptor.normalized]
  const decoded = normalizeCommand(decodeArgumentText(descriptor.normalized, tool))
  if (decoded.length > 0 && !variants.includes(decoded)) variants.push(decoded)
  // The program token may hide its real name behind shell escapes ('r\m'),
  // which program normalization already reduced: decode the RAW text as one
  // more spelling so a deny rule naming the real program still applies.
  const rawDecoded = normalizeCommand(decodeArgumentText(descriptor.text ?? '', tool))
  if (rawDecoded.length > 0 && !variants.includes(rawDecoded)) variants.push(rawDecoded)
  // A script block (pwsh "ForEach-Object { cmd }", bash "f() { cmd; }") runs
  // its body: judge the inner command text too, innermost included.
  const addBlocks = (text, depth) => {
    if (depth > 8) return
    // One linear, quote-aware pass: braces inside quotes are text (a commit
    // message is not a script), and each open brace pairs with its own close.
    const stack = []
    const bodies = []
    // The dialect's escape character also hides braces ('\{' is literal),
    // and a pwsh backtick before a quote must not open a string.
    const escape = tool === 'pwsh' ? '\u0060' : '\\'
    let quote = null
    for (let i = 0; i < text.length; i += 1) {
      const ch = text[i]
      if (quote !== null) {
        if (ch === escape && quote !== "'") { i += 1; continue }
        if (ch === quote) quote = null
        continue
      }
      if (ch === '"' || ch === "'") { quote = ch; continue }
      if (ch === escape) { i += 1; continue }
      if (ch === '{') stack.push(i)
      else if (ch === '}' && stack.length > 0) bodies.push(text.slice(stack.pop() + 1, i).trim())
    }
    for (const body of bodies) {
      if (body.length === 0 || variants.length >= VARIANT_CAP) continue
      // A block may hold several statements ('Get-Date; Remove-Item x'):
      // split it, or the first benign program masks the rest.
      for (const segment of splitCommandSegments(body, tool)) {
        // The program token must be folded like any statement's, or a
        // case-sensitive deny rule misses 'Remove-Item ...'.
        const normalizedBody = describeStatement(segment).normalized
        for (const candidate of [segment, normalizedBody]) {
          if (candidate.length === 0 || variants.includes(candidate) || variants.length >= VARIANT_CAP) continue
          variants.push(candidate)
          addBlocks(candidate, depth + 1)
        }
      }
    }
  }
  addBlocks(descriptor.normalized, 0)
  if (tool !== 'bash') return { decoded, variants }
  for (const base of [...variants]) {
    for (const expanded of bashBraceVariants(base, tool).variants) {
      if (variants.includes(expanded)) continue
      variants.push(expanded)
      if (variants.length >= VARIANT_CAP) return { decoded, variants }
    }
  }
  // A wrapper word (then/do/!/command/...) runs the rest as a command: a deny
  // rule must still see it.
  for (const base of [...variants]) {
    for (const bare of wrapperStripped(base)) {
      if (variants.includes(bare)) continue
      variants.push(bare)
      addBlocks(bare, 0)
      if (variants.length >= VARIANT_CAP) return { decoded, variants }
    }
  }
  return { decoded, variants }
}

/**
 * Tokens of one glob text. 'classes' enables shell bracket classes (the
 * command side); rule patterns only give '*' and '?' special meaning.
 * @param text - the glob text.
 * @param classes - whether '[...]' is a character class.
 * @returns the token list.
 */
function globTokens(text, classes) {
  const tokens = []
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]
    if (ch === '*') tokens.push({ kind: 'star' })
    else if (ch === '?') tokens.push({ kind: 'any' })
    else if (classes && ch === '[') {
      const parsed = bracketAt(text, i)
      if (parsed === null) tokens.push({ kind: 'literal', ch })
      else { tokens.push(parsed.token); i = parsed.end }
    } else tokens.push({ kind: 'literal', ch })
  }
  return tokens
}

/**
 * Parse one shell bracket class at 'start'.
 * @param text - the glob text.
 * @param start - index of '['.
 * @returns the class token and the index of its closing ']', or null.
 */
function bracketAt(text, start) {
  let index = start + 1
  let negated = false
  if (text[index] === '!' || text[index] === '^') { negated = true; index += 1 }
  if (text[index] === ']') index += 1
  const close = text.indexOf(']', index)
  if (close === -1) return null
  const ranges = []
  const body = text.slice(index, close)
  for (let i = 0; i < body.length; i += 1) {
    if (body[i + 1] === '-' && i + 2 < body.length) { ranges.push([body[i], body[i + 2]]); i += 2 }
    else ranges.push([body[i], body[i]])
  }
  return { token: { kind: 'class', negated, ranges }, end: close }
}

/**
 * Whether one token can consume one character.
 * @param token - a glob token.
 * @param ch - the character.
 * @returns true when it matches.
 */
function tokenAccepts(token, ch) {
  if (token.kind === 'any') return true
  if (token.kind === 'literal') return token.ch === ch
  const inside = token.ranges.some(([lo, hi]) => ch >= lo && ch <= hi)
  return token.negated ? !inside : inside
}

/**
 * Whether two consuming tokens can match the same character.
 * @param left - a glob token.
 * @param right - another glob token.
 * @returns true when their character sets overlap.
 */
function tokensOverlap(left, right) {
  if (left.kind === 'any' || right.kind === 'any') return true
  if (left.kind === 'literal') return tokenAccepts(right, left.ch)
  if (right.kind === 'literal') return tokenAccepts(left, right.ch)
  // Two classes: assume an overlap when either is negated (conservative).
  if (left.negated || right.negated) return true
  return left.ranges.some(([lo1, hi1]) => right.ranges.some(([lo2, hi2]) => lo1 <= hi2 && lo2 <= hi1))
}

/**
 * Whether two glob texts can match the same string (language intersection).
 * Used to decide whether a command's glob spelling could expand to a shape a
 * deny/ask rule names.
 * @param leftText - the command-side text (bracket classes understood).
 * @param rightText - the rule-side pattern ('*' / '?' only).
 * @returns true when some string matches both.
 */
export function globIntersects(leftText, rightText) {
  const left = globTokens(leftText, true)
  const right = globTokens(rightText, false)
  const seen = new Set()
  const queue = [[0, 0]]
  while (queue.length > 0) {
    const [i, j] = queue.pop()
    if (i === left.length && j === right.length) return true
    const key = i + ':' + j
    if (seen.has(key)) continue
    seen.add(key)
    const a = left[i]
    const b = right[j]
    if (a !== undefined && a.kind === 'star') queue.push([i + 1, j])
    if (b !== undefined && b.kind === 'star') queue.push([i, j + 1])
    if (a === undefined || b === undefined) continue
    if (a.kind === 'star' && b.kind === 'star') continue
    if (a.kind === 'star') queue.push([i, j + 1])
    else if (b.kind === 'star') queue.push([i + 1, j])
    else if (tokensOverlap(a, b)) queue.push([i + 1, j + 1])
  }
  return false
}

/**
 * Normalize a raw command string for matching: trim and collapse runs of
 * whitespace so `  git  status  ` and `git status` agree. Internal argument
 * spacing is collapsed too (double spaces between args are treated as one),
 * matching how a shell tokenizes whitespace-separated arguments. Quote
 * characters and their whitespace are preserved as-is — they are part of the
 * literal command text. CASE IS PRESERVED: the program token is case-folded
 * separately (see {@link normalizeProgram}), while arguments keep their
 * original spelling because flag case is semantic (`git branch -d` does not
 * delete, `-D` does; `sort -o` writes, `-O` does not).
 * @param command - the raw command string.
 * @returns the whitespace-collapsed command, or `''` when input is not a
 *   non-empty string.
 */
export function normalizeCommand(command) {
  if (typeof command !== 'string') return ''
  const trimmed = command.trim()
  if (trimmed.length === 0) return ''
  return trimmed.replace(/[ \t]+/gu, ' ')
}

/**
 * Reduce a program token to its comparable form: surrounding quotes removed,
 * directory part dropped, a Windows launcher suffix (`.exe`, `.cmd`, `.bat`,
 * `.ps1`) stripped, case folded on Windows.
 * @param token - the raw first token of a statement.
 * @returns the comparable program name (possibly `''`).
 */
export function normalizeProgram(token) {
  if (typeof token !== 'string') return ''
  let value = token.trim().replace(/^["']+|["']+$/g, '')
  value = value.split(/[\\/]/).pop() ?? value
  value = value.replace(/\.(exe|cmd|bat|ps1|com)$/i, '')
  return CASE_INSENSITIVE ? value.toLowerCase() : value
}

/**
 * Split a statement into its program and its argument text. A leading pwsh
 * call operator (`& prog`) is skipped, and a leading quoted program (a path
 * containing spaces, e.g. `"C:\Program Files\nodejs\pnpm.cmd" run build`) is
 * kept as one token. Other non-plain shapes simply yield the first token as
 * program, which the capability classifier treats as unknown (fail-closed).
 * @param statement - one statement (segment) of a compound command.
 * @returns `{ program, rest }` — comparable program name and argument text.
 */
export function splitProgram(statement) {
  if (typeof statement !== 'string') return { program: '', rest: '' }
  const trimmed = statement.trim()
  let call = trimmed
  if (call.startsWith('&')) call = call.slice(1).trim() // pwsh call operator
  const quote = call[0]
  if (quote === '"' || quote === "'") {
    const end = call.indexOf(quote, 1)
    if (end !== -1) {
      return {
        program: normalizeProgram(call.slice(0, end + 1)),
        rawProgram: call.slice(0, end + 1),
        rest: call.slice(end + 1).trim(),
      }
    }
  }
  const tokens = call.split(/[ \t]+/)
  return {
    program: normalizeProgram(tokens[0] ?? ''),
    rawProgram: tokens[0] ?? '',
    rest: tokens.slice(1).join(' '),
  }
}

/**
 * A statement descriptor: the unit both the rule engine and the capability
 * classifier judge. Produced by {@link describeStatement} (and by the command
 * analyzer, which adds class/redirect information on top).
 *
 * `normalized` — what command patterns match against — has the program token
 * reduced to its comparable form first, so `git status` and
 * `"C:\Program Files\Git\git.exe" status` share one normalized text. The
 * program token is case-folded (program spelling is case-insensitive);
 * ARGUMENTS keep their original case, because flag case is semantic
 * (`git branch -D` deletes, `-d` does not; `sort -o` writes, `-O` does not).
 * `rest` keeps its ORIGINAL case for the same reason; `restNormalized` is the
 * whitespace-collapsed argument text (case preserved).
 *
 * @typedef {object} StatementDescriptor
 * @property {string} text - the statement text as written.
 * @property {string} normalized - program-normalized, whitespace-collapsed
 *   text (program case-folded, argument case preserved).
 * @property {string} program - comparable program name (see {@link normalizeProgram}).
 * @property {string} rawProgram - the program token as written (path and suffix intact).
 * @property {string} rest - argument text as written.
 * @property {string} restNormalized - whitespace-collapsed arguments (case preserved).
 */

/**
 * Build the descriptor the rule engine matches against.
 * @param statement - one statement of a compound command.
 * @returns {StatementDescriptor}
 */
export function describeStatement(statement) {
  const { program, rawProgram, rest } = splitProgram(statement)
  const restNormalized = normalizeCommand(rest)
  const normalized = program.length > 0
    ? (restNormalized.length > 0 ? `${program} ${restNormalized}` : program)
    : normalizeCommand(statement)
  return {
    text: typeof statement === 'string' ? statement.trim() : '',
    normalized,
    program,
    rawProgram,
    rest,
    restNormalized,
  }
}

/**
 * Fold the case of a pattern's leading token (its program segment) so both
 * sides of the comparison fold the PROGRAM and only the program: statements
 * arrive with a case-folded program token (see {@link describeStatement}),
 * so `Get-Content *` and `get-content *` select the same statements, while
 * everything after the first token keeps its case and matches
 * case-sensitively (`git branch -d *` cannot match `git branch -D`).
 * @param pattern - the pattern as configured.
 * @returns the pattern with its first token case-folded on Windows.
 */
function foldPatternProgram(pattern) {
  // Take the leading token (a quoted program may contain spaces), reduce it
  // exactly like a statement's program token (path, quotes and launcher
  // suffixes stripped, case folded on Windows), and keep the rest verbatim.
  const match = /^("[^"]*"|'[^']*'|[^ \t]+)([\s\S]*)$/u.exec(pattern)
  if (match === null) return pattern
  return normalizeProgram(match[1]) + match[2]
}

/**
 * Translate one command pattern into a regular expression. `*` matches any
 * run of characters, `?` exactly one (compiled to `.`, so unlike the directory
 * pattern's `?` in patterns.mjs it may also match a separator). Matching is
 * anchored and CASE-SENSITIVE
 * beyond the program token: the statement's program arrives case-folded and
 * the pattern's leading token is folded to match it (see
 * {@link foldPatternProgram}), while argument case is significant, so
 * `git branch -d *` cannot match `git branch -D`.
 * @param pattern - a command pattern containing optional `*` / `?`.
 * @returns an anchored `RegExp` for the pattern.
 */
export function patternToCommandRegExp(pattern) {
  let source = ''
  for (const ch of foldPatternProgram(pattern)) {
    if (ch === '*') source += '.*'
    else if (ch === '?') source += '.'
    else source += ch.replace(/[.+^${}()|[\]\\]/gu, '\\$&')
  }
  // `s`: a pattern must still match when the command text contains a newline
  // (a quoted multi-line argument), otherwise a deny rule silently stops applying.
  return new RegExp(`^${source}$`, 'us')
}

/**
 * Validate one command rule object. Returns a stringified validation issue or
 * `null` when the rule is well formed.
 * @param rule - a candidate rule (any shape).
 * @returns an error string, or `null` when valid.
 */
export function validateCommandRule(rule) {
  if (rule === null || typeof rule !== 'object' || Array.isArray(rule)) {
    return `command rule must be an object, got ${JSON.stringify(rule)}`
  }
  if (rule.tool !== undefined && rule.tool !== null && !SHELL_TOOLS.includes(rule.tool)) {
    return `command rule tool must be one of ${SHELL_TOOLS.join(', ')} (or omitted), got ${JSON.stringify(rule.tool)}`
  }
  if (typeof rule.pattern !== 'string' || rule.pattern.trim().length === 0) {
    return `command rule needs a non-empty "pattern", got ${JSON.stringify(rule.pattern)}`
  }
  if (!ACTION_SET.has(rule.action)) {
    return `command rule action must be one of ${COMMAND_ACTIONS.join(', ')} (or omitted), got ${JSON.stringify(rule.action)}`
  }
  return null
}

/**
 * Whether a compiled rule matches one statement.
 * @param rule - a compiled rule entry.
 * @param tool - the shell tool name.
 * @param descriptor - the statement descriptor (see {@link describeStatement}).
 * @returns `true` when the rule selects this statement.
 */
function ruleMatches(rule, tool, descriptor, spellings) {
  if (rule.tool !== null && rule.tool !== tool) return false
  if (rule.pattern === null) return false
  if (rule.pattern.test(descriptor.normalized)) return true
  // An allow rule is a grant: it may follow the deterministic quote-decoded
  // spelling, but never a brace/glob expansion it did not name. deny/ask are
  // prohibitions, so every expansion counts too.
  if (rule.action === 'allow') return spellings.decoded.length > 0 && rule.pattern.test(spellings.decoded)
  const pattern = foldPatternProgram(rule.source.pattern.trim())
  for (const variant of spellings.variants) {
    if (rule.pattern.test(variant)) return true
    if (/[*?[]/u.test(variant) && globIntersects(variant, pattern)) return true
  }
  return false
}

/**
 * Compile a list of rules into a reusable matcher. Matching is
 * last-match-wins and tool-aware: only rules whose `tool` matches the call's
 * tool (or whose `tool` is omitted) are considered.
 *
 * The returned resolver accepts either a raw statement string (legacy call
 * style, normalized internally) or a prebuilt {@link StatementDescriptor}.
 *
 * @param rules - the configured rule list.
 * @returns a function `resolve(tool, statement)` returning the winning action
 *   or `null` when no rule matches.
 */
export function compileCommandRules(rules) {
  const compiled = []
  for (const rule of (Array.isArray(rules) ? rules : [])) {
    const issue = validateCommandRule(rule)
    if (issue !== null) continue // skip malformed rules defensively
    compiled.push({
      tool: rule.tool ?? null,
      pattern: patternToCommandRegExp(rule.pattern.trim()),
      action: rule.action,
      source: rule,
    })
  }
  /**
   * Resolve the effective action for one statement.
   * @param tool - the shell tool name (`bash`, `pwsh`).
   * @param statement - a statement string or a {@link StatementDescriptor}.
   * @returns the winning action, or `null` when no rule matches.
   */
  return (tool, statement) => {
    const descriptor = typeof statement === 'string' ? describeStatement(statement) : statement
    if (descriptor === null || descriptor === undefined || descriptor.normalized === '') return null
    if (compiled.length === 0) return null
    const spellings = statementVariants(descriptor, tool)
    let winner = null
    for (const rule of compiled) {
      if (ruleMatches(rule, tool, descriptor, spellings)) winner = rule.action
    }
    return winner
  }
}
