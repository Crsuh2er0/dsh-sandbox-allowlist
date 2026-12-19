/**
 * Command analysis: turn one raw shell command string into the set of
 * statements it actually executes, each with a capability class.
 *
 * This replaces the blanket "shape guard" that used to reject every command
 * containing `$( … )`, a backtick, any `<`, a redirect with a target, or a
 * leading `FOO=bar` assignment (see docs/guides/permission-rules.md). Those
 * shapes are the ones agents emit most often, and rejecting
 * them wholesale is what made the allow-list feel useless. Here they are
 * RESOLVED instead of refused:
 *
 *   - `$( … )` / bash backticks — the inner command is analyzed recursively and
 *     judged by the same rules, so `git commit -m "$(date +%F)"` is judged as
 *     `git commit …` plus `date` (both benign) rather than as one opaque blob;
 *   - output/input redirects — the target is resolved against the workspace ∪
 *     granted roots, so `> ./out.txt` (already sandbox-legal) passes while
 *     `> C:\Windows\Temp\x` does not;
 *   - heredoc bodies — removed as data, but a body whose delimiter is NOT
 *     quoted (`<<EOF`) is still subject to parameter/command substitution:
 *     `$( … )` and backticks inside it ARE scanned and analyzed recursively,
 *     exactly as bash would expand them. Only a quoted delimiter
 *     (`<<'EOF'`, `<<"EOF"`, `<<\EOF`) makes the body pure data;
 *   - `FOO=bar cmd` — assignments are stripped, recorded, and treated as a
 *     reason to withhold auto-approval of a sandbox escalation;
 *   - pwsh `( … )` subexpressions — the body is analyzed recursively as well
 *     (`cat (rm -rf x)` is judged as `cat` plus `rm`); a body that is only a
 *     value (`(1 + 2)`) contributes no statement, and literal paths it names
 *     are still collected for the noRead rail.
 *
 * What cannot be resolved stays fail-closed: the analyzer reports it in
 * `unresolved`, and any unresolved structure means "never auto-approve".
 * Deliberately NOT resolved, hence always unresolved:
 *
 *   - process substitution (`<( … )`, `>( … )`) and arithmetic substitution
 *     (`$(( … ))`) — their evaluation model is outside statement analysis;
 *   - a redirect whose target is (or starts with) a command substitution —
 *     the real target is decided at runtime and cannot be scope-checked;
 *   - any path token or redirect target containing a shell variable
 *     (`$OUT`, `${OUT}`, `$HOME/x`, …) — its runtime value cannot be proven
 *     to stay inside the workspace ∪ granted roots;
 *   - unbalanced quotes, unterminated substitutions, nesting beyond
 *     `maxDepth`.
 *
 * Script blocks (`{ … }`) are not a special case: a script block used as an
 * ARGUMENT (`Where-Object { $_.Length -gt 1 }`) stays a plain argument, while
 * a bare `& { … }` statement has `{` as its program and therefore classifies
 * as `unknown` (prompt).
 *
 * The module is pure; the one impure input (reading a workspace manifest to
 * expand `pnpm run <script>`, finding F5/§5.2 C2 of the evaluation report) is
 * injected as `options.expandScript`.
 *
 * @module dsh-sandbox-allowlist/command-analyze
 */

import { FD_DUPLICATION, escapeCharFor, splitCommandSegments } from './command-structure.mjs'
import { describeStatement } from './command-rules.mjs'
import { bashBraceMembers, bashBraceVariants, classifyStatement, isVariablePathToken, parenBodyHasCommand, pathTokens } from './command-classes.mjs'

/** Recursion budget for substitutions and script expansion. */
export const DEFAULT_MAX_DEPTH = 3

/** Placeholder that survives scanning and is restored in the cleaned text. */
const MASK = '\u0001'

/**
 * Reason codes an unresolved structure can carry.
 * @type {Readonly<Record<string, string>>}
 */
export const UNRESOLVED = Object.freeze({
  PROCESS_SUBSTITUTION: 'process-substitution',
  ARITHMETIC: 'arithmetic-substitution',
  UNBALANCED_QUOTES: 'unbalanced-quotes',
  UNTERMINATED_SUBSTITUTION: 'unterminated-substitution',
  UNTERMINATED_HEREDOC: 'unterminated-heredoc',
  REDIRECT_TARGET: 'redirect-target',
  EMBEDDED_SUBSTITUTION: 'embedded-substitution',
  BRACE_EXPANSION: 'brace-expansion',
  VARIABLE_PATH: 'variable-path',
  DEPTH: 'depth-exceeded',
  EMPTY: 'nothing-to-analyze',
})


/**
 * Try to read a command substitution starting at `index`.
 * @param command - the command text.
 * @param index - the index of the candidate `$` or backtick.
 * @param tool - the shell dialect.
 * @param issues - collector for unresolved structures.
 * @returns `{ body, end }` where `end` is the index of the last character of
 *   the substitution, or `null` when there is no substitution here.
 */
function trySubstitution(command, index, tool, issues) {
  const ch = command[index]
  if (ch === '`' && tool === 'bash') {
    const end = command.indexOf('`', index + 1)
    if (end === -1) {
      issues.push({ kind: UNRESOLVED.UNTERMINATED_SUBSTITUTION, text: command.slice(index, index + 40) })
      return { body: '', end: command.length }
    }
    return { body: command.slice(index + 1, end), end }
  }
  if (ch !== '$' || command[index + 1] !== '(') return null
  const arithmetic = command[index + 2] === '('
  const open = index + 1
  const end = findMatchingParens(command, open, tool)
  if (end === -1) {
    issues.push({ kind: UNRESOLVED.UNTERMINATED_SUBSTITUTION, text: command.slice(index, index + 40) })
    return { body: '', end: command.length }
  }
  if (arithmetic) {
    issues.push({ kind: UNRESOLVED.ARITHMETIC, text: '$((' })
    return { body: '0', end }
  }
  return { body: command.slice(open + 1, end), end }
}

/**
 * Extract command substitutions (`$( … )` and, for bash, backticks) from the
 * command, returning the text with each substitution replaced by a neutral
 * placeholder plus the bodies found. Substitutions are live outside quotes and
 * inside DOUBLE quotes (both dialects); single quotes suppress them.
 * @param command - the raw command text.
 * @param tool - the shell dialect.
 * @param issues - collector for unresolved structures.
 * @returns `{ cleaned, bodies }`.
 */
function extractSubstitutions(command, tool, issues) {
  const escape = escapeCharFor(tool)
  let cleaned = ''
  const bodies = []
  const subexpressions = []
  // A substitution that is only PART of a word makes that word's runtime value
  // unprovable ('key.pe$(echo m)' is 'key.pem'): no rule, flag guard or noRead
  // check can see the assembled spelling. Quotes beside it are not word
  // content ('"$(date)"' is the whole argument); anything else is.
  const noteSubstitution = (start, end) => {
    const neighbor = (from, step) => {
      let index = from
      while (index >= 0 && index < command.length && (command[index] === '"' || command[index] === "'")) index += step
      return index < 0 || index >= command.length ? undefined : command[index]
    }
    const boundary = (ch) => ch === undefined || /[\s;|&()<>"'=,]/u.test(ch)
    const text = command.slice(start, end + 1)
    // A whole-word substitution is a runtime value exactly like $VAR: the
    // result can be any path, so it cannot be proven. Inside a word the
    // assembled final spelling is unprovable instead.
    if (boundary(neighbor(start - 1, -1)) && boundary(neighbor(end + 1, 1))) {
      issues.push({ kind: UNRESOLVED.VARIABLE_PATH, text })
    } else {
      issues.push({ kind: UNRESOLVED.EMBEDDED_SUBSTITUTION, text })
    }
  }
  let quote = null
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i]
    if (quote !== null) {
      if (ch === escape && quote !== "'") {
        cleaned += ch
        if (command[i + 1] !== undefined) {
          cleaned += command[i + 1]
          i += 1
        }
        continue
      }
      if (ch === quote) {
        quote = null
        cleaned += ch
        continue
      }
      if (quote === '"') {
        const found = trySubstitution(command, i, tool, issues)
        if (found !== null) {
          noteSubstitution(i, found.end)
          if (found.body.length > 0) bodies.push(found.body)
          cleaned += MASK
          i = found.end
          continue
        }
      }
      cleaned += ch
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      cleaned += ch
      continue
    }
    if (ch === escape && tool === 'bash') {
      cleaned += ch
      if (command[i + 1] !== undefined) {
        cleaned += command[i + 1]
        i += 1
      }
      continue
    }
    const found = trySubstitution(command, i, tool, issues)
    if (found !== null) {
      noteSubstitution(i, found.end)
      if (found.body.length > 0) bodies.push(found.body)
      cleaned += MASK
      i = found.end
      continue
    }
    // PowerShell '( ... )' is a subexpression: 'cat (rm -rf x)' runs rm. Its
    // body is analyzed recursively (see walk); the span itself stays in the
    // text, so the outer statement is classified exactly as before. bash
    // groups are left alone: a subshell there is a standalone statement
    // classified unknown (safe), and 'echo (x)' is a syntax error.
    if (tool === 'pwsh' && ch === '(' && !/[A-Za-z0-9_$\]\)]/u.test(command[i - 1] ?? '')) {
      const end = findMatchingParens(command, i, tool)
      if (end === -1) {
        issues.push({ kind: UNRESOLVED.UNTERMINATED_SUBSTITUTION, text: command.slice(i, i + 40) })
        cleaned += MASK
        i = command.length
        continue
      }
      subexpressions.push(command.slice(i + 1, end))
    }
    cleaned += ch
  }
  if (quote !== null) issues.push({ kind: UNRESOLVED.UNBALANCED_QUOTES, text: command.slice(0, 60) })
  return { cleaned, bodies, subexpressions }
}

/**
 * Index of the `)` closing the `(` at `open`, honoring nesting and quotes.
 * @param text - the scanned text.
 * @param open - index of the `(`.
 * @returns the index of the matching `)`, or `-1`.
 */
function findMatchingParens(text, open, tool = 'bash') {
  const escape = escapeCharFor(tool)
  let depth = 0
  let quote = null
  for (let i = open; i < text.length; i += 1) {
    const ch = text[i]
    if (quote !== null) {
      if (ch === escape && quote !== "'") i += 1
      else if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === escape) { i += 1; continue }
    if (ch === '(') depth += 1
    else if (ch === ')') {
      depth -= 1
      if (depth === 0) return i
    }
  }
  return -1
}

/**
 * Per-character mask of one command line: `true` when the character sits
 * inside a quoted span or is paired with the dialect's escape char, i.e. it
 * cannot be part of an operator.
 * @param line - one command line.
 * @param tool - the shell dialect.
 * @returns an array parallel to `line` (`true` = not a literal position).
 */
function quotedOrEscaped(line, tool) {
  const escape = escapeCharFor(tool)
  const hidden = new Array(line.length).fill(false)
  let quote = null
  let start = -1
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]
    if (quote !== null) {
      hidden[i] = true
      if (ch === escape && quote !== "'") {
        if (line[i + 1] !== undefined) hidden[i + 1] = true
        i += 1
      } else if (ch === quote) {
        quote = null
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      start = i
      hidden[i] = true
      continue
    }
    if (ch === escape) {
      hidden[i] = true
      if (line[i + 1] !== undefined) hidden[i + 1] = true
      i += 1
    }
  }
  if (quote !== null) {
    // Unterminated quote: everything from the opening quote on is content.
    for (let i = start; i < line.length; i += 1) hidden[i] = true
  }
  return hidden
}

/**
 * Heredoc opener: `<<WORD`, `<<-WORD`, and the quoted forms `<<"WORD"`,
 * `<<'WORD'`, `<<\WORD`. `<<<` (herestring) is deliberately not matched: the
 * `(?<!<)` keeps the scan from restarting at the second `<` of `<<<`.
 */
const HEREDOC_MARKER = /(?<!<)<<(-?)[ \t]*((?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s;|&<>()"'])+)/g

/**
 * Closed [[ ... ]] / (( ... )) ranges of one line, sorted by start. Only
 * literal markers count, pairs never span a newline, and an unclosed opener
 * produces no range (an unmatched [[ must not suppress anything).
 * @param line - the scanned text.
 * @param hidden - per-character mask from quotedOrEscaped.
 * @returns the sorted [from, to] ranges.
 */
function testExpressionRanges(line, hidden) {
  const stack = []
  const ranges = []
  // [[ and (( are recognized only at a command position (start of a
  // command), or a word like [[ in argument position is just a word and the
  // following > is a real redirection.
  let expectingCommand = true
  let word = ''
  const flush = () => {
    if (word.length === 0) return
    if (expectingCommand) {
      const reserved = /^(?:if|then|elif|else|while|until|do|!|time)$/u.test(word)
      const assignment = /^[A-Za-z_][A-Za-z0-9_]*=/u.test(word)
      if (!reserved && !assignment) expectingCommand = false
    }
    word = ''
  }
  for (let i = 0; i < line.length; i += 1) {
    if (line[i] === '\n') { stack.length = 0; flush(); expectingCommand = true; continue }
    if (hidden[i]) { flush(); expectingCommand = false; continue }
    const pair = line.slice(i, i + 2)
    if (stack.length === 0 && (pair === '[[' || pair === '((') && word.length === 0 && (expectingCommand || pair === '((')) {
      stack.push({ token: pair, at: i })
      i += 1
      continue
    }
    if (pair === ']]' || pair === '))') {
      const want = pair === ']]' ? '[[' : '(('
      for (let k = stack.length - 1; k >= 0; k -= 1) {
        if (stack[k].token !== want) continue
        ranges.push([stack[k].at, i + 1])
        stack.length = k
        break
      }
      i += 1
      continue
    }
    if (stack.length > 0) continue
    const ch = line[i]
    if (ch === ' ' || ch === '\t') { flush(); continue }
    if (/[;|&(){}]/u.test(ch)) { flush(); expectingCommand = true; continue }
    word += ch
  }
  // Merge nested/overlapping ranges: the binary search below assumes sorted,
  // non-overlapping intervals.
  ranges.sort((left, right) => left[0] - right[0])
  const merged = []
  for (const range of ranges) {
    const last = merged[merged.length - 1]
    if (last !== undefined && range[0] <= last[1]) last[1] = Math.max(last[1], range[1])
    else merged.push(range)
  }
  return merged
}

/**
 * Whether one index falls inside a sorted range list.
 * @param ranges - sorted [from, to] ranges.
 * @param index - the position to test.
 * @returns true when it is strictly inside one range.
 */
function insideRanges(ranges, index) {
  let low = 0
  let high = ranges.length - 1
  while (low <= high) {
    const middle = (low + high) >> 1
    const [from, to] = ranges[middle]
    if (index <= from) high = middle - 1
    else if (index >= to) low = middle + 1
    else return true
  }
  return false
}

/**
 * Remove heredoc bodies (`<<EOF … EOF`, also `<<-EOF`) from the command,
 * recording them together with their quoting mode and raw body text.
 *
 * A heredoc body is stdin DATA, not statements; the command line that
 * consumes it is analyzed normally (and a shell consuming it is `opaque`
 * anyway). Quoting still matters: in bash an UNQUOTED delimiter
 * (`<<EOF`) leaves the body subject to parameter/command substitution, so
 * `$( … )` and backticks inside it execute even though the surrounding
 * lines are not commands. A quoted delimiter (`<<'EOF'`, `<<"EOF"`,
 * `<<\EOF`) suppresses expansion and makes the body pure data. The caller
 * scans unquoted bodies through {@link extractHeredocSubstitutions}.
 *
 * The delimiter operator is only recognized at a LITERAL position: the `<<`
 * must sit outside every quote span and unescaped. `grep '<<EOF' file` is a
 * string argument, not a heredoc — treating it as one would swallow every
 * following line as DATA and hide the real commands among them from analysis.
 * A quoted delimiter word (`<<"EOF"`) is heredoc SYNTAX, so quotes around the
 * word do not hide the operator.
 *
 * Multiple heredocs opened on one command line are queued: their bodies
 * follow in the order the operators appeared, exactly as bash consumes them.
 * @param command - the command text.
 * @param tool - the shell dialect.
 * @returns `{ cleaned, heredocs }`, each heredoc `{ delimiter, quoted, body }`.
 */
function extractHeredocs(command, tool) {
  const heredocs = []
  const lines = command.split(/\r?\n/)
  const kept = []
  /** Heredocs whose bodies are still being consumed, in open order. */
  const pending = []
  for (const line of lines) {
    if (pending.length > 0) {
      // '<<-' strips leading TABS from the terminator line (not every space).
      const terminated = pending[0].stripTabs ? line.replace(/^\t+/, '') : line
      if (terminated === pending[0].delimiter) pending.shift()
      else pending[0].body.push(line)
      continue
    }
    kept.push(line)
    const hidden = quotedOrEscaped(line, tool)
    const testRanges = tool === 'bash' ? testExpressionRanges(line, hidden) : []
    HEREDOC_MARKER.lastIndex = 0
    for (let match = HEREDOC_MARKER.exec(line); match !== null; match = HEREDOC_MARKER.exec(line)) {
      if (hidden[match.index] || hidden[match.index + 1]) continue
      if (tool === 'bash' && insideRanges(testRanges, match.index)) continue
      const raw = match[2] ?? ''
      // Quote removal: the terminating line is the delimiter after quotes and
      // escapes are removed ('E"OF"' terminates on EOF), and ANY quoted part
      // disables expansion in the body.
      const delimiter = raw.replace(/\\(.)/g, '$1').replace(/["']/g, '')
      if (delimiter.length === 0) continue
      const quoted = /["'\\]/.test(raw)
      const record = { delimiter, quoted, body: [], stripTabs: match[1] === '-' }
      heredocs.push(record)
      pending.push(record)
    }
  }
  return { cleaned: kept.join('\n'), heredocs, open: pending.map((record) => record.delimiter) }
}

/**
 * Command substitutions inside one UNQUOTED heredoc body. Bash performs
 * parameter expansion, command substitution and arithmetic expansion on such
 * a body, so `$( … )` and backticks are live. Quotes are NOT syntax in a
 * heredoc body — `'$(cmd)'` still executes — therefore this scan intentionally
 * ignores quote spans and only honors a backslash escape. Unterminated and
 * arithmetic substitutions are reported through `issues`, keeping the
 * fail-closed behavior.
 * @param body - the heredoc body text.
 * @param tool - the shell dialect.
 * @param issues - collector for unresolved structures.
 * @returns the substitution bodies found (empty when the body is plain data).
 */
function extractHeredocSubstitutions(body, tool, issues) {
  const bodies = []
  for (let i = 0; i < body.length; i += 1) {
    if (body[i] === '\\') {
      i += 1
      continue
    }
    const found = trySubstitution(body, i, tool, issues)
    if (found !== null) {
      if (found.body.length > 0) bodies.push(found.body)
      i = found.end
    }
  }
  return bodies
}

/**
 * Extract redirections from the (substitution-free) command text, resolve
 * their targets against the scope predicate, and return the text with the
 * redirect clauses removed.
 * @param command - the command text.
 * @param tool - the shell dialect.
 * @param options - `{ inScope }`.
 * @param issues - collector for unresolved structures.
 * @returns `{ cleaned, redirects }`.
 */
function extractRedirects(command, tool, options, issues) {
  const escape = escapeCharFor(tool)
  const inScope = typeof options.inScope === 'function' ? options.inScope : () => true
  // fd duplications (`2>&1`, `1>&-`) are not paths, but they are part of the
  // statement: record their spans so the cleaned text drops them instead of
  // leaving a bogus program token (`2>&1 rm …`).
  const fdSpans = []
  const masked = command.replace(FD_DUPLICATION, (match, offset) => {
    fdSpans.push([offset, offset + match.length])
    return MASK.repeat(match.length)
  })
  const testRanges = tool === 'bash' ? testExpressionRanges(command, quotedOrEscaped(command, 'bash')) : []
  const redirects = []
  const spans = [...fdSpans]
  let quote = null
  let i = 0
  while (i < masked.length) {
    const ch = masked[i]
    if (quote !== null) {
      if (ch === escape && quote !== "'") i += 2
      else {
        if (ch === quote) quote = null
        i += 1
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      i += 1
      continue
    }
    if (ch === escape && tool === 'bash') {
      i += 2
      continue
    }
    if (ch === '<' || ch === '>') {
      // '[[ x > y ]]' / '(( i < 10 ))' compare, they do not redirect.
      if (tool === 'bash' && insideRanges(testRanges, i)) { i += 1; continue }
      if (masked[i + 1] === '(') {
        issues.push({ kind: UNRESOLVED.PROCESS_SUBSTITUTION, text: command.slice(i, i + 30) })
        i += 2
        continue
      }
      let operator = ch
      let cursor = i + 1
      if (masked[cursor] === ch) {
        operator += ch
        cursor += 1
      }
      // bash `>|` (clobber) is ONE output operator: without this the `|` would
      // terminate an empty target and the path would escape the redirect audit.
      if (ch === '>' && operator === '>' && masked[cursor] === '|') {
        operator += '|'
        cursor += 1
      }
      // bash `>&word` (word is not a fd number or `-`) is the legacy `&>word`:
      // both streams go to that FILE, so the word is the redirect target.
      // `>&2` / `>&-` are fd duplications and are masked before this scan.
      // bash: '>&word' / '<&word' with a non-fd word are file redirects
      // ('&>word' / '<word'): only a COMPLETE number (or '-') duplicates an fd.
      if ((ch === '>' || ch === '<') && operator === ch && masked[cursor] === '&'
        && !/^(?:\d+|-)(?![^\s|;&<>])/.test(masked.slice(cursor + 1))) {
        operator = ch === '>' ? '&>' : '<&'
        cursor += 1
      }
      const herestring = operator === '<<' && masked[cursor] === '<'
      if (herestring) cursor += 1
      // Optional fd prefix already consumed by the operator; skip whitespace.
      while (masked[cursor] === ' ' || masked[cursor] === '\t') cursor += 1
      const start = cursor
      // A second `<`/`>` ends this target and starts the NEXT redirect
      // (`cmd >a>b` writes BOTH files): it must not be swallowed into one
      // merged target, or the second target would escape the scope check.
      // Quote- and escape-aware: a target may contain spaces
      // (`> "D:\Shared\Tools x\out.txt"`), and stopping at the first space
      // would scope-check a truncation instead of the real path.
      let targetQuote = null
      // A substitution ANYWHERE inside the target (quoted or not) makes it a
      // runtime value: `> "out/$(cat conf)/report.txt"` is no more checkable
      // than `> out/$(cat conf)`.
      let targetHasMask = false
      while (cursor < masked.length) {
        const targetCh = masked[cursor]
        if (targetCh === MASK) targetHasMask = true
        if (targetQuote !== null) {
          if (targetCh === escape && targetQuote !== "'") { cursor += 2; continue }
          if (targetCh === targetQuote) targetQuote = null
          cursor += 1
          continue
        }
        if (targetCh === '"' || targetCh === "'") { targetQuote = targetCh; cursor += 1; continue }
        if (targetCh === escape && tool === 'bash') { cursor += 2; continue }
        if (/[\s|;&<>]/.test(targetCh) || targetCh === MASK) break
        cursor += 1
      }
      const stoppedAtMask = targetHasMask
      const rawTarget = command.slice(start, cursor)
      const target = rawTarget.replace(/^["']+|["']+$/g, '')
      // `<<` is a HEREDOC delimiter, not a path to open (`<<EOF`, `<<-EOF`,
      // `<<'EOF'`): it is data plumbing, so it is harmless and never variable-scoped.
      const heredoc = operator === '<<' && !herestring
      const harmless = target.length === 0 || /^&\d+$/.test(target) || herestring || heredoc
      // bash brace expansion turns one target into several real paths, and an
      // unmodelled brace form is as unprovable as a variable.
      const braces = !herestring && !heredoc && tool === 'bash'
        ? bashBraceMembers(target)
        : { members: [target], complete: true }
      const variableTarget = !herestring && !heredoc
        && (isVariablePathToken(target, tool) || !braces.complete)
      if (variableTarget) {
        // A shell variable in the target is resolved at runtime: `> $OUT`
        // can write anywhere the environment points. It cannot be
        // scope-checked, so mark the command unresolved (fail-closed).
        issues.push({ kind: UNRESOLVED.VARIABLE_PATH, text: target })
        redirects.push({
          operator: herestring ? '<<<' : operator,
          target,
          inScope: false,
          unresolved: true,
          direction: ch === '<' ? 'in' : 'out',
        })
      } else if (!herestring && stoppedAtMask) {
        // The target is (or starts with) a command substitution: the real
        // target is decided at runtime and cannot be scope-checked — fail
        // closed via the unresolved set instead of calling it harmless.
        issues.push({ kind: UNRESOLVED.REDIRECT_TARGET, text: command.slice(i, i + 30) })
        redirects.push({ operator: herestring ? '<<<' : operator, target, inScope: false, unresolved: true, direction: ch === '<' ? 'in' : 'out' })
      } else if (!harmless) {
        redirects.push({
          operator: herestring ? '<<<' : operator,
          target,
          inScope: braces.members.every((member) => inScope(member)),
          direction: ch === '<' ? 'in' : 'out',
          ...(braces.members.length > 1 ? { members: braces.members } : {}),
        })
      } else {
        redirects.push({ operator: herestring ? '<<<' : operator, target, inScope: true, harmless: true, direction: ch === '<' ? 'in' : 'out' })
      }
      // A leading fd number ('2>/dev/null') belongs to the redirect: leaving
      // it in the statement makes the program token '2' and hides the
      // command from every rule. Only a standalone number is a fd.
      let spanStart = i
      while (spanStart > 0 && /\d/u.test(masked[spanStart - 1])) spanStart -= 1
      if (spanStart < i && spanStart > 0 && !/[\s;|&()]/u.test(masked[spanStart - 1])) spanStart = i
      spans.push([spanStart, cursor])
      i = cursor
      continue
    }
    i += 1
  }
  if (spans.length === 0) return { cleaned: command.replaceAll(MASK, '0'), redirects }
  // Redirect spans are pushed in scan order; fd spans came first, so sort.
  spans.sort((left, right) => left[0] - right[0])
  let cleaned = ''
  let last = 0
  for (const [from, to] of spans) {
    cleaned += command.slice(last, from)
    last = to
  }
  cleaned += command.slice(last)
  return { cleaned: cleaned.replaceAll(MASK, '0'), redirects }
}

/**
 * Strip a leading `FOO=bar` assignment run from a statement.
 * @param statement - one statement.
 * @returns `{ text, assignments }` — the statement without its prefix, and
 *   the assignments found (empty when there were none).
 */
function stripEnvPrefix(statement) {
  let text = statement.trim()
  const assignments = []
  for (;;) {
    const match = /^([A-Za-z_][A-Za-z0-9_]*)=("([^"]*)"|'([^']*)'|\S*)[ \t]+/.exec(text)
    if (match === null) break
    assignments.push(`${match[1]}=${match[2]}`)
    text = text.slice(match[0].length)
  }
  return { text, assignments }
}

/**
 * Analyze one command string into the statements it runs.
 * @param command - the raw command string.
 * @param tool - the shell tool (`bash`, `pwsh`).
 * @param options - `{ inScope?: (token) => boolean, expandScript?: (program, rest, tool) => string|null, maxDepth?: number }`.
 * @returns `{ statements, redirects, unresolved, paths, substitutions }`.
 */
export function analyzeCommand(command, tool = 'pwsh', options = {}) {
  const statements = []
  const redirects = []
  const unresolved = []
  const paths = []
  const substitutions = []
  const maxDepth = Number.isInteger(options.maxDepth) ? options.maxDepth : DEFAULT_MAX_DEPTH

  if (typeof command !== 'string' || command.trim().length === 0) {
    return { statements, redirects, unresolved: [{ kind: UNRESOLVED.EMPTY, text: '' }], paths, substitutions }
  }

  const collectPaths = (text, dialect = tool) => {
    for (const token of pathTokens(text, dialect)) {
      paths.push(token)
      if (isVariablePathToken(token, tool)) {
        // `$OUT`, `${OUT}`, `$HOME/x` … resolve at runtime, so no rule can
        // prove the target stays inside the workspace ∪ granted roots.
        unresolved.push({ kind: UNRESOLVED.VARIABLE_PATH, text: token })
      }
    }
  }

  /**
   * Recursive walk over one command level.
   * @param text - the command text at this level.
   * @param depth - the current depth.
   * @param source - provenance label for the statements found here.
   */
  const walk = (text, depth, source) => {
    if (depth > maxDepth) {
      unresolved.push({ kind: UNRESOLVED.DEPTH, text: text.slice(0, 60) })
      return
    }
    const heredocPass = extractHeredocs(text, tool)
    // An unterminated heredoc swallows the rest of the command as DATA: report
    // it so the decision falls back to a human instead of silently dropping
    // every following statement.
    if (heredocPass.open.length > 0) {
      unresolved.push({ kind: UNRESOLVED.UNTERMINATED_HEREDOC, text: heredocPass.open.join(', ') })
    }
    for (const heredoc of heredocPass.heredocs) {
      if (heredoc.quoted) continue // quoted delimiter: the body is pure data
      const bodyText = heredoc.body.join('\n')
      for (const body of extractHeredocSubstitutions(bodyText, tool, unresolved)) {
        substitutions.push(body.trim())
        walk(body, depth + 1, 'heredoc')
      }
    }
    const substitutionPass = extractSubstitutions(heredocPass.cleaned, tool, unresolved)
    for (const body of substitutionPass.bodies) {
      substitutions.push(body.trim())
      walk(body, depth + 1, 'substitution')
    }
    for (const body of substitutionPass.subexpressions) {
      if (parenBodyHasCommand(body)) {
        walk(body, depth + 1, 'subexpression')
        continue
      }
      // A value body still NAMES paths: the noRead rail must see them even
      // though nothing in the body runs.
      for (const token of pathTokens(body, tool)) {
        if (!isVariablePathToken(token, tool)) paths.push(token)
      }
    }
    const redirectPass = extractRedirects(substitutionPass.cleaned, tool, options, unresolved)
    for (const redirect of redirectPass.redirects) {
      redirects.push(redirect)
      if (redirect.target.length > 0 && !redirect.harmless) paths.push(redirect.target)
      for (const member of redirect.members ?? []) paths.push(member)
    }
    const segments = splitCommandSegments(redirectPass.cleaned, tool)
    for (const segment of segments) {
      const stripped = stripEnvPrefix(segment)
      if (stripped.text.length === 0) continue
      collectPaths(stripped.text, tool)
      // An expansion too large to enumerate hides its members from every
      // guard and rule: fail closed instead of judging the spelling.
      if (tool === 'bash' && stripped.text.includes('{') && !bashBraceVariants(stripped.text, tool).complete) {
        unresolved.push({ kind: UNRESOLVED.BRACE_EXPANSION, text: stripped.text.slice(0, 60) })
      }
      const descriptor = describeStatement(stripped.text)
      const verdict = classifyStatement(descriptor, { inScope: options.inScope, tool })
      statements.push({
        ...descriptor,
        source,
        envPrefix: stripped.assignments.length > 0 ? stripped.assignments : null,
        kind: verdict.kind,
        why: verdict.why,
        outside: verdict.outside,
      })
      if (typeof options.expandScript === 'function' && depth + 1 <= maxDepth) {
        let expanded = null
        try {
          expanded = options.expandScript(descriptor.program, descriptor.rest, tool)
        } catch {
          expanded = null
        }
        if (typeof expanded === 'string' && expanded.trim().length > 0) {
          const containerIndex = statements.length - 1
          const childrenStart = statements.length
          walk(expanded, depth + 1, 'script')
          const childrenEnd = statements.length
          if (childrenEnd > childrenStart) {
            // The runner is a CONTAINER: its own class is the worst of the
            // statements it expands to, so `pnpm run deploy` is judged by
            // deploy's body rather than by "package manager".
            Object.assign(statements[containerIndex], {
              container: true,
              childrenStart,
              childrenEnd,
              expandedFrom: descriptor.program,
            })
          }
        }
      }
    }
  }

  walk(command, 0, 'command')
  if (statements.length === 0 && unresolved.length === 0) {
    unresolved.push({ kind: UNRESOLVED.EMPTY, text: command.slice(0, 60) })
  }
  return { statements, redirects, unresolved, paths, substitutions }
}
