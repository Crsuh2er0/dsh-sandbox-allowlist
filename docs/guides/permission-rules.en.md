# dsh-sandbox-allowlist — permission rule guide (three rule kinds + per-session directories)

> Language: English ｜ [简体中文](permission-rules.md)
>
> Applies to `v0.2.2-beta.2`, compatibility baseline dsh `0.2.0-rc.2`.

> English translation based on a community contribution, with subsequent
> modifications by this repository.

This plugin adds three kinds of **configurable permission rule** on top of the official DSH
sandbox. All of them are edited in the settings page's "Sandbox authorization" section and
take effect immediately on save; a fourth kind, the **per-session authorized directories**,
is configured per session in the session panel (the "authorization status" entry). The configuration source is this plugin's row in the
profile's patch layer (the `sandbox-allowlist-policy` row of `<profile>/cordis.patch.yml`);
a save from the settings page writes back to that layer — the settings page and the YAML
are the same data. The legacy global `sandbox-allowlist:` section of
`$DSH_HOME/settings.yaml` was retired by the host's migration mechanism (the old file is
renamed to `settings.yaml.imported`):

| Rule | Problem it solves | In one line | Applies to |
|---|---|---|---|
| **Authorized directories** `allowedDirs` | you want the agent to write outside the workspace | which extra directories may be **written** | directories |
| **Command rules** `commands` | you want some commands to skip / require / be refused approval | which commands are **allow / ask / deny** | shell commands |
| **Read restrictions** `noRead` | you do not want the agent to read certain things | which files/directories **must not be read** (or need approval) | files / directories |

The three are independent and stack: authorized directories govern "can it write", command
rules govern "is the command asked about / blocked", read restrictions govern "can it read".
Read restrictions **deliberately have no `allow` action** — reading is allowed by default, so
an allow rule would be a no-op; when you need a one-off exception, use `ask` (which prompts
for manual approval).

> Terminology: **approval** = the manual confirmation shown to the user before a tool runs;
> **sandbox** = the filesystem-level write boundary (the three modes read-only /
> workspace-write / danger-full-access).

---

## 1. Authorized directories (allowedDirs) — permitting writes outside the workspace

### Purpose
DSH only allows writing inside the workspace (plus temporary directories) by default.
`allowedDirs` adds several **trusted writable directories**: CLI commands inside the sandbox
and the write/edit tools may write them **without approval**.

### Syntax
```yaml
- id: sandbox-allowlist-policy
  config:
    allowedDirs:
      - 'D:\Shared\Tools'   # literal directory: the whole subtree is writable
      - 'D:\Shared\**'      # explicit subtree (including future subdirectories)
      - 'D:\Data\logs\*'    # existing first-level subdirectories
      - 'D:\Archive\202?'      # ? matches a single non-separator character
      - '/opt/tools/**'     # POSIX hosts; on Windows use a drive letter (D:\opt\tools)
```

### Notes
- **What is allowed is writing**, unrelated to reading (reading is allowed anyway by the
  official sandbox); a directory must **already exist and be owned by the current user**;
- Windows: the plugin materializes "the workspace write SID's Write ACE" onto these
  directories (inherited by subdirectories) so confined CLI children can write; deleting a
  directory from the list automatically reclaims that ACE (reconciliation is persisted and
  backfilled after a restart);
- Linux: `bwrap` is extended with `--bind <directory> <directory>`;
- only permitted in `workspace-write` mode; `read-only` still refuses all writes, and
  `danger-full-access` has no sandbox and needs no such list;
- wildcards are lazily expanded before each call (TTL cache, tunable via `expandTtlMs`,
  5 seconds by default); missing paths are skipped silently (`strict: true` turns an
invalid pattern or a truncated expansion into a throw). Patterns that are REJECTED (to prevent whole-volume grants):
 the filesystem root itself (`D:\`, `/`), a wildcard directly under it (`D:\*`, `/*`),
 a static prefix that is only the drive or volume root (e.g. `D:\a?\b`), and `**` anchored
 too shallowly (at least two named segments under the root, e.g.
 `/opt/tools/**`), and UNC share paths (`\\server\share`: only local
 directories are supported). The client-side validation is a superset of the
 server's (it accepts cross-platform spellings; the server is authoritative).
 On Windows the global `allowedDirs` still needs drive-letter paths: a POSIX
 spelling (`/opt/tools`) is only warned about and skipped there, never effective
 (session-level authorized directories are refused at save time instead).
 One pattern expands to at most 1024 directories; beyond that it is truncated
 with a warning (`strict: true` turns that into a throw).

### Scenario examples
1. **Tools/scripts directory**: the agent needs to maintain scripts and batch files under
   `D:\Shared\Tools`:
   ```yaml
   allowedDirs:
     - 'D:\Shared\Tools'
   ```
2. **Data output**: let test artifacts be written into `D:\Data\exports` (first-level
   subdirectories separated by year):
   ```yaml
   allowedDirs:
     - 'D:\Data\exports\*'
   ```
3. **Personal notes vault (example placeholder path — replace it with your real directory)**:
   your own Obsidian vault `D:\Notes\MyVault` outside the workspace, writable as a whole
   (use `**` for future directories):
   ```yaml
   allowedDirs:
     - 'D:\Notes\MyVault\**'
   ```

### Per-session authorized directories (configured per session)

The global `allowedDirs` list applies to every session. When you want **one
session** to additionally authorize directories that other sessions never see,
use the per-session layer: open the session header's authorization panel (the
icon entry) and edit the **session authorized directories** card — add entries
and save.

- **Merge semantics**: the session's directories and the global `allowedDirs`
  are unioned for the current session; other sessions see only the global list,
  and this session's entries stay invisible to them.
- **Size limit**: a session carries at most 200 directories (counted after
  deduplication); saving more is refused with an error instead of silently
  dropping entries.
- **Isolation boundary (stated honestly)**: the session layer isolates model
  visibility, the write/edit tools and the command gate's "in scope" judgement;
  on Windows the write ACE hangs off the **workspace** write SID, so another
  session in the same workspace can still write those directories from a
  sandboxed shell. For strict cross-session isolation, give the sessions
  different workspace roots.
- **Same syntax as the global list**: wildcards are supported (`D:\Shared\**`,
  `D:\Data\*`, ...); directories must already exist and be owned by the current
  user; validation matches the global card (invalid entries are flagged red
  before saving).
- **Enforcement scope**: identical to the global list — Windows materializes the
  write ACE (accounted under the session's workspace root, reclaimed on
  revocation), Linux appends bwrap `--bind`, macOS appends Seatbelt `allow`
  entries; the write/edit fence and the command gate's "in scope" judgement
  both read the merged set.
- **Storage**: `$DSH_HOME/sandbox-allowlist-session-dirs.json` (a sidecar next
  to the grants manifest, keyed by session id). It is not Config: the settings
  page owns the global list, the session panel owns the session list, and the
  two never override each other.
- **Retention and limits**: a record is deleted when the session's list is
  cleared; deleting the session itself does not reclaim its record (nothing
  subscribes to session deletion yet), so the sidecar keeps that entry. Two DSH
  instances sharing one `$DSH_HOME` overwrite the whole table: the last write
  wins. Deleting the sidecar resets the whole layer.
- **Model visibility**: the authorization context the model receives renders
  the CURRENT session's merged result, and the count is what actually applies
  to this session (revoked directories are excluded).
- **Cross-platform**: session directory configuration works on every platform;
  the authorization manifest (ACE accounting view) is served on Windows only,
  and on other platforms the panel shows a note while the session card keeps
  working.
- **Validation layers**: the global list is validated by the settings form; the
  session list is validated by the panel AND again by the server on save
  (invalid entries are refused instead of being stored-but-never-effective).
- **Trust boundary**: the session-directory API is served by the local DSH web
  server under the host's own authentication, and it does not check that
  `sessionId` belongs to the caller (an HTTP handler has no session identity).
  A process able to call it has the same power as one that edits the sidecar or
  the profile patch file directly: the sandbox constrains the agent's file
  access, it is not a boundary between processes of the same user.
- **Revoke and restore**: revoking a directory in the manifest (with confirmation)
  strips its write ACE and **persistently excludes** it — the configuration keeps
  the directory, yet it is not re-authorized, even after a restart; only restore
  lifts it, and restore requires the directory to still be covered by the current
  configuration (global or session). The exclusion is stored separately from the
  audit history, so the history cap cannot drop it.
- **Config removal is not a revocation**: deleting a directory from the
  configuration deletes its record (it never shows up as "revoked"); "revoked"
  means only an entry the user revoked in the panel and can restore.

> Scenario: an integration-test session needs temporary writes under a logs
> directory (example placeholder path — replace it with your real directory)
> `D:\Shared\Logs`, without granting them to other sessions — add
> `D:\Shared\Logs` in that session's panel and save; other sessions never
> inherit the grant.

---

## 2. Command rules (commands) — skipping / requiring / blocking approval

### Purpose
dsh's bash / pwsh tools may prompt for approval before running a command; after the sandbox
refuses a command the AI also retries with `sandbox_permissions`, which prompts a second
time (**sandbox escalation** approval: the command would run outside the sandbox).
`commands` decides what happens in both places: which commands just run, which must ask, and
which are blocked.

Matching is not "whole-string comparison": commands are first split into individual
commands, each is judged by its **capability class** (read-only / writes the workspace / runs
the repository toolchain / cross-network / executes invisible code / destructive / unknown),
and the results are aggregated as `deny > ask > allow > default`. That is why
`git status && git log` is allowed as a whole while `git status && git push` is stopped, and
why a PowerShell pipeline does not require enumerating every cmdlet.

### Syntax
```yaml
- id: sandbox-allowlist-policy
  config:
    commands:
      default: delegate        # when no rule matches: delegate=keep current behaviour (default) | allow | ask | deny
      escalation: capability   # auto-approve sandbox escalations (experimental): capability (default) | never
      baseline: true           # built-in capability baseline (on by default)
      rules:                   # evaluated in declaration order; the last match wins
        - tool: bash           # optional: bash / pwsh; omitted = both apply
          pattern: 'git status*'
          action: allow        # narrow: allow only shapes like git status / git status -s…
        - pattern: 'git push*'
          action: ask          # a finer rule under the same prefix, written later, overrides
        - pattern: 'rm -rf *'
          action: deny         # blocks under both shells
```

### The three actions
| Action | Meaning |
|---|---|
| `allow` | run without asking, **and sandbox-escalation requests of that shape are auto-approved too (the command may run outside the sandbox)** |
| `ask` | force the approval prompt |
| `deny` | block, with a reason |

### How a command is judged (three layers)

1. **Split (structure)**: the command line is split into individual commands on
   `;` `&&` `&` `|` `||` and newlines (quote/escape aware); subcommands inside
   `$( … )`, backticks and PowerShell `( … )` are expanded recursively and judged together; redirection
   targets are **resolved to paths** and compared against the workspace ∪ authorized
   directories; heredoc bodies with a **quoted delimiter** are treated as data
   (an unquoted body's `$( … )` is still expanded and judged; the delimiter is a
   whole bash word and may contain `-` `.` `@`, and an unterminated heredoc fails
   closed); `FOO=bar cmd` has
   its prefix stripped before judging. Structures that cannot be parsed (process substitution,
   `$((`, unbalanced quotes, excessive recursion) **fail closed** to a human.
2. **Classify (semantics)**: each individual command falls into one of `read` /
   `local-write` / `repo-exec` / `external` / `opaque` / `destructive` / `unknown` —
   unknown is never auto-approved.
3. **Aggregate (backstop)**: `deny` > `ask` > `allow` > `default`. Any individual
   command hitting `deny` blocks the whole line — a dangerous command hidden in a
   compound command is not masked by an earlier `allow` prefix.

### Notes
- **The command string is normalised** (whitespace collapsed); program names are
  case-insensitive on Windows while **arguments keep their case** (`git branch -d *` does
  not match `-D`). **git subcommand names** are folded by git itself (`git STASH drop`
  is `git stash drop`), while **option and action names are not** (`--OURS`,
  `stash DROP` are not valid spellings). The program token is normalised first (path, quotes and `.exe`/`.cmd`-style suffixes
  stripped) before matching — `git *` also matches
  `"C:\Program Files\Git\git.exe" status`;
- deny / ask rules also match equivalent spellings: the quote-decoded text, bash brace
  members, the text left after stripping leading bash wrapper words (`then`, `do`, `!`,
  `command`, `time`, `nohup`, `env`, `sudo`, ...) or assignment prefixes, and any glob
  spelling that could expand to the pattern; allow rules match the literal text or its
  deterministic quote-decoded spelling only;
- `*` matches any number of characters, `?` matches a single character; rules are anchored at
  the start of the command (`git *` will not accidentally match `gitdb status`);
- compound commands are **split and judged per segment** on `;` `|` `&&` `&` `||` and
  newlines; any segment denying ⇒ the whole is blocked, any segment asking ⇒ the whole asks;
- subcommands inside `$( … )` / backticks / PowerShell `( … )` are **expanded recursively and judged together**
  (so `whoami` inside `echo $(whoami)` matches a deny rule aimed at `whoami`); bash
  brace expansion `{a,b}` is judged member by member (an expansion beyond the engine's cap fails closed); redirections have their **target path resolved** and compared against workspace ∪
  authorized directories; heredoc bodies with a **quoted delimiter** are treated as
  data (an unquoted body's command substitutions are still judged);
- **anything that cannot be parsed fails closed** (process substitution `<(...)`, `$((`,
  unbalanced quotes, excessive recursion);
- ⚠️ **A broad pattern grants machine-wide execution**: `git *` → `allow` authorizes **any**
  command under that prefix (including git protocol injection `ext::sh`) to run outside the
  sandbox, and `pnpm *` → `allow` amounts to allowing `pnpm run <any script>`. Express
  precise intent with narrow rules (`git status*`, `pnpm test*`);
- rules only govern the **bash / pwsh shell tools**; other tools are unrelated to command
  rules.

### Built-in capability baseline (`baseline`)
When enabled (the default), the engine ships with a built-in list of "safe commands": read-only
commands (`ls`/`cat`/`grep`/`git status`/`Get-ChildItem`/`Where-Object`…) and commands that write
only inside the workspace/authorized directories run **without any rule and without a prompt**;
with `escalation: capability` (the default), escalation requests for such commands are
auto-approved too. Turn it off and there is no such list: only your rules decide, and unmatched
commands fall back to `default`.

### Auto-approve sandbox escalation (`escalation`, experimental)

A "sandbox escalation" is the approval request raised after the sandbox refused a command
and the AI retries it with `sandbox_permissions`, so the command would run outside the
sandbox. Such requests require manual confirmation every time by default; this switch
controls which of them may be **auto-approved** (no prompt):

| Value | Meaning |
|---|---|
| `capability` (default) | every individual command matches an `allow` rule (**an allow carries escalation authorization**), or all are benign capability classes (read-only, or writing only inside the workspace/authorized directories) ⇒ auto-approved; everything else (interpreters, network, package managers, unknown programs, unparsable structures) still prompts |
| `never` | never auto-approve; every escalation prompts |

Three hard constraints (**no rule can override them**; they always apply regardless of
configuration):
1. a command referencing a **noRead read-denied target** is never auto-approved — escalation
   would also lift the read restriction, and `allow` rules do not lift this track either;
2. a write target or an input/output redirection target **outside the workspace and
   authorized directories** is not auto-approved — the right fix is to add it under
   "Sandbox authorization → Authorized directories", so the command is never refused by
   the sandbox in the first place (this constrains the **escalation phase**; an actual
   out-of-bounds write inside the sandbox is refused by the file fence);
3. a segment matching a `deny` / `ask` rule is not auto-approved.

Also: git write subcommands (`commit` / `merge` / `rebase`, …) run the repository's
`.git/hooks/*`; those hooks are the repository's own tooling, so the statement stays
`local-write` (not `repo-exec`) and is governed by the file sandbox and command rules.

There is one more conservative rule: **a read-only command that names a path outside the
workspace/authorized directories does not fall through the capability backstop either**
(argument positions that "look like a read but write" — `uniq input output`,
`git log --output=…`, `tree -o file` — cannot be parsed per program, so asking once more is
preferred).

**Environment-variable prefixes** (`FOO=bar cmd`) only block the capability fallback:
explicit `allow` rules still apply as written. Exception: a prefix naming a variable that
injects a program to run (`LD_PRELOAD`, `NODE_OPTIONS`, `GIT_SSH_COMMAND`,
`GIT_CONFIG_PARAMETERS`, `EDITOR`, …) never auto-escalates, even under an `allow` rule.

**Metaprogram expansion**: `pnpm run <script>` / `pnpm <script>` reads the script text (with
`pre`/`post` hooks) from the workspace `package.json` and judges by the real content. When
the manifest cannot be read it stays conservative. When the container command itself
matches an `allow` rule, that authorization covers only the runner and body statements
inside the guardrails (read-only, in-scope writes, the repository's own tooling).
`opaque` / `destructive` / `unknown` / `external` bodies are judged on their own and never
inherit the container grant.

### Official Auto review sessions (dsh 0.2.0+ optional layer)
When a session runs under the official Auto review preset
(`@deepseek-ai/dsh-experimental-auto-review`), this plugin's **command rules step out of
the decision entirely** — allow/ask/deny are all delegated to the official per-call LLM
reviewer (probed via `permissionPresets.current(session) === 'auto'`, same source as the
official review gate; a missing preset service or a failed probe counts as non-Auto and
keeps current behavior). Authorized directories and read restrictions are unaffected: an
Auto session has no sandbox (out-of-workspace writes pass by design), and read restrictions
anchor to the deployment's default mode and keep applying.

### Decision trail and rule proposals
- Every decision is appended to `$DSH_HOME/sandbox-allowlist-decisions.jsonl` (verdict,
  reason, per-command capability class, whether it may escalate); the log rotates at
  2 MiB and keeps at most 3 files in total (the current one plus 2 historical copies), so it never grows unbounded;
- when a manual confirmation is needed, the prompt text explains **why it was not
  auto-approved** and **which rule could be added**;
- repeatedly hand-approving commands of the same shape accumulates candidate rules, written
  to `$DSH_HOME/sandbox-allowlist-proposals.json` and surfaced in the model context
  (**proposals only — never applied automatically**). The counters live in the process and
  reset on a plugin reload or host restart; the file is a snapshot for copying rules by hand,
  and the plugin never reads it back.

> **Design trade-off**: how much authority one `allow` rule grants depends on whether it
> permits a "command text" or "what the command actually does". This plugin splits the
> decision into three independently verifiable sub-problems — structure / semantics /
> backstop (implemented in `lib/command-analyze.mjs` / `lib/command-classes.mjs` /
> `lib/command-decision.mjs`). On top of that, **authority anchored at a path is the most
> robust**: instead of allowing a command shape, add the directory it needs to write to the
> authorized directories — directory grants are enforced by the file sandbox, the command
> is never refused, and it never requests an escalation approval. Command rules exist to
> cover the residue that directory grants cannot (read-only reconnaissance, build/test,
> cross-network operations, and so on).

### Scenario examples
4. **Everyday allowances**: pnpm / npm / git (except push) without asking:
   ```yaml
   commands:
     default: delegate
     rules:
       - pattern: 'pnpm test*'
         action: allow
       - pattern: 'npm run*'
         action: allow
       - pattern: 'git status*'
         action: allow
       - pattern: 'git log*'
         action: allow
       - pattern: 'git add*'
         action: allow
       - pattern: 'git commit*'
         action: allow
       - pattern: 'git push*'
         action: ask          # pushing needs your nod
   ```
5. **Blocking high-risk commands**: deletion and disk-cleanup commands are all stopped, and
   you are told to use approval (ask) or run them yourself:
   ```yaml
   commands:
     rules:
       - pattern: 'rm *'
         action: deny
       - pattern: 'format *'
         action: deny
       - pattern: 'git reset*'
         action: ask          # resetting needs your nod
   ```
6. **Letting one specific shape run outside the sandbox** (for example a build script you
   trust): `allow` carries escalation authorization, so one narrow rule is enough:
   ```yaml
   commands:
     rules:
       - pattern: 'pnpm build*'
         action: allow        # no asking, and sandbox escalation is auto-approved too
   ```
   ⚠️ The real authorization this rule grants is "that shape may obtain machine-wide
   execution permission" — use it only for programs/scripts you have confirmed to be
   trustworthy. The more robust approach is to keep the pattern narrow (e.g. `pnpm build*`
   rather than `pnpm *`) and let `pnpm run <script>` be judged by the real content of the
   script in `package.json` wherever possible.

---

## 3. Read restrictions (noRead) — limiting what can be read

### Purpose
The official sandbox places no limit at all on **reads**; `noRead` restricts reading by
"file name / full path / directory". Each rule is either `deny` (refuse outright, with the fs
enforcement layer as backstop) or `ask` (prompt once for manual approval when matched, and
allow that read once approved).

### The three pattern forms (detected automatically)
```yaml
- id: sandbox-allowlist-policy
  config:
    noRead:
      # (1) file-name pattern: no path separator → matched by name at any directory depth
      - pattern: '*.pem'
        action: deny
      - pattern: '.env*'
        action: deny
      - pattern: 'id_rsa*'
        action: deny

      # (2) full path + wildcard: contains a separator and * or ?
      - pattern: 'D:\Vault\**\*.key'
        action: deny

      # (3) directory-wide: an absolute path with a separator and no wildcard → the whole subtree is read-denied (listings included)
      - pattern: 'D:\Vault'        # literal directory (= D:\Vault\**)
        action: deny
      - pattern: 'C:\Users\me\.ssh'
        action: deny

      # ask: use ask when you want "occasionally allow once"
      - pattern: '*.crt'
        action: ask
```

Pattern essentials (case-insensitive on Windows):
- (1) compares the **file name** only: `.env*` covers `.env` / `.env.local`; `id_rsa` does
  not block `id_rsa.pub`;
- (2) two consecutive `*` cross directories, a single `*` does not;
- a glob target in a command (e.g. `cat Vault/*.pem`) is judged by the paths it could match: any possible overlap with a rule counts as a hit, so an extra blocked auto-escalation is preferred over a wrong grant;
- (3) a literal absolute directory = the directory itself plus its whole subtree are
  read-denied, **including directory listings (`listDir`)**; if that path is actually a file,
  it is equivalent to denying that one file; a junction/symlink directory is resolved to
  its **real path**, so the target is denied as well (both spellings are blocked);
- guard rails: rules anchored at a drive/root (`D:\`, `/`) and pure wildcards
  (`*`/`**`/`?`) are **rejected with a warning**, so there is never the silent trap of
  "configured means everything is blocked / configured but useless".

### Layered enforcement (deny applies at two layers, ask at one)
1. **fs enforcement layer**: for a target hit by `deny`, `read` / `read_image` / `edit`
   (which implicitly reads the old content), directory-wide `listDir`, and a **write
   overwriting an existing file** (the old content is read back to build a diff) all throw
   `FS_READ_DENIED`; **creating** a same-named file is still allowed (what is denied is
   reading, not writing);
2. **pre-execute gate**: `read` / `read_image` / `edit` return a decision immediately when
   the `file_path` argument matches — `deny` blocks outright (no file I/O at all), `ask`
   goes to approval (allowed-once; once approved the fs layer does not block a second
   time);
3. **model prompt context**: the read-denied list is injected into the system prompt so
   the model knows what it must not read and what needs asking, avoiding repeated
   attempts.

### Coverage and boundaries
| Operation | When a deny rule matches |
|---|---|
| read / read_image (tools) | refused (the pre-execute gate denies directly; the fs layer throws `FS_READ_DENIED`) |
| edit (which implicitly reads the old content first) | refused |
| write **overwriting an existing file** (reads the old content back to build a diff) | refused |
| write **creating** a file (reading no old content) | **allowed** (what is denied is reading, not writing; still refused when the target sits under a denied directory or its parent's name matches any deny rule) |
| listDir | refuses to list a directory matched by a rule (a directory-level rule covers its whole subtree; a file-name rule also refuses a directory of the same name) |
| `cat`/`type`/`Get-Content` in bash/pwsh | not interceptable in this release (see below) |
| grep / glob tools (spawn the native ripgrep) | not interceptable in this release (see below) |

**Honest boundary**: `noRead` only constrains dsh's own file-reading tools and any read
going through `ctx.fs` — those are an "iron gate at the code layer"; while bash/pwsh
subprocesses and grep/glob go through the operating system or independent processes and
**cannot be intercepted below the surface by file name/extension** (Windows ACL deny / bwrap
directory hiding are future work). For genuinely sensitive content, the first choice is to
**move the file/directory out of the model's reach**, or use command rules to block obvious
read commands, and only then layer noRead as a backstop for the model's tools.
Also: under a directory-wide deny rule, the **parent** directory's listing still shows the
directory's name (the model can see that it exists, but cannot read anything inside it);
once a session switches to `danger-full-access` (explicit full trust), read
restrictions no longer apply — consistent with the write sandbox.

### Scenario examples
6. **Keys/credentials**: `.env`, `*.pem`, `id_rsa*` scattered in the workspace must not be
   read:
   ```yaml
   noRead:
     - pattern: '*.pem'
       action: deny
     - pattern: '.env*'
       action: deny
     - pattern: 'id_rsa*'
       action: deny
   ```
7. **Blocking a whole corporate private directory**: `D:\Vault` and the home-directory
   `.ssh` plus their subdirectories — neither content nor listings may be seen or read by
   the model:
   ```yaml
   noRead:
     - pattern: 'D:\Vault'
       action: deny
     - pattern: 'D:\Vault\**'
       action: deny          # or write just the literal directory, see (3)
     - pattern: 'C:\Users\me\.ssh'
       action: deny
   ```
8. **Low-frequency exceptions with ask**: for things like `.crt` that you "normally do not
   look at but occasionally allow":
   ```yaml
   noRead:
     - pattern: '*.crt'
       action: ask
   ```
9. **Forbidding reads of a specific configuration file**: the model tends to read
   `config.json` into context as sensitive information; deny the whole directory holding the
   configuration, or that file's path:
   ```yaml
   noRead:
     - pattern: 'C:\App\etc'
       action: deny
     - pattern: 'C:\App\etc\config.json'
       action: deny
   ```

---

## 4. Combined examples

10. **A drop directory that is writable but not readable**: the agent must write export
    files into a trusted directory, but the model should not read the existing content into
    context:
    ```yaml
    - id: sandbox-allowlist-policy
      config:
        allowedDirs:
          - 'D:\Shared\exports\**'   # allow writing
        noRead:
          - pattern: 'D:\Shared\exports'
            action: deny             # but the whole tree is read-denied (including overwriting existing files)
    ```
    Effect: creating new files is fine; reading, editing and overwriting existing old files
    are all refused.
11. **No external network + read restrictions + a command allow-list: a three-layer
    sandwich** (a typical least-privilege combination):
    ```yaml
    - id: sandbox-allowlist-policy
      config:
        allowedDirs:
          - 'D:\Shared\output'
        commands:
          default: delegate
          rules:
            - pattern: 'git *'
              action: allow
            - pattern: 'rm -rf *'
              action: deny
        noRead:
          - pattern: '*.pem'
            action: deny
          - pattern: '.env*'
            action: deny
          - pattern: 'D:\Secrets'
            action: deny
    ```

---

## 5. Effect and troubleshooting quick reference

| Question | Answer |
|---|---|
| Where do I configure it? | The settings page's "Sandbox authorization" section (three cards); a save writes back to this plugin's row `config` in the profile's patch layer (`<profile>/cordis.patch.yml`). The legacy global `sandbox-allowlist:` section of `settings.yaml` was retired by the host's migration |
| When does it take effect? | On save, live (volatile rule fields pass through + a Loader reload); after updating server-side module code (`lib/*.mjs`) one restart of dsh web is recommended for a clean load |
| My rules are not working? | Check the "Known limitations" boundaries (shell/grep are not interceptable); confirm the session is not `danger-full-access`; confirm the configuration was not rejected by the schema (a save error) and that no pattern was dropped by a guard rail (the server log warns `noRead rule ignored`) |
| Why is there no allow? | Reading is allowed by default, so allow would be a no-op; use ask when you need an exception |
| Can read restrictions stop the shell? | Not by file name (this release); move the content out of reach or add a command rule |
| Which mode do read restrictions follow? | The **deployment default**: with `danger-full-access` as the default they do not apply, and tightening one session to `workspace-write` does not re-enable them |
| How do command rules relate to the file sandbox? | `allow` = permit **and carry escalation authorization** (the command may run outside the sandbox); the three hard tracks — out-of-bounds write paths, read-denied targets and unparsable structures — are unaffected by rules |
| An authorized directory and a read restriction both match? | They are orthogonal: allowedDirs governs writing, noRead governs reading, and they may point at the same directory (combined example 10) |
| I configured rules, so why is it still prompting? | Look at the `[sandbox-allowlist]` part of the prompt: it states **why it was not auto-approved** (which individual command, its capability class, whether it is out of bounds or read-denied); the same part also suggests a rule you could add |
| How do I see what the engine actually decided? | Every decision is appended to `$DSH_HOME/sandbox-allowlist-decisions.jsonl` (verdict / reason / per-command capability class / whether it may escalate) |
| Why am I asked about the same command repeatedly? | Turn it into a narrow rule (`git status*` → allow); commands you keep approving by hand also accumulate as candidate rules in `$DSH_HOME/sandbox-allowlist-proposals.json`, ready to copy |
| Why is a revoked directory still in the configuration? | Revocation is a runtime exclusion (persisted in the grants sidecar) and never edits the configuration; restore lifts it, and restore requires the directory to still be covered by the configuration |
| I want to allow `git status` but stop `git push`? | Use two narrow pattern rules: `git status*` → allow written first, `git push*` → ask written after; rules are "the last match wins", so put finer rules later |

Companion documents: the [README](../../README.md) (installation / quick start),
[Architecture and security boundaries](architecture.md) (how it works / security
boundaries / known limitations), and [Development and testing](../development.md)
(tests / build / internal contracts).
