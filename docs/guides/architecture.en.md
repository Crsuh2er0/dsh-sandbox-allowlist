# Architecture and security boundaries

> Language: English ｜ [简体中文](architecture.md)
>
> This document explains how the plugin works, its security boundaries, and its known
> limitations. For using the permission rules (per-session directories included), see the
> [permission rules guide](permission-rules.en.md). Applies to `v0.2.2-beta.2`,
> compatibility baseline dsh `0.2.0-rc.2`.

## How it works

What the DSH sandbox may write = an allow-list. This plugin **appends the authorized
directories** to that list, in two layers:

- **Global layer**: the `allowedDirs` patterns configured in the settings page,
  effective for every session;
- **Per-session layer**: the directories each session configures in its own
  session panel (the "session authorized directories" card), effective for that
  session only. Resolution unions the two layers: a session's authorized set =
  global patterns ∪ its own directories, and other sessions never see its
  entries (isolation boundary: model visibility, the write/edit tools and the
  command gate are per session; on Windows the ACE hangs off the workspace write
  SID, so another session in the same workspace can still write those
  directories from a shell). The session layer is stored in `$DSH_HOME/sandbox-allowlist-session-dirs.json`
  (a sidecar keyed by session id, next to the grants manifest); on Windows its
  ACEs are accounted under the session's workspace root and reclaimed on
  revocation.

- **Windows**: the sandbox uses the workspace write SID's Write ACE as its allow-list.
  The plugin materializes that SID's **inherited write ACE** (`(OI)(CI)(W,D,DC)`) on
  every authorized directory → confined CLI processes can write directly and future
  subdirectories inherit automatically; the write/edit tools are admitted by the
  plugin's own fs fence against the same list.
  **Revocation reclaims**: removing a directory from the configuration triggers an
  automatic reconcile that removes the write ACEs previously written into that tree
  (subdirectories included) — no manual cleanup needed. The reconcile manifest is
  persisted at `$DSH_HOME/sandbox-allowlist-grants.json`; even edits made while the
  process was offline are backfilled on the next start. Reconciling is lazy per
  workspace: when a session in a workspace is used again (a message is sent, the model
  request is built) that workspace is aligned with the current configuration, at most
  once per 15 seconds per workspace; a plugin reload (a configuration change) also
  aligns the workspaces of **running sessions** right away (enumerated from the session
  store, so the cost tracks running sessions, not recorded workspaces) — many recorded
  workspaces never cause a full sweep.
- **Linux**: `bwrap` is extended with `--bind <root> <root>`.
- **macOS**: core wraps a confined command as
  `sandbox-exec -p <SBPL profile> -- <original command>`. The provider appends
  `(allow file-write* (subpath "<directory>"))` to the end of the profile inside core's
  `runnerArgv()` hook, and a `confine()` sentinel checks the append actually landed in
  the final argv. SBPL lets the last matching rule win, so the stock
  `deny file-write*` stays in force outside the workspace and the authorized
  directories. The runner is identified by the backend name core passes, not by the
  binary name, and an operator-declared `runnerCommand` profile is never rewritten;
  authorized directories are canonicalized through realpath in `policy.mjs` (Seatbelt
  matches resolved paths — `/tmp` and `/private/tmp` are the same place).

## Security boundaries (must read)

- **A broad `pattern` grants machine-wide execution**: the `allow` semantics include
  sandbox-escalation authorization, so one broad rule authorizes **any** command under
  that prefix to run outside the sandbox — `git *` even admits git protocol injection
  (`ext::sh`), and `pnpm *` amounts to allowing `pnpm run <any script>` / `pnpm dlx
  <any package>`. Express precise intent with narrow rules (`git status*`,
  `pnpm test*`).
- **Three hard tracks no rule can override** (a hit falls back to manual approval):
  1. unparseable structure: process substitution, `$((`, unbalanced quotes, excessive
     recursion — fail-closed;
  2. out-of-bounds paths: in the escalation phase, a write or redirection target
     outside the workspace and the authorized directories (including shapes that "look
     like a read but write", such as `uniq input output` or `git log --output=…`) is not
     auto-approved; an actual out-of-bounds write inside the sandbox is refused by the
     file fence. To write outside the workspace, the right way is to add the directory to
     the authorized directories — the command is then never refused by the sandbox and
     never needs an escalation approval;
  3. read-restriction linkage: an escalation would also lift the `noRead` limits, so a
     command referencing a read-denied target is never auto-approved — `allow` rules
     do **not** override this track either.
- **noRead only constrains the model's file tools and reads going through `ctx.fs`**:
  `cat`/`type`/`Get-Content` in bash/pwsh and the `grep`/`glob` tools (which spawn the
  native ripgrep, bypassing `ctx.fs`) cannot be enforced below the surface by file
  name/extension (process-level ACL deny / bwrap directory hiding are future work).
  **For genuinely sensitive files, move them out of the model's reach**, or use command
  rules to deny obvious read commands. Also: under a directory-wide deny rule, the
  **parent** directory's listing still shows the directory's name (the model can see
  that it exists, but cannot read anything inside it); read restrictions do not apply
  in a `danger-full-access` session (explicit full trust), consistent with the write
  sandbox.
- **The capability class table is a conservative hand-written table**: programs missing
  from it are `unknown` (prompt only, never auto-approved). A few deliberate
  conservative choices: `sed` is classed `opaque` (its `e`/`w`/`r` commands can execute
  and write files, so per-script parsing is unreliable); only the enumerated trusted `get-*` getters are classed
  `read`; any other `get-*` (including self-named programs) stays `unknown` and only
  prompts — the approved-verb convention is a naming habit, not a capability proof. Every program maps to exactly one table entry (`test/test.mjs` asserts the
  single source); new entries must come with tests.
- **Metaprogram expansion only covers package.json scripts**: `pnpm run <script>`
  (including `pre`/`post` hooks) is judged by the script's real content; when the
  manifest cannot be read or the script name does not exist, the engine stays
  conservative. `node script.mjs`, `mvn deploy` and the like have no capability-class
  fallback and need an explicit `allow` rule. Note: when the container command matches
  an `allow` rule, the authorization is inherited only by a script body that is
  `read` / `local-write` / `repo-exec` with no out-of-scope target and no env prefix;
  an `opaque` / `destructive` / `unknown` / `external` body is still judged on its own
  (otherwise one `pnpm *` would launder arbitrary scripts).

## Known limitations

- **Windows**: authorized directories must exist and be owned by the current user (the
  DACL must be writable); directories whose reclaim fails (e.g. ownership changed, DACL
  no longer writable) leave the grant list and enter the pending-revoke record, retried on
  the next reconcile; a deleted root counts as reclaimed, while a subdirectory that vanishes
  mid-reclaim records one failure and is dropped as missing on the next pass. A directory re-added to
  the config after a partially failed reclaim is materialized again before it shows as granted. A failed manifest save is
  remembered in memory and retried by the next reconcile (so no ACE is ever left unaccounted); the
  manifest is written as a whole file, so concurrent instances are last-writer-wins. The reclaim host prefers the
  built-in Windows PowerShell 5.1 and falls back to PowerShell 7 (pwsh); if both are
  missing the reclaim is deferred with a warning. If the plugin was uninstalled while
  ACEs remain, `node scripts/revoke.mjs` cleans them up in an emergency (normally
  unnecessary).
- **Linux**: the `bwrap` path is implemented but not yet real-machine verified;
  `landlock` is not supported.
- **macOS**: the append relies on the core shape "the profile rides `-p`"; if that shape
  changes, the stock profile is kept and a one-time warning is logged (the sandbox stays
  effective, only the authorized directories are not). `sandbox-exec` is deprecated by
  Apple — still functional on current systems, may stop working in a future version.
- The write/edit tools only admit authorized directories in `workspace-write` mode.
- noRead `ask` rules only apply to the read / read_image / edit tools; a write that
  overwrites an old file is only intercepted by `deny` rules at the fs layer, creation
  is unrestricted; a directory-wide `deny` additionally intercepts `listDir`.
- Installing/uninstalling/toggling the plugin while running relies on the dsh host's
  dynamic reload of the profile patch layer; if anything misbehaves, see
  [known issues](../issues/ki-1-session-controller-reload-race.md).
- If a dsh upgrade changes the base-class signatures (`SandboxPolicyService` /
  `SandboxedFileSystem` / `LocalSandboxProvider`), this plugin needs corresponding
  adjustments.

## Companion documents

- [Permission rules guide](permission-rules.en.md)
  ([简体中文](permission-rules.md)) — using and troubleshooting the permission rules (per-session directories included)
- [README](../../README.en.md) ([简体中文](../../README.md)) — installation and quick start
- [Development and testing](../development.en.md)
  ([简体中文](../development.md)) — tests, build and internal contracts
- [Known issues](../issues/ki-1-session-controller-reload-race.md) — background and
  handling of the KI-1 reload race
