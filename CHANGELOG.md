# Changelog

## [Unreleased]

### Fixed
- The locked `protect_hook_config` rule no longer asks when a call only starts a helper (Claude Code's `Agent`, or its older name `Task`, carrying only the string fields `prompt`, `description`, `subagent_type` and `model` and the boolean `run_in_background`) whose written instructions merely name `settings.json` or `settings.local.json`. The launch itself runs nothing and writes nothing; every call the helper then makes is still checked on its own. It still asks for a helper launch carrying any other field or a value of another type, for a tool with a similar name, and for every other call. No other rule changes: the other self-protection rules still read the instruction text. Because the first matching rule wins, a helper launch whose instructions name a settings file and also match a later locked rule (`protect_signet_symlink`, `protect_signet_process` or `protect_preflight_storage`) is now denied by that rule instead of asked by this one.
- The locked `protect_hook_config` rule no longer asks when a known native file edit (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`, carrying only their documented fields) merely stores text naming `settings.json` or `settings.local.json` in another file, for example a test fixture quoting a trust dialog. It still asks when that edit targets a settings file, and for every other call: patches in any form, commands, MCP tools, and edits carrying any other field.
- The locked `require_kindex_engagement_before_edits` prerequisite now also counts a Factory lane's own Kindex server (`mcp__lane-kindex__tag_start`, `..._tag_resume`, `..._search`, `..._context`, `..._ask`) and Cursor's Claude-compatible names for Kindex's tag tools (`MCP:tag_start`, `MCP:tag_resume`, which carry no server name). A Cursor lane that started its Kindex tag could otherwise never edit. Generic names such as `MCP:search` still do not count.
- MCP rule and policy edits replace the file atomically (write beside it, then rename), so a failed or partial write keeps the last complete policy, and a failed write is reported as a tool error (`isError`) instead of a success. A read-only file is still refused, and a linked policy file is updated at its target.
- With a policy pinned, task admission validates the system policy as `sign-policy` and `validate` do, so the three agree on whether it is valid. Unpinned admission is unchanged.

### Added
- Optional Ed25519 policy verification for hosted sandboxes. Use `signet-eval sign-policy --key FILE` on a trusted machine and set `SIGNET_POLICY_PUBKEY` in the sandbox to verify the deployed policy and user rules on every evaluation, including when a vault is absent. Each signature covers both files, so signed files from different bundles can't be combined, and a missing `rules.yaml` counts as empty. While the pin is set, a failed check denies every call (built-in ASK rules included), the disable and pause state files are ignored, and `disable`/`pause` refuse, so nothing in the sandbox can switch enforcement off. Without the pin, nothing changes.
- `signet-eval judge --rules FILE` answers a program that asks before it acts. It reads questions as JSON on stdin and answers from that one file, naming its version and SHA-256. It reads no vault or `~/.signet` policy and ignores `pause` and `disable`. A file, condition or question it cannot fully understand is exit code 2 and no answer, never an allow. Hook evaluation is unchanged.
- `signet-eval launch` starts Claude Code behind a wall on Linux (bubblewrap) and macOS (Seatbelt). The way out stays shut until the launcher has tried the decision-service guard itself, before the start and again on a report that a hook sends. It is a sandbox with a health check of the guard, not proof that Claude Code ran the guard for a tool. It needs Claude Code 2.1.295 or later. Commands have no network except to the hosts named, and can't read the home folder or write outside the project. The sandbox is the default-deny control that the decision-service hook asks for.
- Optional decision-service hook for Claude Code and Codex on macOS and Linux. It sends each tool call to a local AuthZEN service and, when it runs to completion, blocks anything the service does not explicitly approve. It is an extra check, not an enforcement boundary: it cannot enforce a denial when the host skips it, times it out or loses it, so protected actions need a separate default-deny control.
- Exact Claude Code 2.1.352 function-adapter host qualification, retaining 2.1.274 and 2.1.280 and refusing unknown builds. The unchanged Rust/TypeScript protocol pairing passed isolated real-host synthetic loopback controls for policy, redaction, and Kindex native task routing; this does not qualify managed Team entitlement or a production model provider. The host fixture now pins `CLAUDE_CODE_TMPDIR` to its private root.
- Cursor adapter (`--adapter cursor`) for `preToolUse`, `beforeShellExecution`, `beforeMCPExecution`, and `beforeReadFile`, with a sample `hooks/cursor-hooks.json`. Shell calls map to `Bash`, MCP calls carry their server identity, and Signet `ASK` reaches Cursor's approval prompt only for shell commands; elsewhere it denies. Malformed payloads deny in Cursor's response shape.
- Muse Code adapter (`--adapter muse`) for `PreToolUse` and `PermissionRequest`, with a sample `hooks/muse-hooks.json`. Muse native tool names map to Signet's canonical names; `ALLOW` emits no output because Muse rejects a bare allow, and `ASK` denies because Muse ignores it.
- `block_delete_tool` system default denies Cursor's native `Delete` tool, which `block_rm` never saw.
- Hook-mode tool calls expose the issuing model as `agent_model`, so rules can restrict tools by model (for example `not(matches(agent_model, '^claude-opus-'))`). Only the host envelope supplies it (`model`, or Antigravity's `modelName`); a session transcript is never read, since the agent can write it. Any `agent_model` in tool input is discarded on every hook adapter, the MCP proxy and Kindex task admission, so the agent cannot claim a model. Claude Code's classic `PreToolUse` input carries no model, so the field is absent there; the optional Claude function adapter passes the host's `$.session.model()` answer when available. The field is attached only for policies or active preflights that name it, and an unknown model leaves it absent, so negated allowlists fail closed.
- Optional secret masking. `~/.signet/secret_mask.yaml` names env files (for example `~/.profile`), optional key selectors and `min_length`. Selected values, and their JSON-escaped spellings, become `$NAME` in the action ledger, preflight records, result deliveries, the `integration redact` sanitizer, MCP management replies, MCP proxy reasons, hook reasons and CLI output. Policy still evaluates the original input, and the host runs the original command. Without the file, nothing changes.
- `contains_masked_value(parameters | field)` condition and the `{masked_keys}` reason placeholder.
- `block_masked_secret_literal` system default (unlocked) asks when tool input contains a literal masked value, naming the key and suggesting `$NAME` instead. It never matches without a secret-mask config.
- `protect_secret_reference_files` locked rule and `reads_secret_file()` condition deny any tool call whose command or path field names a `secret_mask.yaml` reference file (absolute, `~`, `$HOME`, `${HOME}`, or the bare name in its directory), except as the operand of `source` or `.`. Masking hides values in what signet-eval shows, but only this stops a read from reaching the model on hosts without output redaction. Written content, prompts and descriptions are not inspected. It never matches without a config.

### Changed
- The Claude function adapter keeps prompt and tool-output redaction on while Signet is disabled; disable now turns off policy only. Disabled still never blocks: if the sanitizer fails then, the original prompt or result is delivered with a warning. Run `signet-eval integration install-modern` after upgrading to install the new adapter.
- An ENSURE rule whose check script is missing or cannot be resolved now denies with a reason naming the check. Before, an unlocked rule allowed the call silently, which was only safe while the binary installed its own identity check. Copy `~/.signet/checks/` along with any `rules.yaml` that refers to it. A check that cannot run for any other reason (not executable, timed out, input too large) also names the check, even when the rule sets a custom `message`.
- ENSURE scripts get `SIGNET_TOOL_CWD_SOURCE` (`tool_input`, `host` or `process`) and `SIGNET_HOST_CWD` next to `SIGNET_TOOL_CWD`, so a check can tell a model-supplied directory from the host's. An empty tool `cwd` no longer hides the host value.
- The MCP `signet_edit_rule`, `signet_reorder_rule` and `signet_remove_rule` tools act on a user rule whose name matches an unlocked system rule. That user rule is the one evaluated. Before, the tools refused it as a system rule.

### Fixed
- Retired binary-owned identity rules are excluded consistently from effective CLI and MCP policy views. `validate` and `signet_validate` report a retired entry left in `policy.yaml` as an ignored rule to move into `rules.yaml`. User-authored rules and check files remain untouched.
- User-managed ENSURE scripts receive the original command and call working directory as literal `SIGNET_TOOL_COMMAND` and `SIGNET_TOOL_CWD` environment values, alongside normalized stdin. No personal account defaults are installed.

### Removed
- `github_identity_guard` and its embedded `gh-identity-matches-remote` check. The script hardcoded one developer's personal owner-to-account map, so on any other machine it denied every `git push`/`pull`/`fetch`/`clone` and `gh` call, and deleting the script didn't help because the binary rewrote it on the next matching call. A copy of the rule in an existing `policy.yaml` snapshot is ignored on load. An existing `~/.signet/checks/gh-identity-matches-remote` is left in place; no built-in rule invokes it, but an explicit user-authored ENSURE rule can still do so. Delete it by hand if no longer wanted. Anyone who wants identity enforcement can keep their own script and add an `ENSURE` rule to `rules.yaml`.

## [3.13.0] - 2026-09-24

### Added
- Optional Claude function adapter with prompt/output redaction, explicit installation, and versioned Kindex task admission receipts. Legacy integrations remain available.

### Fixed
- Preserve sanitized host refusal and command-error explanations instead of masking them as `tool_result_unavailable`.
- Scope binary self-protection to executable references and control invocations; repository names, source paths, and documentation content no longer trigger the binary rule by substring alone. The running owner executable remains protected at custom install paths, and ordinary execution wrappers retain protection. Other policy checks still apply.
- Claude function hooks recheck current owner state instead of retaining startup conflicts. Confirmed disablement remains neutral, repaired owners recover automatically, and failures report safe diagnostic categories. Recovery prompts remain available with explicit warnings if redaction is unavailable.
- Restored MCP proxy and management server builds with rmcp 2 by using its renamed text-content constructor.
- The optional Claude function adapter loads again. Claude Code 2.1.274 names settings-hook events under `classic.` and refuses a hooks module that registers the bare `PreToolUse` event, so on that build the whole module failed to load. Because `install-modern` retires the legacy command hooks, Claude sessions then ran with no Signet enforcement at all. The adapter now registers `classic.PreToolUse`, which keeps the same input envelope and `allow` / `ask` / `deny` result.

### Changed
- `integration install-modern` accepts exactly Claude Code 2.1.274 and 2.1.280; intermediate builds are rejected. The paired Rust/TypeScript adapter revision is `claude-functions-2.1.280-v1`, and plugin metadata is version 3.13.0. Upgrade the binary and rerun the installer together to avoid a revision conflict.
- On 2026-09-23, both exact accepted builds passed real Claude host checks with isolated configuration and a synthetic local provider: installed-plugin behavior, Kindex coexistence with native-task denial, and plugin validation. Builds 2.1.275–2.1.279 remain unqualified and rejected; version-probe mocks alone do not establish compatibility.

## [3.12.2] - 2026-08-27

### Added
- Added a ready-to-use Antigravity hook configuration at `hooks/antigravity-hooks.json`, plus setup and protocol documentation in the README and project site.
- Added regression coverage for live Antigravity command, file, multi-edit, MCP, allow, deny, spoofed-identity, and malformed-input payloads. The `test` CLI now exercises the same adapter parser as hook mode.

### Fixed
- Antigravity now parses its native nested `toolCall.name` and `toolCall.args` payload instead of treating valid requests as malformed, and emits Antigravity-native top-level `decision` / `reason` responses.
- Native Antigravity commands and file operations are normalized to Signet's canonical `Bash`, `Read`, `Write`, `Edit`, and `MultiEdit` policy fields so existing protections apply without Antigravity-specific duplicate rules.
- Antigravity `call_mcp_tool` requests now evaluate as canonical `mcp__<server>__<tool>` calls with unwrapped arguments. The native wrapper remains authoritative over lookalike fields, and incomplete or malformed wrappers fail closed.

## [3.12.1] - 2026-08-01

### Added
- Restored `github_identity_guard` as a shipped default covering Git remote operations (including option-bearing commands) and `gh` commands. Its trusted `gh-identity-matches-remote` script is embedded in the binary and installed atomically on first matching evaluation.
- Added locked `require_kindex_engagement_before_edits`, which denies direct edit tools unless tag/search/context engagement appears in the last 200 allowed ledger actions. It is a deny-on-missing precondition so successful engagement cannot bypass later safety or user rules.

### Changed
- Restored locked `prefer_persistent_task_store` to hard denial with Kindex task tools as the durable alternative.
- Existing system-policy snapshots are reconciled with current compiled defaults by rule name on every load. New protections therefore apply after a binary upgrade without rewriting human-authored extra system rules.
- The identity guard uses the remote-owner keyed, per-process GitHub account model and explicitly rejects global account switching as remediation.

### Fixed
- ENSURE checks now receive the normalized tool call on stdin and the shipped identity check receives command/workdir context directly. Explicit clone URLs and `--repo` targets can no longer silently fall back to the current checkout's remote.
- The identity guard remains after destructive Bash defaults, preventing a passing identity check from authorizing a force-push or another command blocked earlier in the policy.
- Allowed-action ledger entries now carry the client session identifier, and `has_recent_action` prerequisites only inspect that same session. The locked Kindex edit prerequisite additionally requires a distinct host-supplied session identifier, failing closed when only the legacy working-directory fallback or no identifier is available; an orientation action from another concurrent agent window can no longer satisfy it.

## [3.12.0] - 2026-06-13

### Added
- Added Antigravity and OpenCode hook adapters.

### Changed
- Changed the persistent-task-store rule from deny to ask. Version 3.12.1 restores the intended hard denial.

## [3.11.1] - 2026-05-29

### Fixed
- Scoped preflight state to real client chat/session identifiers before falling back to `SIGNET_SESSION`, preventing two agent windows in the same repository from sharing a preflight unintentionally.
- Hook evaluation now extracts session identifiers from client payloads and applies them process-locally for preflight, pause, and disable checks.
- Session-scoped preflights no longer deactivate global preflights or preflights from other sessions; active lookup prefers the exact session before an explicit global preflight.


## [3.11.0] - 2026-05-15

### Added
- **`INJECT` rule action** — 6th `Decision` variant alongside `ALLOW`/`DENY`/`ASK`/`GATE`/`ENSURE`. Inject rules emit advisory context strings into the agent's stream via the hook's existing `additionalContext` channel (Claude) or appended to the `message` field with a `[nudge]` delimiter (Codex `PermissionRequest`). Non-authoritative: the first-match-wins auth pass is unchanged; inject rules are evaluated in a separate post-auth pass that collects payloads from all matching rules.
- Recency-weighted probability with four trigger modes: `constant`, `step` (alias for constant), `linear` (ramps from 0 to `peak` over `peak_after_seconds`), `exponential` (`peak * (1 - exp(-(t-cooldown)/peak_after_seconds))`). Per-rule state persisted in new `injection_state` SQLite table (`rule_name`, `last_fired_ts`, `session_fires`, `session_start`).
- Four payload sources: `text:` (inline literal), `text_file:` (bare filename under `~/.signet/injections/`, no path separators or traversal), `from_command:` (entry name against HMAC-signed `~/.signet/inject_commands.yaml` allowlist, direct `execve` with no shell, env scrubbed to `PATH` only, 2s wall-clock timeout, 64KB stdout cap), plus optional template substitutions (`{tool_name}`, `{cwd}`, `{date}`, `{matched_param.X}`).
- **Load-time fast path**: when the loaded policy contains zero `INJECT` rules, the inject pass is skipped entirely (no SQL queries, no allocations). Zero overhead for users who don't author inject rules.
- HMAC integrity for the inject command allowlist: `signet-eval sign` extends to `~/.signet/inject_commands.yaml`; loading fails closed when a vault is set up but the allowlist HMAC sidecar is missing or invalid.
- CLI: `signet-eval injections` shows recent inject fires (`rule`, `session#`, `last fired`). `signet-eval inject-test <rule>` force-fires a single inject rule for testing, ignoring probability and cooldown.
- Validation: `signet-eval validate` rejects inject rules with `peak` outside `[0.0, 1.0]`, negative `cooldown_seconds`, non-positive `peak_after_seconds`, wrong number of payload sources, or unsafe `text_file` paths. `validate --fix` clamps the numeric ranges.
- `examples/inject_examples.yaml` — generic schema templates demonstrating the four trigger modes, payload sources, and template substitutions. Tool ships with no locked or default inject rules; behavioral shaping is entirely user-configured.
- Adversarial tests in `policy::goodhart_tests` covering substring false-positive prevention (`test_block_rm_does_not_false_positive_on_substring_words`), real-rm-invocation coverage (`test_block_rm_still_blocks_real_rm_invocations`), and shell-metacharacter prefix handling (`test_block_rm_handles_rm_at_token_start_in_pipes_and_subshells`).

### Fixed
- **`block_rm` false positives on substring word collisions.** The default `block_rm` rule used `contains(parameters, 'rm ')` — an unanchored substring match that denied any Bash command whose serialized parameters contained the bytes `rm ` as a substring. This produced false positives on benign commands navigating paths or words like `drone_swarm`, `firmware`, `transform`, `arm-toolchain`, `farm`, `warm`, `harmless`, `germ`, and many others. Real failure surfaced when `ls /Users/example/Code/drone_swarm` and `find /Users/example/Code/drone_swarm -name '*.py'` were both denied as "file deletion." The rule now uses `matches(parameters, '\brm\b')` — word-boundary anchored — which still blocks every real `rm` invocation (including those chained through shell metacharacters `;`, `&&`, `||`, `|`, `(`, `$(...)`) while eliminating the substring false positives.
- **`matches(parameters, …)` semantics.** The `matches` condition function previously looked up `parameters` as a literal field name in the JSON object — which always returned empty since the JSON's top-level keys are the parameter names themselves (e.g., `command`), not `parameters`. The function now special-cases the `parameters` field to run the regex against the full serialized parameter JSON, mirroring the existing `contains(parameters, ...)` semantics. Any other field name continues to be looked up by name. This makes `matches(parameters, ...)` actually usable as a regex equivalent of `contains(parameters, ...)`.

### Notes
- The inject pass introduces signet-eval's first non-determinism — `rand::thread_rng` rolls for each matched rule. Strictly scoped to advisory output; the authorization pass remains fully deterministic and reproducible.
- All 17 existing MCP tools (`signet_add_rule`, `signet_edit_rule`, …) accept the new `inject` block via the existing PolicyRule serde schema. Auto-sign continues to work after MCP mutations.

## [3.10.1] - 2026-05-08

### Fixed
- `load_merged_policy` no longer drops user rules from `rules.yaml` when the system `policy.yaml` is missing or malformed. Previously this branch returned `default_policy()` and silently discarded every user rule, so on hosts without a per-host system policy both `signet_test` *and* real hook enforcement were no-op for user-installed rules. Missing/malformed system policy now falls back to the hardcoded baseline (self-protection + system defaults) and still merges user rules on top.
- Three regression tests added covering missing system policy, missing system policy with self-protection preserved, and malformed system policy with user rules preserved.

### Added
- New locked default rule `prefer_persistent_task_store`: denies Anthropic's session-local `Task*` tool family (`TaskCreate` / `TaskUpdate` / `TaskList` / `TaskGet` / `TaskOutput` / `TaskStop`) and routes the agent to a persistent task store such as kindex's `mcp__kindex__task_*`. Ships locked so it cannot be silently overridden by an unlocking user rule.

## [3.10.0] - 2026-05-03

### Added
- Codex hook adapter support via `--adapter codex` and `--adapter codex-permission`.
- Codex `PreToolUse` mapping: `DENY` emits Codex deny JSON, `ALLOW` emits no output, and `ASK` maps to deny because Codex does not yet enforce `ask` at `PreToolUse`.
- Codex `PermissionRequest` mapping: explicit allow/deny decisions, with Signet `ASK` deferring to Codex's normal approval prompt.
- Codex hook configuration example at `hooks/codex-hooks.json`.
- Integration tests covering Codex `PreToolUse` and `PermissionRequest` response shapes.

### Changed
- CLI description and docs now describe signet-eval as agent-agnostic policy enforcement for Claude Code and Codex.

## [3.8.0] - 2026-04-02

### Added
- `validate --fix` CLI flag — auto-fixes clampable issues (gate.within, ensure.timeout clamping) and removes broken unlocked rules; writes updated policy and re-signs if vault exists
- `validate --fix --dry-run` — previews what --fix would change without writing to disk
- `status` now shows complete enforcement state: global disable, disabled sessions, global pause with expiry, per-rule/per-session pauses with timestamps
- `status` shows enforcement overrides even without a vault (file-based state is independent)

### Fixed
- `enable` (no flags) now clears both global disable AND all session disables in one invocation; previously required running twice if both existed
- `status` no longer returns exit code 1 when vault is not set up — enforcement info is still useful without a vault

## [3.6.0] - 2026-04-01

### Changed
- `github_identity_guard` moved from self-protection (locked) to default policy (unlocked) — no longer blocks git operations on fresh installs without the check script
- `validate_policy()` returns structured `ValidationDiagnostic` with severity (Error/Warning), actionable `fix_hint`, and `auto_fixable` flag
- MCP `signet_validate` tool shows actionable fix hints per diagnostic; accepts `fix=true` to auto-repair broken rules
- CLI `signet-eval validate` displays ERROR/WARN with fix instructions

### Added
- `fix_policy()` function — auto-removes broken unlocked rules, clamps out-of-range gate.within and ensure.timeout; never touches locked rules
- Ensure script existence and executable checks (Warning-level diagnostics)
- `has_recent_action` added to KNOWN_CONDITION_FNS (was implemented but missing from validation whitelist)
- Graceful ensure resolution for unlocked rules: missing script = allow (locked rules still fail-closed)

## [3.5.0] - 2026-03-28

### Added
- `has_recent_action('search', within)` condition function -- searches both tool name and detail columns in the action ledger; supports pipe-delimited OR for multiple search terms
- `require_plan_before_code` default rule -- ASKs before Edit/Write/NotebookEdit if no recent EnterPlanMode or TaskCreate action in the ledger
- `protect_core_files` default rule -- ASKs before Edit/Write on paths matching core/dsl/schema/engine patterns

### Changed
- GATE action `has_recent_allowed_action()` now searches both `tool` and `detail` columns (was detail-only, so tool-name-based gates silently failed)
- GATE `requires_prior` supports pipe-delimited OR: `"EnterPlanMode|TaskCreate"` matches either term

### Note
The `require_plan_before_code` rule fires before other Edit/Write rules (first-match-wins). Without a logged plan, agents see "Present a plan" before any other edit-related rule.

## [3.4.0] - 2026-03-27

### Fixed
- Default policy tool patterns were overbroad (matched substrings instead of exact tool names)
- `query` subcommand output now goes to stdout instead of stderr

## [3.3.0] - 2026-03-22

### Added
- Gate and Ensure action types for prerequisite enforcement
- Claude Code plugin structure
