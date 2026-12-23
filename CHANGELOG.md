# Changelog

## 3.9.134

Local-workspace security hardening across setup, hooks, self-protection, and API transport, plus Codex `0.1.5` plugin pins and `@getmarrow/sdk@3.9.1`.

- **Setup symlink & atomic-write protection (`src/hook-contract.ts`, `src/cli.ts`, `src/hook*.ts`):** validates every path component with `lstatSync` + `realpathSync` containment and writes atomically (`openSync(..., 'wx')` + `renameSync`) across `CLAUDE.md`, `.claude/settings.json`, and `~/.grok/hooks/marrow.json`.
- **Env-key `MARROW_BASE_URL` protection & hook integrity (`src/env.ts`, `src/index.ts`, `src/hook-pre-action.ts`, `src/own-server-identity.ts`):** protects environment-supplied `MARROW_API_KEY` against unallowlisted remote `MARROW_BASE_URL` overrides (rejecting `@`-in-path, queries, fragments, wildcards, and Windows `~/.marrow/env`); removes untrusted `MARROW_AUTO_HOOK=false` hook bypasses; rejects foreign nested tool wrappers on `antigravity`.
- **Expanded self-protection, secret paths & transport hardening (`src/self-protect.ts`, `src/secret-paths.ts`, `src/request-reliability.ts`, `src/status-cache.ts`, `src/guidance-cache.ts`, `src/ping-state.ts`, `src/codex-plugin-pins.ts`):** adds `.clinerules/hooks`, `.mcp.json`, `.cursor/mcp.json`, `.gemini/{config,antigravity}/mcp_config.json`, `.git/hooks`, `.ssh/authorized_keys`, and sidecar token paths (`**/.marrow/{controllers,sidecar}/**`); sets `redirect: 'manual'` on API fetches; caps stdin/stdio frames; hardens cache temp files; redacts fleet/handoff inputs; adds Codex `0.1.5` plugin pins.
- Version 3.9.134 in package.json, package-lock.json, server.json and the adapter version constant; `@getmarrow/sdk` is pinned to 3.9.1; dist/ rebuilt from src/.

## 3.9.133

Passive token/dollar ROI proof across Antigravity, Claude Code, and Codex (`workflow_id`, honest first-party billing/dimension defaults with proxy/cloud opt-out, Claude `cache_ttl`), truthful `pending-decisions` handling of `202 observed_unverified` and `committed: false`, `hook-label-shapes` commit-shape parity (`cd`, `git -C`, `--`), and fail-closed `degraded_gate_no_authority` enforcement.

## 3.9.132

Cloudflare edge 403 hash-only fallback with `cf-ray` visibility, `PostToolUse` outcome closure for allowed/warned `PreToolUse` decisions with Antigravity proof-pack handoff and non-zero exit-code failure detection, passive token usage resilience across >64 KB transcript lines, `Stop`/`PostToolUse` exit hygiene and 2.5 s session-end timeout, hardened read-only `git` & `ps` guards, truthful `host_capability` alignment, coherent `risk_gate` after owner approval wait, lazy `@getmarrow/sdk@3.9.0`, and Adaptive Production Risk Tiers guidance.

- **Edge HTTP 403 WAF resilience & `cf-ray` visibility (`src/request-reliability.ts`, `src/hook-pre-action.ts`):** stores sanitized `cf-ray` on `MarrowRequestError` (`cfRay`, `message`, `exactFix`, and `structuredRequestFailure` `error.cf_ray`), retries `PreToolUse` `/v1/agent/runtime` once with hash-only `normalized_action` (`withoutSentText`, preserving `command_sha256`) on `edge_access_denied` for both protected and routine commands, and surfaces a non-blocking `additionalContext` notice on persistent unprotected 403 instead of silently swallowing the error.
- **Allowed/warned `PreToolUse` outcome closure & Antigravity `PostToolUse` parity (`src/pending-decisions.ts`, `src/hook-pre-action.ts`, `src/hook.ts`, `src/hook-contract.ts`):** adds a private (`0700`/`0600`), bounded, key-isolated local pending-decision tracker (`~/.marrow/pending-decisions/state.json`) so `PostToolUse` / `PostToolUseFailure` commits real terminal outcomes via `POST /v1/agent/commit` (bounded timeout + transient retry spooling) instead of leaving decisions unclosed; detects non-zero exit codes in Antigravity `run_command` `result` as `success: false` while keeping exit code `0` as `success: true`; enables Antigravity and Gemini proof-pack handoff via `hookSpecificOutput.additionalContext` instead of printing `{}`.
- **Passive token usage resilience & provider/billing normalization (`src/antigravity-native-usage.ts`, `src/claude-native-usage.ts`, `src/codex-native-usage.ts`):** checks usage event markers before `lineBytes` and skips oversized lines (`continue`) instead of aborting turns with `transcript_line_limit`; raises `readMs` to `200` ms across all three collectors; maps Gemini (`google`), Claude (`anthropic`), and OpenAI (`openai`) providers with `token_semantics: 'disjoint'` and verified first-party `billing_host` only when proven by `MARROW_MODEL_USAGE_ENDPOINT`.
- **`Stop` & `PostToolUse` exit hygiene, timeout, and normalization (`src/cli.ts`, `src/hook-session.ts`, `src/hook-pre-action.ts`):** invokes `exitOnceAnswered()` and background lifecycle nudge after `hook` and `sessionHook`, raises `SESSION_END_TIMEOUT_MS` to `2500` ms (bounded inside `ANTIGRAVITY_STOP_BUDGET_MS`), passes normalized `source.transcript_path` and `source.hook_event_name` to `settleAtPrompt`, and eliminates duplicate `normalizeHookEventPayload` on stdin.
- **Truthful `host_capability` & host coverage (`src/hook-activity.ts`, `src/host-capability.ts`, `src/cli.ts`):** wires private client-self-reported local hook activity (`~/.marrow/hook-activity.json`, `0600`, 24 h TTL) into `mcpHostCapability()` while preserving `certified_by_marrow: false` and `coverage_verified: false`, aligns Antigravity's expected hook stages to its 3 installed hooks (`PreToolUse`, `PostToolUse`, `Stop`), and adds Antigravity, Cursor, Windsurf, and Cline to `hostCapabilityInstructions`.
- **Hardened read-only `git` & `ps` guards, coherent approval state, startup speed & Adaptive Risk guidance (`src/hook-tool-policy.ts`, `src/hook-pre-action.ts`, `src/index.ts`, `src/cli.ts`):** allows read-only `git --git-dir`/`--work-tree` and `grep`/`rev-list`/`cat-file`/`merge-base`/`describe` while rejecting any single-dash `git grep` `-O` pager flag (`/^-[^-]*O/`) and attached `-f<file>` (`/^-[^-]*f./`); avoids loading `./seatbelt/mapper` on Linux `ps -ef` while strictly catching `-F`, attached short-flag values (`-uroot`, `-Ccat`), and newline-separated `ps` env dumps; forwards `prompt` into `antigravityPreActionHookOutput` and honors Antigravity headless env flags in `noPersonAtPrompt`; updates `risk_gate` and `completion_contract` coherently on verified owner approval wait and rewrites raw `/v1/agent/gate-receipts/...` paths in `owner_approval_request.message`; lazy-requires `@getmarrow/sdk` (bumped to `3.9.0`), normalizes `target` in `marrow_commit`, adds Adaptive Production Risk Tiers / `target` / `check_approval_receipt_id` / `failure_cause_code` guidance to MCP `instructions`, and cleans up stale copy.
- Version 3.9.132 in package.json, package-lock.json, server.json and the adapter version constant; `@getmarrow/sdk` is pinned to 3.9.0; dist/ rebuilt from src/.

## 3.9.131

Verified Antigravity `run_command` command-text forwarding with `PostToolUse` hash parity (unlocking real AST shell classification, `reuse_shape_key` host-approval learning, JEV upfront quieting, and Adaptive Production Risk Tiers), `target` & Adaptive Risk proof forwarding on `marrow_agent_runtime`, structured `owner_approval_request.check_call`, and deterministic CI flake hardening while preserving all fail-closed security invariants.

- **Verified Antigravity `run_command` command-text forwarding & `PostToolUse` hash parity (`src/hook-contract.ts`, `src/normalized-action.ts`, `src/hook-pre-action.ts`, `src/hook.ts`):** adds getter-safe, fail-closed `isVerifiedAntigravityRunCommandEvent()` verifying authentic `PreToolUse` / `PostToolUse` / `PostToolUseFailure` Antigravity `run_command` payloads with unshadowed string `CommandLine`, zero truncation, zero foreign/Cline/prototype-chain routing keys, and single-key `{ command }` input. Enables safe redacted command-text forwarding on `antigravity-pre-action-hook` through the same `eligibleHostText` / `sourceControlCommandText` secret-redaction and key-withholding pipeline as Claude Code `Bash` (stripping command text before disk hold state), and wires `hostTextHashOnly` on `antigravity-hook` so `PostToolUse` computes matching plain `command_sha256` without ever sending command text. Preserves `F1` hash-only isolation for Windsurf, Gemini, Codex, Grok, Cursor, Cline, and generic entrypoints.
- **`marrow_agent_runtime` `target` & Adaptive Production Risk proof support (`src/tool-catalog.ts`, `src/cli.ts`):** exposes optional `target` in `marrow_agent_runtime`'s input schema and forwards redacted, home-path-normalized `target` to `/v1/agent/runtime` (aligning with `marrow_commit` and enabling Adaptive Production Risk clean-ship streak binding on `(account_id, target_key)`), plus documents `rollback_target` and `ci_status` in `proof`/`context` descriptions.
- **Structured approval check call (`src/index.ts`, `src/cli.ts`):** includes `check_call: 'marrow_agent_runtime({ check_approval_receipt_id: "..." })'` on `owner_approval_request` so MCP clients immediately see the exact MCP call for checking owner approval status.
- **CI test isolation (`test/mcp-109-n2-rows.test.js`):** sets `MARROW_HOOK_BACKGROUND_NUDGE: 'false'` in temporary-home subprocess fixtures to prevent detached background-nudge `ENOTEMPTY` races on `rmSync`.
- Version 3.9.131 in package.json, package-lock.json, server.json and the adapter version constant; `@getmarrow/sdk` is pinned to 3.8.1; dist/ rebuilt from src/.

## 3.9.129

Reliable native passive token usage capture across Antigravity, Claude Code, and Codex, local passive-usage capture observability in `marrow_agent_status`, home-path normalization to prevent `action_text_hidden`, snappier `wait_for_approval_ms` defaults, and faster PostToolUse/Stop hooks while preserving all fail-closed security invariants.

- **Antigravity `Stop` passive usage capture fix (`src/antigravity-native-usage.ts`):** allows both `transcript.jsonl` and `transcript_full.jsonl` under `~/.gemini/antigravity-cli/brain/<conversationId>/.system_generated/logs/` and falls back safely to the verified brain transcript when Antigravity sends an empty or non-brain workspace `transcriptPath`, while strictly rejecting traversal (`..`), symlinks, cross-conversation paths, and non-`.jsonl` paths with `realpath` containment and malformed-line tolerance.
- **Claude Code native transcript passive usage reader (`src/claude-native-usage.ts`, `src/hook-session.ts`):** captures bounded, deduplicated per-call disjoint token deltas (`provider: 'anthropic'`, `token_semantics: 'disjoint'`, `input_tokens`, `cached_tokens`, `cache_write_tokens`, `output_tokens`) from `~/.claude/projects/` JSONL transcripts on `claude-session-hook` (`Stop`) with `realpath` containment, private atomic checkpoints under `~/.marrow/claude-native-usage/`, deduplication of streamed chunks by `message.id`/`requestId`, malformed-line tolerance, and zero prompt/completion content retention.
- **Codex passive usage silent-drop fixes (`src/codex-native-usage.ts`):** tolerates Linux User Private Group permissions (`0o775`/`0o770`/`0o664` with matching `gid`) on `~/.codex/sessions`, uses persisted same-thread checkpoints to prove single-response turn deltas after Turn 1, loops `readSync` for full tail reads, skips malformed JSONL lines, enforces `realpath` containment, and caps upload latency with an `AbortController` timeout.
- **Passive usage capture observability (`src/passive-usage-status.ts`, `src/cli.ts`):** persists lightweight, sanitized per-harness capture status (`ok | no_delta | skipped | rejected`, sanitized reason token, timestamp, count — zero paths, prompts, or secrets) to `~/.marrow/passive-usage-status.json` and surfaces `passive_usage_capture` in `marrow_agent_status`.
- **Prevent `action_text_hidden` & snappier approval wait default (`src/redact.ts`, `src/index.ts`, `src/cli.ts`, `src/tool-catalog.ts`):** normalizes local `$HOME/...` prefixes to `~/...` in `marrow_agent_runtime` actions so home-directory script paths do not trigger `[redacted-path]` / `action_text_hidden`, adds a clear rewrite hint when the backend still returns `reason: 'action_text_hidden'`, and lowers default `wait_for_approval_ms` when `request_owner_link: true` sends a link from `45000` to `15000` ms (keeping explicit `0..120000` overrides intact).
- **Hook latency optimizations (`src/hook.ts`, `src/host-approval.ts`, `src/hook-session.ts`):** makes `normalizedAction` lazy in `settleAfterTool` (skipping shell/path normalization on non-held `PostToolUse` calls), eliminates duplicate `stableToolCorrelation` calls in `runHookCommand`, and runs non-Antigravity `Stop` hook tasks concurrently.
- Version 3.9.129 in package.json, package-lock.json, server.json and the adapter version constant; `@getmarrow/sdk` is pinned to 3.8.1; dist/ rebuilt from src/.

## 3.9.127

Automatic email one-tap approval tap detection in `marrow_agent_runtime`, concurrent Antigravity `Stop`-hook passive token usage capture, and backend `not_sent` reason surfacing while preserving all fail-closed security invariants.

- **Automatic email one-tap approval tap detection (`wait_for_approval_ms`):** adds optional `wait_for_approval_ms` (clamped `0..120000`, defaulting to `45000` when `request_owner_link: true` sends or reuses a live link; `0` returns immediately) to `marrow_agent_runtime`, polling `GET /v1/agent/gate-receipts/:id/owner-approval` at the server's clamped interval (`[2000, 10000]`, default `3000` ms) until terminal (`approved`, `declined`, `expired`, `superseded`, or `terminal: true`) or timeout. Verified owner approvals cleanly update `authorization_state: 'approved_by_owner'`, `owner_approval_request.state: 'approved'`, `owner_approval_status`, `approval_wait`, and `exact_next_action`; refusals/expiry/superseded preserve refusal state; timeouts return the held payload cleanly with `approval_wait.timed_out: true` without throwing or inventing approval. Also supports bounded polling on `check_approval_receipt_id` with `wait_for_approval_ms > 0` and surfaces backend `reason` on `owner_approval_request.state === 'not_sent'`.
- **Antigravity `Stop`-hook concurrent passive token capture:** runs `captureAntigravityNativeUsage` concurrently via `Promise.allSettled` alongside `recordLifecycleEvent`, `boundedSessionEnd`, and `flushHoldOutbox` inside a bounded `4500 ms` fail-open Stop budget (with `ANTIGRAVITY_USAGE_LIMITS.submitTimeoutMs = 3000`) while keeping non-Antigravity hosts unchanged.
- Version 3.9.127 in package.json, package-lock.json, server.json and the adapter version constant; `@getmarrow/sdk` is pinned to 3.8.1; dist/ rebuilt from src/.

## 3.9.126

Antigravity hook timeout headroom, PascalCase `CommandLine` extraction with anti-shadowing, non-shell coordination tool normalization, passive Antigravity token capture, and automatic lifecycle spool self-healing while preserving all fail-closed security invariants.

- **Antigravity hook budget & fail-open prevention:** aligns Antigravity's pre-tool budget to `9_000 ms` and settle budget to `4_000 ms` (matching Cursor inside the 15 s host hook timeout) so remote control checks complete cleanly with 6 s of headroom instead of hitting host fail-open timeouts.
- **Antigravity `CommandLine` extraction & anti-shadowing:** extracts Antigravity PascalCase `CommandLine` (plus `Path`/`TargetFile`/`AbsolutePath`/`Cwd`) across `hook-tool-policy`, `self-protect`, `hook-pre-action`, `hook-contract`, and `normalized-action`, adds `run_command` to `SHELL_TOOLS`, scans all present shell keys (`command`, `cmd`, `CommandLine`) as Bash twins so no field can shadow another, and marks dual-field payloads `truncated: true` with full-input `exact_hmac` and no plain host text.
- **Antigravity coordination tools & closed schema hardening:** classifies strictly read-only Antigravity UI/coordination calls (`update_steps`, `manage_task` list/status, `manage_subagents` list, `ask_question`, `send_message`, `invoke_subagent` research) under strict plain-object closed schemas with `input_truncated` and `mcp_context` guards, and normalizes native coordination tools (`update_steps`, `send_message`, `manage_task`, `manage_subagents`, `ask_question`, `invoke_subagent`, `define_subagent`, `schedule`, `swarm`) without shell fields as whole-input `tool_kind: 'other'` (`input_sha256`) rather than `tool_kind: 'shell'` with empty `programs: []`.
- **Lifecycle spool auto-healing & dead-letter quarantine:** adds `marrow-mcp drain-spool --quarantine-dead` to safely prune permanently exhausted dead letters, and auto-heals the lifecycle spool on same-harness `2xx` proof and MCP version upgrades with a persisted proven-harness exhausted retry ceiling so stuck spools recover automatically without unbounded retry loops.
- **Passive Antigravity native token capture:** reads bounded per-step disjoint token deltas from Antigravity CLI `transcript.jsonl` on `Stop` (`antigravity-session-hook`) with atomic private checkpointing, path hardening, and bounded submission inside the `Stop` timeout budget.
- Version 3.9.126 in package.json, package-lock.json, server.json and the adapter version constant; `@getmarrow/sdk` is pinned to 3.8.1; dist/ rebuilt from src/.

## 3.9.124

UX and reliability pack across hook denials, Antigravity interactive approvals and native read-only tools, lifecycle spool hygiene, Codex passive usage, post-tool correlation, and 18-host recognition while preserving all fail-closed security boundaries.

- **Hook (`HTTP 401 UNAUTHORIZED`):** added an explicit fail-closed `unauthorized` control failure path that names the resolved key source cleanly (e.g., `process environment MARROW_API_KEY` vs `~/.marrow/env`, never key bytes) and prints the plain owner refresh/doctor fix.
- **Antigravity interactive approvals & seatbelt alignment:** enabled interactive `ownerApprovalPrompt()` for `antigravity` so held actions emit protojson `{"decision":"force_ask","reason":...}` in interactive sessions and fail closed to `{"decision":"deny","reason":...}` when headless markers (`CI`, `MARROW_NON_INTERACTIVE`, `AGY_HEADLESS`, `ANTIGRAVITY_HEADLESS`) are set; verified `seatbeltPassOutput()` aligns with protojson `"ask"` for normal pass-through confirmation.
- **Lifecycle spool capacity & bounded same-namespace `401`/`403` recovery:** `409` (`server_owned`) rows are now pruned on delivery, recovery, and manual drain instead of accumulating toward `MAX_EVENTS = 1000`. Once a `2xx` delivery succeeds on the exact same `(spool file, apiKey, agentId)` namespace, bounded passive recovery retries `auth` (`401`/`403`) dead letters one at a time within `RECOVERY_MAX_EVENTS_PER_NUDGE`, cooldown, and `RECOVERY_MAX_ATTEMPTS`, aborting immediately if `401`/`403` recurs and preserving strict cross-namespace isolation.
- **Codex passive model usage:** replaced the exact `'0.157.1'` transcript version check with a strict semver floor (`>= 0.157.1` and `< 1.0.0`) and allowed optional `agentId` (keying checkpoints safely by `(apiKey, agentId || 'account', thread)` so default single-agent installs report passive usage).
- **Antigravity/Gemini/Grok `PostToolUse` & `PostToolUseFailure`:** restored `privateHookLoopGuardPayload.toolInput` once (`ranWith`) at the top of `PostToolUse` processing for `classifyTool`, `shouldSkipAutoLog`, `deriveAction`, and `stableToolCorrelation` (keeping `event.tool_input` redacted and off the wire), and added `PostToolUseFailure` to `ANTIGRAVITY_EVENT_NAMES` with `success = false`.
- **18-host recognition & MCP `initialize` fallback:** added `cline`, `vscode`, `copilot`, `opencode`, `zed`, `continue`, `hermes`, `openclaw`, `pi`, `roo-code`, and `kilo-code` (plus aliases such as `vscode-copilot` → `vscode` and `agy` → `antigravity`) to `host-capability` and `SOURCE_CLIENTS`, and captured MCP `initialize` `params.clientInfo.name` as a display-only fallback when `MARROW_CLIENT` is unset.
- **Antigravity read-only native tools & research subagent:** added `search_web`, `find_by_name`, `grep_search`, `view_file_outline`, `view_code_item`, `command_status`, `list_resources`, and `read_resource` to `READ_ONLY_TOOLS` (with `grep_search`, `view_file_outline`, and `view_code_item` in `CONTENT_READ_TOOLS` plus PascalCase path extraction so secret paths stay protected), and treated strictly read-only `invoke_subagent` (`TypeName: "research"`, no shell fields) as non-acting read-only delegation while keeping write-capable subagents fully protected.
- Version 3.9.124 in package.json, package-lock.json, server.json and the adapter version constant; `@getmarrow/sdk` is pinned to 3.8.1; dist/ rebuilt from src/.

## 3.9.119

- Hook (Cursor): the pre-action hook now has a 9 s budget (was 4 s) inside Cursor's 15 s hook timeout, so a keyed commit that needs three server calls shows Marrow's real answer instead of "did not answer in time"; a held or protected action that does not get Marrow's answer in time is still held, a routine action that cannot be held keeps the same flow as before on a slow server, and every other host keeps its budget. `MARROW_HOOK_TIMING=1` (exactly) prints one stderr line per control call with a fixed route name and milliseconds, nothing else, when the hook exits; if stderr fails (closed, full or erroring) the lines are dropped and the answer is unchanged.
- Hook (records): every held call now ends with a record. At SessionStart and Stop, as at each prompt, the hook settles the session's still-open held Claude Code calls from the transcript: a declined dialog is recorded as the operator's decline; a call whose gate receipt expired with no answer is recorded as unanswered, never as a decline, an approval or a success; a call already answered keeps its one verdict. The record of a held call that ran carries that hold's own decision id, and a known host result is no longer marked as a pending outcome.
- Hook (owner link): when a person is at the session (the host asks its user and no owner decline stands, or `request_owner_link: true`), `marrow_agent_runtime` asks Marrow once per held receipt to send the account owner its one-tap link; the reply names the channel, never the link. If that request times out, drops or gets an unreadable reply, the text now says the link may have been sent instead of "Nothing was sent". A service that answers it sent nothing keeps the "Nothing was sent" text. The hold and its state are unchanged.
- Hook (delete targets): the targets of shell deletes (`rm`, `rmdir`, `unlink`, `shred`, `srm`, `wipe`, `trash`, `trash-put`, `rimraf`, `find -delete` and `find -exec rm`) are sent for the server's delete floor on every shell call, including a plain push or deploy. `--` ends `cd`'s options and is never read as a folder, so `cd -- /usr && rm -rf lib` sends `/usr/lib`; `builtin cd` and `builtin -- cd` read as `cd`. Repeated targets are dropped before the 64-target cap, so repeats cannot hide a later one, and a 65th distinct target marks the action as cut.
- Hook (production list): a program, or a script run by a script runner, that is listed in the owner's `~/.marrow/protected-programs.json` is held with that entry's class (deploy on production, publish on npm or security on secrets), whatever its flags and dry runs included; an entry's `args` limit it to a subcommand. The list is read only when it is the owner's own regular file that only the owner may write: a symlink, another user's file or a group- or world-writable file (not checked on Windows) counts as unreadable. A list that is present but unreadable or malformed holds every run of a `marrow-*` name and of every name in the last-good copy; no file means no list. Text the hook cannot split holds when it contains any listed word; a command over 65,536 characters, a scan longer than its 25 ms budget and a clock reading that is not finite also hold. An entry only adds holds.
- Hook (held push or merge): when the first reason from Marrow is only the decision brief's, the held message quotes the gate's source-control reason instead; an owner rule, floor or category reason that comes first is still quoted first. Text only.
- Hook (protected push): on Codex, Cline and Windsurf, a protected push or merge hold is no longer left to the host's own approval step, which could answer a second identical push from an allow it remembers. It is held there, and the account owner's one-tap link is requested. Every other hold and every other host answers as before.
- Hook (deadline): a hook process that starts after its own deadline (for example a slow `npx` start) makes no control call: the answer is the slow hold at once, for every action. A process with time left is unchanged.
- Hook (argument vectors): a shell tool call whose `command` or `cmd` is an argument vector (Codex sends `["bash", "-lc", "..."]`) is also read as the command it runs, so `git push -f origin main` beside a harmless description is held. The answer is the stricter of the two readings, never looser than before.
- Hook (exit): a stderr write that throws at once no longer escapes as an uncaught error; the hook exits with its answer's status, so a held force push still exits 0 with the hold on stdout.
- `marrow_commit`: an explicit `blockers: []` counts as given in `still_missing`, as the service's proof check accepts it; every other empty list is still reported missing.
- `marrow_auto`: a refused spool write (for example under a symlinked HOME) no longer costs the call its reply. The reply says the spool is unavailable, never the path or the error, and its logging field no longer says `durably_queued` when nothing was queued. The spool still writes nothing there.
- Redaction: the password of `curl -u USER:PASSWORD` (also `-U`, `--user`, `--proxy-user`, attached, with `=` or a blank, quoted or bare) is hidden in sent text, in a curl-family command's own segment. The user and every other word stay, so texts that differ outside the password stay different; mixed or unclosed quoting hides everything after the first colon. A value with no colon, and `-u` of any other program, stay as they are.
- Seatbelt: a program word with an `.exe`, `.cmd`, `.bat`, `.com` or `.ps1` suffix (`git.exe`, `npm.cmd`, `wrangler.ps1`) is also read as the program it names on every platform (WSL runs Windows programs), next to the unchanged reading, so it only adds stops.
- Loop guard: the call fingerprint now covers every byte of a call, not only the first 16,384 characters of a string, 128 array items or keys, and 8 levels of nesting, so calls that differed only past those cuts no longer count as repeats. A byte-identical repeat is refused as before. If the full digest reaches a bound (128 MiB, 1,000,000 nodes, depth 256), fails or takes longer than 250 ms, the call is judged on its cut form with the cut answer or a stricter one.
- Loop guard (Windows): a plain lock file seen with 0 links, while its holder releases it, takes the next attempt instead of failing the first hook call with an unsafe-state error. A hard link, a link or a folder at the lock path stays unsafe. The POSIX branch is unchanged.
- Workflow lint (a repository check, `scripts/workflow-secret-lint.cjs`; not part of the npm package): R3 flags more environment dump and trace forms in a step that holds a secret; R4 reads a `uses` inside a flow map or flow list and requires a full commit SHA; R5 now applies to a job that passes secrets on (`secrets: inherit` or a map) and reports the hand-off; and the job guard must be exactly the master dispatch, optionally or'd with the `mcp-registry-v*` tag push.
- Version 3.9.119 in package.json, package-lock.json, server.json and the adapter version constant; `@getmarrow/sdk` is pinned exactly to 3.8.1; dist/ rebuilt from src/.

## 3.9.118

3.9.117 was tagged but never published: its publish run stopped on one test that raced the hook time limit. 3.9.118 carries the same package changes plus that test fix.

## 3.9.117

Clearer words in the agent's output, and the seatbelt reads two more command shapes; every other decision is unchanged from 3.9.116.

- Wording: the hook says Marrow warns instead of Marrow advisory, names an approval gate instead of a named yes, and calls a risk gate with enforced:false warn-only.
- Seatbelt: reads the shell body after `-c --` and `-c -x`, and reads `hub push` as `git push` (stricter).
- Tests: the keyless hook fixture home stays outside every temp folder.
- Version 3.9.117 in package.json, package-lock.json, server.json and the adapter version constant; `@getmarrow/sdk` is pinned exactly to 3.8.1; dist/ rebuilt from src/.

## 3.9.116

A gate receipt now leads to its full record: the decision trace shows the action's chain, and the buyer proof returns the exact signed export. The hook also says why when Marrow is unreachable or slow.

- Receipt chain: `marrow_decision_trace` with a gate receipt id shows that action's chain: attempt, decision, owner approval, outcome.
- Signed export: `marrow_buyer_proof` with a gate receipt id returns the exact signed export text for offline checks with SDK 3.8.0 `verifySignedRecords`. No new tools; the tool count stays 17.
- Agent scope: when a key is bound to other agents, the refusal names the agent ids the key may use.
- Outage and slow text: when Marrow is unreachable or slow, the hook says why and what to do; the decisions themselves are unchanged from 3.9.115.
- Tests: the lifecycle spool holds nothing when the clock moves back; keyless listings keep the previous reading.
- Version 3.9.116 in package.json, package-lock.json, server.json and the adapter version constant; `@getmarrow/sdk` is pinned exactly to 3.8.0; dist/ rebuilt from src/. The installer 0.1.73 and Q5 fixtures and the tests that pin the pack carry this version and the SDK pin. The MCP Registry entry stays at 3.9.114 for this release.

## 3.9.115

The pre-action hook answers as soon as Marrow's runtime call returns, labels routine calls by their command words instead of data words, and adds one update line when a newer version is out. Setup, spool and edge-refusal fixes are in the bullets below.

- Answer time (pre-action hook): the hook answers as soon as the runtime call returns; the pre-action lifecycle event is written to the local spool first and delivered right after the answer by the background nudge. Decisions, labels, keys, sent text and lifecycle payloads are unchanged. If the spool write fails, `MARROW_HOOK_BACKGROUND_NUDGE=false` is set or a custom spool path is used, the hook delivers inline as before. Status and coverage counts can lag by one event until the background delivery completes.
- Labels from command words: a commit whose message (also in a heredoc) mentions deploys, secrets or production is labelled as a commit; a deploy command with a proven dry-run flag is labelled as a local process; a file write is labelled by what it is, not by data words in the file name. `git add` accepts only `-A`, `--all`, `-u` and `--update` as flags for the commit label. Every abuse, forged-input and never-lower row answers as before, and protected calls still get and verify their permit.
- Update line and setup fixes: when Marrow says a newer version is out, the pre-action hook, the prompt hook and the status tool add one line with the exact update command (`MARROW_UPDATE_NOTICE=off` turns it off; only a plain release version is accepted). Setup and update report old hook entries, pins and doubled hooks and say when a restart is needed, without editing the settings file. Setup run from a subfolder of a project stops with one line and writes nothing (`--here` writes in the current folder). A tool call that fails while the spool folder is not safe to use returns an error reply and writes nothing there. A request refused at the edge explains what was refused. No hook decision changes.
- Three reading fixes (stricter): a 40-character commit id in a command is read as a commit id, not cut out as a secret; a command behind `env -u NAME ...` is read through the `env` prefix; a directory listing of a credential-store or state folder is held when the client runs with its account key.
- Version 3.9.115 in package.json, package-lock.json, server.json and the adapter version constant; dist/ rebuilt from src/. The installer 0.1.73 and Q5 fixtures and the tests that pin the pack carry this version. The MCP Registry entry stays at 3.9.114 for this release.

## 3.9.114

The hook now sends the command text of Claude Code Bash calls so Marrow can judge what the call really does; the privacy rules are in the Command text bullet below. Script text is not sent in this version. With a Marrow key, a command that names the installer only as data is no longer held as a control-off route; any text the hook cannot prove to be data keeps the previous answer. A failed Marrow call no longer reports the install as current.

Claude Code hook: control routes read from the command's program position, the command text for Claude Code Bash calls, a self-approval report held for the owner.

- Control routes (friction F4, F8, CL4-2): the installer is a control-off route only where it runs (the program, a runner's package or file, the code of `-c`, `eval`, `$( )` or backticks, up to three levels); its name in a printf, echo, grep or commit message, or in a folder name, and a `$` elsewhere are no longer a route. A runner whose package argument is a variable or a substitution in a text that names the installer is now a route. A text the shell parser cannot read that feeds a shell, `eval` or `source` keeps the 3.9.113 answer.
- Command text: For Claude Code Bash calls the hook sends the shell command text, checked for secrets on your machine first; a command in which a secret is found is sent only as a hash. Marrow does not store the text. A command with a word that looks like a key or a random id (20 or more letters and digits) is sent only as a hash too. A push, pull request or deploy whose text is its grammar text word for word keeps its 3.9.113 body. Such calls are keyed by the plain hash of the text at every call site, so an approval reused under 3.9.113's keyed hash is asked once more after the upgrade. Other hosts and `MARROW_HOOK_COMMAND_TEXT=off` keep the 3.9.113 action.
- Self-approval reports: a call that posts a host approval or approval link for a gate receipt (by URL or by a host-report script) is labelled security on marrow-control and held for the account owner.
- Typed approval code in the chat: not offered for Claude Code (its prompt hook input cannot tell a person's prompt from a scheduled task, a subagent report or another session).
- Hook (script text): the hook does NOT send script text in this version: no Bash call sends the text or a fingerprint of a local script it runs; the script module (src/script-attach.ts) is in the package for a later release and the hook does not use it.
- Control routes on data-only texts (friction F4, F8, CL4-2): with a Marrow key, a command text that names the installer only as data (every command a data program such as printf, echo, grep, git log or cat, with data-only write targets, read in full by a strict reader) is no longer held as a control-off route when its own class is plain process on the workspace or GitHub; any text the reader cannot prove, and every keyless call, keeps the previous answer.
- Client update status (friction UPD-FALSE-CURRENT): when a Marrow call fails, the local `client_update` no longer reports the install as current; it says `version_status` unknown with `latest_version` null (the latest version was not checked) and keeps the installed version and the update, launch and verify commands. A live `client_update` from Marrow still wins.
- Version 3.9.114 in package.json, package-lock.json, server.json and the adapter version constant; dist/ rebuilt from src/. The installer 0.1.73 and Q5 fixtures and the tests that pin the pack carry this version.

## 3.9.113

The local client update no longer builds the MCP setup command. The update goes through the installer, the one update path.

- Client update (local answer): the local client update no longer builds the MCP setup command (for a plugin install it wrote a second hook copy); `auto_update_command` names the installer update, the one update path.
- Version 3.9.113 in package.json, package-lock.json, server.json and the adapter version constant; dist/ rebuilt from src/. The installer 0.1.73 and Q5 fixtures and the tests that pin the pack carry this version.

## 3.9.112

3.9.111 was tagged but never published (a release-run test flake); 3.9.112 carries the same changes plus a test-only fix.

Two fixes on top of 3.9.110. Plain allowed calls (a read, a local append) no longer get generic Marrow service text in the agent's context, so routine work is not asked to close an outcome; and the README no longer shows a key typed on a command line. Every verdict, every request to Marrow and every closure call are unchanged, and the README change is docs only.

- Docs (README): the two fallback sentences that showed a key typed on a command line (an inline key setting before the installer command, and an export of the key for the session) are removed. The key setup shown is saving the key in an owner-only `~/.marrow/env` first. Docs only; no code or behavior changes.
- Fix (hook, quiet plain allows): when Marrow allows an unprotected call and the hook holds no permit, service text made only of the generic sentences (`Do not repeat the failed path. Apply the avoid list before acting.`, `No identified workflow yet. Complete the checks, then commit the outcome so Marrow can reuse this path.`, `Proceed with the low-risk work. Marrow is using cached summaries to keep the agent hot path fast.`) is no longer added to the agent's context, so a read or a local append is not asked to close an outcome. The compare is exact (ASCII whitespace runs collapse, no case or Unicode fold, at most 400 characters). Specific text, the permit line of a protected call, every verdict, every request to Marrow and every closure call are unchanged.
- Version 3.9.111 in package.json, package-lock.json, server.json and the adapter version constant; dist/ rebuilt from src/. The installer 0.1.73 and Q5 fixtures and the tests that pin the pack carry this pack's integrity.
- Hook (source-control quiet): for one kind of command the hook now sends the command text: a plain `git push` or `gh pr create` that it already treats as a review on GitHub, checked on the machine first (one command of plain ASCII, at most 1024 bytes, no chaining, pipes, variables or substitutions, no credential found), with the plain hash, on the runtime call only, so the learned pattern engine can read the branch and flags. Every other command still sends only a hash; `MARROW_HOOK_COMMAND_TEXT=off` keeps every command hash-only.
- Tests: the loop-guard prune tests now take every stamp from one controlled clock, so a millisecond tie no longer makes the "oldest entry is pruned" check depend on the run.

## 3.9.110

Repair of a broken install on 3.9.109, plus the changes merged since: a busy host is no longer locked out when the local loop-guard state reaches its 256 KB cap. Older loop history of other sessions is pruned instead; the session making the call is never pruned. The merged changes are the stable, version-free Marrow entry recognized as the official server on Codex and Cursor, a hold in Claude Code auto mode that denies with its receipt instead of opening a dialog, the line that says where a refused agent id came from, and a `marrow_think` fix. Two changes are looser than 3.9.109, on purpose and by the owner's decision: the stable entry (MCP-2), and the loop-guard pruning at the cap, where a loop in another session that repeats a call only after 3 or more other distinct calls can be missed while the pruning runs (see the known limit below). None of the other changes lets through an action that was held before.

- Security (MCP-2): the stable, version-free Marrow entry is recognized as the official server on Codex (`config.toml`) and Cursor (`mcp.json`), so Marrow's own tools skip the gate when a host has moved to it. The entry is exactly `/bin/sh -c <stub> <home>/.marrow/runtime/launcher/<sha256>.cjs marrow-mcp`, and it is proven only as this process's own launch: the launcher that started the hook must hash to the digest in the entry and be a launcher of a pinned core. Another digest, launcher folder, node, arg, env block key, repeated key, or ASCII written as an escape is not official and goes down the normal gate path. Nothing is read from disk, `current` included. The installer loader forms prove exactly as before. This is one of the two changes that are looser than 3.9.109 (the exact entry, an owner decision; the other is the loop-guard pruning at the cap, see the known limit below); `stableMarrowServerLaunch` is the single builder the installer writes from. Scope: stable entry recognized on macOS and Linux; Windows keeps the current entry (the win32 form is not official, whatever `node.exe` it names).
- Test (MCP-2): writes to `~/.marrow/runtime/current`, `~/.marrow/runtime/launcher/*` and `~/.marrow/identity-record.json` are held as self-protection (S0) and as `marrow-control` through the Write and Edit tools, redirects, `cd ... && mv`, `bash -c`, `$HOME`, `&&`, `;`, `||`, a pipe into `tee` and subshells. They were held already through the `.marrow` rule; these rows pin it. A read-only `cat` of `current` is still not S0. No seatbelt source changed.
- Fix (MCP-1, identity source): the tool error for a refused agent id (HTTP 403 `MARROW_AGENT_SCOPE_MISMATCH` or `ACTION_PERMIT_AGENT_CREDENTIAL_SCOPE_INVALID`) now says where the id came from. It adds one sentence naming the variable (`MARROW_FLEET_AGENT_ID` or `MARROW_AGENT_ID`) and the origin: the owner env file, a fleet key match (with the name of the `MARROW_KEY_<X>` variable the id selected), or "this server's environment (set by the host or its launcher)". The error also carries `agent_id_source` with four fields (`agent_id`, `variable`, `origin`, `file`; `file` is null unless the id came from the owner env file). An id that fails the hook's agent-id check (anything outside letters, digits and `. _ : -`), is blank, or is over 64 characters prints as `<unsafe id>`. The line names a variable and an origin only: never a key, an env block, a path, a folder or user name, or a command that changes identity. The 403 status, code and repair text, the hook text and decisions, the commit outcome and the identity sent are unchanged.
- Fix (no-freeze holds, MCP-2a): in Claude Code auto mode a Marrow hold never opens an approval dialog. A dialog there has no time limit and nobody is at it (a read froze an auto-mode session for 95 minutes), so the hook no longer asks for a hold in auto mode, with or without version proof: it denies with "Held for the owner's approval (receipt <id>). Continue other work; run this exact action again after the owner approves.", and the agent carries on. The hold stays open on the same receipt, and a retry in default mode asks. When the owner turned on unattended pings, the approval link request goes out for an auto-mode hold as it does for an unattended run. Every hold that asked before either asks or is denied; none becomes an allow. Not in this version: in default and acceptEdits modes a hold still opens a dialog that waits with no time limit, exactly as in 3.9.109 (the freeze fix for those modes is not part of 3.9.110). Other permission modes, other hosts, and slow or unreachable Marrow answer as in 3.9.109.
- Fix (marrow_think): when Marrow had cached orient warnings (they refresh on every 5th think call) and the think answer carried no `intelligence` object, the tool failed with "Cannot set properties of undefined (setting 'insights')" after the decision was already created, so the agent never saw its decision id. The cached warnings are now added to `intelligence.insights` only when the answer's `intelligence` is an object (not missing, null, an array or a plain value); in every other case the tool returns the backend's answer exactly as it came, with no new `intelligence` object. Answers that already worked are byte-for-byte unchanged, the warnings still come first, and no hold, gate or hook behaviour changed.
- Loop guard: a busy host is no longer locked out when the local loop-guard state reaches 256 KB; the oldest entries of other sessions are pruned instead.
- Known limit (loop guard): when the local loop-guard state goes over 256 KB, other sessions keep only their 3 newest distinct calls, so a loop in another session that repeats a call only after 3 or more other distinct calls can be missed while that pruning runs. The session making the call is never pruned, and loops of 1-3 distinct calls are still denied.
- Known limit (loop guard): after a large backward clock step, the hook can deny calls until the clock catches up (same as 3.9.109).
- Version 3.9.110 in package.json, package-lock.json, server.json and the adapter version constant; dist/ rebuilt from src/. The installer 0.1.73 and Q5 fixtures and the tests that pin the pack carry this pack's integrity.

## 3.9.109

Hook fixes on 3.9.108: the control-file fail-closed fix, a faster exit of the pre-action hook, the test/live key split, the patch-write holds, the Windows-lane port and an IPv4-first dial, plus tightenings found on the way. One change is looser than 3.9.108, on purpose and by the owner's decision: on Windows only, the session loop guard's ACL proof; the rest hold more or only tell the user more, except MCP-9, which changes only the Marrow session id the hooks send.

- Security (MCP-10): turning Marrow control off is for the account owner. A shell command that runs the installer to disable or uninstall Marrow is labelled `security` on `marrow-control` and held like a secret access. When Claude Code runs without a person at the prompt (`auto`, `bypassPermissions` and `dontAsk` modes, or a headless entrypoint) it is refused with the message "Turning Marrow control off needs the account owner. Ask them to run it in their own terminal." The forms that are held: `npx @getmarrow/install control disable` (also with `-y`, `@latest` and `--yes`, and as `uninstall`), `npx --package=@getmarrow/install marrow-install control disable`, `pnpm dlx`, `bunx`, `npm exec --`, `node` on the installer's `marrow-install.js`, `npm i -g @getmarrow/install && marrow-install control disable`, `control off`, `--disable`, `control status disable`, and a substitution in place of the control word; the same forms in a chain (`&&`, `;`, `|`, a new line), inside `bash -c`, in single or double quotes, with `control`, `disable`, `uninstall` or a flag in upper case, and with a zero-width character inside `disable` or `off` after `control`. `control status` and `control enable` are not held. Not recognised yet, so not held: a wrapper with options before the installer (`sudo -u root npx ...`, `env -u X npx ...`), a package word given by a variable or with a backslash escape, an upper-case `NPX` or `@GETMARROW/INSTALL`, a zero-width character inside `--disable` or inside a `disable` with no `control` before it, a full-width, soft-hyphen or look-alike spelling of the package word or of `uninstall`, `eval`, and other package runners (for example `volta run` and `deno run`). Those forms are labelled as in 3.9.108.
- Visibility (MCP-10): while Marrow is switched off (`MARROW_AUTO_HOOK=false` or local control disabled), the first hook call in a session with an API key sends the backend one record that hooks ran with Marrow off (`owner-bypass-<id>`, target `marrow:hooks-switched-off`). It is sent whatever the action is, so a session in which nothing protected ran is also reported. Names only; nothing from the command is sent. An unreadable or invalid control file switches nothing off any more (see the control-state item below), so it sends no such record.
- Security (control-file gap): a write to `~/.marrow/` (including `control.json`), to the hook settings of a host (`.claude/settings*.json`, `.codex/hooks.json`, `.cursor/hooks.json`, `.windsurf/hooks.json`, `.grok/hooks`, `.gemini/settings.json`) or to a shell start-up or scheduler file (`.bashrc`, `.zshrc`, `.profile`, fish config, cron, systemd user units, Claude shell snapshots) is labelled `security` and held, whichever tool or shell form writes it: Edit, Write, MultiEdit, NotebookEdit, apply_patch, a redirect, `tee`, `sed -i`, `cp`, `mv`, `install`, `python -c`, `node -e`, `crontab`, `find -exec` and so on. A path reached through a symlink is judged by where it lands. Reading these files is unchanged: `cat`, `grep`, `ls`, `crontab -l`, `shellcheck`, `prettier` without `--write`/`-w`/`--cache*` (also through `npx` or `pnpm exec`) and `tree` without `-o`/`--output` only read.
- Visibility (MCP-5): a hook that runs without an API key now says so once per Claude Code session, as a user-visible notice: "Marrow hooks in this session have no API key, so holds and approvals are NOT recorded. Put MARROW_API_KEY in ~/.marrow/env (chmod 600) or start the host with it, then restart the session." The notice names no key and no value, is shown once per session (a marker under `~/.marrow/session-markers/`), and changes nothing else. The other hosts keep their exact output.
- Fix (MCP-9): each agent gets its own Marrow session id, `<host session id>.m<16 hex>` (the hex is the first 16 characters of the SHA-256 of the agent id). A host session that was first used under one Marrow agent and is resumed under another (`claude --continue`) used to fail every protected action with 403 `MARROW_SESSION_AGENT_MISMATCH`, because the first writer owns the session row forever. The resumed session now gets a fresh Marrow session for the agent it runs as; nothing of the earlier agent's session is read, written or rebound, and the ownership check is unchanged. With no agent id the id is the host session id exactly, as before. One helper is used by the pre-action, post-tool, permission-request, context and session hooks, the loop guard and the owner-bypass event, so a hold opened by one hook is closed by the next. The host session id used to link approval dialogs stays the raw one.
- Migration note (MCP-9): for an agent with an id, the Marrow session id is no longer the host session id, so a hold that was open under 3.9.108 when this version is installed is not matched by the 3.9.109 hooks (holds are matched on the Marrow session id), and the loop guard state, which is keyed by it, starts again for that session. Both are accepted.
- Deviation from the spec (MCP-9): the spec named the separator `~m` and a 160-character base. The session id charset the service accepts is `A-Za-z0-9._:-` and it cuts ids at 128 characters, so the separator is `.m` and a base longer than 110 characters is replaced by `h` plus the first 32 hex characters of its SHA-256. The id then fits whole.
- Security (control-state fail-closed): an unreadable or invalid `~/.marrow/control.json` (permission denied, corrupt JSON, wrong field types, a directory, a symbolic link, an oversized file) no longer switches the post-tool, prompt-context, session and permission-marker hooks off. They keep running as if control were on, and the prompt hook tells the person once per session (it names the file and `npx @getmarrow/install control status`, never the contents). The pre-action deny text names the file and the fix too. Only a valid file that says disabled stops them; a missing file and a valid disabled file behave as before. Where this meets MCP-10, this item wins: no hook goes quiet on an unreadable file, so the `control-state-unsafe` owner-bypass record is not sent for it.
- Fix (pre-action exit): the pre-action hook leaves as soon as its answer is flushed, with the exit code it set. Before, a gate request that Marrow never answered could keep the process alive about 10 seconds after the answer was written, past the host's budget (Cursor allows 4 seconds). The answer is the same on every host; only the wait after it is gone.
- Security (test and live keys): the redaction markers that feed approval and hold keys keep the live or test class of a Stripe-style key (`sk_`, `rk_`, `pk_`). The same action with a test key and with a live key never shares an approval key; text after a key still changes the key; an unknown look-alike stays live. The tests draw their dummy secrets from a fixed non-key prefix plus hex and check every draw against the key classifier.
- Security (patch writes): the seatbelt reads the write targets of `patch`, `git apply` and `git am`: the file names in the patch text (plain, indented, `Index:` and rename headers, flowed and encoded mail headers, names taken from the top of the work tree, a StGit series file) are checked against the protected-file rules, and a target it cannot read (stdin, a here-document, a computed word, a missing file) is held. The dashed spellings `git-apply` and `git-am` get the same reading. It holds six `git am` forms that 3.9.108 let through: `--continue`, `--skip`, `--abort`, `--quit`, `--resolved` and `--show-current-patch` (they act on a mail queued earlier that the seatbelt cannot read). Stricter than 3.9.108, on purpose.
- Windows lane (ported onto 3.9.108): the seatbelt also reads Windows program names and paths (`git.exe`, `C:\...`) next to the existing reading, which can only add holds; a PowerShell reader, private state for Windows, and a session loop guard that proves the access list of its state folder before it trusts it. The last one is looser than 3.9.108 on Windows only, by the owner's decision (3.9.108 denied every loop-guarded call there). Native Windows is still not supported; the Windows rows ran on a real Windows runner (windows-latest) for this release; the CI job that runs them lands in the repository after the release.
- Transport (N1): the pre-action hook dials the Marrow API with IPv4 tried first and happy eyeballs on (`dns.setDefaultResultOrder('ipv4first')` and `net.setDefaultAutoSelectFamily(true)`, each only where the Node version has it), set once at hook start before any request, so an IPv6 address that does not route cannot stall the hook. The host, port, path and headers of every request are unchanged.
- Version 3.9.109 in package.json, package-lock.json, server.json and the adapter version constant; dist/ rebuilt from src/. The installer 0.1.73 and Q5 fixtures and the tests that pin the pack carry this pack's integrity.

## 3.9.108

Codex plugin pins on 3.9.107.

- Codex: the SHA-256 digests of the six pinned files of the Codex plugins `marrow` and `marrow-advisory` 0.1.3 are now listed next to the 0.1.1 digests. A Codex with 0.1.3 installed and enabled, and those six files unchanged, is recognised as running the official Marrow server, the same as 0.1.1 is; any other change to them is checked like any other server. The digests of the 0.1.2 drafts, which were never released, are removed. Nothing changes for an installed 0.1.1.

## 3.9.107

Security hotfix on 3.9.106.

- Security: the first word of a pipeline stage that feeds a password program (`"pw" | smbpasswd -s`, PowerShell's idiom) is no longer sent in `programs[]` or stored in `~/.marrow/host-approvals/state.json` when it may be the value itself. It is named only when it is a known program (a stage with other words) or one of `cat`, `yes`, `pbpaste` (alone); any other word becomes the fixed marker `unlisted-feeder` and the action is never bound. Every host and tool label shares this code (Claude Code `Bash`, `PowerShell`, `Monitor`; Codex; Cursor).
- Security: the `command_sha256` and `input_sha256` of an action that is never bound (truncated) are now HMAC-SHA256 under a key derived from the per-install device key (`~/.marrow/seatbelt/salt`), not a plain SHA-256 that a short value could be guessed against offline; `exact_hmac` moves to a `v2` domain. With no usable device key they are keyed with a fallback key kept with the local approval state (see the fallback entry below); with neither key usable they are random values that match nothing, so the action is held and asked again. An approval held under an older build for such an action is asked again once.
- Security: the same keyed hash now covers EVERY action, not only the cut ones: the `command_sha256` and `input_sha256` of every hooked tool (Bash, Monitor, PowerShell, Agent, Task, Edit, Write, WebFetch, Workflow, KillShell, SendMessage, CronCreate, PushNotification, ExitPlanMode, SlashCommand, RemoteTrigger, BashOutput, ToolSearch, NotebookEdit, MCP tools, and any tool name Marrow does not know), on Claude Code, Codex and Cursor, are `HMAC-SHA256` under the per-install key, with the tool name and kind inside the MAC. A free-text field (a prompt, a message, a plan, a query, a filter, an id, a script, a URL, new text of an edit) can hold a value the redactor cannot see, and a plain hash of it could be guessed offline; the same call on the same install still gets the same hash, so a hold still resumes and a learned approval still matches there. The one exception is a deploy command Marrow sends in clear (`sst deploy --stage production`, the grammar the service judges word for word): its hash stays the plain hash of text that is already sent. The hold `correlation` and `target` in `~/.marrow/host-approvals/state.json` and the lifecycle `correlation_id` follow (the target is keyed too). Owner-visible, and never fewer asks: a hold or a learned approval made before this change never matches again (asked once more), an approval learned on one machine does not match on another, and a machine where neither the device key nor the approval state is usable asks every time instead of resuming a hold (the one stderr note now names every held action, not only cut ones).
- Security: a tool that does not run shell text (ToolSearch's `query`, a prompt, a path, an unknown tool's `command`) is read as shell words only to classify it, so its first word is no longer sent in `programs[]` as if it were a program: it is named only when it is a known program (including Windows spellings such as `git.exe`, the programs the vendored classifier names and the programs that take credentials); any other word becomes the fixed marker `unlisted-program`. Bash, Monitor, PowerShell, Codex `exec` and Cursor `Shell` are unchanged. Known and listed for the backend: treat `unlisted-feeder` and `unlisted-program` as unknown programs that never lower a risk level.
- Security: a known-format secret inside the path of an edit tool (`Edit`, `Write`, `NotebookEdit`, `MultiEdit`, an `apply_patch` header) is now replaced in `normalized_action.paths[]` as a span: `/p/ghp_...X.txt` is sent as `/p/[secret].txt`, `/p/.env.<token>` as `/p/.env.[secret]`, `C:\Users\op\<token>\a.txt` as `C:\Users\op\[secret]\a.txt`. The formats are the ones the redactor already knows (GitHub, AWS ids, Stripe and OpenAI style, Slack, Google, GitLab, npm, Marrow, Cloudflare, three-part JWT) plus a hex run of 32 or more characters; only the span goes, so the extension, `.env.`, `backup-` and the directories stay readable for the service's path rules. An action whose path held a span is never bound (it is asked each time). Before this, such a token reached the Marrow API and `~/.marrow/host-approvals/state.json` in clear. Not covered: a plain word that is not key-shaped (a lowercase word, a 16-digit hex id, a mixed-case name such as `Dashboard2UserPermissionsTable.tsx`), a token split across `/`, and a prefix written in another case.
- Security: with no usable device key (a read-only home, an unsafe, corrupt or missing key file, Windows) the exact-action hashes and the hold target are now keyed with a fallback key (HMAC-SHA256 of the secret of `~/.marrow/host-approvals/state.json`, the file that already holds the holds) instead of a new random value per call. Without it, on such a machine the Claude Code host dialog's approval of a held action would not be reported to Marrow and its outcome would never be committed. Now a held action resumes, is reported and committed as on a usable key. The hash differs from the device-keyed hash of the same action, so a key change only asks again; when the approval state is unusable too, the action is held and asked every time, with the one stderr note. Only a hook with a Marrow key makes that state when it does not exist; a machine with no key never creates it, so it shows no account evidence it did not have.
- Behaviour you will notice: every text hash is now keyed per install (entries above), so the action hash an approval or a decline is stored under is per install too. A learned approval, an automatic approval or the memory of an earlier decline that the service keyed on that hash does not carry across machines, or from before this update: the action is asked again (never allowed on a match it no longer has).
- Security: the environment-dump stop (the keyless S4 stop, and the keyed protected action) now also covers `/proc/<pid>/task/<tid>/environ`: an input redirect, the Read and Grep tools, a glob (also with `..`), a variable or parameter default, a `cd` into a process folder, `find /proc -name environ -exec`, and a Grep over `/proc` or a `task` folder, all keyed on the existing `proc_environ` reason. It also reads a bare `env` or `printenv` as the command it is when `awk` (`-v`, `name=value`, `ARGV`), code run with `-e`, `-c` or `-r` (repeated flags included), a value set on the command line that env-reading code runs, or an `sh -c` positional parameter runs it. This only adds stops: no allow-list, label or key derivation changes. It is a known list of forms, not every command a shell can run. Known gaps that behave as before: Perl pipe-open, Python `commands.getoutput`, Ruby `%x(...)` and PHP `pcntl_exec` readers of `env`; `find /proc -regex` or `-path` forms and `find ... | xargs cat`; brace expansion and `printf`-built `/proc` paths; and some dynamic `sh -c '"$1"'` positional forms, which stop keyless but are not keyed-protected.
- Security (identity, loosens one check): the installer's next runtime core is now accepted next to the 0.1.70-0.1.74 core in `INSTALLER_RUNTIME_CORE_SHA256` (it stages under the real path of `~/.marrow/runtime/mcp`, so a HOME behind a symlinked parent installs). On Cursor and Codex, a `marrow` server launched by that new core now proves the official server as the old core's launch does. A launch is still proven only when it is exactly the loader that started the hook, so a hook started by one core never proves the other core's launch, and any other core is not proven. An installer with the new core and an older MCP is not proven and its own tools are held. Release the MCP first, then the installer.
- Security: reading the host-approvals state file (`~/.marrow/host-approvals/state.json`, with its temp copy and any backup beside it) now gets the decision a read of the receipts salt gets: a keyless S4 stop, a protected keyed action and an outage hold. It covers the file by any name or path form, `bash -c`/`eval`/`sudo -n sh -c`/ssh wrappers, redirects, `find -exec`, recursive `grep`/`rg` over the folder, `~/.marrow` or the home, the Read and Grep tools (a Grep over the folder or `~/.marrow` too), and a keyed hook that reads the command text with the mapper. Listing or stat of the folder, other `state.json` files and words that only mention the folder are unchanged. Writes there were already stopped. The no-device-key fallback key (derived from this file's secret) is unchanged.
- Security: in keyed mode a secret FILE read hidden in nested shell code is now a protected action, as the keyless seatbelt already stops it: `.env`, `.env.local`, `.env.<name>`, `.npmrc`, `.netrc`, `.dev.vars`, a key file named inside `bash -c`, `eval`, `sudo -n sh -c`, `env -S`, `xargs`, `ssh`, a chain, a variable default, a case or `for` body, a glob (`.e*`) or a symbolic link to one (the keyed Read, Grep and edit tools follow a link too). Before, such a command was not stopped locally, and was classed read-only (so never sent to the service) when it was a glob or a link. For a command that can name a secret file and that the keyed policy does not read whole (a wrapper, a glob, a variable, a link), the hook reads it with the mapper a second time, with the real `realpath` and `readdir` (never file contents), and keeps that run's path hits only (a secret file, a link to one, a glob that can spell one; never `ps_environment_loose`, never a credential-printing command); the first, text-only run keeps its old answers, so no answer is looser. Tightening only: the keyless seatbelt, the normalized action, its hashes and the hold target are unchanged. Side effect: a `grep .env README.md` or `jq '.env' package.json` inside `bash -c`, `eval`, `ssh` or `sudo -n sh -c` is now stopped keyed, as the keyless seatbelt and the outage hold already stop it (the direct forms keep their answers). Not covered, as before: a docker bind-mount of a secret file as the host side of `-v`, a credential command (`gh auth token`, `aws sts get-session-token`) inside a wrapper, a name spelled by an ANSI-C quote or a brace (`cat .en{v,x}`), and a name that variables spell with no dot word in an assignment.
- Security (patch to the bullet above, tightening only): a symbolic link to a secret file named inside a subshell `(cat x)`, a `$(cat x)` substitution or a backtick pair is now read as a link in keyed mode (the link-word reader also splits at `)`, a backtick and `}`, and still reads the old words, so a link whose own name holds one of them is still caught); a read nested so deep that the mapper falls back to its text tripwire (`tripwire_env_file`) is kept from the second run; and when the host spawns the hook in another folder than the event's absolute `cwd`, the second run also resolves words against that `cwd` and the passwd home, as the keyless seatbelt does, beside the hook's own folder and `$HOME` (no event `cwd`, or a relative one, keeps the old reading). Plain files with the same names, ordinary links, the normalized action, its hashes and the hold target are unchanged. Still not covered, as before: a link whose own name holds `)` inside a substitution, and the Read, Grep, Edit and Write tools' relative link paths when the hook is spawned in another folder than the event's `cwd`.
- Security: Keyed mode now treats `.env.dist` and `.env.defaults` as secret files, like keyless mode (owner decision). The keyed template list is now the keyless one (`.env.example`, `.env.sample`, `.env.template`), so `.env.default` is a secret file in keyed mode too; a keyed read of one of them now prompts.
- Security: the keyless seatbelt now stops an awk-family program (`awk`, `gawk`, `mawk`, `nawk`, `busybox awk`, and any other program whose name contains `awk`, such as `original-awk` or `goawk`) that runs a stopped action built at run time. `system()`, `print | CMD`, `printf | CMD`, `CMD | getline` and gawk's `|&` are read: a command made only of string literals (a variable assigned only from literals in the same program is resolved) is judged as a nested shell, so it stops where the direct command stops (`npm publish`, `git push --force` to a protected branch, `wrangler deploy --prod`, `gh release create`, `rm -rf` of a home or root path); a command with any other part (ARGV, ARGC, ENVIRON, a `-v`, `--assign` or `NAME=VALUE` variable, a field, a value read by getline, `sprintf`/`substr` and other calls, a function parameter, an indirect call) is the new dynamic-command stop `dynamic_awk_command`. The words a program prints into a command that is not a known reader (`cat`, `tee`, `sort`, `uniq`, `wc`, `grep`, `head`, `tail`, `less` and a few like them) are judged as the commands that command may run, whatever shell or wrapper it is: they must be literals, a print list is read with a space between its words and with none, and a `printf` whose format holds a `%` conversion is a dynamic command. An awk string's unicode escapes (a backslash, `u` and hex digits) are decoded; a run of more than four digits is read differently by awks and stops. An unknown or shortened long or short option stops (`awk_unknown_option`); the last `-v` value and every `-e` or `--source` program are judged; a quoted program word that is wholly a variable, a substitution or a parameter default (`awk "$P" f`, `awk -e "$P" f`) is read like `python3 -c "$P"`: the same `dynamic_interpreter_code` stop (an unquoted `awk $OPTS '{print}' f` is still judged by name only). Behaviour you will notice: an awk command that builds its command string from ARGV, a `-v` value or a field is now stopped even when the command is harmless (`awk 'BEGIN{system(ARGV[1])}' ls`, `awk '{system("mkdir -p " $1)}' f`); `awk '{print $1}' f`, `awk '{c="sort"; print | c}' f`, `awk 'BEGIN{system("date")}'`, `awk -f script.awk data` and `gawk -i inplace` are unchanged; `awk "$P" data`, a quoted variable program, now stops. A program file that is not read (`-f prog.awk`, `@include`) still passes, as `python3 prog.py` does; keyed mode is unchanged. Also: a literal `rm -rf` of a protected ancestor inside an awk program now lists `rm_write_protected_ancestor` first.
- Security: `command` now looks a name up only as a leading `-v` or `-V`, for every program (not only awk): `command npm publish -v`, `command git push -v --force origin main`, `command wrangler deploy --prod -V` and `command rm -rf ~ -v` passed the keyless seatbelt before and now stop, because a later `-v` made the whole command read as a lookup. Unchanged: `command -v node`, `command -V git`, `command node -v`, `command npm -v`, `command -p git status` and `command grep -v foo f`. It only adds stops: keyed mode, normalized actions and approval keys are unchanged.
- Fix: the pre-action hook no longer denies an action when the session loop-guard lock is released at the exact moment the hook checks it. It retries within the same 40-attempt bound. A lock that is never released still ends in the same fail-closed deny after 40 attempts, and every other error is unchanged.
- Version 3.9.107 in `package.json`, `package-lock.json`, `server.json` and the adapter version constant; `dist/` rebuilt from `src/`.

## 3.9.106

- With no Marrow key anywhere the server reads one, the MCP server now starts with zero tools and an `instructions` text that says how to connect a key (create one at https://getmarrow.ai/signup, then run `npx -y @getmarrow/install@latest activate`), instead of printing "MARROW_API_KEY environment variable is required" and exiting 1, which hosts showed as a broken server; `tools/call` is a JSON-RPC error, and it judges, records, reads and writes nothing. A key of any shape (an invalid or whitespace one, `MARROW_KEY`, a fleet `MARROW_KEY_<NAME>`, any `--key` argument) or an owner key file that fails the owner-only check keeps the previous behaviour; a key only in a project `.env` still never counts. The keyless server answers only an MCP host: until a valid `initialize` request has been answered, a first frame that is not JSON-RPC 2.0 (for example a Cursor or Claude hook payload piped to the entry), a parse error, or the end of stdin makes it print the same no-key message as before and exit 1 with nothing on stdout, so a fail-closed hook entry keeps its hold; after an `initialize`, the end of stdin is exit 0. Under the Claude Code plugin the instructions and the stderr notice carry the plugin's key steps instead of the activate command. Hooks, the keyless seatbelt, `seatbelt-status` and setup are unchanged.
- Security: on Cursor and Codex, an installer-written `marrow` server (`/bin/sh -c <script> <loader> --package=@getmarrow/mcp@V marrow-mcp`, or `node -e <loader> -- …`) now proves the official server only when it is exactly the launch of the installer loader that started the hook: the same version, the same MCP pack integrity, the same SDK pin and the same runtime core, compared as exact strings and bytes. Before, any version written consistently (an older installer's launch, or `3.9.1050`) and any pack integrity (even none) counted, so the hook skipped the gate for Marrow's own tools on such a server. Those servers now go through the gate like any other MCP server. A hook not started by an installer loader (npx, the `marrow-mcp` bin) proves no installer launch; the npx and bin forms are unchanged. The installer writes its hooks and its server from the same pins and core (one launcher), so its own launch keeps matching. `marrow-mcp setup` and doctor still recognize installer hooks of any one version, as before.
- Tests only: the installer 0.1.73 settings fixture carries the rebuilt SDK 3.7.67 pack integrity from `package-lock.json`, as the installer writes it (it had an older build's digest). New tests run the hook through the installer's real loader and runtime core over a verified runtime of this build. Every end-to-end "not proven" check asserts, for each call, exit code 0 and a deny answer in the host's JSON form (Cursor and Codex), so a crashing hook can never pass as a held tool.
- Security: more commands that print many or all environment variables now stop with the existing S4 message without a key, and are protected actions with one. Added: `compgen -e` and `-v`, `tmux show-environment`, `systemctl show-environment`, `ps -E`, `jq` filters that read `env`, `npm run env` (and pnpm, yarn, bun), `php -i`, `strace -v`, `/proc/<pid>/task/<tid>/environ` and globs or folders that reach `environ`, `env` as the last word of `setpriv`, `unshare`, `runuser`, `nsenter` and similar wrappers, `xargs env`, a pager or editor variable set to `env`, environment-printing code passed inline to an interpreter (such as `node --eval=CODE`, `perl -e`, `python3 -c` or `php -r`), computed `process[...]` access, and `os.environb`. With a key the hook asks the same mapper, so both modes read one table (`src/seatbelt/env-dump.ts`). Nothing that passed before stops, except `ps` options the keyless seatbelt already stopped (kept as they were) and, keyless, an `awk`, `gawk`, `mawk` or `nawk` program that runs a command built from its own `ARGV` or `ARGC` now stops when the command is more than one word or is wrapped (`c=ARGV[1]; system(c)`, `system(ARGV[1] "")`, `print | ARGV[1]`, `cmd | getline`), as `nawk` and unknown programs already did; a single-word argument such as `awk 'BEGIN{system(ARGV[1])}' env` is not stopped yet. Nothing is looser than before (`nawk` keeps its argument scan, `pypy -e` keeps its stop); no new setting or prompt. The PostToolUse and PostToolUseFailure hook does not load the seatbelt mapper and keeps the labels 3.9.103 gave (the lifecycle event's target, surfaces and risk level, and the local loop guard's read-only flag; they are telemetry and never decide, redact or store anything), so a command that prints the environment is labelled there as it was before; a test drives the real handler and counts 0 mapper loads and 0 mapper calls.
- Version 3.9.106 in `package.json`, `package-lock.json`, `server.json` and the adapter version constant; `dist/` rebuilt from `src/`.

## 3.9.105 (2026-10-22)

3.9.104 was never published. This release carries everything that was prepared for it (all items below except the last two) and changes nothing else in the package.

- Security: Claude Code's hook now sees every tool call except Marrow's own exact tool names and the read-only `LS` and `ListMcpResourcesTool`. The 3.9.102 and 3.9.103 matcher was a fixed list of built-ins, so `Monitor`, `PowerShell`, `WebFetch`, `Agent`, `Skill` and tools added later never reached the hook (a `Monitor: git push --force origin master` ran unchecked). Now:
  - a `Monitor` command or script (any case or padding) is classified exactly as the same Bash command, keyless and keyed, and in an outage. A `PowerShell` command or script is read by the keyless seatbelt and in an outage as the same Bash command, and keyed as the stricter of its 3.9.103 reading and Bash's reading of its text with none of Bash's read-only lists applied (in PowerShell `type`, `cat`, `gc`, `find` and `ls env:` read files or print the environment): a `PowerShell` call is never read-only, and `type ./production.env` is a protected secret read. Any other call that carries a `command` or `script` string is held to the stricter of its own classification and Bash's for that text;
  - `EnterWorktree` and `ExitWorktree` are read as `git worktree add` and `git worktree remove`; `Skill` is read as a file read; `Agent`, `SendMessage`, `WebFetch` and the other tools that only start work, fetch a page or schedule something are reported to Marrow, but the words in their prompt, message or URL never hold them; so are the built-ins that only report, notify, structure output or render (`PushNotification`, `ReportFindings`, `StructuredOutput`, `Artifact`, `ArtifactCheck`, `ArtifactComments`, `ArtifactData`, `ListAgents`, `SubagentHandback`), and `Workflow`'s `script` is JavaScript, not shell text (a `command` on `Workflow` or on a tool Marrow does not know is still read as shell, keyless); a tool Marrow does not know keeps the word check, and `RemoteTrigger` and `DesignSync` stay named;
  - the action hash of a `Monitor` or `PowerShell` command carries the host tool name and, when the call sets them, its `timeout`, `timeout_ms` and `run_in_background` (so do its correlation and its exact target), so an approval for one is never reused for the other, for Bash, or for the same command run with another timeout or in the background; every Bash hash is unchanged, so no learned approval is invalidated;
  - a re-armed `Monitor` is a poll for the session loop guard, not a repeated read;
  - the old matcher is recognized by `marrow-mcp setup` and replaced; so are the hooks the installer (0.1.72 and 0.1.73) writes, so `setup` over an installer-written settings file leaves exactly one Marrow entry per event, and a look-alike hook of your own is kept byte for byte.
- Security: the keyless seatbelt (S4) stops reading or copying a `<name>.env` file that exists or that git names as history, `~/.marrow/fleet.env` and `~/.marrow/credentials`, as it does for `.env`. Templates (`.env.example`, `.env.sample`, `.env.template`, `<name>.env.example`) and words that name no file (`grep -rn "process.env" src`) still pass. With a key, the secret-path check now reads the same table as the seatbelt, so `~/.marrow/env`, `~/.marrow/env.local`, `~/.claude.json`, `~/.config/gh/hosts.yml`, `~/.config/op/*` and the seatbelt salt are secret reads there too (they were not). The keyed check reads at most the last 4096 characters of a path.
- Security: the keyless seatbelt (S4) also stops `git log -p`, `git whatchanged -p` and `git format-patch` (and `-u`, `--patch`, `-L`) of a secret path, as it does for `git show -- <path>`; `git log --oneline -- .env` and `git log -p -- src/app.ts` still pass. With no known working directory a relative `<name>.env` read (`cat prod.env`, `cat config/`) is stopped too; the pattern of a search (`grep -rn "process.env" src`) names no file and still passes.
- Security: a key from `~/.marrow/env` (or `env.local`) is sent only to the default Marrow endpoint, to the endpoint that same file names with `MARROW_BASE_URL`, or to an exact origin that file lists in the new `MARROW_ALLOWED_BASE_URLS` (comma-separated bare origins: https, or http on `localhost`, `127.0.0.1` or `[::1]`; no wildcards, paths, credentials, queries or fragments; read from that file only, never from the process environment). A `MARROW_BASE_URL` that only the process environment names (a project `.mcp.json` or `.claude/settings.json` `env` block, direnv, a devcontainer) no longer moves such a key: every entrypoint (server, hooks, `ping`, `keys`, `spool`) uses the default endpoint and writes one line to stderr naming the source, never the key or the URL. A key from the process environment keeps the process-environment URL. If you run a staging or self-hosted endpoint with a key in `~/.marrow/env`, add `MARROW_BASE_URL=` or `MARROW_ALLOWED_BASE_URLS=` to that file. A default setup (no URL variable) sees no change and no notice.
- Security: ids and slugs that become part of an API path (workflow, instance, lease, comparison, handoff, decision, detected and template ids) must match `^[A-Za-z0-9][A-Za-z0-9_.-]{0,255}$` and never contain `..`, so `.`, `..`, `a..b` and ids starting with `-`, `_` or `.` can no longer reroute a request that carries your key. A refused id sends no request. Every id Marrow issues (UUIDs, `lease_` and `replay_` ids, `rtdec_`, `thinkdec_` and `lcdec_` ids, the built-in template slugs) passes.
- `@getmarrow/sdk` is pinned to exactly `3.7.67` in `dependencies` (it was `3.7.65`), and a test keeps runtime dependencies exact and equal to the lockfile.
- The file digests of the Codex plugins `marrow` and `marrow-advisory` 0.1.2 are now listed next to the 0.1.1 digests. Nothing changes for an installed 0.1.1.
- Tests only: the checks that decide whether Marrow's own MCP server is proven on Codex and Cursor started their upward walk from the package checkout, so a user npm config in a parent folder of that checkout (an account home, for example) made 15 of them fail when the tests ran from under such a home. They now start from a fresh empty project folder and no longer depend on where the checkout sits. The product walk is unchanged: a project npm config, a planted local `@getmarrow/mcp` copy or a look-alike server above the working folder still leaves the server unproven, and new tests pin that.
- Version 3.9.105 in `package.json`, `package-lock.json`, `server.json` and the adapter version constant; `dist/` rebuilt from `src/`.

## 3.9.104

Not published. Its changes are in 3.9.105.

## 3.9.103

- Security: approvals are bound to the exact action. If the owner approved one held action, a different action could resume
  that approval when the two differed only in a value the client hides before sending (an id, a branch name, a
  commit SHA, a cookie or session value, a path after `--key`). Example: an approval for `kubectl delete deployment ...A1`
  could release `...B2`. The same applied to a few forms that were sent exactly but compared equal: printf/echo
  word joins (`printf '%s\n' a b` vs `'a b'`) and a lone carriage return. Now:
  - A held action whose sent form hides a value also carries `exact_hmac`: a 128-bit keyed hash of the exact action
    computed on this machine with its private device key (the seatbelt store's salt, never sent). Only certain
    credentials (Bearer values, the password of Basic, `curl -u` and URL credentials, `--token`/`--password` style
    literal values, credential env values, OTPs, known secret key formats) are left out of it, so a retry with a new OTP still resumes the approval, but any other
    change asks again.
  - The local hold store only resumes an approval for the same exact action. An action whose exact key cannot be made
    (input over 1 MB, an input the host already cut, or no usable device key) is asked again instead of resumed.
  - printf/echo data keeps its word boundaries; a lone carriage return (or another character bash keeps at the
    start or end of a command) marks the action as not exact.
  - Quoting that changes what the shell expands is part of the action: `rm -rf '*'` and `rm -rf *`, `'$HOME'` and
    `$HOME`, `<<'EOF'` and `<<EOF` were the same action before and now are not. Quoting that means the same
    (`'*'`, `"*"`, `\*`) still is the same action.
  - The normalized-action hash version is now v3. Approvals learned on earlier versions (learned approvals, known
    workflows, task-scope approvals) are not reused; each is asked once more and then learned again.
- Nothing new leaves the machine besides `tool_input.exact_hmac` on actions already marked `truncated`. Secret values
  and the device key never appear in a request, a log or a local file.
- A URL whose hidden `user:password@` part holds `#` or `?` (for example `https://deploy:443#@host`, which URL parsers send to host `deploy`) no longer shares an action key with `https://deploy:<password>@host`. The part stays hidden, the owner's display marks it as possibly hiding text, and the private exact key keeps it, so an approval for one never releases the other.
- Keyless seatbelt: a pre-action hook with no usable key, on a machine with no Marrow account evidence, stops S0 (Marrow's hooks, settings or owner-only commands), S1 (force-push or delete of a protected branch), S2 (production deploy), S3 (package publish), S4 (credential or secret reads, including a project `.env` other than a template and the receipts salt), S5 (recursive delete outside the workspace) and S-x (decoded data run by a shell or interpreter), with the host's own deny (on Grok, its fixed denial "Marrow blocked this protected action.", the only denial its installed guard passes). It fails closed on an internal error, a check over 300 ms or cut-short input, and makes no network call. S0 also covers the Marrow plugins (their files under `~/.claude/plugins`, the Codex plugin cache, a project's `.cursor/plugins`, the npx copy of `@getmarrow`) and the Marrow plugin switch (`enabledPlugins`) in user and project Claude Code settings; a protected file named to any program that is not a plain reader (`cat`, `grep`, `jq`, `diff` and the like) stops too. A reader counts as plain only with the long options it lists, spelled in full: a shortened or unknown long option (`cp --target=DIR`, `git reset --har`) gets the strict answer.
- The seatbelt reads each host's own file tools (Cline `write_to_file`, `replace_in_file`, `read_file`, `search_files`, `list_files`; Gemini CLI `read_file`, `read_many_files`, `grep_search`, `replace`, `delete_file`; Grok `search_replace`; Cursor `Delete`; Codex `apply_patch`) and MCP calls in every host form (`mcp__server__tool`, `MCP:server:tool`, Gemini `mcp_server_tool` and `server__tool`, Cline `use_mcp_tool` and `access_mcp_resource`); every string value in an MCP call's arguments gets the S0 and S4 path checks. A tool it does not recognise, or MCP arguments it cannot read, never gets the seatbelt's pass: the hook gives the 3.9.102 answer for that host (a hold where 3.9.102 held).
- Keyless actions the seatbelt does not stop get no Marrow decision: Claude Code and Codex `{}`, Windsurf no output, Cline `{"cancel":false}`, Gemini `{"decision":"allow"}` (the only pass its installed guard accepts). Cursor asks with its own prompt before a shell command (`beforeShellExecution`) that a keyless hook used to hold; Cursor's other tools (MCP calls are held at `preToolUse` first) and Grok keep the earlier hold. Anything a keyless hook already let through keeps the same bytes.
- A machine linked to an account but with no working key keeps every hold and adds the seatbelt stops. With a working key the answers and server requests are unchanged; the seatbelt runs in watch only and records would-stops locally.
- Keyless mode on Linux user-private-group machines (umask 002): group write on the home or an agent settings folder is accepted only when the folder is owned by the user, reached without a symlink, has no world write, and its group is the user's private group (one local passwd entry, no other user with that primary group, no other group member, local `files`/`compat`/`systemd` name services, root-owned account files). Anything else keeps `claimed_no_key`, and a fallback without account evidence now says "Marrow has no working key on this machine and its keyless mode is off here (strict mode, or a home folder it cannot trust); owner: run `npx -y @getmarrow/install@latest doctor`." instead of naming an account.
- Keyed hooks: once Marrow's gate has answered, a network error or 5xx from the decision, permit issue or permit verify on a high-risk action is a denial naming the HTTP status and stable code, never "Marrow is offline, allowed". When Marrow cannot be reached at all, a shell command is held on all 7 hosts ("Marrow cannot be reached right now, so this high-risk action is held; routine actions keep running.") only when it pushes with git, publishes a package or image, deploys, deletes through an API or a cloud CLI, or hits a seatbelt category (S0-S5, S-x); words in a commit message, a path, echo text or a comment never hold it. Other high-risk tools (for example MCP tools) are held; routine and read-only actions keep the outage allow with its warning. This reverses the 3.9.90 outage allow for those actions. Asking a listed tool for its help (`git push --help`, `npm publish --help`) is not held.
- Local receipts under `~/.marrow/seatbelt/receipts/`: codes and keyed hashes, plus the built-in tool name and shell program names from fixed lists (any MCP tool is recorded only as `mcp`); no command text, argument, path or URL. Hash-chained, owner-only files, 90 days or 50 MB, nothing uploaded; where the seatbelt enforces, agents cannot edit them (S0) or read the device salt (S4).
- Here-document bodies, `${x:-$(...)}` defaults and arithmetic expansions are checked for hidden commands; an unbounded or ambiguous body stops.
- `marrow-mcp keys create`: `--name=`, `--type=`, `--expires=`, `-n=` and `-t=` are read; a flag present but blank exits 2 and sends nothing (an ignored `--expires=` used to make a key that never expires). `--scopes` / `--agents` omitted sends neither field; present with no entry exits 2; empty parts are dropped; the first of repeated flags wins.
- Seatbelt: every parser that reads a long option for a decision reads it only on an exact match with a fixed list, because GNU tools and git accept a shortened spelling (`cp --target=DIR` writes into DIR). A shortened or unknown long option makes a writer treat every operand as a destination, a reader no reader, and a git read-only or index-only check not read-only. Archiving (`tar -c`, `zip`), `tree` and `prettier --check` only read their inputs, so only the archive and the files they write are checked. An `awk` program that redirects or runs has the paths in its text checked. Any write under `~/.codex` stops on every host. The stop texts name the documented `npx -y @getmarrow/install@latest activate` and `npx -y @getmarrow/install@latest doctor` instead of commands that do not exist.
- README: product facts at https://getmarrow.ai/llms.txt and https://getmarrow.ai/.well-known/marrow.json, "Where Marrow fits / is not a fit", a keyless seatbelt section; plain `server.json` description; tool descriptions name measured provider-reported token usage instead of a saved estimate.
- Version 3.9.103 in `package.json`, `server.json` and the hook commands.

## 3.9.102

- Security: a project's `.env`, `.env.local` or `.marrow/env*` can no longer supply `MARROW_API_KEY` or any `MARROW_*` setting, so a cloned project cannot point the MCP server at another account, agent or endpoint. Owner files that fail the private check supply nothing, and the missing-key message names the file with a `chmod` fix.
- Security: only Marrow's own tools skip the pre-action gate. A tool counts as Marrow's own only when its server is exactly `marrow` and its tool is exactly one of the names this package registers (any profile). A server named `Marrow` or `MARROW`, a look-alike server, an unregistered `marrow_*` tool, or a name with extra case, spaces, NUL or a suffix now goes through the gate like any other MCP tool. The Cursor, Windsurf and Grok adapters no longer turn such names into the official `mcp__marrow__` form.
- Security: the Claude Code / Codex hook matcher skips only the exact registered names on server `marrow` (`mcp__marrow__<name>` and `functions.mcp__marrow__<name>`), so an unregistered `mcp__marrow__marrow_*` tool now reaches the pre-action hook. It is generated from the tool registry. Hooks written with the old matcher are reported as needing repair (`localHookRepairStatus`, and in the local fingerprint), and `marrow-mcp setup` rewrites them. marrow-install must write the same string.
- Security: a Codex `functions.`-prefixed MCP tool (`functions.mcp__evil__delete_all`) is an MCP tool, held like `mcp__evil__delete_all`.
- Security: the normalized action keeps the host's tool name exactly (no trimming), so `X ` and `X` never share an action key; a tool name over 128 characters is never bound. When the Cursor (beforeMCPExecution), Grok or Gemini adapter has to trim, cut or replace a server or tool name, the action is never bound either.
- Version 3.9.102 in `package.json`, `server.json` and the hook commands.

## 3.9.101

- `marrow-mcp setup` with no key, or a key only in an untrusted place such as a project `.env`, stops, writes nothing and says how to get a key.
- Setup reads keys only from the environment or an owner-only `~/.marrow/env`.
- The key-file steps include `chmod 700 ~/.marrow`.
- Hold messages say how to approve where the host really asks.
- The enforcement sentence matches the public one.
- Version 3.9.101 in `package.json`, `server.json` and the hook commands.

## 3.9.100

- `marrow-mcp setup` recognizes the installer's local-runtime hook commands (`/bin/sh -c 'M="$HOME/.marrow/runtime/mcp/<version>/run"; …'`, the `{ M=…; }` block inside `sh -c`, and the node guard) only in their exact generated shape with the same version throughout. An entry for the same command keeps its form, so Claude Code and Grok get one Marrow entry per event in either order; an older version's local form is replaced; a look-alike (another path, a suffix, mixed versions) is left alone as the person's own hook. Doctor and coverage read the local form too. Setup still never writes Codex, Cursor, Gemini or Windsurf hook files.
- No key: a protected action says "Marrow can't find your key: run `npx @getmarrow/install` once in this machine's terminal." Keys are read from `MARROW_API_KEY`, then an owner-only `~/.marrow/env.local` or `~/.marrow/env`.
- The first-prompt brief carries `context.prompt_brief: true`; the service treats only flagged requests as briefs.
- `normalized_action.tool_input.command` (the normalized words) is sent only for the service's one allowed deploy grammar: `sst deploy --stage V` (or `--stage=V`), optionally with `--verbose`, optionally after one `npx` or `bunx`; one stage matching `^[a-z0-9-]{1,32}$`; a single clause of ASCII words with no operator, quote, variable, substitution, subshell or wrapper; no other word; not truncated. Wrangler, vercel, netlify, serverless/sls, railway, `pnpx`, `npm exec` and `pnpm dlx` send no text (their non-production flags can fall back to production settings). Everything else sends the hash only. No environment label is added; the service decides.
- Lifecycle event ids name their payload (`<kind>-<correlation>-<12 hex>` of the stored fields and time), so the service never receives one id with two payloads; a quick retry of the Stop hook reuses its queued record.
- Typed replies on Gemini CLI also follow its settings files, by Gemini's precedence (system defaults, `~/.gemini/settings.json`, the project's `.gemini/settings.json`, the system settings file, then flags): any mode but `default` (auto edit, plan, YOLO, auto accept or an unknown value), shell commands allowed without asking, or a settings file that cannot be read or parsed means no typed reply and no code. A `--approval-mode default` flag overrides a settings mode; `--yolo` overrides a settings `default`.
- Version 3.9.100 in `package.json`, `server.json` and the hook commands.

## 3.9.99

These approvals turn on when the Marrow service update ships; until then held actions work as in 3.9.98: Claude Code asks in its dialog and other hosts hold for the account owner.

Approvals given in your tool's prompt are reported by software on your machine. An agent running as your user could fake one for a single held action. For actions that must have your own approval, lock that category (verified only); then only your one-tap link or the dashboard counts, and Marrow never learns from or reuses tool-reported approvals across agents. Never connect an agent to the email inbox that receives Marrow approval mail. An agent that can read that inbox can open the one-tap link itself.

- Plain words where something is wrong: a refused protected action names the fix (for example "Marrow doesn't know this agent yet. Run `npx @getmarrow/install` again in this terminal, then retry.") instead of "Restore trusted governance". Text a person reads in a prompt or notice no longer shows gate receipt ids or automatic seat agent ids. Lifecycle events with no known agent omit `agent_id` so the service resolves it. A `marrow_commit` retry that added proof but conflicts with the outcome Marrow already holds says which proof fields are still missing.
- Arbitration links say whether a person at this session asked (`person_present`): only on the operator's request. A live link is never resent; the agent is told the owner already has it.
- Normalized actions are built in linear time with size and time limits (anything withheld for size or time, or cut by a host adapter, is marked `truncated`). The Codex hook answers within 2 seconds of starting, and on Linux within about 2.6 seconds of Codex launching it when npx starts in under about 1.6 seconds (npx start-up comes out of its share).
- Chat and terminal approvals: one click in the host's own permission prompt (Claude Code with a pass-through `PermissionRequest` marker hook and an async `PostToolBatch` hook that `marrow-mcp setup` adds; Cursor shell and MCP calls; MCP clients with elicitation through `marrow_auto`), or a typed reply in local interactive Codex and Gemini CLI sessions, with the code shown only to the person. No typed reply and no code where the agent could answer one itself: Codex with its approval prompt off, Gemini CLI in YOLO mode (`--yolo`, `-y`, `--approval-mode yolo`) and Cursor (its auto-run cannot be seen); the action waits for the owner. A decline is a permission rejection, never an interruption.
- Where Marrow can neither ask in the host nor observe the answer and the hook can answer neutrally (a local Codex TUI before its prompt hook ran and not started with its approval prompt off by flags, `-c` or config; Cline and Windsurf inside the editor), an ordinary hold is left to the host's own approval step: the hook gives no decision, never an explicit allow. The outcome is recorded as approved through the host's prompt, not observed by Marrow (`host_prompt_not_observed`, an allow rule). Grok, Gemini CLI and Cursor `preToolUse` have no neutral answer and hold quietly. Owner-locked categories still hold.
- Quiet by default: an ordinary hold never emails anyone. Attended hosts that cannot ask, and unattended runs (headless Claude Code including its GitHub Action, `codex exec`, `gemini -p`, Cursor cloud and background agents), hold the action and the agent carries on. The account owner's one-tap link only for owner-locked categories, the owner's standing decline when the operator asks, or unattended runs with the owner's pings on.
- The first prompt of an interactive session shows "N held actions are waiting for you" (action type and agent only), and refreshes the owner-locked categories for outages.
- `marrow_auto` waits on the approval status and resumes on the same gate receipt, treats a spent receipt as final, strips the server's `exact_next_action` from the `runtime_gate` it returns, and never writes `proof.owner_approval`; a caller-written `proof.owner_approval` is stripped from every commit. New `request_owner_link` parameter.
- A slow Marrow is not an outage: a holdable action stays held, routine actions keep flowing. Per-host budgets from the hosts' real 5 s limits. Real outages keep the outage policy; a waiting hold and owner-locked categories stay held on every host.
- One approval lets exactly one call run. Lifecycle records are per attempt.
- Hook-classified calls send `normalized_action` with the runtime call and the host-approval report: the tool kind and name, program names (and edit paths, with the home directory as `~` and another user's home as `/home/[user]`), a SHA-256 of a normalized form of the command or tool input, and `truncated: true` when that hash could not cover everything that decides the action. The command text is never sent. Credentials are replaced where they stood, and the action is marked `truncated` (Marrow cannot see a replacement inside the hash), so an approval is never reused for an action that carried a secret: a held one asks each time, while verdicts, holds and prompts are unchanged; data a command reads (pipes, heredocs, here-strings, environment values) is hashed, so commands that differ only in their data are different actions; anything else that may be secret is withheld and marked `truncated`, so Marrow always asks. A credential value ends at whitespace or a quote; at `&`, `;` or `|` only before a `name=`/`name:` field or a shell operator; at `#` or `,` only before a `name=`/`name:` field, so no part of a password holding those characters stays in the hashed form. Credential names match by containing a credential word (`SECRET_KEY_BASE`, `GITHUB_TOKEN_V2`, `DBPASS`), except names of references (`…_FILE`, `…_NAME`, `…_ID`, `…_PATH`) and ordinary words (`BYPASS`, `COMPASS`). A credential value that still holds `name=value` marks the action `truncated`, so actions that differ after a credential stay different actions; in a secrets command the value of a target flag such as `--repo` or `--namespace` stays part of the action. A password given as a plain argument to an unknown program cannot be recognized; it stays only inside the hash. Lifecycle event and correlation ids come from the normalized action, never from the raw command or tool input, so calls that differ only in a secret share them and a retry keeps them; a prompt event's id comes from the host's prompt, turn or generation id (a fresh one when the host gives none), never from the prompt text. An `mcp_elicitation` answer is client-attested.
- On a service without host approvals, Claude Code behaves as 3.9.98 (asks in its dialog), and `marrow_auto` returns `owner_approval_required` at once instead of waiting on the approval status.
- SDK `3.7.65`.
- Package metadata: the MCP Registry name moves from `io.github.getmarrow/marrow` to `ai.getmarrow/marrow` (`mcpName` and `server.json`), and the registry entry gains a `title`, `websiteUrl` and `icons`.
- New npm description and keywords. README retitled "Marrow AI MCP Server" with a which-Marrow note; release notes previously kept in the README move to this file so npm shows the whole README.
- The metadata change itself changes no commands, tools, hooks, policy, proof or fail-closed behavior.

## 3.9.98

- Fix `npx @getmarrow/mcp setup` and every other `npx @getmarrow/mcp …` command. Since 3.9.57 they failed with "could not determine executable to run", because the package had two executables and none named after the package. The package now also provides an executable named `mcp`, so those commands work again. `marrow-mcp` and `marrow-mcp-canary` are unchanged.
- Note for global installs: `npm install -g @getmarrow/mcp` now also adds a command named `mcp`, which may share a name with other tools. `npx` users are unaffected.
- Add the `npx:check` release check and a test that pack the package and run it through `npx`, so this cannot regress unnoticed.

## 3.9.97

- Free and starter gates are advisory again: an advisory runtime gate no longer hard-blocks the action. Enforcement is skipped only on a positive advisory contract; enforced tiers are unchanged, and a `block` decision still denies on every plan.
- Claude Code shows an owner-approval prompt for an enforced review, only in its default, acceptEdits and auto permission modes. In plan, dontAsk and bypassPermissions modes, and for arbitration reviews, the action is still denied. Policy, proof and fail-closed behavior are otherwise unchanged.
- Far fewer false blocks: read-only shell commands are classified as read-only and are no longer stopped.
- Clearer denial messages that state the reason and the next step.
- Send `protocol_version` when verifying an action permit.
- On a denial the hook makes a best-effort attempt, capped at 2.5 s, to close the decision with a denied outcome. If the backend does not confirm, the decision stays open.
- Faster hooks: PostToolUse telemetry is spooled and delivered by a detached background nudge that honors opt-outs, uses a nonce lock, and honors large `Retry-After` values.
- Better retry of pending writes: honor `retry_after_ms`, resume the same write, and read the optional `lease_remaining_ms`; the passive lifecycle acknowledgement window is wider.
- Hook lifecycle receipts are much less likely to be dropped when many hook processes write the spool at once: each event takes the spool lock fewer times (once when deferred, twice around inline delivery instead of four times), and the lock wait is a 10 s time budget with randomized 10-30 ms polling instead of a fixed attempt count. A receipt can still be lost if the lock is held for the full 10 s, for example by a lock left behind by a killed hook process.
- Test suites run in an isolated HOME so local Marrow configuration cannot affect results.

## 3.9.96

- Send only accepted `source_meta` when the native pre-action hook creates a decision; Think rejected the hook's extra keys with HTTP 400, denying protected actions after an allowing gate. The gate receipt and correlation still bind on the action permit.
- Send the risk level of enforced actions so the runtime issues a durable gate receipt that can back an action permit instead of a non-durable fast-path receipt.
- Stop unprotected actions at the runtime gate without creating a decision or requesting a permit.
- Name reached control rejections by HTTP status and stable failure code without echoing service text. Policy, proof and fail-closed behavior are unchanged.

## 3.9.95

- Preserve supplied model usage through the real native session-hook stdin boundary.
- Capture only the latest proven native Codex model-call delta with stable dedupe, cache/reasoning subset semantics and bounded private transcript reads for supported schema `0.157.1`.
- Reject noncanonical/symlink paths and abstain on unknown versions, missing context, counter resets or unproven child identity. No billing dimensions, coverage, baselines or savings are inferred.

## 3.9.93

- Use canonical Auto operation IDs in the full eleven-tool canary so numeric UUIDs pass existing privacy validation and reach durable outcome closure.
- Preserve authentication, proof gates, idempotency, request deadlines and retries.

## 3.9.92

- Keep JSON response bodies and cancellation within existing control-call deadlines without expanding retry budgets.
- Reject malformed First Value and buyer-proof response envelopes.
- Retain allowlisted backend failure categories, stage and operation timings, and verified fixture outcome closure in the control-path canary.

Historical unavailable receipts lack backend failure identity; these regressions reproduce current defects without asserting a historical cause.

## Release notes previously kept in the README (moved in 3.9.99, text unchanged)

### v3.9.87

v3.9.87 hardens the authenticated control-path canary against single-sample transport blips so monitoring stops flapping on a healthy service. The canary now retries transport-class delivery failures (`request_failed`, `service_unavailable`, `connection_reset`, `dns_unavailable`, `tls_failure`, `edge_access_denied`, `rate_limited`) in-run with the same idempotent operation before declaring a failure, gives the asynchronous `marrow_auto` and `marrow_first_value` calls a separate deadline ceiling (thirty seconds via `MARROW_MCP_CANARY_ASYNC_TOOL_TIMEOUT_MS`), and raises the default total canary budget to forty-five seconds so bounded retries fit. Results recovered by a retry are annotated with `recovered_on_retry: true`. Authentication, authorization, contract, and package-identity failures remain immediate hard failures with no retry. Tool surface, client contracts, and request deadlines are unchanged.

v3.9.86 was published with the adapter version constant still at `3.9.85`, so the strict canary identity check rejected it; it is deprecated — use `3.9.87`. SDK `3.7.62` and installer `0.1.56` are unchanged; install MCP `3.9.87`, reload the host, review hook trust, and verify before claiming the updated client is active.

### v3.9.98

v3.9.98 fixes `npx @getmarrow/mcp setup` and every other `npx @getmarrow/mcp …` command. Since 3.9.57 they failed with "could not determine executable to run", because the package had two executables and none named after the package. The package now also provides an executable named `mcp`, so those commands work again. `marrow-mcp` and `marrow-mcp-canary` are unchanged, and the `npx -y --package=@getmarrow/mcp@latest marrow-mcp …` commands shown in this README keep working. If you install the package globally (`npm install -g @getmarrow/mcp`), it now also adds a command named `mcp`, which may share a name with other tools; `npx` users are unaffected. Tools, hooks and policy behavior are unchanged.

### v3.9.97

v3.9.97 makes native hook control easier to live with. Free and starter gates are advisory again, so an advisory gate no longer hard-blocks work; a `block` decision still denies on every plan. In Claude Code's default, acceptEdits and auto permission modes, an enforced review now shows an owner-approval prompt instead of a denial. In plan, dontAsk and bypassPermissions modes, and for arbitration reviews, the action is still denied. Read-only commands such as `git show`, `git log` and `ls` no longer trigger false blocks, and denial messages now say plainly why an action was stopped and what to do next. The hook sends `protocol_version` when it verifies an action permit. When an action is denied, the hook makes a best-effort attempt, capped at 2.5 s, to close the decision with a denied outcome; if the backend does not confirm, the decision stays open. Hooks return faster because telemetry is delivered by a detached background process that honors opt-outs and never blocks the action (see `MARROW_HOOK_BACKGROUND_NUDGE` in Environment). Pending writes are retried more reliably: the client honors `retry_after_ms` and the optional `lease_remaining_ms`, and resumes the same write instead of starting a new one (see `MARROW_WRITE_RECONCILIATION_BUDGET_MS`). Hook lifecycle receipts are much less likely to be dropped when many hook processes write the spool at once: each event takes the spool lock fewer times, and the lock wait is a 10 s time budget with randomized polling. A receipt can still be lost if the lock is held for the full 10 s. Policy decisions, proof requirements and fail-closed behavior are unchanged, except that an enforced review now asks the owner (in the modes above) instead of denying. Update, reload the host and review hook trust before relying on the new hook.

### v3.9.96

v3.9.96 fixes native pre-action hooks that denied protected actions after the runtime gate allowed them. The hook sent `source_meta` fields that Think rejects, and without a risk level the runtime answered protected actions on its low-risk fast path, whose receipt cannot back an action permit. Protected actions now request a durable gate and create their decision with accepted metadata only; unprotected actions stop at the gate without creating a decision or permit. A rejected control call now names its HTTP status and failure code without echoing service text. Policy decisions, proof requirements and fail-closed behavior are unchanged. Update, reload the host and review hook trust before relying on the new hook.

### v3.9.95

v3.9.95 fixes supplied model usage lost when native session hooks consumed stdin. It also captures the latest proven Codex model-call delta from bound token-usage events or a bounded transcript using the supported Codex `0.157.1` schema. Unknown versions, model/turn identity, unsafe paths, counter resets and unproven child bindings abstain. Billing dimensions remain unknown unless explicitly supplied. Capture is not proof of complete coverage, a comparable baseline, overhead or savings. Update and reload the owning host before claiming active capture.

### v3.9.94

v3.9.94 preserves compact model-cost evidence through native capture, direct usage submission and Commit. It captures OpenAI Chat/Responses cache subsets and Anthropic cache reads/writes with their actual token semantics and stable provider response identity. Published 3.9.93 strips these fields, so this correction requires updating MCP and reloading the host. It does not change authentication, plans, or claim baseline savings.

### v3.9.93

v3.9.93 fixes the full eleven-tool canary's Auto operation identifiers. The canary now uses Auto's canonical UUID namespace, so valid numeric UUIDs reach Think and Commit instead of failing locally before a request. Privacy validation, authentication, proof requirements, deadlines, and retries are unchanged. Published 3.9.92 cannot provide this harness correction; update and reload the host before verifying activation. SDK 3.7.63 is unchanged.

### v3.9.92

v3.9.92 keeps response-body consumption and cancellation inside the existing MCP request deadline, including Orient, First Value, buyer proof, and other JSON control calls. Malformed secondary-call responses fail explicitly. The full eleven-tool canary retains bounded backend error categories and elapsed operation timings, and closes any outcome-eligible fixture decisions before reporting success. These are client reliability corrections that the published 3.9.91 bytes cannot provide; they do not establish the cause of older unavailable receipts. Reload the host after updating and verify the installed version before claiming activation.

### v3.9.91

v3.9.91 keeps the unreachable-control allow, and stops treating every control failure as an outage. A rejected key, a permission denial, a malformed response, or any other reached-and-rejected control call still denies a protected action. Only a timeout, a network failure, or an unavailable service warns and allows. The pre-action wait is 8 seconds so the deployed auth grace can finish before the hook gives up. The published `3.9.90` package cannot deliver this distinction. SDK `3.7.63` is unchanged.

### v3.9.90

v3.9.90 is a reliability fix for every supported native hook. When Marrow or the MCP control path is unreachable, the hook warns, allows the action, and leaves the record in the local spool so it is sent after Marrow accepts traffic again. A real block or review decision still stops the action. A missing local key, an unsafe local control file, and malformed input still stop it. The published `3.9.89` package cannot deliver this behavior. SDK `3.7.63` is unchanged. Installer `0.1.58` still pins MCP `3.9.89` until the installer release that follows this publish.

### v3.9.89

v3.9.89 adds a default-enabled, private local session loop guard for every supported native-hook installation, independent of Marrow plan or fleet entitlement. It hashes bounded operation inputs and results into owner-only state under `~/.marrow`, stops unchanged successful verification repeats, stops the third unchanged poll or failed attempt, resets after meaningful mutation or a new owner prompt, and clears the session at close. Routine read-only results remain local, so ordinary checks add no Marrow API or database writes; one compact client-reported block marker is emitted only when a configured hook actually denies a repeat. Official Marrow tools remain excluded. `MARROW_AUTO_HOOK=false` and the existing owner local-control disable remain the explicit opt-outs.

The pre-action path now reuses a valid runtime-created decision and calls Think only when the runtime completion contract explicitly requires decision creation. Setup reports the loop guard as configured without claiming live enforcement before host restart, trust review, and an observed hook invocation. `marrow-mcp loop-guard-self-test` verifies the local behavior against isolated temporary state without touching the user's ledger. SDK `3.7.62` and installer `0.1.57` are unchanged.

### v3.9.88

v3.9.88 makes the lifecycle spool self-healing so users never need a manual `drain-spool` for ordinary failures. Dead letters are now classified: authentication rejections (401/403) stay `attention_required` with credential-restore guidance and are never auto-retried; conflicts (409) are marked `server_owned` because the server already holds durable evidence for that event id, and are never replayed; every other dead letter (transport, schema, or legacy rows without a status) is `recoverable` and retried automatically by the passive nudge — at most 5 events per nudge, 3 recovery attempts each, with a 15-minute cooldown between attempts, inside the existing bounded nudge budget. Recovery bookkeeping stays local and never changes the server request. `spool-status` gains `recoverable`, `server_owned`, and `recovery_exhausted` counts, and `failed` now counts only auth-class dead letters that genuinely need the operator. Explicit `drain-spool` keeps full authority: it still retries every operator-fixable dead letter including the auth class, clears recovery exhaustion for a fresh budget, and skips server-owned events. SDK `3.7.62` and installer `0.1.56` are unchanged.

### v3.9.85

v3.9.85 keeps the existing Marrow Auto request and response deadlines active through response-body consumption and JSON parsing, so a server that sends headers and then stalls ends with the same typed bounded timeout as a stalled header response. The retry owner, four-second write-attempt ceiling, and eight-second Auto response budget are unchanged.

Auto responses now include a capped, privacy-safe HTTP attempt trace with route phase, duration, status or typed error category, pending and replay state, exact numeric response auth/parse spans when exposed, and requested and measured wait. Timing coverage is explicitly partial or unavailable because detailed backend DB and Durable Object stages are not returned in these responses. The control-path canary preserves each outer Auto attempt and its inner HTTP trace on success and failure, so a slow first attempt is no longer overwritten by a later fast continuation. The trace contains no request bodies, credentials, action text, or identifiers. SDK `3.7.62` and installer `0.1.56` are unchanged; install MCP `3.9.85`, reload the host, review hook trust, and verify before claiming the updated client is active.

### v3.9.84

v3.9.84 adds bounded direct-think recovery without inventing a decision ID, and an exact scoped pending receipt for manual continuation. Saved unverified observations remain terminal untrusted evidence. It also preserves confirmation of pending automatic writes by replaying the same authenticated operation and request, with one retry owner and a four-second attempt ceiling inside the unchanged eight-second total budget. Numeric and date-based server retry delays are preserved. Conflicting receipts never confirm closure, and unavailable or unverified results remain pending.

Post-action commit lookup now preserves the original general/empty-surface defaults and optional explicit target. It remains observation-only. Receipt expiry retains unverified observation evidence unless an existing historically authorized checkpoint supports exact recovery; it does not extend the old receipt or grant retrospective permission. Transient lifecycle delivery retries preserve the queued event and its stable identity across restart within bounded scheduling and attempt limits. Queued, server-accepted, and committed remain separate facts.

Before upgrading, finish existing pending auto operations with their current verified client. Older auto requests omitted supplied surfaces from think; correcting nonempty surfaces can therefore expose an idempotency conflict for that old operation. Do not reinterpret the conflict, open a replacement operation, use a silent legacy fallback, or automatically downgrade. Omitted/empty surface operations preserve their original canonical scope. This is a scope-correctness change, not a promise that every pending old-client operation can resume across an upgrade.

Default primary guidance uses runtime followed by commit and exposes exactly 17 tools. Auto remains available in explicitly selected core/full profiles. SDK `3.7.62` and installer `0.1.56` are unchanged; install MCP `3.9.84`, reload the host, review hook trust, and verify before claiming the updated client is active.

### v3.9.82

v3.9.82 batches client reliability fixes for `marrow_auto`. Continuations honor the server's finite retry delay within the existing eight-second core budget; when the delay cannot fit, the same operation remains pending with retry guidance. Gated auto reuses the server-created decision after checking its canonical scope, and ordinary owner approval can resume that decision when the backend explicitly declares the supported proof contract. The installed bytes of v3.9.81 cannot provide these client changes; update MCP for this behavior. SDK and installer versions are unchanged.

Auto now durably queues its lifecycle receipt before responding and starts the existing bounded background delivery afterward. A queued receipt is not server acceptance, while `live_delivery.committed` separately reports confirmed governed closure. New numeric response timings distinguish core work, durable enqueue, and response construction. The canary preserves these measurements and distinguishes pending completion, owner approval, and missing proof from malformed responses or transport failures; an uncommitted canary still fails. These changes do not promise fixed latency or eliminate outages.

### v3.9.81

v3.9.81 adds bounded structured failure evidence to the authenticated eleven-tool control-path canary. Failed runs identify the observed stage, tool, error class, timing, and completed checks without retaining credentials, customer payloads, or arbitrary error text. Protocol and write failures observed after the final response or during shutdown now fail closed; the canary's own bounded cleanup remains compatible with a successful run. The eleven live-tool requirements, client deadlines, package identity checks, and retry limits are unchanged.

### v3.9.80

v3.9.80 is a reliability patch for direct `marrow_think` and `marrow_commit` calls. Each invocation now carries one stable bounded idempotency key. Only the backend's documented pending-persistence states are reconciled, using the byte-identical request and key after a fixed one-second delay for at most three reconciliation rounds. The existing transport layer permits up to two attempts per round, for up to six HTTP requests with the same key and body. A 202 response is never reported as successful completion; unknown, malformed, correlation-drifted, or exhausted pending responses fail closed with a structured error. Explicit caller-supplied idempotency keys remain unchanged, and durable `observed_unverified` outcomes retain their terminal, non-authorizing semantics.

### v3.9.79

v3.9.79 aligns `marrow_replay_compare` with the production replay contract. Its public MCP schema now exposes two exclusive modes: fetch an existing comparison with `comparison_id`, or create one with `source_decision_id`, `baseline.decision_id`, and `candidate.decision_id`. Empty, incomplete, mixed-mode, blank-ID, unsafe-ID, same-decision, and undeclared content-bearing fields fail locally before any request, while comparison fetches and valid distinct-decision comparisons keep their existing behavior. Outbound baseline and candidate references contain only validated decision IDs and optional privacy-safe identifier labels. Replay comparison still uses only already-recorded durable evidence and never runs a model or replays customer content. This release requires SDK `^3.7.62`, keeping the active MCP dependency floor aligned with the current SDK release.

### v3.9.78

v3.9.78 separates durable post-action observation from action authorization. For outcome closure only, `marrow_commit` sends the existing `decision_id` to runtime and can use the backend's exact `outcome_observation_only` response to submit the already-completed result without forwarding its non-durable correlation ID as receipt evidence. That response never permits an action: it has `allow: false`, `durable: false`, and no authorization. The accepted result remains `committed: false`, `outcome_state: "observed_unverified"`, `authorization_granted: false`, and `trusted_learning_applied: false`; it is terminal delivery and is not retried from the local queue. Trusted promotion requires an explicit new commit attempt with the backend-required authorization and proof for the exact observed payload. Missing, malformed, conflicting, or cross-scope runtime truth still fails closed, and privacy-unsafe `instruction_ref` values such as dates and long numeric IDs now fail locally before any network call.

### v3.9.77

v3.9.77 makes `primary` the ordinary MCP profile when `MARROW_TOOL_PROFILE` is unset. The default surface now matches the 17 documented Primary MCP Tools, while explicit `core` preserves the seven-tool control loop and explicit `full` preserves the complete catalog. Invalid values fail with an exact bounded repair instead of broadening visibility. Status responses report the effective profile, visible names/count, and fresh backend-projected entitlement states when provided; local visibility and cached evidence never authorize access. The exact-version 11-tool control-path canary remains pinned to `full`.

### v3.9.76

v3.9.76 fixes owner-approved `marrow_auto` closeout by binding an arbitrated operation to the exact server-created arbitration decision, rejecting decision mismatches before commit, and returning an honest terminal action for non-arbitrated `review_required` gates. Chat and proof text cannot substitute for a dashboard-issued approval receipt, and only a backend `committed: true` response closes the operation.

### v3.9.75

v3.9.75 adds explicit Codex, Cursor/Composer, Cline, Windsurf, and Gemini CLI native hook entrypoints. Gemini BeforeTool returns strict fixed allow/deny JSON, AfterTool returns neutral JSON after compact outcome capture, and AfterAgent closes one turn without reading prompt/response content or requesting a retry. Project hook trust and enablement remain user-controlled, and configuration stays client-self-reported rather than certified coverage.

### v3.9.74

v3.9.74 keeps one automatic operation bound to its original runtime authorization and decision across timeout and proof-required retries, then closes that exact decision once verified proof is supplied. One outer `marrow_auto` invocation normally completes think and commit in-band within its bounded eight-second client budget. The release canary allows that complete client budget plus bounded response overhead rather than cutting the operation off at five seconds.

### v3.9.72

v3.9.72 requires SDK `3.7.61` so MCP installations cannot resolve to an SDK that recursively intercepts its own Marrow control-plane traffic. The MCP tool contract is unchanged; this release aligns the tested package chain.

### v3.9.71

v3.9.71 makes the advertised Grok control loop true:

- default tools include `marrow_think` so the official loop can create a `decision_id` without `MARROW_TOOL_PROFILE=full`;
- process identity prefers `MARROW_KEY_<ROLE>` when it matches `MARROW_AGENT_ID`, so a leaked fleet env cannot 403 every status call;
- Grok native hooks are installed under `~/.grok/hooks/marrow.json` and hook parsers accept Grok camelCase envelopes;
- Grok native PreToolUse, PostToolUse/PostToolUseFailure, and nonblocking Stop hooks provide bounded client-reported gating, result evidence, and one turn closeout. The governed wrapper remains an explicit bounded fallback;
- idle spool nudge drains up to 40 current-namespace events so the queue does not sit as a nag;
- if `risk_gate.enforced` is false, the gate is advisory — do not describe it as a live block;
- `marrow_commit.decision_id` comes from `marrow_think`, `marrow_auto`, or an arbitration runtime that actually created a decision. A normal runtime may create or reuse a decision: follow runtime.decision_id and completion_contract. Keep runtime.runtime_authorization.id separate as gate_receipt_id.

### v3.9.69

v3.9.69 keeps the always-on spool from growing into a nag queue:

- status, runtime, and ask quarantine leftover credential-namespace files instead of replaying them;
- pending current-namespace events are nudged in the background so 8 queued receipts are not a healthy idle state;
- explicit `drain-spool` still retries failed current-namespace events.

### v3.9.68

v3.9.68 stops Ask from fighting a real lesson:

- `marrow_ask` does not concatenate "Historical guidance is warming" onto a lesson;
- `decisions_matched` follows the server count, not a similar-failure sum that can be 0;
- `low_history` is false when hive memory or a lesson is already present.

### v3.9.67

v3.9.67 gives writes room to finish:

- `marrow_commit` uses an 8s transport ceiling instead of aborting on the 4s read cliff;
- the MCP tool deadline for commit matches that write ceiling.

### v3.9.66

v3.9.66 keeps the slim runtime honest for live sessions:

- slim `marrow_agent_runtime` echoes the requested action instead of an empty string;
- `marrow_ask` returns a real lesson/`top_outcomes` line when hive memory exists;
- local `client_update` no longer reports `latest_version: null` when the adapter version is known;
- tool payloads only ask for a spool drain when the current namespace has pending or failed events.

### v3.9.65

v3.9.65 makes the first hour useful and closes the session honestly:

- prompt context prints first-hour copy: the gate is live, empty savings are healthy, and the next deploy, merge, or publish goes through Marrow;
- Stop hooks and `marrow_session_end` auto-commit open work;
- session usage is recorded only when the host emits counts.

### v3.9.64

v3.9.64 prints the live habit loop and records observed model usage without inventing savings:

- `marrow_status` and other control tools include `habit_loop_copy` from `marrow.habit-loop.v1`;
- PostToolUse hooks send compact token counts only when the tool result actually includes usage;
- empty savings stay honest until those observed counts land.

### v3.9.63

v3.9.63 closes identified-workflow reuse on the MCP control path:

- `marrow_commit` sends `identified_workflow_id` from auto-gate runtime when Marrow already identified the path;
- hook context tells the agent not to rediscover a matched workflow and only mentions token savings when evidence exists;
- the live API still attributes reuse from the gate receipt if a client omits the id.

### v3.9.62

v3.9.62 integrates four model-neutral reliability and capability contracts:

- standalone `marrow_status` uses the bounded compact API contract and can return a fresh, owner-only last-known status projection without treating it as a live gate or authorization;
- ordinary runtime responses expose typed `runtime_authorization` backed by the authoritative gate receipt and omit `decision_id` unless the server actually created a decision;
- `spool-status` and `drain-spool` report the active credential namespace separately from isolated legacy debt, and a clear active namespace exits successfully without replaying, merging, editing, or deleting old-key files;
- initialize, prompt, setup, and tool responses qualify coverage by `host_capability`: MCP tools are on demand, while client-self-reported hook activity remains visible but never certifies coverage or control.

In v3.9.62, the default surface was seven tools (runtime, think, commit, ask, status, auto, handoff status) and the prompt remained named `marrow-always-on`. Host and model labels are display-only and never change auth, tenant, plan, policy, proof, schema, or API behavior. Grok hook activity is client-self-reported and does not certify observed coverage; the governed wrapper remains an explicit bounded fallback.

### v3.9.61

v3.9.61 keeps an authoritative proof-pack rejection distinct from a control-path outage:

- backend `MARROW_PROOF_PACK_INCOMPLETE` responses are reported as `validation` / `proof_required`, not infrastructure failures;
- the exact missing proof fields and backend repair instruction remain visible to the agent;
- live proof validation does not return a stale outage brief or unavailable authorization state;
- proof enforcement remains fail-closed, and successful commit behavior is unchanged.

### v3.9.60

v3.9.60 restores the complete control-and-proof loop for ordinary MCP clients:

- cached guidance no longer cuts live status, ask, runtime, or handoff reads down to an impossible 500 ms deadline;
- `marrow_auto` normally waits for the bounded think-and-commit path and reports the live decision and proof result in-band; if the client deadline is reached, the returned operation ID continues that same decision;
- `marrow_commit` now shares the same abort and deadline contract as the other control calls;
- transient retries use a one-second delay so a slow edge path is not immediately hit again;
- spool status surfaces backlogs under older credential namespaces without replaying them across an unverified tenant boundary;
- a plan-gated handoff is reported as unavailable for the current plan, not as an API or authentication outage;
- the release canary runs with the customer's default client deadlines instead of silently overriding them.

The current package gives MCP-only hosts the same model-neutral control instructions and seven-tool default surface, but MCP transport alone remains on demand. A host or model label never changes that coverage contract. Public lifecycle callbacks and hook activity are client-self-reported and cannot verify or certify passive coverage; independent authority is required. Codex, Grok, and Gemini can use configured native hooks after restart and host hook review; the governed wrapper remains an explicit bounded fallback.

### v3.9.59

v3.9.59 makes the six-tool control path reliable and honest across ordinary edge and geographic latency:

- the default health deadline is 2.5 seconds instead of an unrealistically narrow 400 ms;
- `MARROW_PING_TIMEOUT_MS` can tune the probe between 500 ms and 5 seconds;
- authenticated control reads tolerate cold network/TLS paths while cached reads still return quickly;
- status, ask, runtime, and handoff responses report measured current/p50/p99 latency plus owner-only queue health;
- a first-session outage returns a clearly labeled local safety brief, and infrastructure failures are never mislabeled as policy denials;
- timeout errors return a concrete retry delay instead of an unresolved placeholder;
- Cloudflare edge denials are separated from key-scope or Marrow policy rejections;
- MCP initialization carries the capability-qualified control/proof instructions even when a client does not request the optional prompt template;
- update, launch, setup, spool, and ping commands use the unambiguous `npx --package ... marrow-mcp` form;
- explicit spool drains tolerate slow edge delivery without extending passive hook latency.

### v3.9.58

v3.9.58 makes latency evidence accurate by reusing one initialized MCP process for the complete control-path canary:

- startup, initialization, and tool discovery are measured separately from authenticated tool calls;
- hot-path steering and report latency are reported as separate p50, p95, p99, and maximum groups;
- response IDs, malformed output, RPC failures, timeouts, and incomplete tool contracts fail closed;
- one bounded process prevents package and process startup time from being mistaken for API latency.

The compact agent control path introduced in v3.9.57 remains the default:

- `marrow_status`, `marrow_ask`, and `marrow_agent_runtime` use authenticated routes with bounded retries and typed failures;
- transient read failures return an owner-only last-known brief when available, while cached guidance can never authorize high-risk work;
- normal tool errors return structured `ok`, `error_code`, `exact_fix`, `stale_brief`, and `client_update` data instead of raw MCP `fetch failed` errors;
- the v3.9.58 default agent surface was seven tools: runtime, think, commit, ask, status, auto, and handoff status; `MARROW_TOOL_PROFILE=full` selected legacy or advanced integrations;
- risky `marrow_auto` calls obtain a fresh runtime gate automatically and cannot self-close as successful without required proof;
- `marrow_run` requires an explicit outcome and never invents proof or a successful result;
- the package includes an exact-version control-path canary covering every route reported in the production incident.

### v3.9.56

v3.9.56 adds tenant-scoped coordination and evidence-only replay to the existing MCP governance surface:

- each normal user prompt performs one compact `/v1/agent/context` read; risky or mutating prompts perform one `/v1/agent/runtime` call instead;
- prompt lifecycle receipts are accepted into the owner-only local spool immediately and delivered asynchronously by later lifecycle activity;
- the prompt read deadline is 400 ms, injected guidance is limited to 3–8 concise lines, and raw prompts are not stored in the guidance cache;
- transient failures can use an owner-only, account/key/agent-scoped last-known brief for at most one hour, clearly labeled with its age;
- 401 and 403 responses never use cached guidance, and cached runtime guidance cannot authorize high-risk work;
- `marrow_ask` now maps to the canonical decision brief contract instead of a separate route;
- `npx -y --package=@getmarrow/mcp@latest marrow-mcp ping` reports current latency, rolling measured p50/p99, last success, and lifecycle backlog health;
- `marrow_coordinate` acquires/releases tenant-scoped resource leases and carries compact child proof packets without sharing transcripts;
- `marrow_replay_compare` compares already-recorded baseline and candidate outcomes with durable proof and never executes either model;
- both new tools preserve agent-bound key scope, reject unsafe path identifiers, and return unavailable or incomplete evidence rather than manufacturing a winner.

The package remains backward compatible with supported server aliases while advertising only implemented tools.

This release is paired with SDK `3.7.56` and installer `0.1.41`. The deterministic release order is SDK first, MCP second, installer third, and the API release last.

### v3.9.54

v3.9.54 makes Marrow's intervention visible through the existing decision-trace workflow:

- `marrow_decision_trace` returns an owner-readable receipt for an evidence-backed block, warning, or review;
- passive setup tells agents to relay one factual receipt after a meaningful intervention and remain quiet for routine low-risk work;
- the receipt reports required workflow, proof, permit follow-through, and recorded outcome without raw context, proof values, credentials, or cross-tenant data.

It preserves the bounded MCP lifecycle recovery introduced in v3.9.53.

### v3.9.53

v3.9.53 adds exact lifecycle backlog visibility and bounded recovery for MCP-routed agent activity:

- compact, redacted receipts remain in an owner-only spool through transient failures;
- `spool-status` reports exact pending, failed, capacity, and oldest-receipt evidence;
- `drain-spool` retries queued receipts without manufacturing a new lifecycle event;
- a successful current receipt performs one bounded best-effort retry of older queued work;
- terminal rejections and exhausted retries remain explicit dead letters for operator action.

It preserves the signed action-permit and update controls introduced in v3.9.52.

### v3.9.52

v3.9.52 combines operator-controlled client update notices with signed, action-bound permit verification in the cooperative Claude Code hook path. That permit flow does not authenticate hook provenance or certify always-on coverage. Official MCP requests identify the installed package version, and passive context renders a request-specific server advisory with exact update and verification commands:

- update availability or unrecognized version metadata appears during normal authenticated runtime/status activity;
- messaging clearly states that hosted Marrow services are already current and that no local change was applied;
- agents are instructed to tell the operator and respect local change policy instead of silently changing packages or configuration;
- unknown versions do not imply a vulnerability, while server-designated security requirements remain distinct;
- existing MCP tools and older server responses remain compatible when no advisory is returned.

The Claude Code `PreToolUse` hook cooperatively verifies the permit before returning control to that harness. It obtains the runtime gate, records the exact governed decision, requests a permit bound to that gate, decision, target, and canonical action surfaces, and consumes it before returning. The callback itself remains client-self-reported and is not a certified external choke point:

- protected deploy, publish, merge, migration, credential, and production actions fail closed on timeout or permit failure;
- the permit is bound to the authenticated account, key, agent, session, action, target, canonical action surfaces, decision, and runtime gate;
- raw tool input and permit tokens are never written into hook output or lifecycle telemetry;
- matching result and closure hooks preserve one correlation so every exact server-required proof field can close the consumed permit automatically;
- the bounded hook timeout prevents a control-plane wait from hanging the agent indefinitely;
- low-risk work retains passive/advisory behavior unless account policy requires stronger enforcement.

It preserves native-hook activity diagnostics introduced in v3.9.50, with the current trust boundary applied:

- agents and owners can distinguish “MCP configured” from client-reported pre-action, result, and session activity without treating either as certification;
- `PreToolUse` requests the Marrow runtime gate before matched actions and maps `block` to deny and `review_required` to operator review;
- matching `PreToolUse` and result hooks share Claude Code's tool-use correlation while the session shares one workflow identity;
- generic integration events and public hook entrypoints cannot claim certified native-hook coverage;
- retries preserve correlation and explicitly `client_self_reported` activity in the owner-only durable spool;
- configuration drift can be diagnosed without sending configuration contents;
- missing outcome closure remains visible rather than treating tool or session exit as business success;
- existing MCP tools and lifecycle inputs remain compatible.

It preserves `marrow_arbitrate` from v3.9.49, the session-orientation hardening introduced in v3.9.48, and the always-on lifecycle introduced in v3.9.44:

- `server.json` and `mcpName` identify the stdio server, required secret, source repository, and package version for registry consumers;
- GitHub, npm, and MCP registry surfaces use separate signed discovery placements;
- package language consistently describes agent governance, runtime control, proof, and fleet intelligence;
- bounded positive and negative recommendation criteria stop agents from forcing Marrow into irrelevant workflows;
- current evidence, integration paths, and published references are linked from one review-dated contract;
- `UserPromptSubmit` obtains relevant task guidance without storing raw prompt text;
- `PreToolUse` checks matched tool actions before execution without sending raw tool input;
- `PostToolUse` and `PostToolUseFailure` record compact result receipts;
- `Stop` keeps unfinished outcomes visible instead of silently treating a session exit as success;
- transient lifecycle delivery failures use an owner-only, bounded local spool with stable event IDs;
- `marrow_decision_trace` explains the tenant-scoped path from prior failure and lesson through gate, proof, workflow, and outcome, and returns an owner-readable intervention receipt.

Existing MCP tools and stable context API names remain compatible. Authentication, policy, proof, and validation failures are surfaced rather than retried as network failures.

Client hook activity alone never produces certified coverage percentages. An installed config or API-key-authenticated callback is shown as client-self-reported activity; certification requires an independent authority not supplied by the public MCP hook entrypoints.
