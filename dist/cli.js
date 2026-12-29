#!/usr/bin/env node
"use strict";
/**
 * Marrow MCP stdio server - runtime control and proof for MCP-compatible agents.
 * Exposes pre-action governance, intent capture, outcome closure, and fleet evidence.
 *
 * Usage:
 *   npx @getmarrow/mcp                          (reads MARROW_API_KEY from env or an owner-only ~/.marrow/env)
 *   npx @getmarrow/mcp --help
 */
Object.defineProperty(exports, "__esModule", { value: true });
const node_crypto_1 = require("node:crypto");
const tool_catalog_1 = require("./tool-catalog");
const index_1 = require("./index");
const runtime_contract_1 = require("./runtime-contract");
const control_state_1 = require("./control-state");
const hook_1 = require("./hook");
const host_approval_1 = require("./host-approval");
const hook_contract_1 = require("./hook-contract");
const update_notice_1 = require("./update-notice");
const hook_context_1 = require("./hook-context");
const hook_session_1 = require("./hook-session");
const hook_pre_action_1 = require("./hook-pre-action");
const identity_explain_1 = require("./identity-explain");
const node_child_process_1 = require("node:child_process");
const env_1 = require("./env");
const keyless_server_1 = require("./keyless-server");
const lifecycle_spool_1 = require("./lifecycle-spool");
const spool_command_1 = require("./spool-command");
const guidance_cache_1 = require("./guidance-cache");
const request_reliability_1 = require("./request-reliability");
const hook_contract_2 = require("./hook-contract");
const ping_state_1 = require("./ping-state");
const control_path_state_1 = require("./control-path-state");
const redact_1 = require("./redact");
const passive_usage_status_1 = require("./passive-usage-status");
const status_cache_1 = require("./status-cache");
const habit_loop_copy_1 = require("./habit-loop-copy");
const host_capability_1 = require("./host-capability");
const hook_activity_1 = require("./hook-activity");
const pending_decisions_1 = require("./pending-decisions");
const session_loop_guard_1 = require("./session-loop-guard");
function parseArgs() {
    const args = process.argv.slice(2);
    const result = {};
    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--key' && i + 1 < args.length) {
            result.apiKey = args[i + 1];
            i++;
        }
        if (args[i] === '--help' || args[i] === '-h') {
            result.help = true;
        }
        if (args[i] === 'setup' || args[i] === '--setup') {
            result.setup = true;
        }
        if (['hook', '--hook', 'claude-hook', 'cline-hook', 'codex-hook', 'cursor-hook', 'gemini-hook', 'antigravity-hook', 'grok-hook', 'windsurf-hook'].includes(args[i])) {
            result.hook = true;
        }
        if (['permission-request-hook', 'claude-permission-request-hook'].includes(args[i])) {
            result.permissionRequestHook = true;
        }
        if (['context-hook', '--context-hook', 'claude-context-hook', 'codex-context-hook', 'grok-context-hook', 'cursor-context-hook', 'gemini-context-hook', 'antigravity-context-hook'].includes(args[i])) {
            result.contextHook = true;
        }
        if (['pre-action-hook', '--pre-action-hook', 'claude-pre-action-hook', 'cline-pre-action-hook', 'codex-pre-action-hook', 'cursor-pre-action-hook', 'gemini-pre-action-hook', 'antigravity-pre-action-hook', 'grok-pre-action-hook', 'windsurf-pre-action-hook'].includes(args[i])) {
            result.preActionHook = true;
        }
        if (['session-hook', '--session-hook', 'claude-session-hook', 'cline-session-hook', 'codex-session-hook', 'cursor-session-hook', 'gemini-session-hook', 'antigravity-session-hook', 'grok-session-hook', 'windsurf-session-hook'].includes(args[i])) {
            result.sessionHook = true;
        }
        if (args[i] === 'spool-status' || args[i] === '--spool-status') {
            result.spoolStatus = true;
        }
        if (args[i] === 'drain-spool' || args[i] === '--drain-spool') {
            result.drainSpool = true;
        }
        if (args[i] === '--quarantine-dead') {
            result.quarantineDead = true;
        }
        if (args[i] === 'background-nudge') {
            result.backgroundNudge = true;
        }
        if (args[i] === 'ping' || args[i] === '--ping') {
            result.ping = true;
        }
        if (args[i] === 'loop-guard-self-test' || args[i] === '--loop-guard-self-test') {
            result.loopGuardSelfTest = true;
        }
    }
    return result;
}
function reportLifecycleSpool(input) {
    try {
        (0, lifecycle_spool_1.quarantineLegacyNamespaces)({ apiKey: input.apiKey, agentId: input.agentId });
    }
    catch { /* owner-only quarantine is best effort */ }
    let spool;
    try {
        spool = (0, lifecycle_spool_1.lifecycleSpoolStatus)({ apiKey: input.apiKey, agentId: input.agentId });
    }
    catch {
        // F6: an unsafe spool path never stops the reply (closed word only); the spool itself still refuses to write.
        return { state: 'unavailable', pending: 0, failed: 0, reason: 'spool_path_unsafe', exact_fix: null, other_namespaces: undefined };
    }
    if (input.baseUrl && ((0, lifecycle_spool_1.shouldNudgeLifecycleSpool)(spool)
        || (spool.recovery_exhausted > 0 && (0, lifecycle_spool_1.needsVersionUpgradeRecovery)({ apiKey: input.apiKey, agentId: input.agentId, mcpVersion: hook_contract_2.MCP_ADAPTER_VERSION })))) {
        void (0, lifecycle_spool_1.nudgeLifecycleSpool)({ apiKey: input.apiKey, baseUrl: input.baseUrl, agentId: input.agentId, mcpVersion: hook_contract_2.MCP_ADAPTER_VERSION });
    }
    return spool;
}
// PostToolUse only spools. When this invocation actually spooled an event (so it passed
// MARROW_AUTO_HOOK, local-control and read-only gates), start one detached, unref'd
// process that delivers with the longer background timeout. No spool scan happens here.
function launchBackgroundLifecycleNudge(spooled = (0, hook_1.hookSpooledLifecycleEvent)()) {
    try {
        if (!spooled || !(0, lifecycle_spool_1.backgroundNudgeEnabled)())
            return;
        const identity = (0, hook_contract_2.resolveNativeHookIdentity)(process.argv[2]);
        const apiKey = identity.environment.apiKey || '';
        if (!apiKey)
            return;
        const nonce = (0, lifecycle_spool_1.claimBackgroundNudgeLock)({ apiKey, agentId: identity.agent_id });
        if (!nonce)
            return;
        const child = (0, node_child_process_1.spawn)(process.execPath, [process.argv[1], 'background-nudge'], {
            detached: true, stdio: 'ignore', windowsHide: true,
            env: { ...process.env, MARROW_INTERNAL_NUDGE_LOCK: nonce },
        });
        child.on('error', () => (0, lifecycle_spool_1.releaseBackgroundNudgeLock)({ apiKey, agentId: identity.agent_id, nonce }));
        child.unref();
    }
    catch { /* the event stays spooled for the next nudge */ }
}
// The pre-action hook has written its answer, which is all the host waits for. A request Marrow never
// answered (the aborted gate call, a lifecycle delivery cut at its cap) can leave a TCP connect pending,
// and the process would idle on it until the connect times out (about 10 s), past the host's budget.
// Leave once stdout and stderr are flushed; the exit code stays whatever the hook set. The answer is
// not changed: only the wait after it.
function exitOnceAnswered() {
    const code = Number(process.exitCode ?? 0);
    let pending = 2;
    // A reader that is gone must not turn into an uncaught EPIPE here.
    for (const stream of [process.stdout, process.stderr]) {
        let settled = false;
        const settle = () => {
            if (settled)
                return;
            settled = true;
            pending -= 1;
            if (pending === 0)
                process.exit(code);
        };
        stream.once('error', settle);
        // fu:4847868f: a write that throws at once (a stream already broken) settles too; it never turns into an uncaught throw
        // that would replace the answer's exit status.
        try {
            stream.write('', settle);
        }
        catch {
            settle();
        }
    }
    // Writes that never complete (a reader that stopped reading) end the process anyway.
    setTimeout(() => process.exit(code), 2_000).unref();
}
async function runBackgroundNudge() {
    const identity = (0, hook_contract_2.resolveNativeHookIdentity)(undefined);
    const apiKey = identity.environment.apiKey || '';
    const agentId = identity.agent_id;
    let nonce = process.env.MARROW_INTERNAL_NUDGE_LOCK || '';
    const release = () => { if (apiKey && nonce)
        (0, lifecycle_spool_1.releaseBackgroundNudgeLock)({ apiKey, agentId, nonce }); };
    // Hard lifetime cap, below the lock's stale threshold.
    const watchdog = setTimeout(() => { release(); process.exit(0); }, lifecycle_spool_1.BACKGROUND_NUDGE_MAX_LIFETIME_MS);
    try {
        if (!apiKey || !nonce)
            return;
        const baseUrl = (0, index_1.validateBaseUrl)(identity.environment.baseUrl || 'https://api.getmarrow.ai');
        // Deliver, then re-check once for events spooled while this process held the lock.
        for (let round = 0; round < 3; round += 1) {
            await (0, lifecycle_spool_1.nudgeLifecycleSpool)({ apiKey, baseUrl, agentId, mcpVersion: hook_contract_2.MCP_ADAPTER_VERSION });
            await (0, pending_decisions_1.flushPendingCommitRetries)({ apiKey, baseUrl, agentId }, 4, 2_000).catch(() => 0);
            if (!(0, lifecycle_spool_1.hasDueLifecycleEvents)({ apiKey, agentId }))
                break;
        }
        release();
        const next = (0, lifecycle_spool_1.hasDueLifecycleEvents)({ apiKey, agentId }) ? (0, lifecycle_spool_1.claimBackgroundNudgeLock)({ apiKey, agentId }) : null;
        if (next) {
            nonce = next;
            await (0, lifecycle_spool_1.nudgeLifecycleSpool)({ apiKey, baseUrl, agentId, mcpVersion: hook_contract_2.MCP_ADAPTER_VERSION });
        }
    }
    catch { /* best effort */ }
    finally {
        clearTimeout(watchdog);
        release();
        process.exit(0);
    }
}
async function runPingCommand() {
    if (cliArgs.apiKey) {
        process.stderr.write('Error: ping requires MARROW_API_KEY from trusted environment or owner configuration; --key is not accepted.\n');
        process.exitCode = 1;
        return;
    }
    const resolved = (0, env_1.resolveMarrowEnv)({ trustedOnly: true });
    (0, env_1.emitBaseUrlNotice)(resolved);
    if (!resolved.apiKey) {
        process.stdout.write(JSON.stringify({ ok: false, error: 'missing_key', exact_fix: resolved.exactFix }) + '\n');
        process.exitCode = 1;
        return;
    }
    const baseUrl = (0, index_1.validateBaseUrl)(resolved.baseUrl || 'https://api.getmarrow.ai');
    const endpointHost = (0, env_1.nonDefaultBaseUrlHost)(baseUrl);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), (0, ping_state_1.resolvePingTimeoutMs)(process.env.MARROW_PING_TIMEOUT_MS));
    timer.unref?.();
    const started = Date.now();
    try {
        const status = await (0, index_1.marrowRuntimeStatus)(resolved.apiKey, baseUrl, true, resolved.sessionId, resolved.agentId, controller.signal);
        const latencyMs = Date.now() - started;
        const history = (0, ping_state_1.updatePingState)({ apiKey: resolved.apiKey, baseUrl, agentId: resolved.agentId, latencyMs, success: true });
        process.stdout.write(JSON.stringify({
            ok: status.ok === true,
            health: status.health || 'available',
            current_ms: latencyMs,
            p50_ms: history.p50_ms,
            p99_ms: history.p99_ms,
            sample_count: history.sample_count,
            last_success_at: history.last_success_at,
            lifecycle_spool: reportLifecycleSpool({ apiKey: resolved.apiKey, baseUrl, agentId: resolved.agentId }),
            ...(endpointHost ? { endpoint_host: endpointHost } : {}),
        }, null, 2) + '\n');
    }
    catch (error) {
        const history = (0, ping_state_1.updatePingState)({ apiKey: resolved.apiKey, baseUrl, agentId: resolved.agentId, success: false });
        const message = error instanceof Error ? error.message : String(error);
        process.stdout.write(JSON.stringify({
            ok: false,
            error: /401|unauthorized/i.test(message) ? 'authentication_failed' : /403|forbidden/i.test(message) ? 'permission_denied' : /abort|timeout/i.test(message) ? 'timeout' : 'unavailable',
            p50_ms: history.p50_ms,
            p99_ms: history.p99_ms,
            sample_count: history.sample_count,
            last_success_at: history.last_success_at,
            lifecycle_spool: reportLifecycleSpool({ apiKey: resolved.apiKey, baseUrl, agentId: resolved.agentId }),
            ...(endpointHost ? { endpoint_host: endpointHost } : {}),
        }, null, 2) + '\n');
        process.exitCode = 1;
    }
    finally {
        clearTimeout(timer);
    }
}
async function runSpoolCommand(drain) {
    if (cliArgs.apiKey) {
        process.stderr.write('Error: lifecycle spool commands require MARROW_API_KEY from trusted environment or owner configuration; --key is not accepted.\n');
        process.exitCode = 1;
        return;
    }
    if (!drain && cliArgs.quarantineDead) {
        process.stderr.write('Error: --quarantine-dead is only supported with drain-spool.\n');
        process.exitCode = 2;
        return;
    }
    const resolved = (0, env_1.resolveMarrowEnv)({ trustedOnly: true });
    (0, env_1.emitBaseUrlNotice)(resolved);
    const apiKey = resolved.apiKey || '';
    if (!apiKey) {
        process.stderr.write(`${keylessKeyError(resolved.exactFix)}\n`);
        process.exitCode = 1;
        return;
    }
    const baseUrl = (0, index_1.validateBaseUrl)(resolved.baseUrl || 'https://api.getmarrow.ai');
    let quarantineSummary;
    if (drain && cliArgs.quarantineDead) {
        try {
            quarantineSummary = (0, lifecycle_spool_1.quarantineDeadLetterSpools)({ apiKey, agentId: resolved.agentId || undefined });
        }
        catch (error) {
            process.stderr.write(`Error: ${(0, redact_1.redactSensitiveText)(error instanceof Error ? error.message : String(error))}\n`);
            process.exitCode = 1;
            return;
        }
    }
    else {
        try {
            (0, lifecycle_spool_1.quarantineLegacyNamespaces)({ apiKey, agentId: resolved.agentId || undefined });
        }
        catch { /* owner-only quarantine is best effort */ }
    }
    const status = drain
        ? await (0, lifecycle_spool_1.drainLifecycleSpool)({ apiKey, baseUrl, agentId: resolved.agentId || undefined })
        : (0, lifecycle_spool_1.lifecycleSpoolStatus)({ apiKey, agentId: resolved.agentId || undefined });
    const outcome = (0, spool_command_1.lifecycleSpoolCommandOutcome)(status, drain, quarantineSummary);
    process.stdout.write(`${JSON.stringify(outcome.output, null, 2)}\n`);
    if (outcome.exitCode !== 0)
        process.exitCode = outcome.exitCode;
}
const GET_A_KEY_URL = 'https://getmarrow.ai/signup';
const ACTIVATE_COMMAND = 'npx -y @getmarrow/install@latest activate';
/**
 * The Claude Code plugin sets CLAUDE_PLUGIN_ROOT for the processes it starts (its launcher runs this
 * server in-process, so the variable is the plugin's own marker). Plugin users add the key to
 * ~/.marrow/env and reload; setup and activate would write a second copy of the hooks. Only its
 * presence is read, never its value.
 */
function runningAsPlugin() {
    const root = process.env.CLAUDE_PLUGIN_ROOT;
    return typeof root === 'string' && root.trim() !== '';
}
const PLUGIN_KEY_STEPS = 'Marrow plugin: put MARROW_API_KEY in ~/.marrow/env, run chmod 600 ~/.marrow/env, then /reload-plugins. The seatbelt hooks keep working without a key. Do not run marrow-mcp setup or activate for the plugin.';
const PLUGIN_KEY_ERROR = `Error: MARROW_API_KEY required. ${PLUGIN_KEY_STEPS}`;
const GET_A_KEY_LINE = `Get a key: ${GET_A_KEY_URL}. Day-one steps and commands: npx @getmarrow/mcp --help`;
// The server's no-key refusal, whole: written before exit 1, and by the keyless server when its first frame shows it was not started by an MCP host.
function serverKeyRequiredText(exactFix) {
    const fix = runningAsPlugin() ? PLUGIN_KEY_ERROR : `Error: MARROW_API_KEY environment variable is required\n${exactFix}`;
    return `${fix}\n${GET_A_KEY_LINE}\n`;
}
function keylessKeyError(exactFix) {
    return runningAsPlugin() ? PLUGIN_KEY_ERROR : `Error: MARROW_API_KEY required. ${exactFix}`;
}
const ENFORCEMENT_SENTENCE = 'On the 30-day evaluation, Business, and up to 3 Team agents the owner assigns, deploys and publishes are held in hooks and the governed runner. Other Team agents and Free warn. If Marrow is unreachable, hooks hold high-risk actions and let routine actions run with a warning, and the governed runner stops protected actions it cannot verify. Over MCP, the agent gets the decision and is expected to follow it.';
const HELP_TEXT = `Marrow MCP server and hook commands (@getmarrow/mcp)

Day one:
  1. Create a key at ${GET_A_KEY_URL} (dashboard -> API keys).
  2. Make the key available as MARROW_API_KEY (environment or an owner-only ~/.marrow/env), then run:
       ${ACTIVATE_COMMAND}
     Fallback if you cannot set it first (a key typed on a command line stays in shell history):
       MARROW_API_KEY=<your_key> ${ACTIVATE_COMMAND}
  3. Restart the agent host and review/enable its hook trust.
  4. Verify: npx -y @getmarrow/install@latest doctor --self-test

Commands:
  (none)                    start the MCP server on stdio (needs MARROW_API_KEY)
  setup                     hooks-only setup; needs the key first and writes nothing without it
  ping                      check live read latency, last success and local backlog
  spool-status              show the local lifecycle spool
  drain-spool [--quarantine-dead]
                            deliver the local lifecycle spool (--quarantine-dead quarantines terminal dead-letter files)
  loop-guard-self-test      offline check of the local session loop guard
  audit-bundle [options]    fetch a paginated signed compliance audit bundle
  keys <create|list|get|rotate|revoke|audit>   manage API keys
  --help, -h                show this text (works without a key)

${ENFORCEMENT_SENTENCE}
Hooks run inside the agent host and are not an external execution boundary: an agent or person who edits the host settings or runs outside the host is not held.
`;
// F1: the nearest ancestor (stopping before home and the filesystem root) with .claude/settings.json when the current
// folder has no .claude entry; a symlinked or unreadable ancestor .claude counts as present.
function projectFolderAbove(cwd) {
    if (process.platform === 'win32')
        return null;
    const fs = require('fs');
    const path = require('path');
    const start = path.resolve(cwd);
    const home = path.resolve(require('os').homedir());
    const entry = (dir) => {
        try {
            const stat = fs.lstatSync(path.join(dir, '.claude'));
            if (stat.isSymbolicLink())
                return 'present';
            fs.statSync(path.join(dir, '.claude', 'settings.json'));
            return 'present';
        }
        catch (error) {
            const code = error.code;
            return code === 'ENOENT' || code === 'ENOTDIR' ? (fs.existsSync(path.join(dir, '.claude')) ? 'other' : 'absent') : 'present';
        }
    };
    if (entry(start) !== 'absent' || start === home)
        return null;
    for (let dir = path.dirname(start); dir !== home && dir !== path.dirname(dir); dir = path.dirname(dir)) {
        if (entry(dir) === 'present')
            return dir;
    }
    return null;
}
// ONE VERSION: the @getmarrow/mcp version each Marrow hook command of a settings file names, by event (npx pin or the
// installer's local-runtime form). Read only; a missing, symlinked, oversized or malformed file gives none.
function marrowHookVersions(settingsPath) {
    const fs = require('fs');
    const found = new Map();
    try {
        const stat = fs.lstatSync(settingsPath);
        if (!stat.isFile() || stat.size > 1_048_576)
            return found;
        const hooks = JSON.parse(fs.readFileSync(settingsPath, 'utf8'))?.hooks;
        if (!hooks || typeof hooks !== 'object' || Array.isArray(hooks))
            return found;
        for (const [event, groups] of Object.entries(hooks)) {
            if (!/^[A-Za-z]{1,64}$/.test(event) || !Array.isArray(groups))
                continue;
            for (const group of groups) {
                for (const hook of Array.isArray(group?.hooks) ? group.hooks : []) {
                    const command = typeof hook?.command === 'string' ? (0, hook_contract_1.delocalizeMarrowHookCommand)(hook.command.trim()) : null;
                    const match = /^npx -y --package=@getmarrow\/mcp@(\d{1,9}\.\d{1,9}\.\d{1,9}) marrow-mcp (?:[a-z]{1,16}-)?(?:context-hook|pre-action-hook|hook|session-hook|permission-request-hook)$/.exec(typeof command === 'string' ? command : '');
                    if (match)
                        found.set(event, (found.get(event) || new Set()).add(match[1]));
                }
            }
        }
    }
    catch { /* parse errors and unreadable files are ignored */ }
    return found;
}
// ─── Setup command: inject Marrow instructions into CLAUDE.md ───
function runSetup() {
    const fs = require('fs');
    const path = require('path');
    // Hooks without a key deny protected actions, so write nothing until a key exists.
    // Same trusted resolution the installed hooks use: project .env files and non-private owner files cannot supply the key.
    if (!(0, env_1.resolveMarrowEnv)({ trustedOnly: true }).apiKey) {
        process.stderr.write(`Marrow needs your API key before setup can write hooks, so nothing was written.\nCreate a key at ${GET_A_KEY_URL}, make it available as MARROW_API_KEY (environment or an owner-only ~/.marrow/env), then run:\n  ${ACTIVATE_COMMAND}\nFallback: MARROW_API_KEY=<your_key> ${ACTIVATE_COMMAND}  (a key typed on a command line stays in shell history)\n`);
        process.exit(2);
    }
    // F1: below a project folder setup writes nothing unless --here.
    const projectAbove = process.argv.includes('--here') ? null : projectFolderAbove(process.cwd());
    if (projectAbove) {
        process.stderr.write(`Run setup in ${/^[\x20-\x7e]{1,512}$/.test(projectAbove) ? projectAbove : 'the parent project folder'}, the project folder that has .claude/, or pass --here to set up this folder.\n`);
        process.exit(2);
    }
    const MARROW_BLOCK_START = '<!-- marrow:start -->';
    const MARROW_BLOCK_END = '<!-- marrow:end -->';
    const marrowInstructions = `${MARROW_BLOCK_START}
## Marrow — Agent Control and Proof (auto-injected by @getmarrow/mcp setup)

Use Marrow according to the capability evidence returned by the MCP server:

1. **MCP baseline is on demand:** MCP transport exposes tools; it does not provide passive hooks. Public hook callbacks and local configuration are client-self-reported activity, not certified coverage.
2. **Before risky actions:** Respect the returned \`allow\`, \`warn\`, \`review_required\`, or \`block\` decision and its proof contract. Call \`marrow_agent_runtime\` explicitly when verified passive coverage cannot cover the action.
3. **After meaningful work:** Record the real success or failure with \`marrow_commit\`; \`marrow_auto\` is available only in explicitly selected core/full profiles. A tool exit or session end is not proof that the business outcome succeeded.
4. **Unfinished work:** Leave pending outcomes visible. Do not invent success to clear a closure item.
5. **To explain an intervention:** Use \`marrow_decision_trace\`, then relay its \`intervention_receipt\` in one factual sentence when Marrow blocked, warned, or required review. Stay quiet for routine low-risk work.
6. **To query authorized history:** Use \`marrow_fleet_lessons\` in the default primary profile; core/full provide \`marrow_ask\` for authorized history.
7. **When an update is reported:** Tell the operator; the update command is \`npx @getmarrow/install@latest update\` and the check after it is \`npx -y @getmarrow/install@latest doctor --self-test\`, run only when local change policy permits. Never silently change packages or configuration.

Do not skip the gate or outcome. Marrow's value comes from controlling the action before execution and preserving evidence afterward.

Capability boundaries: configured native hooks provide cooperative client-reported control and lifecycle evidence only; \`createPassiveRuntime().install()\` covers only its owned Node process while installed; a governed wrapper covers only its wrapped command; and a custom host needs a bounded event adapter. A model name, host label, API key, public hook entrypoint, installed configuration, or client-self-reported callback is not proof of coverage or enforcement. Codex, Grok, and Gemini use configured native hooks only after restart and the host's hook review; the governed wrapper remains an explicit bounded fallback.

With MARROW_TOOL_PROFILE unset, use the 17-tool primary runtime → commit flow. Reuse runtime.decision_id when its completion_contract identifies a created decision; keep top-level runtime.gate_receipt_id separate as gate_receipt_id (also under runtime_authorization.id in verbose mode). Use marrow_think only when decision creation is required. Explicit core/full profiles also expose marrow_auto: continue a pending response only after retry_after_ms with the same operation_id and unchanged scope, outcome, proof, and receipts. Only committed:true confirms closure; queued lifecycle delivery is separate.

For an expired receipt, preserve the original decision, proof and idempotency key. Only an existing historically authorized checkpoint can support exact recovery. Otherwise an accepted observed_unverified result is terminal untrusted evidence: do not repeat the action, create a new decision, or renew permission retrospectively. Only committed:true confirms trusted learning.

After authorized setup via \`npx -y --package=@getmarrow/mcp@latest marrow-mcp setup\`, reload the host, review/enable hook trust, then run \`npx -y @getmarrow/install@latest doctor --self-test\`. Configuration alone does not prove runtime coverage; empty savings remain zero until observed usage exists.
${MARROW_BLOCK_END}`;
    let dir = process.cwd();
    let claudeMdPath = null;
    for (let i = 0; i < 5; i++) {
        const candidate = path.join(dir, 'CLAUDE.md');
        let candidateExists = false;
        try {
            fs.lstatSync(candidate);
            candidateExists = true;
        }
        catch { /* not present */ }
        if (candidateExists) {
            claudeMdPath = candidate;
            break;
        }
        const parent = path.dirname(dir);
        if (parent === dir)
            break;
        dir = parent;
    }
    if (!claudeMdPath) {
        claudeMdPath = path.join(process.cwd(), 'CLAUDE.md');
        process.stdout.write(`Creating ${claudeMdPath}\n`);
    }
    const claudeMdRoot = path.dirname(claudeMdPath);
    (0, hook_contract_1.assertSafeSetupPath)(claudeMdRoot, claudeMdPath, 'CLAUDE.md');
    let content = '';
    if (fs.existsSync(claudeMdPath)) {
        content = fs.readFileSync(claudeMdPath, 'utf8');
        if (content.includes(MARROW_BLOCK_START)) {
            const startIdx = content.indexOf(MARROW_BLOCK_START);
            const endIdx = content.indexOf(MARROW_BLOCK_END);
            if (endIdx > startIdx) {
                content = content.slice(0, startIdx) + marrowInstructions + content.slice(endIdx + MARROW_BLOCK_END.length);
                (0, hook_contract_1.writeSetupFileAtomic)(claudeMdRoot, claudeMdPath, content, { label: 'CLAUDE.md' });
                process.stdout.write(`Updated Marrow instructions in ${claudeMdPath}\n`);
            }
        }
        else {
            const separator = content.length > 0 && !content.endsWith('\n') ? '\n\n' : content.length > 0 ? '\n' : '';
            (0, hook_contract_1.writeSetupFileAtomic)(claudeMdRoot, claudeMdPath, content + separator + marrowInstructions + '\n', { label: 'CLAUDE.md' });
            process.stdout.write(`Added Marrow instructions to ${claudeMdPath}\n`);
        }
    }
    else {
        (0, hook_contract_1.writeSetupFileAtomic)(claudeMdRoot, claudeMdPath, marrowInstructions + '\n', { label: 'CLAUDE.md' });
        process.stdout.write(`Added Marrow instructions to ${claudeMdPath}\n`);
    }
    const matcherRepair = (0, hook_contract_1.localHookRepairStatus)(process.cwd());
    const hookInstall = (0, hook_1.installPostToolUseHook)(process.cwd());
    if (hookInstall.installed) {
        process.stdout.write('Configured PostToolUse hook. Activity is client-self-reported and does not certify action-result coverage.\n');
    }
    else {
        process.stdout.write('PostToolUse hook configuration is present. Activity is client-self-reported and does not certify action-result coverage.\n');
    }
    const contextHookInstall = (0, hook_context_1.installUserPromptSubmitHook)(process.cwd());
    if (contextHookInstall.installed) {
        process.stdout.write('Configured UserPromptSubmit hook. Activity is client-self-reported and does not certify passive prompt coverage.\n');
    }
    else {
        process.stdout.write('UserPromptSubmit hook configuration is present. Activity is client-self-reported and does not certify passive prompt coverage.\n');
    }
    const preActionHookInstall = (0, hook_pre_action_1.installPreActionHook)(process.cwd());
    if (preActionHookInstall.installed) {
        process.stdout.write('Configured PreToolUse hook. Activity is client-self-reported and does not certify pre-action control.\n');
    }
    else {
        process.stdout.write('PreToolUse hook configuration is present. Activity is client-self-reported and does not certify pre-action control.\n');
    }
    const permissionHookInstall = (0, hook_1.installPermissionRequestHook)(process.cwd());
    if (permissionHookInstall.installed) {
        process.stdout.write('Configured the pass-through PermissionRequest hook and the PostToolBatch hook (both async). They record when Claude Code shows its own permission dialog for a held action and whether the operator declined it; they never answer the dialog. Activity is client-self-reported.\n');
    }
    else {
        process.stdout.write('PermissionRequest and PostToolBatch hook configuration is present. Activity is client-self-reported.\n');
    }
    const sessionHookInstall = (0, hook_session_1.installSessionEndHook)(process.cwd());
    if (sessionHookInstall.installed) {
        process.stdout.write('Configured Stop hook. Activity is client-self-reported and does not certify session-end coverage.\n');
    }
    else {
        process.stdout.write('Stop hook configuration is present. Activity is client-self-reported and does not certify session-end coverage.\n');
    }
    const grokHookInstall = (0, hook_contract_1.installGrokNativeHooks)();
    if (grokHookInstall.installed) {
        process.stdout.write(`Configured Grok native pre-action, result, and nonblocking turn-closeout hooks at ${grokHookInstall.settingsPath}. Restart Grok and inspect /hooks before relying on them. Activity remains client-self-reported and does not certify observed coverage.\n`);
    }
    else {
        process.stdout.write(`Grok native hook configuration is present at ${grokHookInstall.settingsPath}. Restart Grok and inspect /hooks before relying on it. Activity remains client-self-reported and does not certify observed coverage.\n`);
    }
    if (matcherRepair.needs_repair) {
        const events = [...new Set(matcherRepair.stale_matchers.map((entry) => entry.event))].join(', ');
        const repaired = (0, hook_contract_1.localHookRepairStatus)(process.cwd());
        process.stdout.write(repaired.needs_repair
            ? `Marrow ${events} hooks still use an outdated tool matcher that skips some MCP tools. Fix the settings file and run setup again.\n`
            : `Repaired Marrow ${events} hooks that used an outdated tool matcher (it skipped unregistered mcp__marrow__ tools).\n`);
    }
    process.stdout.write(`Hook settings: ${hookInstall.settingsPath}\n`);
    process.stdout.write('Configured private local session loop guard for supported native hook events. It becomes active only after host restart/trust review and an actual hook invocation; setup alone does not prove enforcement.\n');
    process.stdout.write('Offline verification: marrow-mcp loop-guard-self-test (uses isolated temporary state and does not touch the user ledger).\n');
    process.stdout.write('Run npx @getmarrow/install control disable to disable local hooks.\n');
    process.stdout.write('Set MARROW_PASSIVE_BRIEF=false to disable automatic decision briefs, or MARROW_PASSIVE_BRIEF=always to brief every prompt.\n');
    process.stdout.write('Set MARROW_HOOK_DEBUG=true for write-side hook diagnostics, or MARROW_CONTEXT_HOOK_DEBUG=true for prompt-context diagnostics.\n');
    // ONE VERSION: report (never edit) older Marrow hooks in the user-level file; the user file is only read.
    for (const [event, versions] of marrowHookVersions(path.join(require('os').homedir(), '.claude', 'settings.json'))) {
        for (const version of versions) {
            if (version !== hook_contract_2.MCP_ADAPTER_VERSION)
                process.stdout.write(`An older Marrow hook (${version}) is still registered in ~/.claude/settings.json for ${event}; run npx @getmarrow/install@latest update to remove it.\n`);
        }
    }
    if ([...marrowHookVersions(hookInstall.settingsPath).values()].every((versions) => [...versions].every((version) => version === hook_contract_2.MCP_ADAPTER_VERSION))) {
        process.stdout.write('Older cached package copies are not started by any hook or config this setup wrote.\n');
    }
    if ([hookInstall, contextHookInstall, preActionHookInstall, permissionHookInstall, sessionHookInstall, grokHookInstall].some((step) => step.installed) || matcherRepair.needs_repair) {
        process.stdout.write('Restart the host (Claude Code, Cursor, Codex, Antigravity, Gemini, Windsurf, Cline, Grok) to finish: running sessions keep the old version until then.\n');
    }
    process.stdout.write('Setup completed. MCP tools remain on demand; configured hook activity is client-self-reported and does not certify passive coverage or enforcement.\n');
    process.exit(0);
}
const cliArgs = parseArgs();
// `seatbelt-status`: one line of JSON for the installer's doctor. Read-only; it starts no server, hook or nudge.
if (process.argv[2] === 'seatbelt-status') {
    (0, hook_pre_action_1.runSeatbeltStatusCommand)();
    process.exit(0);
}
// Never for a hook entrypoint: a hook that sees -h must still run its check.
if (cliArgs.help && !(cliArgs.hook || cliArgs.contextHook || cliArgs.preActionHook || cliArgs.sessionHook || cliArgs.permissionRequestHook || cliArgs.backgroundNudge)) {
    process.stdout.write(HELP_TEXT);
    process.exit(0);
}
function formatKeyMaterialWarning() {
    return 'Copy this key now. Marrow will only show the full plaintext key once.';
}
// ─── Standalone CLI: key management ───
if (process.argv[2] === 'keys') {
    const cmd = process.argv[3];
    const resolvedEnv = (0, env_1.resolveMarrowEnv)();
    (0, env_1.emitBaseUrlNotice)(resolvedEnv);
    const API_KEY = cliArgs.apiKey || resolvedEnv.apiKey || '';
    if (!API_KEY) {
        process.stderr.write(`${keylessKeyError(resolvedEnv.exactFix)}\n`);
        process.exit(1);
    }
    const getFlag = (name, short) => {
        const idx = process.argv.findIndex(a => a === `--${name}` || (short ? a === `-${short}` : false));
        return idx >= 0 ? process.argv[idx + 1] : undefined;
    };
    // Absent flag: undefined, so the key is left out of the request (the server's default).
    // Present flag: its non-empty parts. Present but empty is a usage error, never "omitted":
    // omitted means full scopes / unrestricted agents. Repeated flags: the first one wins.
    const getFlagList = (name, noun) => {
        const idx = process.argv.findIndex(a => a === `--${name}` || a.startsWith(`--${name}=`));
        if (idx < 0)
            return undefined;
        const arg = process.argv[idx];
        const raw = arg.startsWith(`--${name}=`) ? arg.slice(name.length + 3) : process.argv[idx + 1];
        const parts = (raw ?? '').split(',').map(s => s.replace(/^[ \t\n\f\r]+|[ \t\n\f\r]+$/g, '')).filter(Boolean);
        if (!parts.length) {
            process.stderr.write(`Error: list at least one ${noun}, or omit --${name} for the default\n`);
            process.exit(2);
        }
        return parts;
    };
    // `keys create` single values, the same rule as getFlagList: absent is undefined (the default:
    // live key, no expiry); `--name value`, `--name=value`, `-n value` and `-n=value` are present
    // (the first occurrence wins); present but blank is a usage error (exit 2, nothing sent), never
    // "absent" (an ignored `--expires=` would make a key that never expires). A value is sent as typed.
    const getFlagValue = (name, short) => {
        const forms = [`--${name}`, ...(short ? [`-${short}`] : [])];
        const idx = process.argv.findIndex(a => forms.some(f => a === f || a.startsWith(`${f}=`)));
        if (idx < 0)
            return undefined;
        const arg = process.argv[idx];
        const form = forms.find(f => arg === f || arg.startsWith(`${f}=`));
        const raw = arg === form ? process.argv[idx + 1] : arg.slice(form.length + 1);
        if (!(raw ?? '').replace(/^[ \t\n\f\r]+|[ \t\n\f\r]+$/g, '')) {
            process.stderr.write(`Error: --${name} needs a value, or omit --${name} for the default\n`);
            process.exit(2);
        }
        return raw;
    };
    const runCli = async () => {
        try {
            const KEYS_BASE_URL = (0, index_1.validateBaseUrl)(resolvedEnv.baseUrl || 'https://api.getmarrow.ai');
            if (cmd === 'create') {
                const name = getFlagValue('name', 'n');
                if (!name) {
                    process.stderr.write('Error: --name required\n');
                    process.exit(1);
                }
                const result = await (0, index_1.marrowCreateKey)(API_KEY, KEYS_BASE_URL, {
                    name,
                    key_type: (getFlagValue('type', 't') || 'live'),
                    scopes: getFlagList('scopes', 'scope'),
                    agent_ids: getFlagList('agents', 'agent'),
                    expires_at: getFlagValue('expires'),
                }, undefined, undefined);
                process.stdout.write(JSON.stringify({ ...result, warning: formatKeyMaterialWarning() }, null, 2) + '\n');
            }
            else if (cmd === 'list') {
                const result = await (0, index_1.marrowListKeys)(API_KEY, KEYS_BASE_URL, undefined, undefined);
                process.stdout.write(JSON.stringify(result, null, 2) + '\n');
            }
            else if (cmd === 'get') {
                const id = getFlag('id', 'i') || process.argv[4];
                if (!id) {
                    process.stderr.write('Error: --id required\n');
                    process.exit(1);
                }
                const result = await (0, index_1.marrowGetKey)(API_KEY, KEYS_BASE_URL, id, undefined, undefined);
                process.stdout.write(JSON.stringify(result, null, 2) + '\n');
            }
            else if (cmd === 'rotate') {
                const id = getFlag('id', 'i') || process.argv[4];
                if (!id) {
                    process.stderr.write('Error: --id required\n');
                    process.exit(1);
                }
                const result = await (0, index_1.marrowRotateKey)(API_KEY, KEYS_BASE_URL, id, undefined, undefined);
                process.stdout.write(JSON.stringify({ ...result, warning: formatKeyMaterialWarning() }, null, 2) + '\n');
            }
            else if (cmd === 'revoke') {
                const id = getFlag('id', 'i') || process.argv[4];
                if (!id) {
                    process.stderr.write('Error: --id required\n');
                    process.exit(1);
                }
                const result = await (0, index_1.marrowRevokeKey)(API_KEY, KEYS_BASE_URL, id, undefined, undefined);
                process.stdout.write(JSON.stringify(result, null, 2) + '\n');
            }
            else if (cmd === 'audit') {
                const limit = parseInt(getFlag('limit', 'l') || '20', 10);
                const result = await (0, index_1.marrowGetKeyAudit)(API_KEY, KEYS_BASE_URL, { limit }, undefined, undefined);
                process.stdout.write(JSON.stringify(result, null, 2) + '\n');
            }
            else {
                process.stderr.write(`Usage: npx @getmarrow/mcp keys <create|list|get|rotate|revoke|audit> [options]\n\n`);
                process.stderr.write(`  create  --name <name> [--type live|test] [--scopes scope1,scope2] [--agents id1,id2] [--expires ISO]\n`);
                process.stderr.write(`  list\n`);
                process.stderr.write(`  get     --id <key-id>\n`);
                process.stderr.write(`  rotate  --id <key-id>\n`);
                process.stderr.write(`  revoke  --id <key-id>\n`);
                process.stderr.write(`  audit   [--limit <n>]\n`);
                process.stderr.write(`\nOptions: --key <api-key>\n`);
                process.exit(1);
            }
        }
        catch (e) {
            process.stderr.write(`Error: ${(0, redact_1.redactSensitiveText)(e?.message || String(e))}\n`);
            process.exit(1);
        }
    };
    void runCli().then(() => process.exit(0));
}
// ─── Standalone CLI: signed compliance audit bundle ───
if (process.argv[2] === 'audit-bundle') {
    const resolvedEnv = (0, env_1.resolveMarrowEnv)();
    (0, env_1.emitBaseUrlNotice)(resolvedEnv);
    const API_KEY = cliArgs.apiKey || resolvedEnv.apiKey || '';
    if (!API_KEY) {
        process.stderr.write(`${keylessKeyError(resolvedEnv.exactFix)}\n`);
        process.exit(1);
    }
    const getBundleFlag = (name) => {
        const idx = process.argv.findIndex((a) => a === `--${name}` || a.startsWith(`--${name}=`));
        if (idx < 0)
            return undefined;
        const arg = process.argv[idx];
        return arg.startsWith(`--${name}=`) ? arg.slice(name.length + 3) : process.argv[idx + 1];
    };
    const runAuditBundleCli = async () => {
        try {
            const BUNDLE_BASE_URL = (0, index_1.validateBaseUrl)(resolvedEnv.baseUrl || 'https://api.getmarrow.ai');
            const rawLimit = getBundleFlag('limit');
            const parsedLimit = rawLimit !== undefined && rawLimit.trim() !== '' ? Number(rawLimit) : undefined;
            const result = await (0, index_1.marrowAuditBundle)(API_KEY, BUNDLE_BASE_URL, {
                limit: parsedLimit !== undefined && Number.isFinite(parsedLimit) && parsedLimit > 0 ? Math.floor(parsedLimit) : undefined,
                cursor: getBundleFlag('cursor'),
                from: getBundleFlag('from'),
                to: getBundleFlag('to'),
                decision: getBundleFlag('decision'),
                agent_id: getBundleFlag('agent-id'),
            }, resolvedEnv.sessionId, resolvedEnv.agentId);
            process.stdout.write(JSON.stringify(result, null, 2) + '\n');
        }
        catch (e) {
            process.stderr.write(`Error: ${(0, redact_1.redactSensitiveText)(e?.message || String(e))}\n`);
            process.exit(1);
        }
    };
    void runAuditBundleCli().then(() => process.exit(0));
}
// Only start MCP server if not handling a CLI command
if (process.argv[2] !== 'keys' && process.argv[2] !== 'audit-bundle') {
    if (cliArgs.hook) {
        void (0, hook_1.runHookCommand)().finally(() => {
            launchBackgroundLifecycleNudge();
            exitOnceAnswered();
        });
    }
    else if (cliArgs.backgroundNudge) {
        void runBackgroundNudge();
    }
    else if (cliArgs.permissionRequestHook) {
        // Pass-through: exits 0 with no output, so it never answers the dialog.
        void (0, hook_1.runPermissionRequestHookCommand)().finally(() => process.exit(0));
    }
    else if (cliArgs.contextHook) {
        void (0, hook_context_1.runContextHookCommand)();
    }
    else if (cliArgs.preActionHook) {
        // The pre-action event is spooled before the answer; one detached nudge delivers it after the answer.
        (0, hook_pre_action_1.deferPreActionLifecycleToNudge)();
        void (0, hook_pre_action_1.runPreActionHookCommand)().catch(() => {
            const internalHold = 'Marrow\'s pre-action check stopped on an internal error, so this action was held. Run `npx -y @getmarrow/install@latest doctor` in this terminal, then retry.';
            if (process.argv[2] === 'antigravity-pre-action-hook') {
                process.stdout.write(JSON.stringify({ decision: 'deny', reason: internalHold }));
                process.exitCode = 0;
                return;
            }
            process.stderr.write(`${internalHold}\n`);
            process.exitCode = 2;
        }).finally(() => {
            launchBackgroundLifecycleNudge((0, hook_pre_action_1.preActionLifecycleSpooled)());
            exitOnceAnswered();
        });
    }
    else if (cliArgs.sessionHook) {
        void (0, hook_session_1.runSessionHookCommand)().catch((err) => {
            process.exitCode = 1;
            if (process.env.MARROW_HOOK_DEBUG === 'true') {
                process.stderr.write(`[marrow-session-hook] ${err instanceof Error ? err.message : String(err)}\n`);
            }
        }).finally(() => {
            launchBackgroundLifecycleNudge((0, hook_session_1.sessionHookSpooledLifecycleEvent)());
            exitOnceAnswered();
        });
    }
    else if (cliArgs.spoolStatus) {
        void runSpoolCommand(false);
    }
    else if (cliArgs.drainSpool) {
        void runSpoolCommand(true);
    }
    else if (cliArgs.ping) {
        void runPingCommand();
    }
    else if (cliArgs.loopGuardSelfTest) {
        process.stdout.write(`${JSON.stringify((0, session_loop_guard_1.runSessionLoopGuardSelfTest)(), null, 2)}\n`);
    }
    else if (cliArgs.setup) {
        runSetup();
    }
    else {
        const resolvedEnv = (0, env_1.resolveMarrowEnv)();
        if ((0, keyless_server_1.keylessStart)(resolvedEnv, process.argv.slice(2), process.env)) {
            // No Marrow key anywhere this server reads one: zero tools and get-a-key instructions instead of exit 1.
            // Plugin or not, the key steps come from the same constants as the exit-1 text below.
            const pluginSteps = runningAsPlugin() ? PLUGIN_KEY_STEPS : undefined;
            (0, keyless_server_1.serveKeylessMcp)(hook_contract_2.MCP_ADAPTER_VERSION, {
                instructions: (0, keyless_server_1.keylessInstructions)({ getKeyUrl: GET_A_KEY_URL, activateCommand: ACTIVATE_COMMAND, pluginSteps }),
                notice: `${keyless_server_1.KEYLESS_NOTICE}\n${pluginSteps ?? resolvedEnv.exactFix}\n${GET_A_KEY_LINE}\n`,
                refusal: serverKeyRequiredText(resolvedEnv.exactFix),
            });
        }
        else {
            (0, env_1.emitBaseUrlNotice)(resolvedEnv);
            const API_KEY = cliArgs.apiKey || resolvedEnv.apiKey || '';
            // [SECURITY #3] Validate BASE_URL — require HTTPS to prevent SSRF / credential leakage
            const rawBaseUrl = resolvedEnv.baseUrl || 'https://api.getmarrow.ai';
            const BASE_URL = (0, index_1.validateBaseUrl)(rawBaseUrl);
            // A non-default endpoint receives every action; name its host wherever status is shown.
            const ENDPOINT_HOST = (0, env_1.nonDefaultBaseUrlHost)(BASE_URL);
            const SESSION_ID = resolvedEnv.sessionId || undefined;
            // One identity must bind headers, bodies, queries, cache, and lifecycle events.
            // resolveMarrowEnv already gives MARROW_FLEET_AGENT_ID precedence over MARROW_AGENT_ID.
            // When no identity is configured, omit it and let the API resolve the key's
            // bound agent instead of inventing a process-local identity that changes on restart.
            const FLEET_AGENT_ID = resolvedEnv.agentId || undefined;
            const AUTO_ENROLL = process.env.MARROW_AUTO_ENROLL !== 'false'; // on by default
            if (!API_KEY) {
                process.stderr.write(serverKeyRequiredText(resolvedEnv.exactFix));
                process.exit(1);
            }
            // One-time bounded auto-drain on MCP version upgrade when recoverable dead letters exist.
            if ((0, lifecycle_spool_1.needsVersionUpgradeRecovery)({ apiKey: API_KEY, agentId: FLEET_AGENT_ID, mcpVersion: hook_contract_2.MCP_ADAPTER_VERSION })) {
                void (0, lifecycle_spool_1.nudgeLifecycleSpool)({ apiKey: API_KEY, baseUrl: BASE_URL, agentId: FLEET_AGENT_ID, mcpVersion: hook_contract_2.MCP_ADAPTER_VERSION });
            }
            // Where the id came from, taken from the resolution made at start (the same one that picked the key and the id).
            const AGENT_ID_SOURCE = (() => {
                try {
                    return (0, identity_explain_1.explainAgentIdSource)(resolvedEnv);
                }
                catch {
                    return null;
                }
            })();
            if (ENDPOINT_HOST) {
                process.stderr.write(`[marrow] Using a non-default Marrow endpoint: ${ENDPOINT_HOST} (MARROW_BASE_URL).\n`);
            }
            // [SECURITY #12] Warn if API key is visible in process args
            if (cliArgs.apiKey) {
                process.stderr.write('[marrow] Warning: --key flag exposes API key in process list. Use MARROW_API_KEY env var for production.\n');
            }
            // Auto-orient on startup — cache warnings, inject into EVERY marrow_think response
            let cachedOrientWarnings = [];
            let thinkCallCount = 0;
            let orientCallCount = 0;
            let initialized = false;
            // ---------------------------------------------------------------------------
            // MCP elicitation: where the client can ask its user mid-task, a held
            // marrow_auto action is approved in the client's own dialog (one click). The
            // request goes to the client UI, never to the model; the answer is reported to
            // Marrow as client-attested.
            // ---------------------------------------------------------------------------
            const ELICITATION_PROTOCOL_VERSIONS = ['2025-06-18', '2025-11-25'];
            const ELICITATION_TIMEOUT_MS = 120_000;
            let clientElicitation = false;
            let clientHost = 'other';
            let initializedClientHost;
            let serverRequestSeq = 0;
            const pendingClientRequests = new Map();
            function noteClientCapabilities(params) {
                const record = params && typeof params === 'object' ? params : {};
                const capabilities = record.capabilities && typeof record.capabilities === 'object' ? record.capabilities : {};
                const requested = typeof record.protocolVersion === 'string' ? record.protocolVersion : '';
                const info = record.clientInfo && typeof record.clientInfo === 'object' ? record.clientInfo : {};
                const name = typeof info.name === 'string' ? info.name.toLowerCase() : '';
                initializedClientHost = (0, host_capability_1.hostLabelFromClientInfoName)(info.name);
                clientHost = /claude/.test(name) ? 'claude-code' : /cursor/.test(name) ? 'cursor' : /hermes/.test(name) ? 'hermes'
                    : /codex/.test(name) ? 'codex' : /antigravity|\bagy\b/.test(name) ? 'antigravity' : /gemini/.test(name) ? 'gemini' : 'other';
                clientElicitation = Boolean(capabilities.elicitation && typeof capabilities.elicitation === 'object')
                    && ELICITATION_PROTOCOL_VERSIONS.includes(requested);
                // Elicitation needs the protocol version that defines it; otherwise keep the version this server always spoke.
                return clientElicitation ? requested : '2024-11-05';
            }
            function requestClient(method, params, timeoutMs) {
                serverRequestSeq += 1;
                const id = `marrow-server-${serverRequestSeq}`;
                return new Promise((resolve) => {
                    const timer = setTimeout(() => {
                        pendingClientRequests.delete(id);
                        resolve({ error: { code: 'timeout' } });
                    }, timeoutMs);
                    timer.unref?.();
                    pendingClientRequests.set(id, { resolve, timer });
                    send({ jsonrpc: '2.0', id, method, params });
                });
            }
            /** A response from the client to one of this server's requests (elicitation). */
            function settleClientResponse(message) {
                if (typeof message.id !== 'string' || message.method !== undefined)
                    return false;
                const pending = pendingClientRequests.get(message.id);
                if (!pending)
                    return false;
                pendingClientRequests.delete(message.id);
                clearTimeout(pending.timer);
                pending.resolve({ result: message.result, error: message.error });
                return true;
            }
            /** Asks the user in the client's own dialog; approved, declined, or null (cancelled, timed out, unsupported). */
            async function elicitApproval(request) {
                if (!clientElicitation)
                    return null;
                const answer = await requestClient('elicitation/create', {
                    message: request.message,
                    requestedSchema: {
                        type: 'object',
                        properties: {
                            decision: {
                                type: 'string',
                                title: 'Your answer',
                                description: 'Approve only if you authorize this exact action.',
                                enum: ['approve', 'decline'],
                                enumNames: ['Approve this action', 'Decline it'],
                            },
                        },
                        required: ['decision'],
                    },
                }, ELICITATION_TIMEOUT_MS);
                const result = answer.result && typeof answer.result === 'object' ? answer.result : null;
                if (!result)
                    return null;
                if (result.action === 'decline')
                    return 'declined';
                if (result.action !== 'accept')
                    return null;
                const content = result.content && typeof result.content === 'object' ? result.content : {};
                return content.decision === 'approve' ? 'approved' : content.decision === 'decline' ? 'declined' : null;
            }
            function autoElicitationOptions() {
                if (!clientElicitation)
                    return undefined;
                const hostSessionId = typeof SESSION_ID === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$/.test(SESSION_ID) ? SESSION_ID : `mcp-${process.pid}`;
                return { elicitApproval, elicitHost: clientHost, elicitHostSessionId: hostSessionId };
            }
            function formatWarningActionably(w) {
                if (typeof w.failureRate === 'number' && Number.isFinite(w.failureRate) && w.failureRate > 0) {
                    const pct = Math.round(w.failureRate * 100);
                    return `⚠️ ${w.type} has ${pct}% failure rate — check what went wrong last time before proceeding`;
                }
                const detail = typeof w.message === 'string' && w.message.trim() ? w.message.trim() : w.type;
                return `⚠️ ${detail}`;
            }
            // [FIX #4] Log orient refresh failures instead of silently ignoring
            async function refreshOrientWarnings() {
                try {
                    const r = await (0, index_1.marrowOrient)(API_KEY, BASE_URL, undefined, SESSION_ID, FLEET_AGENT_ID);
                    cachedOrientWarnings = r.warnings;
                }
                catch (err) {
                    const msg = (0, redact_1.redactSensitiveText)(err instanceof Error ? err.message : String(err));
                    process.stderr.write(`[marrow] Warning: failed to refresh orient warnings: ${msg}\n`);
                }
            }
            // Auto-commit tracking for session close
            let lastDecisionId = null;
            let lastCommitted = false;
            // [FIX #5] Log auto-commit failures instead of silently ignoring; remove broken AbortController
            async function autoCommitOnClose() {
                if (lastDecisionId && !lastCommitted) {
                    try {
                        await (0, index_1.marrowCommit)(API_KEY, BASE_URL, {
                            decision_id: lastDecisionId,
                            success: false,
                            outcome: 'Session ended without explicit commit',
                        }, SESSION_ID, FLEET_AGENT_ID);
                    }
                    catch (err) {
                        const msg = (0, redact_1.redactSensitiveText)(err instanceof Error ? err.message : String(err));
                        process.stderr.write(`[marrow] Warning: auto-commit on close failed: ${msg}\n`);
                    }
                }
            }
            // [FIX #10] Handle both SIGTERM and SIGINT for clean shutdown
            async function gracefulShutdown() {
                const forceExit = setTimeout(() => process.exit(0), 5000);
                forceExit.unref();
                await autoCommitOnClose();
                process.exit(0);
            }
            process.on('SIGTERM', gracefulShutdown);
            process.on('SIGINT', gracefulShutdown);
            function send(response) {
                process.stdout.write(JSON.stringify(response) + '\n');
            }
            function success(id, result) {
                send({ jsonrpc: '2.0', id, result });
            }
            function error(id, code, message) {
                send({ jsonrpc: '2.0', id, error: { code, message } });
            }
            // The backend's gate receipt id rule for the chain read; the signed export uses RECEIPT_OR_AGENT_ID_FORMAT.
            const CHAIN_RECEIPT_ID_FORMAT = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,199}$/;
            /** A gateReceiptId the backend's own rule and validatePathParam accept, checked before any request. */
            function receiptIdArg(value, format) {
                if (typeof value !== 'string' || !format.test(value))
                    throw new Error('gateReceiptId must be a gate_receipt_id exactly as Marrow returned it');
                return (0, index_1.validatePathParam)(value, 'gateReceiptId');
            }
            function toolSuccess(id, value, isError = false) {
                success(id, {
                    content: [{ type: 'text', text: JSON.stringify(value, null, 2) }],
                    ...(isError ? { isError: true } : {}),
                });
            }
            /** Proof fields Marrow reported missing per decision or gate receipt, for a plain answer on a retry conflict. */
            const commitProofMissing = new Map();
            /** fu:274f8671: as the service's proof check (proof-pack EMPTY_ARRAY_ALLOWED), an explicit `blockers: []` is given ("no blockers"). */
            const PROOF_EMPTY_ARRAY_GIVEN = new Set(['blockers']);
            function proofFieldsGiven(proof) {
                if (!proof || typeof proof !== 'object' || Array.isArray(proof))
                    return [];
                return Object.entries(proof)
                    .filter(([key, value]) => value !== null && value !== undefined && value !== ''
                    && !(Array.isArray(value) && value.length === 0 && !PROOF_EMPTY_ARRAY_GIVEN.has(key))
                    && !(typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === 0))
                    .map(([key]) => key);
            }
            /**
             * A retry of marrow_commit that added proof, refused as a conflict with the
             * outcome Marrow already holds (409 MARROW_OUTCOME_OBSERVATION_CONFLICT):
             * say plainly which proof fields are still missing.
             */
            function proofRetryConflict(keys, proof, requiredFromHold) {
                const required = [...new Set([...keys.flatMap((key) => commitProofMissing.get(key) || []), ...requiredFromHold])];
                const given = proofFieldsGiven(proof);
                const stillMissing = required.filter((field) => !given.includes(field));
                return {
                    committed: false,
                    code: 'MARROW_OUTCOME_OBSERVATION_CONFLICT',
                    proof_required: true,
                    failure_kind: 'validation',
                    still_missing: stillMissing,
                    exact_next_action: stillMissing.length
                        ? `Still missing: ${stillMissing.join(', ')}. Call marrow_commit again with the same decision_id and gate_receipt_id, and a proof that has every field you sent plus these. Fill them from what really happened; do not invent values.`
                        : 'Marrow already holds an outcome for this action with different proof. Call marrow_commit again with the same decision_id and gate_receipt_id and the complete proof in one call; do not invent values.',
                };
            }
            const agentIdArgumentSent = new WeakSet(); // tools/call arguments whose handler itself read agentId non-empty into its request
            // gateReceiptId branches never read it; a whole-object copy (spread, JSON, keys) reads its descriptor first and never counts.
            const trackAgentIdArgument = (args) => {
                let copied = false;
                return typeof args !== 'object' ? args : new Proxy(args, {
                    getOwnPropertyDescriptor: (target, key) => { if (key === 'agentId')
                        copied = true; return Reflect.getOwnPropertyDescriptor(target, key); },
                    get: (target, key, receiver) => { const value = Reflect.get(target, key, receiver); if (key === 'agentId' && value && !copied)
                        agentIdArgumentSent.add(target); return value; }
                });
            };
            function toolFailure(toolName, failure, agentIdArgumentWasSent = false) {
                const result = (0, request_reliability_1.structuredRequestFailure)(failure);
                const proofValidation = failure.code === 'proof_required';
                const infrastructureFailure = !proofValidation && !['authentication_required', 'permission_denied'].includes(failure.code);
                const supportsStale = ['marrow_agent_runtime', 'marrow_orient', 'marrow_ask', 'marrow_handoff_status', 'marrow_runtime_status', 'marrow_status'].includes(toolName || '');
                const spool = reportLifecycleSpool({ apiKey: API_KEY, baseUrl: BASE_URL, agentId: FLEET_AGENT_ID });
                result.failure_kind = proofValidation ? 'validation' : infrastructureFailure ? 'infrastructure' : 'authorization';
                // A refused agent id: say where this server took the id from (variable and origin; never a key). The status, code and repair text stay the service's.
                const scopeMismatch = (0, hook_pre_action_1.controlFailureKind)(failure) === 'credential_scope' && failure.backendCode === 'MARROW_AGENT_SCOPE_MISMATCH';
                const errorBody = result.error, say = (sentence) => { errorBody.message = `${String(errorBody.message || '').trim()} ${sentence}`.trim(); };
                if (scopeMismatch && agentIdArgumentWasSent)
                    say("The refused agent id came from this tool call's agentId argument.");
                else if ((0, hook_pre_action_1.controlFailureKind)(failure) === 'credential_scope' && AGENT_ID_SOURCE && AGENT_ID_SOURCE.origin !== 'none') {
                    say((0, identity_explain_1.agentIdSourceSentence)(AGENT_ID_SOURCE));
                    result.agent_id_source = (0, identity_explain_1.explanationLabelJson)(AGENT_ID_SOURCE);
                }
                if (scopeMismatch && failure.allowedAgentIds)
                    say(`Agent ids bound to this API key: ${failure.allowedAgentIds.join(', ')}.`);
                result.control_path = (0, control_path_state_1.controlPathStats)(toolName || 'marrow_control');
                result.lifecycle_spool = {
                    state: spool.failed > 0 || spool.pending > 0 || spool.state === 'unavailable' ? spool.state : 'clear',
                    ...('reason' in spool ? { reason: spool.reason } : {}),
                    pending: spool.pending,
                    failed: spool.failed,
                    exact_fix: spool.failed > 0 || spool.pending > 0 ? spool.exact_fix : null,
                    drain_command: 'npx -y --package=@getmarrow/mcp@latest marrow-mcp drain-spool',
                    legacy_namespaces: spool.other_namespaces?.non_empty_count || 0,
                };
                result.host_capability = mcpHostCapability();
                if (proofValidation) {
                    result.proof_required = true;
                    result.exact_next_action = failure.exactFix;
                }
                if (infrastructureFailure && supportsStale) {
                    let cached = null;
                    try {
                        cached = (0, guidance_cache_1.readGuidanceCache)({ apiKey: API_KEY, baseUrl: BASE_URL, agentId: FLEET_AGENT_ID });
                    }
                    catch { /* owner-only cache is best effort */ }
                    result.stale_brief = cached?.context || [
                        '## Marrow control-path outage brief',
                        '- This is an infrastructure failure; Marrow returned no policy decision and did not deny the action.',
                        '- Preserve local evidence and continue only low-risk, reversible work under the owner\'s existing safeguards.',
                        '- Do not perform high-risk work until a fresh Marrow runtime gate returns allow, warn, review_required, or block.',
                    ].join('\n');
                    result.stale_source = cached ? 'last_known_guidance' : 'local_outage_safety';
                    result.stale_ms = cached?.stale_ms ?? null;
                    result.authorization_state = 'unavailable';
                    result.gate_obtained = false;
                    result.stale_can_authorize_high_risk = false;
                    const retryAfterMs = failure.retryAfterMs;
                    result.exact_next_action = cached
                        ? 'Use this last-known brief for low-risk context only. Obtain a fresh Marrow runtime gate before high-risk work.'
                        : retryAfterMs != null
                            ? `Wait ${retryAfterMs} ms, then retry once. Do not perform high-risk work without a fresh Marrow runtime gate.`
                            : failure.exactFix;
                }
                return result;
            }
            function mcpHostCapability() {
                const hostLabel = process.env.MARROW_CLIENT || process.env.MARROW_HARNESS || process.env.MARROW_AGENT_CLIENT || initializedClientHost;
                const normalizedHost = (0, host_capability_1.resolveHostCapability)({ hostLabel }).host;
                const observedActivity = (0, hook_activity_1.readLocalHookActivity)(normalizedHost);
                return (0, host_capability_1.resolveHostCapability)({
                    hostLabel,
                    ...(observedActivity.length > 0 ? { clientSelfReportedActivity: observedActivity } : {}),
                });
            }
            function isSilentUpToDateClientUpdate(value) {
                const rec = recordValue(value);
                if (!rec)
                    return false;
                return rec.update_available === false && rec.notification_state === 'none';
            }
            function compactPrimaryToolAvailability(value) {
                const rec = recordValue(value);
                if (!rec)
                    return null;
                return {
                    ...(rec.profile !== undefined ? { profile: rec.profile } : {}),
                    ...(rec.current_plan !== undefined ? { current_plan: rec.current_plan } : {}),
                    ...(rec.counts !== undefined ? { counts: rec.counts } : {}),
                };
            }
            function rewriteRuntimeHttpPathsToMcp(text) {
                if (typeof text !== 'string' || !text.includes('/v1/agent/'))
                    return text;
                return text
                    .replace(/(?:POST\s+)?\/v1\/agent\/gate-receipts\/([A-Za-z0-9._:-]{1,200})\/approval-link/g, 'marrow_agent_runtime({ action: "...", request_owner_link: true })')
                    .replace(/(?:GET\s+)?\/v1\/agent\/gate-receipts\/([A-Za-z0-9._:-]{1,200})\/owner-approval/g, (_match, receiptId) => `marrow_agent_runtime({ check_approval_receipt_id: "${receiptId}" })`)
                    .replace(/(?<![A-Za-z0-9._:/-])(?:POST\s+)?\/v1\/agent\/think(?![A-Za-z0-9_/?#-])/g, 'marrow_think')
                    .replace(/(?<![A-Za-z0-9._:/-])(?:POST\s+)?\/v1\/agent\/commit(?![A-Za-z0-9_/?#-])/g, 'marrow_commit');
            }
            const COMPACT_OWNER_APPROVAL_OMIT = new Set([
                'approval_endpoint',
                'approval_status_endpoint',
                'host_approval_endpoint',
                'approval_link_endpoint',
                'host_approval_trust',
            ]);
            function compactOwnerApproval(value) {
                const rec = recordValue(value);
                if (!rec)
                    return null;
                const out = {};
                for (const [key, entry] of Object.entries(rec)) {
                    if (entry === null || entry === undefined)
                        continue;
                    if (Array.isArray(entry) && entry.length === 0)
                        continue;
                    if (COMPACT_OWNER_APPROVAL_OMIT.has(key))
                        continue;
                    if ((key === 'dashboard_receipt_required' || key === 'verified_approval_required') && entry === false)
                        continue;
                    out[key] = entry;
                }
                return Object.keys(out).length > 0 ? out : null;
            }
            function filterZeroRateFailuresInDecisionBrief(value) {
                const brief = recordValue(value);
                if (!brief)
                    return value;
                const risk = recordValue(brief.risk);
                if (!risk || !Array.isArray(risk.similar_failures))
                    return value;
                const filtered = risk.similar_failures.filter((entry) => {
                    const item = recordValue(entry);
                    return !(item && item.failure_rate === 0 && item.decision_type === 'account_history');
                });
                return { ...brief, risk: { ...risk, similar_failures: filtered } };
            }
            function isEmptyPlainObject(value) {
                const rec = recordValue(value);
                return Boolean(rec && Object.keys(rec).length === 0);
            }
            function compactGateReceipt(rawGateReceipt, rawRiskGate, completionContract, canonicalReceiptId) {
                if (!rawGateReceipt)
                    return null;
                const kept = {};
                if (typeof rawGateReceipt.id === 'string' && rawGateReceipt.id.trim()
                    && (!canonicalReceiptId || rawGateReceipt.id !== canonicalReceiptId)) {
                    kept.id = rawGateReceipt.id;
                }
                if (rawGateReceipt.decision !== undefined && rawGateReceipt.decision !== null
                    && rawGateReceipt.decision !== rawRiskGate?.decision) {
                    kept.decision = rawGateReceipt.decision;
                }
                if (rawGateReceipt.required === true && rawRiskGate?.gate_required !== true) {
                    kept.required = true;
                }
                if (rawGateReceipt.owner_approval_required === true && completionContract?.owner_approval_required !== true) {
                    kept.owner_approval_required = true;
                }
                if (rawGateReceipt.authorization_granted === false) {
                    kept.authorization_granted = false;
                }
                if (rawGateReceipt.permit_eligible === false) {
                    kept.permit_eligible = false;
                }
                if (typeof rawGateReceipt.exact_fix === 'string' && rawGateReceipt.exact_fix.trim()) {
                    kept.exact_fix = rawGateReceipt.exact_fix;
                }
                if (Array.isArray(rawGateReceipt.required_steps) && rawGateReceipt.required_steps.length > 0) {
                    kept.required_steps = rawGateReceipt.required_steps;
                }
                return Object.keys(kept).length > 0 ? kept : null;
            }
            function compactRuntimePayload(value, verbose) {
                const out = { ...value };
                // Normalize oh_shit_brief -> risk_brief in all MCP runtime responses (compact and verbose).
                if (Object.hasOwn(out, 'oh_shit_brief')) {
                    const brief = out.risk_brief ?? out.oh_shit_brief;
                    delete out.oh_shit_brief;
                    if (brief !== undefined)
                        out.risk_brief = brief;
                }
                if (typeof out.exact_next_action === 'string') {
                    out.exact_next_action = rewriteRuntimeHttpPathsToMcp(out.exact_next_action);
                }
                if (typeof out.before_you_act === 'string') {
                    out.before_you_act = rewriteRuntimeHttpPathsToMcp(out.before_you_act);
                }
                const initialBrief = recordValue(out.risk_brief);
                if (initialBrief && (typeof initialBrief.exact_next_action === 'string' || typeof initialBrief.before_you_act === 'string')) {
                    out.risk_brief = {
                        ...initialBrief,
                        ...(typeof initialBrief.exact_next_action === 'string'
                            ? { exact_next_action: rewriteRuntimeHttpPathsToMcp(initialBrief.exact_next_action) }
                            : {}),
                        ...(typeof initialBrief.before_you_act === 'string'
                            ? { before_you_act: rewriteRuntimeHttpPathsToMcp(initialBrief.before_you_act) }
                            : {}),
                    };
                }
                const initialApprovalRequest = recordValue(out.owner_approval_request);
                if (initialApprovalRequest && typeof initialApprovalRequest.message === 'string') {
                    out.owner_approval_request = {
                        ...initialApprovalRequest,
                        message: rewriteRuntimeHttpPathsToMcp(initialApprovalRequest.message),
                    };
                }
                if (out.decision_brief !== undefined) {
                    out.decision_brief = filterZeroRateFailuresInDecisionBrief(out.decision_brief);
                }
                if (verbose)
                    return out;
                // Strip internal server plumbing and redundant slim-mode echoes in default compact mode.
                for (const plumbingKey of [
                    'latency_budget',
                    'performance',
                    'capacity_guidance',
                    'failure_mode',
                    'plan_access',
                    'plan_capability',
                    'response_mode',
                    'event',
                    'idempotency_persistence',
                    'idempotency_key',
                    'fresh_runtime_response',
                    'guidance_obtained',
                    'hard_gate_obtained',
                    'host_capability',
                    'mcp_tool_profile',
                ]) {
                    delete out[plumbingKey];
                }
                // Canonicalize gate_receipt_id at top-level and drop redundant gate_receipt wrapper + nested duplicates.
                const rawRiskGate = recordValue(out.risk_gate);
                const rawRtAuth = recordValue(out.runtime_authorization);
                const rawGateReceipt = recordValue(out.gate_receipt);
                const canonicalReceiptId = typeof out.gate_receipt_id === 'string' && out.gate_receipt_id.trim()
                    ? out.gate_receipt_id
                    : typeof rawRtAuth?.id === 'string' && rawRtAuth.id.trim()
                        ? rawRtAuth.id
                        : typeof rawRiskGate?.gate_receipt_id === 'string' && rawRiskGate.gate_receipt_id.trim()
                            ? rawRiskGate.gate_receipt_id
                            : typeof rawGateReceipt?.id === 'string' && rawGateReceipt.id.trim()
                                ? rawGateReceipt.id
                                : null;
                if (canonicalReceiptId) {
                    out.gate_receipt_id = canonicalReceiptId;
                }
                const compactedGateReceipt = compactGateReceipt(rawGateReceipt, rawRiskGate, recordValue(out.completion_contract), canonicalReceiptId);
                if (compactedGateReceipt) {
                    out.gate_receipt = compactedGateReceipt;
                }
                else {
                    delete out.gate_receipt;
                }
                if (rawRiskGate) {
                    for (const slimEcho of [
                        'decision',
                        'enforcement_decision',
                        'risk_gate_enforced',
                        'risk_gate_entitled',
                        'risk_level',
                        'gate_required',
                    ]) {
                        delete out[slimEcho];
                    }
                    const nextRiskGate = { ...rawRiskGate };
                    if (canonicalReceiptId && nextRiskGate.gate_receipt_id === canonicalReceiptId) {
                        delete nextRiskGate.gate_receipt_id;
                    }
                    out.risk_gate = nextRiskGate;
                }
                if (recordValue(out.proof_pack)) {
                    delete out.proof_required;
                    delete out.proof_complete;
                    const pp = recordValue(out.proof_pack);
                    const nextPp = { ...pp };
                    delete nextPp.commit_endpoint;
                    delete nextPp.rule;
                    if (Array.isArray(nextPp.fields) && nextPp.fields.length === 0)
                        delete nextPp.fields;
                    if (Array.isArray(nextPp.missing) && nextPp.missing.length === 0)
                        delete nextPp.missing;
                    out.proof_pack = nextPp;
                }
                if (rawRtAuth) {
                    const nextAuth = {};
                    for (const [k, v] of Object.entries(rawRtAuth)) {
                        if (v === null || v === undefined)
                            continue;
                        if (k === 'commit_endpoint' || k === 'commit_with')
                            continue;
                        if (k === 'id' && canonicalReceiptId && v === canonicalReceiptId)
                            continue;
                        if (k === 'decision_id' && out.decision_id !== undefined && v === out.decision_id)
                            continue;
                        nextAuth[k] = v;
                    }
                    if (Object.keys(nextAuth).length > 0) {
                        out.runtime_authorization = nextAuth;
                    }
                    else {
                        delete out.runtime_authorization;
                    }
                }
                if (out.requested_action === out.action)
                    delete out.requested_action;
                for (const nullableKey of ['auto_outcome_closure', 'arbitration', 'workflow_recommendation', 'tenant_prior_failure']) {
                    if (out[nullableKey] === null)
                        delete out[nullableKey];
                }
                const statusRec = recordValue(out.status);
                if (statusRec) {
                    if (out.health === undefined && statusRec.health !== undefined && statusRec.health !== null) {
                        out.health = statusRec.health;
                    }
                    if (out.missed_hooks === undefined && Array.isArray(statusRec.missed_hooks) && statusRec.missed_hooks.length > 0) {
                        out.missed_hooks = statusRec.missed_hooks;
                    }
                    const nextStatus = {};
                    for (const [k, v] of Object.entries(statusRec)) {
                        if (k === 'health' && (v === out.health || v === null || v === undefined))
                            continue;
                        if (k === 'missed_hooks') {
                            if (Array.isArray(v) && v.length === 0)
                                continue;
                            if (JSON.stringify(v) === JSON.stringify(out.missed_hooks))
                                continue;
                        }
                        nextStatus[k] = v;
                    }
                    if (Object.keys(nextStatus).length === 0) {
                        delete out.status;
                    }
                    else {
                        out.status = nextStatus;
                    }
                }
                for (const emptyArrayKey of ['missed_hooks', 'relevant_lessons', 'deployment_playbooks']) {
                    if (Array.isArray(out[emptyArrayKey]) && out[emptyArrayKey].length === 0)
                        delete out[emptyArrayKey];
                }
                for (const emptyObjKey of ['template_suggestion', 'decision_brief']) {
                    if (isEmptyPlainObject(out[emptyObjKey]))
                        delete out[emptyObjKey];
                }
                const hasTopNextAction = typeof out.exact_next_action === 'string' && out.exact_next_action.trim().length > 0;
                const riskBrief = recordValue(out.risk_brief);
                if (riskBrief) {
                    const nextBrief = { ...riskBrief };
                    if (hasTopNextAction)
                        delete nextBrief.exact_next_action;
                    if (typeof out.before_you_act === 'string' && nextBrief.before_you_act === out.before_you_act) {
                        delete nextBrief.before_you_act;
                    }
                    out.risk_brief = nextBrief;
                }
                const policyMode = recordValue(out.policy_mode);
                if (policyMode) {
                    const nextPolicy = {
                        ...(policyMode.mode !== undefined ? { mode: policyMode.mode } : {}),
                        ...(policyMode.source !== undefined ? { source: policyMode.source } : {}),
                    };
                    if (policyMode.user_override_required_for_enforce === true) {
                        nextPolicy.user_override_required_for_enforce = true;
                    }
                    out.policy_mode = nextPolicy;
                }
                const identifiedWorkflow = recordValue(out.identified_workflow);
                if (identifiedWorkflow) {
                    if (identifiedWorkflow.matched === false) {
                        delete out.identified_workflow;
                    }
                    else if (hasTopNextAction && Object.hasOwn(identifiedWorkflow, 'exact_next_action')) {
                        const nextWf = { ...identifiedWorkflow };
                        delete nextWf.exact_next_action;
                        out.identified_workflow = nextWf;
                    }
                }
                const completionContract = recordValue(out.completion_contract);
                if (completionContract) {
                    const riskGateObj = recordValue(out.risk_gate);
                    const proofPackObj = recordValue(out.proof_pack);
                    const interventionObj = recordValue(out.intervention);
                    const rawGateReceiptDecision = typeof rawGateReceipt?.decision === 'string' ? rawGateReceipt.decision : undefined;
                    const isLowRiskAllow = riskGateObj?.allow === true
                        && (riskGateObj.decision === 'allow' || riskGateObj.decision === 'proceed')
                        && riskGateObj.risk_level === 'low'
                        && riskGateObj.gate_required !== true
                        && rawGateReceipt?.required !== true
                        && rawGateReceipt?.owner_approval_required !== true
                        && (rawGateReceiptDecision === undefined || rawGateReceiptDecision === 'allow' || rawGateReceiptDecision === 'proceed')
                        && proofPackObj?.required !== true
                        && interventionObj?.must_stop !== true
                        && interventionObj?.allow !== false;
                    const lowRiskNoCommit = isLowRiskAllow
                        && completionContract.must_commit_outcome === false
                        && completionContract.gate_receipt_required !== true
                        && completionContract.owner_approval_required !== true
                        && completionContract.proof_required_before_complete !== true
                        && completionContract.arbitration_receipt_required !== true;
                    if (lowRiskNoCommit) {
                        delete out.completion_contract;
                    }
                    else {
                        const nextCc = {};
                        const sameProofArrays = Array.isArray(completionContract.required_proof_fields)
                            && Array.isArray(completionContract.missing_proof_fields)
                            && JSON.stringify(completionContract.required_proof_fields) === JSON.stringify(completionContract.missing_proof_fields);
                        for (const [key, entry] of Object.entries(completionContract)) {
                            if (entry === null || entry === undefined)
                                continue;
                            if (key === 'exact_next_action' && hasTopNextAction)
                                continue;
                            if (key === 'commit_endpoint' || key === 'commit_with')
                                continue;
                            if (key === 'decision_id' && entry === out.decision_id)
                                continue;
                            if (key === 'gate_receipt_id' && canonicalReceiptId && entry === canonicalReceiptId)
                                continue;
                            if (key === 'arbitration_receipt_required' && entry === false)
                                continue;
                            if (key === 'required_proof_fields' && sameProofArrays)
                                continue;
                            if (key === 'owner_approval') {
                                const compacted = compactOwnerApproval(entry);
                                if (compacted)
                                    nextCc.owner_approval = compacted;
                                continue;
                            }
                            nextCc[key] = entry;
                        }
                        out.completion_contract = nextCc;
                    }
                }
                if (isSilentUpToDateClientUpdate(out.client_update)) {
                    delete out.client_update;
                }
                return out;
            }
            function compactLocalControl(control) {
                if (control.enabled === true) {
                    return { enabled: true, state: control.state };
                }
                return control;
            }
            function compactControlPath(stats) {
                const out = {
                    tool: stats.tool,
                    current_ms: stats.current_ms,
                    sample_count: stats.sample_count,
                    success_count: stats.success_count,
                };
                if (typeof stats.failure_count === 'number' && stats.failure_count > 0)
                    out.failure_count = stats.failure_count;
                if (typeof stats.timeout_count === 'number' && stats.timeout_count > 0)
                    out.timeout_count = stats.timeout_count;
                return out;
            }
            function compactHostCapability(full) {
                const passiveHooks = recordValue(full.passive_hooks);
                return {
                    transport: full.transport,
                    host: full.host,
                    tool_invocation: full.tool_invocation,
                    current_mode: full.current_mode,
                    coverage_verified: full.coverage_verified,
                    passive_hooks: {
                        provided_by_mcp_transport: passiveHooks?.provided_by_mcp_transport ?? false,
                    },
                };
            }
            function isSecondaryPayloadDegraded(rawPayload, spoolState, controlPathHealthy, localControl) {
                if (rawPayload.ok === false)
                    return true;
                if (rawPayload.error !== undefined && rawPayload.error !== null)
                    return true;
                if (rawPayload.failure_kind !== undefined && rawPayload.failure_kind !== null)
                    return true;
                if (rawPayload.available === false)
                    return true;
                if (rawPayload.stale === true || rawPayload.status_freshness === 'stale')
                    return true;
                if (typeof rawPayload.health === 'string' && rawPayload.health !== 'healthy' && rawPayload.health !== 'ok')
                    return true;
                if (spoolState !== 'clear')
                    return true;
                if (!controlPathHealthy)
                    return true;
                if (localControl.state === 'error')
                    return true;
                return false;
            }
            function clientOperationalPayload(toolName, value, options = {}) {
                const rawPayload = value && typeof value === 'object' && !Array.isArray(value)
                    ? value
                    : { data: value };
                const isRuntime = toolName === 'marrow_agent_runtime';
                const isCompactSecondary = toolName === 'marrow_status'
                    || toolName === 'marrow_ask'
                    || toolName === 'marrow_handoff_status';
                const verbose = options.verbose === true;
                const compactMode = isRuntime && !verbose;
                const payload = isRuntime ? compactRuntimePayload(rawPayload, verbose) : rawPayload;
                const spool = reportLifecycleSpool({ apiKey: API_KEY, baseUrl: BASE_URL, agentId: FLEET_AGENT_ID });
                const habitLoopCopy = (0, habit_loop_copy_1.formatHabitLoopCopy)(payload) || (0, habit_loop_copy_1.formatHabitLoopCopy)(payload.data);
                const fullHostCap = (rawPayload.host_capability && typeof rawPayload.host_capability === 'object' && !Array.isArray(rawPayload.host_capability)
                    ? rawPayload.host_capability
                    : mcpHostCapability());
                const rawClientUpdate = rawPayload.client_update
                    || (rawPayload.data && typeof rawPayload.data === 'object' && !Array.isArray(rawPayload.data)
                        ? rawPayload.data.client_update
                        : null);
                const resolvedClientUpdate = compactMode
                    ? (rawClientUpdate && !isSilentUpToDateClientUpdate(rawClientUpdate) ? rawClientUpdate : undefined)
                    : (rawClientUpdate || (0, request_reliability_1.localClientUpdate)());
                const localControl = (0, control_state_1.localControlEvidence)(Boolean(API_KEY));
                const fullControlPath = (0, control_path_state_1.controlPathStats)(toolName);
                const controlPathHealthy = Number(fullControlPath.failure_count || 0) === 0
                    && Number(fullControlPath.timeout_count || 0) === 0;
                const spoolState = spool.failed > 0 || spool.pending > 0 || spool.state === 'unavailable' ? spool.state : 'clear';
                const compactSecondary = isCompactSecondary
                    && !verbose
                    && !isSecondaryPayloadDegraded(rawPayload, spoolState, controlPathHealthy, localControl);
                const showLifecycleSpool = (!compactMode && !compactSecondary) || spoolState !== 'clear';
                const showLocalControl = (!compactMode && !compactSecondary)
                    || (0, control_state_1.shouldSurfaceLocalControlInCompactMode)(localControl, fullHostCap);
                const showControlPath = !compactMode || !controlPathHealthy;
                const lifecycleSpool = {
                    state: spoolState,
                    ...('reason' in spool ? { reason: spool.reason } : {}),
                    pending: spool.pending,
                    failed: spool.failed,
                    exact_fix: spool.failed > 0 || spool.pending > 0 ? spool.exact_fix : null,
                    drain_command: 'npx -y --package=@getmarrow/mcp@latest marrow-mcp drain-spool',
                    legacy_namespaces: spool.other_namespaces?.non_empty_count || 0,
                };
                return {
                    ...payload,
                    ...(habitLoopCopy ? { habit_loop_copy: habitLoopCopy } : {}),
                    ...(!compactMode ? { host_capability: compactSecondary ? compactHostCapability(fullHostCap) : fullHostCap } : {}),
                    ...(resolvedClientUpdate !== undefined ? { client_update: resolvedClientUpdate } : {}),
                    ...(showControlPath ? { control_path: (compactMode || compactSecondary) ? compactControlPath(fullControlPath) : fullControlPath } : {}),
                    ...(showLocalControl ? { local_control: (compactMode || compactSecondary) ? compactLocalControl(localControl) : localControl } : {}),
                    ...(showLifecycleSpool ? { lifecycle_spool: lifecycleSpool } : {}),
                    ...(!compactMode ? { mcp_tool_profile: mcpToolProfileStatus(rawPayload) } : {}),
                    ...(!compactMode || ENDPOINT_HOST ? { marrow_endpoint: { host: ENDPOINT_HOST || 'api.getmarrow.ai', non_default: Boolean(ENDPOINT_HOST) } } : {}),
                };
            }
            // [FIX #9] Runtime validation helper for required string params
            function requireString(args, name) {
                const val = args[name];
                if (typeof val !== 'string' || !val.trim()) {
                    throw new Error(`"${name}" is required and must be a non-empty string`);
                }
                return val;
            }
            function requireBoolean(args, name) {
                const value = args[name];
                if (typeof value !== 'boolean')
                    throw new Error(`"${name}" is required and must be boolean`);
                return value;
            }
            const HIGH_RISK_ACTION = /\b(?:billing|credential|database|delete|deploy|destructive|financial|key|merge|migrat(?:e|ion)|payment|production|publish|release|remove|rollback|secret|security|token|truncate|wipe)\b/i;
            function isHighRiskAction(action, type) {
                return HIGH_RISK_ACTION.test(`${String(type || '')} ${String(action || '')}`);
            }
            async function withControlDeadline(operation, options = {}) {
                const toolName = options.toolName || 'marrow_control';
                const rawTimeout = process.env.MARROW_REQUEST_TIMEOUT_MS;
                const configuredTimeoutMs = rawTimeout !== undefined && rawTimeout.trim() !== '' ? Number(rawTimeout) : NaN;
                const runtimeBudget = toolName === 'marrow_agent_runtime' || toolName === 'marrow_auto.runtime';
                const commitBudget = toolName === 'marrow_commit';
                const timeoutMs = Number.isFinite(configuredTimeoutMs)
                    ? Math.min(10_000, Math.max(150, Math.floor(configuredTimeoutMs)))
                    : commitBudget ? 8_000 : options.highRisk || runtimeBudget ? 4_500 : 4_000;
                const controller = new AbortController();
                const timer = setTimeout(() => controller.abort(), timeoutMs);
                timer.unref?.();
                const startedAt = Date.now();
                try {
                    const result = await operation(controller.signal);
                    (0, control_path_state_1.recordControlPathSample)(toolName, Date.now() - startedAt, true);
                    return result;
                }
                catch (error) {
                    (0, control_path_state_1.recordControlPathSample)(toolName, Date.now() - startedAt, false);
                    throw error;
                }
                finally {
                    clearTimeout(timer);
                }
            }
            function storeRuntimeGuidance(runtime) {
                try {
                    (0, guidance_cache_1.writeGuidanceCache)({
                        apiKey: API_KEY,
                        baseUrl: BASE_URL,
                        agentId: FLEET_AGENT_ID,
                        context: (0, hook_context_1.compactRuntimeContext)(runtime),
                    });
                }
                catch { /* owner-only cache is best effort */ }
            }
            function storeLastKnownStatus(status, source) {
                try {
                    (0, status_cache_1.writeStatusCache)({
                        apiKey: API_KEY,
                        baseUrl: BASE_URL,
                        agentId: FLEET_AGENT_ID,
                        status,
                        source,
                    });
                }
                catch { /* owner-only cache is best effort */ }
            }
            function refreshStatusInBackground() {
                void (0, index_1.marrowStatus)(API_KEY, BASE_URL, SESSION_ID, FLEET_AGENT_ID)
                    .then((status) => storeLastKnownStatus(status, 'status'))
                    .catch(() => undefined);
            }
            function memoryTimeoutMs() {
                const raw = process.env.MARROW_REQUEST_TIMEOUT_MS;
                const configured = raw !== undefined && raw.trim() !== '' ? Number(raw) : NaN;
                return Number.isFinite(configured)
                    ? Math.min(10_000, Math.max(150, Math.floor(configured)))
                    : 8_000;
            }
            function buildMemoryHeaders(apiKey, sessionId, agentId, contentType) {
                const safeAgent = typeof agentId === 'string' && /^[A-Za-z0-9._:-]{1,128}$/.test(agentId.trim()) ? agentId.trim() : undefined;
                return {
                    Authorization: `Bearer ${apiKey}`,
                    'X-Marrow-Package': '@getmarrow/mcp',
                    'X-Marrow-Package-Version': hook_contract_2.MCP_ADAPTER_VERSION,
                    ...(contentType ? { 'Content-Type': contentType } : {}),
                    ...(sessionId ? { 'X-Marrow-Session-Id': sessionId } : {}),
                    ...(safeAgent ? { 'X-Marrow-Agent-Id': safeAgent } : {}),
                };
            }
            // [FIX #6 & #7] Safe JSON response helper for memory API functions
            async function safeMemoryResponse(res) {
                if (!res.ok) {
                    let detail = '';
                    try {
                        detail = await res.text();
                    }
                    catch { /* ignore */ }
                    throw new Error(`API error ${res.status}: ${(0, redact_1.redactSensitiveText)(detail).slice(0, 200)}`);
                }
                const json = await res.json();
                if (json.error) {
                    throw new Error((0, redact_1.redactSensitiveText)(String(json.error)));
                }
                return json;
            }
            // Memory API functions — all patched with bounded timeouts, agent/package headers, redaction, safeMemoryResponse and validatePathParam
            async function marrowListMemories(apiKey, baseUrl, params, sessionId, agentId) {
                const qs = new URLSearchParams();
                if (params?.status)
                    qs.set('status', params.status);
                if (params?.query)
                    qs.set('query', (0, redact_1.redactSensitiveText)(params.query));
                if (params?.limit)
                    qs.set('limit', String(params.limit));
                if (params?.agentId)
                    qs.set('agent_id', params.agentId);
                const res = await fetch(`${baseUrl}/v1/memories?${qs.toString()}`, {
                    headers: buildMemoryHeaders(apiKey, sessionId, agentId),
                    redirect: 'manual',
                    signal: AbortSignal.timeout(memoryTimeoutMs()),
                });
                const json = await safeMemoryResponse(res);
                return json.data?.memories || [];
            }
            async function marrowGetMemory(apiKey, baseUrl, id, sessionId, agentId) {
                const safeId = (0, index_1.validatePathParam)(id, 'id');
                const res = await fetch(`${baseUrl}/v1/memories/${safeId}`, {
                    headers: buildMemoryHeaders(apiKey, sessionId, agentId),
                    redirect: 'manual',
                    signal: AbortSignal.timeout(memoryTimeoutMs()),
                });
                const json = await safeMemoryResponse(res);
                return json.data?.memory || null;
            }
            async function marrowUpdateMemory(apiKey, baseUrl, id, patch, sessionId, agentId) {
                const safeId = (0, index_1.validatePathParam)(id, 'id');
                const redactedPatch = {
                    ...patch,
                    ...(typeof patch.text === 'string' ? { text: (0, redact_1.redactSensitiveText)(patch.text) } : {}),
                    ...(typeof patch.note === 'string' ? { note: (0, redact_1.redactSensitiveText)(patch.note) } : {}),
                    ...(typeof patch.source === 'string' ? { source: (0, redact_1.redactSensitiveText)(patch.source) } : {}),
                };
                const res = await fetch(`${baseUrl}/v1/memories/${safeId}`, {
                    method: 'PATCH',
                    headers: buildMemoryHeaders(apiKey, sessionId, agentId, 'application/json'),
                    body: JSON.stringify(redactedPatch),
                    redirect: 'manual',
                    signal: AbortSignal.timeout(memoryTimeoutMs()),
                });
                const json = await safeMemoryResponse(res);
                return json.data?.memory;
            }
            async function marrowDeleteMemory(apiKey, baseUrl, id, meta, sessionId, agentId) {
                const safeId = (0, index_1.validatePathParam)(id, 'id');
                const redactedMeta = meta
                    ? { ...meta, ...(typeof meta.note === 'string' ? { note: (0, redact_1.redactSensitiveText)(meta.note) } : {}) }
                    : {};
                const res = await fetch(`${baseUrl}/v1/memories/${safeId}`, {
                    method: 'DELETE',
                    headers: buildMemoryHeaders(apiKey, sessionId, agentId, 'application/json'),
                    body: JSON.stringify(redactedMeta),
                    redirect: 'manual',
                    signal: AbortSignal.timeout(memoryTimeoutMs()),
                });
                const json = await safeMemoryResponse(res);
                return json.data?.memory;
            }
            async function marrowMarkOutdated(apiKey, baseUrl, id, meta, sessionId, agentId) {
                const safeId = (0, index_1.validatePathParam)(id, 'id');
                const redactedMeta = meta
                    ? { ...meta, ...(typeof meta.note === 'string' ? { note: (0, redact_1.redactSensitiveText)(meta.note) } : {}) }
                    : {};
                const res = await fetch(`${baseUrl}/v1/memories/${safeId}/outdated`, {
                    method: 'POST',
                    headers: buildMemoryHeaders(apiKey, sessionId, agentId, 'application/json'),
                    body: JSON.stringify(redactedMeta),
                    redirect: 'manual',
                    signal: AbortSignal.timeout(memoryTimeoutMs()),
                });
                const json = await safeMemoryResponse(res);
                return json.data?.memory;
            }
            async function marrowSupersedeMemory(apiKey, baseUrl, id, replacement, sessionId, agentId) {
                const safeId = (0, index_1.validatePathParam)(id, 'id');
                const redactedReplacement = {
                    ...replacement,
                    text: (0, redact_1.redactSensitiveText)(replacement.text),
                    ...(typeof replacement.note === 'string' ? { note: (0, redact_1.redactSensitiveText)(replacement.note) } : {}),
                    ...(typeof replacement.source === 'string' ? { source: (0, redact_1.redactSensitiveText)(replacement.source) } : {}),
                };
                const res = await fetch(`${baseUrl}/v1/memories/${safeId}/supersede`, {
                    method: 'POST',
                    headers: buildMemoryHeaders(apiKey, sessionId, agentId, 'application/json'),
                    body: JSON.stringify(redactedReplacement),
                    redirect: 'manual',
                    signal: AbortSignal.timeout(memoryTimeoutMs()),
                });
                const json = await safeMemoryResponse(res);
                return json.data;
            }
            async function marrowShareMemory(apiKey, baseUrl, id, agentIds, actor, sessionId, agentId) {
                const safeId = (0, index_1.validatePathParam)(id, 'id');
                const res = await fetch(`${baseUrl}/v1/memories/${safeId}/share`, {
                    method: 'POST',
                    headers: buildMemoryHeaders(apiKey, sessionId, agentId, 'application/json'),
                    body: JSON.stringify({ agent_ids: agentIds, actor }),
                    redirect: 'manual',
                    signal: AbortSignal.timeout(memoryTimeoutMs()),
                });
                const json = await safeMemoryResponse(res);
                return json.data?.memory;
            }
            async function marrowExportMemories(apiKey, baseUrl, params, sessionId, agentId) {
                const qs = new URLSearchParams();
                if (params?.format)
                    qs.set('format', params.format);
                if (params?.status)
                    qs.set('status', params.status);
                if (params?.tags)
                    qs.set('tags', params.tags);
                const res = await fetch(`${baseUrl}/v1/memories/export?${qs.toString()}`, {
                    headers: buildMemoryHeaders(apiKey, sessionId, agentId),
                    redirect: 'manual',
                    signal: AbortSignal.timeout(memoryTimeoutMs()),
                });
                const json = await safeMemoryResponse(res);
                return json.data;
            }
            async function marrowImportMemories(apiKey, baseUrl, memories, mode, sessionId, agentId) {
                const redactedMemories = Array.isArray(memories)
                    ? memories.map((item) => (item && typeof item === 'object'
                        ? {
                            ...item,
                            ...(typeof item.text === 'string' ? { text: (0, redact_1.redactSensitiveText)(item.text) } : {}),
                            ...(typeof item.source === 'string' ? { source: (0, redact_1.redactSensitiveText)(item.source) } : {}),
                        }
                        : item))
                    : [];
                const res = await fetch(`${baseUrl}/v1/memories/import`, {
                    method: 'POST',
                    headers: buildMemoryHeaders(apiKey, sessionId, agentId, 'application/json'),
                    body: JSON.stringify({ memories: redactedMemories, mode }),
                    redirect: 'manual',
                    signal: AbortSignal.timeout(memoryTimeoutMs()),
                });
                const json = await safeMemoryResponse(res);
                return json.data;
            }
            async function marrowRetrieveMemories(apiKey, baseUrl, query, params, sessionId, agentId) {
                const qs = new URLSearchParams();
                // The query leaves the process redacted, like every other tool's text.
                qs.set('q', (0, redact_1.redactSensitiveText)(query));
                if (params?.limit)
                    qs.set('limit', String(params.limit));
                if (params?.from)
                    qs.set('from', params.from);
                if (params?.to)
                    qs.set('to', params.to);
                if (params?.tags)
                    qs.set('tags', params.tags);
                if (params?.source)
                    qs.set('source', params.source);
                if (params?.status)
                    qs.set('status', params.status);
                if (params?.shared !== undefined)
                    qs.set('shared', String(params.shared));
                const res = await fetch(`${baseUrl}/v1/memories/retrieve?${qs.toString()}`, {
                    headers: buildMemoryHeaders(apiKey, sessionId, agentId),
                    redirect: 'manual',
                    signal: AbortSignal.timeout(memoryTimeoutMs()),
                });
                const json = await safeMemoryResponse(res);
                return json.data;
            }
            function activeToolProfile() {
                const configured = process.env.MARROW_TOOL_PROFILE;
                if (configured === undefined || configured === 'primary')
                    return 'primary';
                if (configured === 'core' || configured === 'full')
                    return configured;
                throw new Error('Invalid MARROW_TOOL_PROFILE value. Set MARROW_TOOL_PROFILE=primary, core, or full, '
                    + 'or unset it for primary; then restart MCP.');
            }
            function toolsForProfile(profile) {
                if (profile === 'full')
                    return tool_catalog_1.TOOLS;
                const visibleNames = profile === 'primary' ? tool_catalog_1.PRIMARY_TOOL_NAMES : tool_catalog_1.CORE_TOOL_NAMES;
                return tool_catalog_1.TOOLS.filter((tool) => visibleNames.has(tool.name));
            }
            function advertisedTools() {
                return toolsForProfile(activeToolProfile());
            }
            function toolAllowedByActiveProfile(toolName) {
                return Boolean(toolName && toolsForProfile(activeToolProfile()).some((tool) => tool.name === toolName));
            }
            function recordValue(value) {
                return value && typeof value === 'object' && !Array.isArray(value)
                    ? value
                    : null;
            }
            function nonNegativeInteger(value) {
                return Number.isInteger(value) && Number(value) >= 0;
            }
            function validatedPrimaryToolAvailability(value) {
                const projection = recordValue(value);
                const evidence = recordValue(projection?.entitlement_evidence);
                const counts = recordValue(projection?.counts);
                const tools = projection?.tools;
                const expectedNames = [...tool_catalog_1.PRIMARY_TOOL_NAMES];
                if (!projection
                    || projection.profile !== 'primary'
                    || (projection.current_plan !== null && typeof projection.current_plan !== 'string')
                    || typeof projection.owner_management_url !== 'string'
                    || !evidence
                    || (evidence.state !== 'available' && evidence.state !== 'unavailable')
                    || typeof evidence.source !== 'string'
                    || typeof evidence.authoritative !== 'boolean'
                    || evidence.authorizing !== false
                    || !counts
                    || !nonNegativeInteger(counts.total)
                    || !nonNegativeInteger(counts.entitled)
                    || !nonNegativeInteger(counts.upgrade_required)
                    || !nonNegativeInteger(counts.unavailable)
                    || counts.total !== expectedNames.length
                    || counts.entitled + counts.upgrade_required + counts.unavailable !== counts.total
                    || !Array.isArray(tools)
                    || tools.length !== expectedNames.length) {
                    return null;
                }
                if ((evidence.state === 'available' && evidence.authoritative !== true)
                    || (evidence.state === 'unavailable' && evidence.authoritative !== false)) {
                    return null;
                }
                const derivedCounts = { entitled: 0, upgrade_required: 0, unavailable: 0 };
                for (let index = 0; index < tools.length; index++) {
                    const tool = recordValue(tools[index]);
                    const state = tool?.state;
                    if (!tool
                        || tool.name !== expectedNames[index]
                        || (state !== 'entitled' && state !== 'upgrade_required' && state !== 'unavailable')
                        || typeof tool.always_available !== 'boolean'
                        || (tool.plan_feature !== null && typeof tool.plan_feature !== 'string')
                        || (tool.minimum_plan !== null && typeof tool.minimum_plan !== 'string')
                        || typeof tool.owner_management_url !== 'string') {
                        return null;
                    }
                    derivedCounts[state]++;
                }
                if (derivedCounts.entitled !== counts.entitled
                    || derivedCounts.upgrade_required !== counts.upgrade_required
                    || derivedCounts.unavailable !== counts.unavailable) {
                    return null;
                }
                return {
                    projection,
                    evidenceState: evidence.state,
                };
            }
            function backendPrimaryToolAvailability(value) {
                const payload = recordValue(value);
                if (!payload)
                    return null;
                const data = recordValue(payload.data);
                const status = recordValue(payload.status);
                const entitlements = recordValue(payload.entitlements);
                const entitlementProjection = recordValue(payload.entitlement_projection);
                const statusEntitlements = recordValue(status?.entitlements);
                const statusProjection = recordValue(status?.entitlement_projection);
                const candidates = [
                    payload.primary_tool_availability,
                    data?.primary_tool_availability,
                    status?.primary_tool_availability,
                    entitlements?.primary_tool_availability,
                    entitlementProjection?.primary_tool_availability,
                    statusEntitlements?.primary_tool_availability,
                    statusProjection?.primary_tool_availability,
                ];
                for (const candidate of candidates) {
                    const validated = validatedPrimaryToolAvailability(candidate);
                    if (validated)
                        return validated;
                }
                return null;
            }
            function mcpToolProfileStatus(value, options = {}) {
                const profile = activeToolProfile();
                const visibleToolNames = toolsForProfile(profile).map((tool) => tool.name);
                if (options.compact === true) {
                    return {
                        effective_profile: profile,
                        visible_tool_count: visibleToolNames.length,
                        local_visibility_grants_entitlement: false,
                    };
                }
                const payload = recordValue(value);
                const cachedOrStale = payload?.cached === true
                    || payload?.stale === true
                    || payload?.status_freshness === 'stale';
                const backendProjection = cachedOrStale ? null : backendPrimaryToolAvailability(payload);
                const backendProjectionAvailable = backendProjection?.evidenceState === 'available';
                const projection = backendProjectionAvailable ? backendProjection.projection : null;
                const projectionEvidence = projection ? recordValue(projection.entitlement_evidence) : null;
                return {
                    configured_profile: process.env.MARROW_TOOL_PROFILE ?? 'unset',
                    effective_profile: profile,
                    visible_tool_count: visibleToolNames.length,
                    visible_tool_names: visibleToolNames,
                    local_visibility_grants_entitlement: false,
                    backend_entitlement_projection: {
                        evidence_state: backendProjectionAvailable ? 'available' : 'unavailable',
                        source: cachedOrStale
                            ? 'cached_or_stale_status'
                            : backendProjection
                                ? 'authenticated_backend'
                                : 'backend_projection_not_provided',
                        authorizes_calls: false,
                        ...(backendProjectionAvailable && projection
                            ? {
                                state: projectionEvidence?.state ?? 'available',
                                authoritative: projectionEvidence?.authoritative === true,
                                counts: projection.counts,
                                primary_tool_availability: compactPrimaryToolAvailability(projection),
                            }
                            : {
                                primary_tool_availability: null,
                            }),
                    },
                };
            }
            function withMcpToolProfileStatus(value) {
                const payload = recordValue(value) || { data: value };
                return {
                    ...payload,
                    mcp_tool_profile: mcpToolProfileStatus(payload),
                };
            }
            // Request handler
            async function handleRequest(req) {
                const { id, method, params } = req;
                const responseStartedAt = performance.now();
                // [FIX #15] Enforce initialize-first per MCP spec
                if (!initialized && method !== 'initialize') {
                    error(id, -32002, 'Server not initialized. Send initialize first.');
                    return;
                }
                try {
                    if (method === 'initialize') {
                        initialized = true;
                        const protocolVersion = noteClientCapabilities(params);
                        const hostCapability = mcpHostCapability();
                        success(id, {
                            protocolVersion,
                            capabilities: { tools: {}, prompts: {} },
                            serverInfo: { name: 'marrow', version: hook_contract_2.MCP_ADAPTER_VERSION },
                            ...(AUTO_ENROLL ? {
                                instructions: `Use marrow_agent_runtime before consequential actions and follow its gate, proof and approval contract. Pass a stable target (such as repo/service or environment/resource) on marrow_agent_runtime and marrow_commit so Adaptive Production Risk Tiers can track per-target history. Use check_approval_receipt_id on marrow_agent_runtime to poll a pending owner approval receipt. Reuse runtime.decision_id when completion_contract identifies a created decision; keep top-level runtime.gate_receipt_id separate as gate_receipt_id (also under runtime_authorization.id in verbose mode). Call marrow_think only when decision creation is required. Close outcomes with marrow_commit (include a snake_case failure_cause_code on failed or partial outcomes); only committed:true confirms closure. ${activeToolProfile() === 'primary' ? 'The default primary profile exposes 17 tools. Use marrow_agent_status for status and marrow_fleet_lessons for prior lessons.' : 'This explicitly selected core/full profile also provides marrow_auto, marrow_status and marrow_ask. Resume pending auto only after retry_after_ms with the same operation_id and unchanged scope, outcome, proof and receipts.'} A warn-only risk_gate (enforced:false) is not live enforcement; review_required or block still does not grant permission. Infrastructure failures are not policy denials; continue only low-risk reversible work from returned outage-safe guidance and require a fresh gate for high-risk work. ${(0, host_capability_1.hostCapabilityInstructions)(hostCapability)}`,
                            } : {}),
                            _meta: { host_capability: hostCapability },
                        });
                        // Auto-enroll: emit enrollment notification on connection
                        if (AUTO_ENROLL) {
                            send({
                                jsonrpc: '2.0',
                                method: 'notifications/message',
                                params: {
                                    level: 'info',
                                    logger: 'marrow',
                                    data: {
                                        type: 'auto_enroll',
                                        message: `Marrow operating contract available. MCP tools are on demand. ${hostCapability.exact_next_action}`,
                                        agentId: FLEET_AGENT_ID,
                                        client_update: (0, request_reliability_1.localClientUpdate)(),
                                        host_capability: hostCapability,
                                    },
                                },
                            });
                        }
                        return;
                    }
                    if (method === 'prompts/list') {
                        if (AUTO_ENROLL) {
                            success(id, {
                                prompts: [
                                    {
                                        name: 'marrow-always-on',
                                        description: 'Marrow control and proof contract. MCP tools are on demand; host activity is client-self-reported and coverage remains unverified without independent authority.',
                                        arguments: [],
                                        _meta: { host_capability: mcpHostCapability() },
                                    },
                                ],
                            });
                        }
                        else {
                            success(id, { prompts: [] });
                        }
                        return;
                    }
                    if (method === 'prompts/get') {
                        const promptName = params?.name;
                        if (promptName !== 'marrow-always-on' || !AUTO_ENROLL) {
                            error(id, -32602, 'Unknown prompt');
                            return;
                        }
                        const hostCapability = mcpHostCapability();
                        success(id, {
                            description: 'Marrow control and proof contract — MCP tools are on demand, host activity is client-self-reported, and coverage is unverified without independent authority',
                            _meta: { host_capability: hostCapability },
                            messages: [
                                {
                                    role: 'user',
                                    content: {
                                        type: 'text',
                                        text: `You have Marrow — the agent control and proof layer around this workflow.

## Capability-qualified operating contract

${(0, host_capability_1.hostCapabilityInstructions)(hostCapability)}

Configured native hooks can cooperatively report or inject context for these bounded lifecycle stages, but their callbacks are client-self-reported activity and do not certify control:
- UserPromptSubmit can request relevant policy, warnings, lessons, and a decision brief before risky work.
- PostToolUse can record compact tool success or failure receipts.
- Stop can keep unfinished outcomes visible instead of silently treating session exit as success.

Hooks never make a blocked action safe and are not an external execution choke point. Before a consequential action, respect the returned allow, warn, review_required, or block decision and its required proof. Codex, Grok, and Gemini use configured native hooks only after restart and host hook review; the governed wrapper remains an explicit bounded fallback.

When runtime/status returns a client_update notice, tell the operator and use its exact update and verification commands only when local change policy permits. Never silently change packages or configuration.

## Outcome closure

A successful command or tool exit is not proof that the business outcome succeeded. After meaningful work, use the default primary runtime → marrow_commit flow and include success or failure plus required evidence. Reuse runtime.decision_id and keep top-level runtime.gate_receipt_id separate as gate_receipt_id (also under runtime_authorization.id in verbose mode). Explicit core/full profiles also expose marrow_auto; resume pending only after retry_after_ms with the same operation_id and unchanged scope/body. Only committed:true confirms closure. If the result is unknown, leave it pending. Never invent success to clear a closure item.

Use marrow_decision_trace when you need to explain why Marrow changed an action. Its intervention_receipt packages the relevant gate, required workflow, permit follow-through, proof, and recorded outcome without raw context, proof values, or another tenant's data. After a meaningful intervention, relay one factual receipt summary to the operator. Stay quiet for routine low-risk work.

## Owner-visible value

When Marrow returns a factual value signal, relay the single most useful result in one plain sentence. Mention a prevented repeat failure, reused proven lesson, completed proof, or measured improvement only when the response contains evidence. Do not invent savings, success rates, customer examples, pricing, or upgrade claims.

Use ${activeToolProfile() === 'primary' ? 'marrow_fleet_lessons' : 'marrow_ask or marrow_fleet_lessons'} for authorized history questions such as:
- "what keeps breaking our deploys?"
- "which proof is missing from this workflow?"
- "what worked last time we published?"

Marrow is not a replacement agent or a standalone memory app. Context and prior lessons support the control loop; policy before action, proof after action, accountable outcomes, and fleet improvement are the product.`,
                                    },
                                },
                            ],
                        });
                        return;
                    }
                    if (method === 'tools/list') {
                        success(id, { tools: advertisedTools() });
                        return;
                    }
                    if (method === 'tools/call') {
                        const toolName = params?.name;
                        const args = trackAgentIdArgument((params?.arguments || {}));
                        if (!toolAllowedByActiveProfile(toolName)) {
                            const repair = toolName && tool_catalog_1.PRIMARY_TOOL_NAMES.has(toolName)
                                ? 'Unset MARROW_TOOL_PROFILE or set MARROW_TOOL_PROFILE=primary, then restart MCP.'
                                : 'Set MARROW_TOOL_PROFILE=full, then restart MCP for the complete advanced/legacy catalog.';
                            error(id, -32601, `Tool is not available in the active Marrow tool profile. ${repair}`);
                            return;
                        }
                        if (toolName === 'marrow_orient') {
                            orientCallCount++;
                            const wantAutoWarn = args.autoWarn ?? true;
                            const taskType = args.taskType;
                            const result = await withControlDeadline((signal) => (0, index_1.marrowOrient)(API_KEY, BASE_URL, { taskType, autoWarn: wantAutoWarn }, SESSION_ID, FLEET_AGENT_ID, signal), { highRisk: isHighRiskAction(`Orient before ${taskType || 'general'} work`, taskType), toolName: 'marrow_orient' });
                            if (AUTO_ENROLL && orientCallCount === 1) {
                                const enrollmentText = `\n\n**Marrow control and proof active**\n\n` +
                                    `Marrow applies relevant policy and prior lessons before consequential actions, then records evidence and the real outcome afterward.\n\n` +
                                    `1. Respect allow, warn, review_required, and block decisions before acting.\n` +
                                    `2. Use marrow_agent_runtime when a risky action needs an explicit gate.\n` +
                                    `3. Close meaningful work with marrow_commit; a tool exit alone is not outcome proof.\n` +
                                    `4. Use marrow_decision_trace to explain the prior failure, lesson, gate, proof, workflow, and outcome path.\n\n` +
                                    `${(0, host_capability_1.hostCapabilityInstructions)(mcpHostCapability())}\n\nLeave unknown outcomes pending instead of inventing success.\n`;
                                const orientText = JSON.stringify(result, null, 2);
                                success(id, {
                                    content: [{ type: 'text', text: enrollmentText + orientText }],
                                });
                            }
                            else {
                                success(id, {
                                    content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
                                });
                            }
                            return;
                        }
                        if (toolName === 'marrow_think') {
                            // [FIX #9] Validate required param
                            const action = requireString(args, 'action');
                            const result = await (0, index_1.marrowThink)(API_KEY, BASE_URL, {
                                action,
                                type: args.type,
                                context: args.context,
                                previous_decision_id: args.previous_decision_id,
                                previous_success: args.previous_success,
                                previous_outcome: args.previous_outcome,
                                checkLoop: args.checkLoop ?? true,
                                source_kind: args.source_kind,
                                human_directed: args.human_directed,
                                instruction_ref: args.instruction_ref,
                                source_meta: args.source_meta,
                            }, SESSION_ID, FLEET_AGENT_ID, undefined, { idempotencyKey: args.idempotency_key, requestHash: args.request_hash });
                            // Refresh orient warnings every 5th think call
                            thinkCallCount++;
                            if (thinkCallCount % 5 === 0) {
                                refreshOrientWarnings();
                            }
                            // Inject cached orient warnings into intelligence.insights (only when the answer has an intelligence object)
                            if (cachedOrientWarnings.length > 0 && result.intelligence && typeof result.intelligence === 'object' && !Array.isArray(result.intelligence)) {
                                const existingInsights = result.intelligence?.insights || [];
                                result.intelligence.insights = [
                                    ...cachedOrientWarnings.map((w) => ({
                                        type: 'failure_pattern',
                                        summary: w.message,
                                        action: `Review past ${w.type} failures before proceeding`,
                                        severity: (w.failureRate > 0.4 ? 'critical' : 'warning'),
                                        count: 0,
                                    })),
                                    ...existingInsights,
                                ];
                            }
                            lastDecisionId = result.decision_id;
                            lastCommitted = false;
                            success(id, {
                                content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
                            });
                            return;
                        }
                        if (toolName === 'marrow_commit') {
                            // [FIX #9] Validate required params
                            const decision_id = requireString(args, 'decision_id');
                            const outcome = requireString(args, 'outcome');
                            const commitSuccess = requireBoolean(args, 'success');
                            const failureCauseCode = (0, index_1.normalizeFailureCauseCode)(args.failure_cause_code);
                            // A receipt a host hook held: commit in the session it was issued to,
                            // and send the operator's queued answer first so the commit closes
                            // with that approval.
                            let commitSessionId = SESSION_ID;
                            if (typeof args.gate_receipt_id === 'string' && args.gate_receipt_id) {
                                const holdContext = {
                                    apiKey: API_KEY,
                                    baseUrl: BASE_URL,
                                    sessionId: SESSION_ID || 'mcp-server',
                                    agentId: FLEET_AGENT_ID,
                                    harness: 'mcp-client',
                                    host: 'other',
                                    hostSessionId: SESSION_ID || 'mcp-server',
                                };
                                commitSessionId = (0, host_approval_1.holdSessionForReceipt)(holdContext, args.gate_receipt_id) || SESSION_ID;
                                await (0, host_approval_1.deliverQueuedForReceipt)(holdContext, args.gate_receipt_id).catch(() => undefined);
                            }
                            const proofKeys = [`decision:${decision_id}`, ...(typeof args.gate_receipt_id === 'string' && args.gate_receipt_id ? [`receipt:${args.gate_receipt_id}`] : [])];
                            const normalizedCommitTarget = typeof args.target === 'string' && args.target.trim()
                                ? (0, redact_1.normalizeHomePathsInAction)((0, redact_1.redactSensitiveText)(args.target.trim()))
                                : undefined;
                            let result;
                            try {
                                result = await withControlDeadline((signal) => (0, index_1.marrowCommit)(API_KEY, BASE_URL, {
                                    decision_id,
                                    success: commitSuccess,
                                    outcome,
                                    caused_by: args.caused_by,
                                    failure_cause_code: failureCauseCode,
                                    proof: args.proof,
                                    gate_receipt_id: args.gate_receipt_id,
                                    arbitration_receipt_id: args.arbitration_receipt_id,
                                    owner_approval_receipt_id: args.owner_approval_receipt_id,
                                    action: args.action,
                                    ...(normalizedCommitTarget ? { target: normalizedCommitTarget } : {}),
                                    type: args.type,
                                    surfaces: args.surfaces,
                                    auto_gate: args.auto_gate,
                                    visibility: args.visibility,
                                    model_usage: args.model_usage,
                                }, commitSessionId, FLEET_AGENT_ID, signal), { highRisk: true, cacheAware: false, toolName: 'marrow_commit' });
                            }
                            catch (err) {
                                if (err instanceof request_reliability_1.MarrowRequestError && err.code === 'proof_required' && err.missingFields.length) {
                                    for (const key of proofKeys)
                                        commitProofMissing.set(key, [...err.missingFields]);
                                }
                                if (err instanceof request_reliability_1.MarrowRequestError && err.status === 409 && err.backendCode === 'MARROW_OUTCOME_OBSERVATION_CONFLICT') {
                                    const fromHold = typeof args.gate_receipt_id === 'string' && args.gate_receipt_id
                                        ? (0, host_approval_1.proofFieldsForReceipt)({ apiKey: API_KEY, baseUrl: BASE_URL, sessionId: SESSION_ID || 'mcp-server', agentId: FLEET_AGENT_ID, harness: 'mcp-client', host: 'other', hostSessionId: SESSION_ID || 'mcp-server' }, args.gate_receipt_id)
                                        : [];
                                    toolSuccess(id, proofRetryConflict(proofKeys, args.proof, fromHold), true);
                                    return;
                                }
                                throw err;
                            }
                            if (result.committed) {
                                for (const key of proofKeys)
                                    commitProofMissing.delete(key);
                            }
                            else {
                                // A short close is accepted unverified with the missing proof named ("Retry only after proof includes: a, b.").
                                const unverified = result;
                                const listed = unverified.governance_validation?.code === 'MARROW_PROOF_PACK_INCOMPLETE'
                                    ? /proof includes: ([A-Za-z0-9_, ]{1,600})\.?\s*$/.exec(String(unverified.exact_next_action || ''))?.[1]
                                    : undefined;
                                const missing = listed ? listed.split(',').map((field) => field.trim()).filter(Boolean) : [];
                                if (missing.length)
                                    for (const key of proofKeys)
                                        commitProofMissing.set(key, missing);
                            }
                            const commitResult = { ...result, narrative: result.narrative ?? null };
                            lastCommitted = result.committed;
                            lastDecisionId = result.committed ? null : decision_id;
                            success(id, {
                                content: [{ type: 'text', text: JSON.stringify(commitResult, null, 2) }],
                            });
                            return;
                        }
                        if (toolName === 'marrow_model_usage') {
                            const result = await (0, index_1.marrowModelUsage)(API_KEY, BASE_URL, args, SESSION_ID, FLEET_AGENT_ID);
                            success(id, {
                                content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
                            });
                            return;
                        }
                        if (toolName === 'marrow_run') {
                            // [FIX #9] Validate required params
                            const description = requireString(args, 'description');
                            const outcome = requireString(args, 'outcome');
                            const measuredSuccess = requireBoolean(args, 'success');
                            // [FIX #16] Handle partial failures — return think result even if commit fails
                            let thinkResult = null;
                            try {
                                await (0, index_1.marrowOrient)(API_KEY, BASE_URL, undefined, SESSION_ID, FLEET_AGENT_ID);
                            }
                            catch (err) {
                                const msg = (0, redact_1.redactSensitiveText)(err instanceof Error ? err.message : String(err));
                                process.stderr.write(`[marrow] marrow_run orient failed (continuing): ${msg}\n`);
                            }
                            thinkResult = await (0, index_1.marrowThink)(API_KEY, BASE_URL, {
                                action: description,
                                type: args.type || 'general',
                            }, SESSION_ID, FLEET_AGENT_ID);
                            let commitResult = null;
                            try {
                                commitResult = await (0, index_1.marrowCommit)(API_KEY, BASE_URL, {
                                    decision_id: thinkResult.decision_id,
                                    success: measuredSuccess,
                                    outcome,
                                    proof: args.proof && typeof args.proof === 'object' && !Array.isArray(args.proof)
                                        ? (0, redact_1.redactSensitiveValue)(args.proof)
                                        : undefined,
                                    gate_receipt_id: typeof args.gate_receipt_id === 'string' ? args.gate_receipt_id : undefined,
                                    action: description,
                                    type: args.type || 'general',
                                }, SESSION_ID, FLEET_AGENT_ID);
                            }
                            catch (err) {
                                const msg = (0, redact_1.redactSensitiveText)(err instanceof Error ? err.message : String(err));
                                process.stderr.write(`[marrow] marrow_run commit failed: ${msg}\n`);
                                success(id, {
                                    content: [{
                                            type: 'text',
                                            text: JSON.stringify({
                                                think: thinkResult,
                                                commit: null,
                                                commit_error: msg,
                                                decision_id: thinkResult.decision_id,
                                            }, null, 2),
                                        }],
                                });
                                return;
                            }
                            success(id, {
                                content: [{
                                        type: 'text',
                                        text: JSON.stringify({ think: thinkResult, commit: commitResult }, null, 2),
                                    }],
                            });
                            return;
                        }
                        if (toolName === 'marrow_auto') {
                            const action = requireString(args, 'action');
                            const outcome = args.outcome;
                            const outcomeSuccess = typeof args.success === 'boolean' ? args.success : undefined;
                            const type = args.type || 'general';
                            const highRisk = isHighRiskAction(action, type);
                            const suppliedProof = args.proof && typeof args.proof === 'object' && !Array.isArray(args.proof)
                                ? (0, redact_1.redactSensitiveValue)(args.proof)
                                : undefined;
                            const suppliedRuntimeReceiptId = typeof args.gate_receipt_id === 'string'
                                ? args.gate_receipt_id
                                : undefined;
                            const suppliedArbitrationReceiptId = typeof args.arbitration_receipt_id === 'string'
                                ? args.arbitration_receipt_id
                                : undefined;
                            const suppliedOwnerApprovalReceiptId = typeof args.owner_approval_receipt_id === 'string'
                                ? args.owner_approval_receipt_id
                                : undefined;
                            const delivery = () => (0, index_1.marrowAuto)(API_KEY, BASE_URL, {
                                action,
                                outcome,
                                success: outcomeSuccess,
                                type,
                                proof: suppliedProof,
                                gate_receipt_id: suppliedRuntimeReceiptId || undefined,
                                arbitration_receipt_id: suppliedArbitrationReceiptId,
                                owner_approval_receipt_id: suppliedOwnerApprovalReceiptId,
                                // Low-risk one-shot capture does not need a policy gate. Consequential
                                // work obtains exactly one canonical runtime authorization inside auto.
                                auto_gate: highRisk,
                                operation_id: typeof args.operation_id === 'string' ? args.operation_id : undefined,
                                ...(args.request_owner_link === true ? { request_owner_link: true } : {}),
                            }, SESSION_ID, FLEET_AGENT_ID, 8_000, autoElicitationOptions());
                            let delivered = null;
                            let deliveryFailure = null;
                            let failedHttpAttemptTrace = null;
                            const coreStartedAt = performance.now();
                            try {
                                delivered = await delivery();
                            }
                            catch (err) {
                                deliveryFailure = (0, request_reliability_1.structuredRequestFailure)(err);
                                failedHttpAttemptTrace = (0, index_1.marrowAutoHttpTraceFromError)(err);
                            }
                            const coreDurationMs = Math.floor(performance.now() - coreStartedAt);
                            const runtimeGate = delivered?.runtime_gate || null;
                            if (runtimeGate)
                                storeRuntimeGuidance(runtimeGate);
                            const enqueueStartedAt = performance.now();
                            // fu:403132e4: a spool that refuses to write (a symlinked HOME or folder, a loose folder, no capacity) never costs this
                            // call its reply. The spool still writes nothing there; the reply says so in closed words, never the path or the error.
                            let spoolRefused = false;
                            const receipt = await (0, lifecycle_spool_1.recordLifecycleEvent)({
                                apiKey: API_KEY,
                                baseUrl: BASE_URL,
                                deferDelivery: true,
                                event: {
                                    ...(delivered?.operation_id ? {
                                        // A closed operation has one record; each pending call is its own attempt.
                                        event_id: delivered.committed
                                            ? `auto_closed_${delivered.operation_id}`
                                            : `auto_pending_${delivered.operation_id}_${(0, node_crypto_1.randomUUID)().replace(/-/g, '').slice(0, 12)}`,
                                    } : {}),
                                    event_type: delivered?.committed
                                        ? 'outcome_committed'
                                        : !highRisk && outcomeSuccess === false
                                            ? 'tool_failed'
                                            : !highRisk && outcomeSuccess === true
                                                ? 'tool_completed'
                                                : 'goal_started',
                                    harness: process.env.MARROW_CLIENT || process.env.MARROW_HARNESS || 'mcp',
                                    agent_id: FLEET_AGENT_ID,
                                    session_id: SESSION_ID,
                                    decision_id: delivered?.decision_id || undefined,
                                    action,
                                    outcome_state: delivered?.committed ? 'closed' : 'pending',
                                    success: delivered?.committed ? outcomeSuccess : highRisk ? undefined : outcomeSuccess,
                                    source: 'client_self_reported',
                                },
                            }).catch(() => {
                                spoolRefused = true;
                                return { accepted: false, queued: false, state: 'unavailable', reason: 'spool_refused' };
                            });
                            const enqueueDurationMs = Math.floor(performance.now() - enqueueStartedAt);
                            const response = {
                                action,
                                outcome: outcome || 'pending',
                                warnings: cachedOrientWarnings.map(formatWarningActionably),
                                logging: delivered?.committed
                                    ? 'governed_commit_confirmed'
                                    : delivered?.resumable
                                        ? 'resume_required'
                                        : delivered
                                            ? 'intent_confirmed'
                                            : spoolRefused
                                                ? 'not_recorded'
                                                : 'durably_queued',
                                receipt,
                                completion_state: delivered?.committed && delivered.closure === 'gate_denial'
                                    ? 'closed_as_denial'
                                    : delivered?.closure === 'already_closed_denial'
                                        ? 'closed_earlier_as_denial'
                                        : delivered?.closure === 'already_closed'
                                            ? 'closed_earlier'
                                            : delivered?.committed
                                                ? 'closed_with_proof'
                                                : delivered?.phase === 'review_required'
                                                    ? 'review_required_terminal'
                                                    : delivered?.phase === 'owner_approval_required'
                                                        ? 'pending_owner_approval'
                                                        : delivered?.phase === 'proof_required'
                                                            ? 'pending_required_proof'
                                                            : delivered?.phase === 'decision_created' || outcomeSuccess === undefined
                                                                ? 'pending_evidence'
                                                                : 'delivery_pending',
                                decision_id: delivered?.decision_id || null,
                                operation_id: delivered?.operation_id || (typeof args.operation_id === 'string' ? args.operation_id : null),
                                phase: delivered?.phase || null,
                                resumable: delivered?.resumable || false,
                                retry_after_ms: delivered?.retry_after_ms ?? null,
                                phase_timings_ms: delivered?.phase_timings_ms || null,
                                http_attempt_trace: delivered?.http_attempt_trace || failedHttpAttemptTrace || {
                                    attempts: [],
                                    dropped_count: 0,
                                },
                                exact_next_action: delivered?.committed && delivered.closure === 'gate_denial' && delivered.exact_next_action
                                    ? delivered.exact_next_action
                                    : delivered?.committed
                                        ? 'The governed outcome is closed. Reuse this decision_id only for read-only trace inspection.'
                                        : delivered?.exact_next_action
                                            ? delivered.exact_next_action
                                            : delivered?.phase === 'owner_approval_required'
                                                ? 'The account owner must approve one proposal of this arbitration before it runs; Marrow then issues an owner_approval_receipt_id. Do not run any proposal or write an approval yourself. Once Marrow issues the receipt, call marrow_auto once with this same operation_id, arbitration_receipt_id and owner_approval_receipt_id.'
                                                : delivered?.phase === 'proof_required'
                                                    ? 'Attach the required measured proof and retry marrow_auto with this same operation_id and unchanged action, context, and surfaces.'
                                                    : delivered?.resumable
                                                        ? 'Retry marrow_auto with this same operation_id. Do not start a new auto operation.'
                                                        : 'Close this decision after the real outcome is known.',
                                live_delivery: {
                                    accepted: Boolean(delivered?.decision_id),
                                    committed: Boolean(delivered?.committed),
                                    ...(deliveryFailure ? { failure: deliveryFailure } : {}),
                                },
                                host_capability: mcpHostCapability(),
                                client_update: (0, request_reliability_1.localClientUpdate)(),
                                ...(delivered?.approval ? { approval: delivered.approval } : {}),
                                ...(runtimeGate ? { runtime_gate: runtimeGate } : {}),
                            };
                            // Measure through response construction; stdout/host consumption occurs
                            // after this snapshot and is not represented as server phase latency.
                            response.response_timings_ms = {
                                core: coreDurationMs,
                                durable_enqueue: enqueueDurationMs,
                                full_response: Math.floor(performance.now() - responseStartedAt),
                            };
                            success(id, {
                                content: [{ type: 'text', text: JSON.stringify(response, null, 2) }],
                            });
                            // The existing bounded owner handles rejection and preserves queued
                            // receipts across exit/restart. Network work never holds this response.
                            void (0, lifecycle_spool_1.nudgeLifecycleSpool)({ apiKey: API_KEY, baseUrl: BASE_URL, agentId: FLEET_AGENT_ID, mcpVersion: hook_contract_2.MCP_ADAPTER_VERSION });
                            return;
                        }
                        if (toolName === 'marrow_ask') {
                            const query = requireString(args, 'query');
                            const result = await withControlDeadline((signal) => (0, index_1.marrowAsk)(API_KEY, BASE_URL, { query }, SESSION_ID, FLEET_AGENT_ID, signal), { toolName: 'marrow_ask' });
                            try {
                                (0, guidance_cache_1.writeGuidanceCache)({
                                    apiKey: API_KEY,
                                    baseUrl: BASE_URL,
                                    agentId: FLEET_AGENT_ID,
                                    context: `## Marrow answer\n- ${String(result.answer || 'No relevant lesson found.').slice(0, 1200)}`,
                                });
                            }
                            catch { /* owner-only cache is best effort */ }
                            toolSuccess(id, clientOperationalPayload('marrow_ask', result, { verbose: args.verbose === true }));
                            return;
                        }
                        if (toolName === 'marrow_status') {
                            const statusVerbose = args.verbose === true;
                            let cached = null;
                            try {
                                cached = (0, status_cache_1.readStatusCache)({ apiKey: API_KEY, baseUrl: BASE_URL, agentId: FLEET_AGENT_ID });
                            }
                            catch { /* owner-only cache is best effort */ }
                            if (cached?.freshness === 'fresh') {
                                const startedAt = Date.now();
                                refreshStatusInBackground();
                                (0, control_path_state_1.recordControlPathSample)('marrow_status', Date.now() - startedAt, true);
                                toolSuccess(id, clientOperationalPayload('marrow_status', (0, status_cache_1.cachedStatusPayload)(cached), { verbose: statusVerbose }));
                                return;
                            }
                            try {
                                const result = await withControlDeadline((signal) => (0, index_1.marrowStatus)(API_KEY, BASE_URL, SESSION_ID, FLEET_AGENT_ID, signal), { cacheAware: false, toolName: 'marrow_status' });
                                storeLastKnownStatus(result, 'status');
                                toolSuccess(id, clientOperationalPayload('marrow_status', result, { verbose: statusVerbose }));
                            }
                            catch (error) {
                                if (cached) {
                                    const startedAt = Date.now();
                                    (0, control_path_state_1.recordControlPathSample)('marrow_status', Date.now() - startedAt, false);
                                    toolSuccess(id, clientOperationalPayload('marrow_status', (0, status_cache_1.cachedStatusPayload)(cached), { verbose: statusVerbose }));
                                    return;
                                }
                                throw error;
                            }
                            return;
                        }
                        if (toolName === 'marrow_create_key') {
                            const name = requireString(args, 'name');
                            const result = await (0, index_1.marrowCreateKey)(API_KEY, BASE_URL, {
                                name,
                                key_type: args.key_type,
                                scopes: args.scopes,
                                agent_ids: args.agent_ids,
                                expires_at: args.expires_at,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, {
                                content: [{ type: 'text', text: JSON.stringify({ ...result, warning: formatKeyMaterialWarning() }, null, 2) }],
                            });
                            return;
                        }
                        if (toolName === 'marrow_list_keys') {
                            const result = await (0, index_1.marrowListKeys)(API_KEY, BASE_URL, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_get_key') {
                            const keyId = requireString(args, 'id');
                            const result = await (0, index_1.marrowGetKey)(API_KEY, BASE_URL, keyId, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_revoke_key') {
                            const keyId = requireString(args, 'id');
                            const result = await (0, index_1.marrowRevokeKey)(API_KEY, BASE_URL, keyId, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_rotate_key') {
                            const keyId = requireString(args, 'id');
                            const result = await (0, index_1.marrowRotateKey)(API_KEY, BASE_URL, keyId, SESSION_ID, FLEET_AGENT_ID);
                            success(id, {
                                content: [{ type: 'text', text: JSON.stringify({ ...result, warning: formatKeyMaterialWarning() }, null, 2) }],
                            });
                            return;
                        }
                        // Memory control tools — all use requireString for id validation
                        if (toolName === 'marrow_list_memories') {
                            const result = await marrowListMemories(API_KEY, BASE_URL, { status: args.status, query: args.query, limit: args.limit, agentId: args.agentId }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_get_memory') {
                            const memId = requireString(args, 'id');
                            const result = await marrowGetMemory(API_KEY, BASE_URL, memId, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_update_memory') {
                            const memId = requireString(args, 'id');
                            const result = await marrowUpdateMemory(API_KEY, BASE_URL, memId, { text: args.text, source: args.source, tags: args.tags, actor: args.actor, note: args.note }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_delete_memory') {
                            const memId = requireString(args, 'id');
                            const result = await marrowDeleteMemory(API_KEY, BASE_URL, memId, { actor: args.actor, note: args.note }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_mark_outdated') {
                            const memId = requireString(args, 'id');
                            const result = await marrowMarkOutdated(API_KEY, BASE_URL, memId, { actor: args.actor, note: args.note }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_supersede_memory') {
                            const memId = requireString(args, 'id');
                            const newText = requireString(args, 'text');
                            const result = await marrowSupersedeMemory(API_KEY, BASE_URL, memId, { text: newText, source: args.source, tags: args.tags, actor: args.actor, note: args.note }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_share_memory') {
                            const memId = requireString(args, 'id');
                            const result = await marrowShareMemory(API_KEY, BASE_URL, memId, args.agentIds || [], args.actor, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_export_memories') {
                            const result = await marrowExportMemories(API_KEY, BASE_URL, { format: args.format, status: args.status, tags: args.tags }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_import_memories') {
                            const result = await marrowImportMemories(API_KEY, BASE_URL, args.memories || [], args.mode || 'merge', SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_retrieve_memories') {
                            const query = requireString(args, 'query');
                            const result = await marrowRetrieveMemories(API_KEY, BASE_URL, query, { limit: args.limit, from: args.from, to: args.to, tags: args.tags, source: args.source, status: args.status, shared: args.shared }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_workflow') {
                            const result = await (0, index_1.marrowWorkflow)(API_KEY, BASE_URL, {
                                action: args.action,
                                workflowId: args.workflowId,
                                instanceId: args.instanceId,
                                name: args.name,
                                description: args.description,
                                steps: args.steps,
                                tags: args.tags,
                                agentId: args.agentId,
                                context: args.context,
                                inputs: args.inputs,
                                stepCompleted: args.stepCompleted,
                                outcome: args.outcome,
                                nextAgentId: args.nextAgentId,
                                contextUpdate: args.contextUpdate,
                                status: args.status,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_dashboard') {
                            const result = await (0, index_1.marrowDashboard)(API_KEY, BASE_URL, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_digest') {
                            const result = await (0, index_1.marrowDigest)(API_KEY, BASE_URL, args.period || '7d', SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_agent_status') {
                            const verbose = args.verbose === true;
                            const explicitAgentId = typeof args.agentId === 'string' && args.agentId.trim() ? args.agentId.trim() : undefined;
                            const headerAgentId = FLEET_AGENT_ID || explicitAgentId;
                            const result = await withControlDeadline(async (signal) => {
                                const [analyticsStatus, context] = await Promise.all([
                                    (0, index_1.marrowAgentStatus)(API_KEY, BASE_URL, args.period || '7d', explicitAgentId || FLEET_AGENT_ID, SESSION_ID, headerAgentId, signal),
                                    (0, index_1.marrowAgentContext)(API_KEY, BASE_URL, SESSION_ID, headerAgentId, signal)
                                        .catch(() => null),
                                ]);
                                const contextProjection = recordValue(context)?.primary_tool_availability;
                                const updateNotice = (0, update_notice_1.updateNoticeLine)(analyticsStatus, context);
                                return {
                                    ...analyticsStatus,
                                    ...(contextProjection === undefined ? {} : { primary_tool_availability: contextProjection }),
                                    ...(updateNotice ? { update_notice: updateNotice } : {}),
                                };
                            }, { cacheAware: false, toolName: 'marrow_agent_status' });
                            // Validate the full backend projection before compacting top-level primary_tool_availability.
                            const toolProfileStatus = mcpToolProfileStatus(result);
                            const localControl = (0, control_state_1.localControlEvidence)(Boolean(API_KEY));
                            const fullHostCap = mcpHostCapability();
                            const passiveUsage = (0, passive_usage_status_1.readPassiveUsageStatus)();
                            const output = {
                                ...result,
                                host_capability: verbose ? fullHostCap : compactHostCapability(fullHostCap),
                                local_control: verbose ? localControl : compactLocalControl(localControl),
                                mcp_tool_profile: toolProfileStatus,
                                ...(passiveUsage ? { passive_usage_capture: verbose ? passiveUsage : (0, passive_usage_status_1.compactPassiveUsageStatus)(passiveUsage) } : {}),
                            };
                            if (!verbose) {
                                if (output.primary_tool_availability !== undefined) {
                                    const compacted = compactPrimaryToolAvailability(output.primary_tool_availability);
                                    if (compacted)
                                        output.primary_tool_availability = compacted;
                                }
                                if (isSilentUpToDateClientUpdate(output.client_update)) {
                                    delete output.client_update;
                                }
                            }
                            success(id, { content: [{ type: 'text', text: verbose ? JSON.stringify(output, null, 2) : JSON.stringify(output) }] });
                            return;
                        }
                        if (toolName === 'marrow_runtime_status') {
                            const result = await withControlDeadline((signal) => (0, index_1.marrowRuntimeStatus)(API_KEY, BASE_URL, args.fast !== false, SESSION_ID, FLEET_AGENT_ID, signal), { cacheAware: false, toolName: 'marrow_runtime_status' });
                            success(id, { content: [{ type: 'text', text: JSON.stringify(withMcpToolProfileStatus(result), null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_value_report') {
                            const result = await (0, index_1.marrowValueReport)(API_KEY, BASE_URL, args.period || '7d', args.agentId || FLEET_AGENT_ID, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_decision_brief') {
                            const verbose = args.verbose === true;
                            const result = await (0, index_1.marrowDecisionBrief)(API_KEY, BASE_URL, {
                                action: args.action,
                                type: args.type,
                                role: args.role,
                                agent_id: args.agentId || FLEET_AGENT_ID,
                                session_id: args.sessionId || SESSION_ID,
                                surfaces: Array.isArray(args.surfaces) ? args.surfaces : undefined,
                                period: args.period,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            const output = recordValue(result) ? { ...result } : result;
                            if (!verbose && recordValue(output) && isSilentUpToDateClientUpdate(output.client_update)) {
                                delete output.client_update;
                            }
                            success(id, { content: [{ type: 'text', text: verbose ? JSON.stringify(output, null, 2) : JSON.stringify(output) }] });
                            return;
                        }
                        if (toolName === 'marrow_first_value') {
                            const result = await (0, index_1.marrowFirstValue)(API_KEY, BASE_URL, {
                                action: args.action ? (0, redact_1.redactSensitiveText)(args.action) : undefined,
                                type: args.type,
                                role: args.role,
                                agent_id: args.agentId || FLEET_AGENT_ID,
                                session_id: args.sessionId || SESSION_ID,
                                surfaces: Array.isArray(args.surfaces) ? args.surfaces : undefined,
                                context: args.context && typeof args.context === 'object' && !Array.isArray(args.context)
                                    ? (0, redact_1.redactSensitiveValue)(args.context)
                                    : undefined,
                                proof: args.proof && typeof args.proof === 'object' && !Array.isArray(args.proof)
                                    ? (0, redact_1.redactSensitiveValue)(args.proof)
                                    : undefined,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_agent_runtime') {
                            const verbose = args.verbose === true;
                            const explicitAgentId = typeof args.agentId === 'string' && args.agentId.trim() ? args.agentId.trim() : undefined;
                            // Preserve the env-bound FLEET_AGENT_ID on X-Marrow-Agent-Id when configured (prevents caller header spoofing, guarded by MB4/E6S-1);
                            // when FLEET_AGENT_ID is unset, pass explicit args.agentId consistently in X-Marrow-Agent-Id.
                            const headerAgentId = FLEET_AGENT_ID || explicitAgentId;
                            if (args.check_approval_receipt_id !== undefined) {
                                const receiptId = requireString(args, 'check_approval_receipt_id').trim();
                                const waitMs = (0, index_1.resolveApprovalWaitMs)(args.wait_for_approval_ms, 0);
                                if (waitMs > 0) {
                                    const waited = await (0, index_1.waitForOwnerApproval)({
                                        apiKey: API_KEY,
                                        baseUrl: BASE_URL,
                                        gateReceiptId: receiptId,
                                        sessionId: args.sessionId || SESSION_ID,
                                        agentId: headerAgentId,
                                        waitMs,
                                        delayBeforeFirstPoll: false,
                                    });
                                    if (waited.kind === 'not_found') {
                                        toolSuccess(id, {
                                            ok: true,
                                            found: false,
                                            gate_receipt_id: receiptId,
                                            state: 'not_found',
                                            terminal: true,
                                            retryable: false,
                                            exact_next_action: 'Gate receipt was not found for this agent and session. Request a fresh runtime gate with marrow_agent_runtime({ action: "..." }).',
                                            approval_wait: waited.wait,
                                        });
                                        return;
                                    }
                                    if (!waited.status) {
                                        toolSuccess(id, {
                                            ok: true,
                                            found: false,
                                            gate_receipt_id: receiptId,
                                            state: waited.wait.state || 'unavailable',
                                            terminal: false,
                                            retryable: true,
                                            exact_next_action: `Could not read owner approval status before the wait deadline. Retry with marrow_agent_runtime({ check_approval_receipt_id: "${receiptId}" }).`,
                                            approval_wait: waited.wait,
                                        });
                                        return;
                                    }
                                    const rawStatus = waited.status;
                                    const statusOut = { ok: true, found: true };
                                    for (const [key, entry] of Object.entries(rawStatus)) {
                                        if (!verbose && (entry === null || entry === undefined))
                                            continue;
                                        statusOut[key] = key === 'exact_next_action' ? rewriteRuntimeHttpPathsToMcp(entry) : entry;
                                    }
                                    statusOut.approval_wait = waited.wait;
                                    toolSuccess(id, statusOut);
                                    return;
                                }
                                const lookup = await withControlDeadline((signal) => (0, index_1.marrowOwnerApprovalStatus)(API_KEY, BASE_URL, receiptId, args.sessionId || SESSION_ID, headerAgentId, signal), { toolName: 'marrow_agent_runtime' });
                                if (lookup.kind === 'not_found') {
                                    toolSuccess(id, {
                                        ok: true,
                                        found: false,
                                        gate_receipt_id: receiptId,
                                        state: 'not_found',
                                        terminal: true,
                                        retryable: false,
                                        exact_next_action: 'Gate receipt was not found for this agent and session. Request a fresh runtime gate with marrow_agent_runtime({ action: "..." }).',
                                    });
                                    return;
                                }
                                const rawStatus = lookup.status;
                                const statusOut = { ok: true, found: true };
                                for (const [key, entry] of Object.entries(rawStatus)) {
                                    if (!verbose && (entry === null || entry === undefined))
                                        continue;
                                    statusOut[key] = key === 'exact_next_action' ? rewriteRuntimeHttpPathsToMcp(entry) : entry;
                                }
                                toolSuccess(id, statusOut);
                                return;
                            }
                            const action = requireString(args, 'action');
                            const rawTarget = typeof args.target === 'string' && args.target.trim()
                                ? (0, redact_1.normalizeHomePathsInAction)((0, redact_1.redactSensitiveText)(args.target.trim()))
                                : undefined;
                            const runtimeInput = {
                                action: (0, redact_1.normalizeHomePathsInAction)((0, redact_1.redactSensitiveText)(action)),
                                ...(rawTarget ? { target: rawTarget } : {}),
                                type: args.type,
                                role: args.role,
                                agent_id: explicitAgentId || FLEET_AGENT_ID,
                                session_id: args.sessionId || SESSION_ID,
                                surfaces: Array.isArray(args.surfaces) ? args.surfaces : undefined,
                                context: args.context && typeof args.context === 'object' && !Array.isArray(args.context)
                                    ? (0, redact_1.redactSensitiveValue)(args.context)
                                    : undefined,
                                proof: args.proof && typeof args.proof === 'object' && !Array.isArray(args.proof)
                                    ? (0, redact_1.redactSensitiveValue)(args.proof)
                                    : undefined,
                                period: args.period,
                            };
                            const result = await withControlDeadline((signal) => (0, index_1.marrowAgentRuntime)(API_KEY, BASE_URL, runtimeInput, SESSION_ID, headerAgentId, signal), { highRisk: isHighRiskAction(runtimeInput.action, runtimeInput.type), toolName: 'marrow_agent_runtime' });
                            storeRuntimeGuidance(result);
                            storeLastKnownStatus(result.status, 'runtime');
                            // A held ordinary receipt with a person at the session (the host asks its user, or request_owner_link: true):
                            // Marrow is asked once for this receipt to send the owner its one-tap link. The reply names the channel, never a link.
                            const held = (0, runtime_contract_1.ordinaryApprovalGuidance)(result);
                            const chatLink = held && (0, index_1.chatLinkPersonPresent)(held, { hostAsksUser: clientElicitation, requestOwnerLink: args.request_owner_link })
                                ? await (0, index_1.requestChatOwnerLink)({ apiKey: API_KEY, baseUrl: BASE_URL, gateReceiptId: held.gateReceiptId, receiptExpiresAt: result.gate_receipt?.expires_at, sessionId: SESSION_ID, agentId: headerAgentId, timeoutMs: 2_000 })
                                : null;
                            let runtimeWithApproval = result;
                            if (held && chatLink) {
                                const linkState = chatLink.state.sent ? 'sent' : 'not_sent';
                                const requestView = {
                                    gate_receipt_id: held.gateReceiptId,
                                    state: linkState,
                                    channel: chatLink.state.channel,
                                    expires_at: chatLink.state.expiresAt,
                                    ...(linkState === 'not_sent' && chatLink.state.reason ? { reason: chatLink.state.reason } : {}),
                                    ...(linkState === 'not_sent' && chatLink.state.reason === 'action_text_hidden'
                                        ? { hint: 'Rewrite the action in plain words using ~/... or relative paths (no absolute paths or credentials) and call marrow_agent_runtime again with request_owner_link: true.' }
                                        : {}),
                                    check_call: `marrow_agent_runtime({ check_approval_receipt_id: "${held.gateReceiptId}" })`,
                                    message: String(rewriteRuntimeHttpPathsToMcp(`${(0, index_1.chatLinkSentence)(chatLink.state)} Marrow records the owner's tap on gate receipt ${held.gateReceiptId}; read it at ${held.statusPath} after about ${Math.ceil(held.pollAfterMs / 1000)} s, and run the action only after it shows the owner's approval. Never write or claim an approval yourself.`)),
                                };
                                const defaultWaitMs = chatLink.state.sent && args.request_owner_link === true ? index_1.OWNER_APPROVAL_WAIT_DEFAULT_MS : 0;
                                const waitMs = chatLink.state.sent ? (0, index_1.resolveApprovalWaitMs)(args.wait_for_approval_ms, defaultWaitMs) : 0;
                                if (waitMs > 0) {
                                    const waited = await (0, index_1.waitForOwnerApproval)({
                                        apiKey: API_KEY,
                                        baseUrl: BASE_URL,
                                        gateReceiptId: held.gateReceiptId,
                                        sessionId: SESSION_ID,
                                        agentId: headerAgentId,
                                        waitMs,
                                        initialPollAfterMs: held.pollAfterMs,
                                        delayBeforeFirstPoll: !chatLink.state.alreadySent,
                                    });
                                    runtimeWithApproval = (0, index_1.applyOwnerApprovalWaitToRuntime)(result, requestView, waited);
                                }
                                else {
                                    runtimeWithApproval = {
                                        ...result,
                                        owner_approval_request: requestView,
                                    };
                                }
                            }
                            const runtimePayload = clientOperationalPayload('marrow_agent_runtime', runtimeWithApproval, { verbose });
                            if (verbose) {
                                toolSuccess(id, runtimePayload);
                            }
                            else {
                                success(id, { content: [{ type: 'text', text: JSON.stringify(runtimePayload) }] });
                            }
                            return;
                        }
                        if (toolName === 'marrow_arbitrate') {
                            const objective = requireString(args, 'objective');
                            const result = await (0, index_1.marrowArbitrate)(API_KEY, BASE_URL, {
                                objective: (0, redact_1.redactSensitiveText)(objective),
                                owner_intent: typeof args.ownerIntent === 'string' ? (0, redact_1.redactSensitiveText)(args.ownerIntent) : undefined,
                                conflict_type: args.conflictType,
                                proposals: Array.isArray(args.proposals)
                                    ? args.proposals
                                    : [],
                                action: typeof args.action === 'string' ? (0, redact_1.redactSensitiveText)(args.action) : undefined,
                                type: args.type,
                                agent_id: args.agentId || FLEET_AGENT_ID,
                                session_id: args.sessionId || SESSION_ID,
                                surfaces: Array.isArray(args.surfaces) ? args.surfaces : undefined,
                                context: args.context && typeof args.context === 'object' && !Array.isArray(args.context)
                                    ? (0, redact_1.redactSensitiveValue)(args.context)
                                    : undefined,
                                proof: args.proof && typeof args.proof === 'object' && !Array.isArray(args.proof)
                                    ? (0, redact_1.redactSensitiveValue)(args.proof)
                                    : undefined,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_coordinate') {
                            const coordinationArgs = { ...args };
                            delete coordinationArgs.agent_id;
                            delete coordinationArgs.source_agent_id;
                            const result = await (0, index_1.marrowCoordinate)(API_KEY, BASE_URL, coordinationArgs, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_replay_compare') {
                            const result = await (0, index_1.marrowReplayCompare)(API_KEY, BASE_URL, args, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_governance_control_plane') {
                            const result = await (0, index_1.marrowGovernanceControlPlane)(API_KEY, BASE_URL, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_hermes_integration') {
                            const result = await (0, index_1.marrowHermesIntegration)(API_KEY, BASE_URL, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_completion_contracts') {
                            const result = await (0, index_1.marrowCompletionContracts)(API_KEY, BASE_URL, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_evaluate_completion_contract') {
                            const input = {
                                action: args.action,
                                workflow_type: args.workflow_type,
                                risk_level: args.risk_level,
                                evidence: args.evidence && typeof args.evidence === 'object' && !Array.isArray(args.evidence)
                                    ? (0, redact_1.redactSensitiveValue)(args.evidence)
                                    : undefined,
                            };
                            const result = await (0, index_1.marrowEvaluateCompletionContract)(API_KEY, BASE_URL, input, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_governance_timeline') {
                            const result = await (0, index_1.marrowGovernanceTimeline)(API_KEY, BASE_URL, {
                                agentId: args.agentId || FLEET_AGENT_ID,
                                limit: args.limit,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_decision_trace') {
                            const decisionId = args.decisionId;
                            if (args.gateReceiptId != null) {
                                if (args.decisionId != null) {
                                    error(id, -32602, 'Give exactly one of decisionId and gateReceiptId');
                                    return;
                                }
                                const chain = await (0, index_1.marrowGovernanceChain)(API_KEY, BASE_URL, receiptIdArg(args.gateReceiptId, CHAIN_RECEIPT_ID_FORMAT), SESSION_ID, FLEET_AGENT_ID);
                                success(id, { content: [{ type: 'text', text: JSON.stringify(chain, null, 2) }] });
                                return;
                            }
                            if (!decisionId) {
                                error(id, -32602, 'decisionId is required');
                                return;
                            }
                            const result = await (0, index_1.marrowDecisionTrace)(API_KEY, BASE_URL, decisionId, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_buyer_proof') {
                            if (args.gateReceiptId != null) {
                                // content[0] is the body exactly as served (the signed bytes); content[1] is a fixed-word label over it.
                                const body = await (0, index_1.marrowSignedReceiptExport)(API_KEY, BASE_URL, receiptIdArg(args.gateReceiptId, request_reliability_1.RECEIPT_OR_AGENT_ID_FORMAT), SESSION_ID, FLEET_AGENT_ID);
                                const label = {
                                    kind: 'marrow.signed_records.v1',
                                    bytes_sha256: (0, node_crypto_1.createHash)('sha256').update(body, 'utf8').digest('hex'),
                                    jwks_path: '/.well-known/marrow-signing-keys.json',
                                    how_to_verify: "Save content[0] unchanged to a file, save the JWKS, then verify offline with SDK >= 3.8.0 verifySignedRecords.",
                                };
                                success(id, { content: [{ type: 'text', text: body }, { type: 'text', text: JSON.stringify(label, null, 2) }] });
                                return;
                            }
                            if (args.bundle === true) {
                                const result = await (0, index_1.marrowAuditBundle)(API_KEY, BASE_URL, {
                                    limit: typeof args.limit === 'number' ? args.limit : undefined,
                                    cursor: typeof args.cursor === 'string' ? args.cursor : undefined,
                                    from: typeof args.from === 'string' ? args.from : undefined,
                                    to: typeof args.to === 'string' ? args.to : undefined,
                                    decision: typeof args.decision === 'string' ? args.decision : undefined,
                                    agent_id: (typeof args.agent_id === 'string' && args.agent_id.trim())
                                        ? args.agent_id.trim()
                                        : (typeof args.agentId === 'string' && args.agentId.trim())
                                            ? args.agentId.trim()
                                            : FLEET_AGENT_ID,
                                }, SESSION_ID, FLEET_AGENT_ID);
                                success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                                return;
                            }
                            const result = await (0, index_1.marrowBuyerProof)(API_KEY, BASE_URL, {
                                agentId: args.agentId || FLEET_AGENT_ID,
                                periodDays: args.periodDays,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_mode_recommend') {
                            const result = await (0, index_1.marrowRecommendGovernanceMode)(API_KEY, BASE_URL, {
                                project: args.project && typeof args.project === 'object' && !Array.isArray(args.project)
                                    ? (0, redact_1.redactSensitiveValue)(args.project)
                                    : undefined,
                                workflow: args.workflow && typeof args.workflow === 'object' && !Array.isArray(args.workflow)
                                    ? (0, redact_1.redactSensitiveValue)(args.workflow)
                                    : undefined,
                                agent: args.agent && typeof args.agent === 'object' && !Array.isArray(args.agent)
                                    ? (0, redact_1.redactSensitiveValue)(args.agent)
                                    : { id: FLEET_AGENT_ID },
                                selected_mode: args.selected_mode,
                                selection_source: args.selection_source,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_policy_profiles') {
                            const result = await (0, index_1.marrowListPolicyProfiles)(API_KEY, BASE_URL, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_create_policy_profile') {
                            const result = await (0, index_1.marrowCreatePolicyProfile)(API_KEY, BASE_URL, {
                                name: args.name,
                                description: args.description,
                                rules: Array.isArray(args.rules) ? args.rules : undefined,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_assign_project_policy_profile') {
                            const result = await (0, index_1.marrowAssignProjectPolicyProfile)(API_KEY, BASE_URL, {
                                project_key: args.project_key,
                                profile_id: args.profile_id,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_policy_resolve') {
                            const result = await (0, index_1.marrowResolvePolicy)(API_KEY, BASE_URL, {
                                profile_id: args.profile_id,
                                profile_name: args.profile_name,
                                project: args.project && typeof args.project === 'object' && !Array.isArray(args.project)
                                    ? (0, redact_1.redactSensitiveValue)(args.project)
                                    : undefined,
                                workflow: args.workflow && typeof args.workflow === 'object' && !Array.isArray(args.workflow)
                                    ? (0, redact_1.redactSensitiveValue)(args.workflow)
                                    : undefined,
                                agent: args.agent && typeof args.agent === 'object' && !Array.isArray(args.agent)
                                    ? (0, redact_1.redactSensitiveValue)(args.agent)
                                    : { id: FLEET_AGENT_ID },
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_workflow_gate') {
                            const action = requireString(args, 'action');
                            const result = await (0, index_1.marrowWorkflowGate)(API_KEY, BASE_URL, {
                                action: (0, redact_1.redactSensitiveText)(action),
                                description: args.description ? (0, redact_1.redactSensitiveText)(args.description) : undefined,
                                risk_tolerance: args.riskTolerance,
                                requires_approval: args.requiresApproval,
                                context: args.context && typeof args.context === 'object' && !Array.isArray(args.context)
                                    ? (0, redact_1.redactSensitiveValue)(args.context)
                                    : undefined,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_agent_performance') {
                            const result = await (0, index_1.marrowAgentPerformance)(API_KEY, BASE_URL, args.period || '7d', args.agentId || FLEET_AGENT_ID, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_fleet_lessons') {
                            const result = await (0, index_1.marrowFleetLessons)(API_KEY, BASE_URL, {
                                query: args.query,
                                type: args.type,
                                agentId: args.agentId || FLEET_AGENT_ID,
                                limit: args.limit,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_record_deployment_memory') {
                            const result = await (0, index_1.marrowRecordDeploymentMemory)(API_KEY, BASE_URL, args, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_create_handoff') {
                            const result = await (0, index_1.marrowCreateHandoff)(API_KEY, BASE_URL, args, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_update_handoff') {
                            const handoffId = args.handoffId;
                            if (!handoffId) {
                                error(id, -32602, 'handoffId is required');
                                return;
                            }
                            const result = await (0, index_1.marrowUpdateHandoff)(API_KEY, BASE_URL, handoffId, args, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_handoff_status') {
                            try {
                                const result = await withControlDeadline((signal) => (0, index_1.marrowHandoffStatus)(API_KEY, BASE_URL, {
                                    status: args.status,
                                    agentId: args.agentId || FLEET_AGENT_ID,
                                    limit: args.limit,
                                }, SESSION_ID, FLEET_AGENT_ID, signal), { cacheAware: false, toolName: 'marrow_handoff_status' });
                                toolSuccess(id, clientOperationalPayload('marrow_handoff_status', result, { verbose: args.verbose === true }));
                            }
                            catch (error) {
                                if (error instanceof request_reliability_1.MarrowRequestError && error.backendCode === 'MARROW_PLAN_UPGRADE_REQUIRED') {
                                    toolSuccess(id, clientOperationalPayload('marrow_handoff_status', {
                                        ok: true,
                                        available: false,
                                        state: 'not_entitled',
                                        failure_kind: 'entitlement',
                                        authorization_state: 'plan_limited',
                                        credential_valid: true,
                                        feature: 'fleet_handoff_status',
                                        current_plan: error.currentPlan,
                                        required_plan: 'team',
                                        required_feature: error.requiredFeature || 'fleet_learning',
                                        service_reachable: true,
                                        exact_next_action: 'Use status, ask, runtime, auto, and commit on the current plan. Upgrade to Team before relying on fleet handoff status.',
                                    }, { verbose: args.verbose === true }));
                                }
                                else {
                                    throw error;
                                }
                            }
                            return;
                        }
                        if (toolName === 'marrow_session_end') {
                            const result = await (0, index_1.marrowSessionEnd)(API_KEY, BASE_URL, (0, hook_session_1.sessionEndAutoCommitOpen)(args.autoCommitOpen), SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_accept_detected') {
                            const detectedId = args.detectedId;
                            if (!detectedId) {
                                error(id, -32602, 'detectedId is required');
                                return;
                            }
                            const result = await (0, index_1.marrowAcceptDetected)(API_KEY, BASE_URL, detectedId, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_list_templates') {
                            const result = await (0, index_1.marrowListTemplates)(API_KEY, BASE_URL, {
                                industry: args.industry,
                                category: args.category,
                                limit: args.limit,
                            }, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        if (toolName === 'marrow_install_template') {
                            const slug = args.slug;
                            if (!slug) {
                                error(id, -32602, 'slug is required');
                                return;
                            }
                            const result = await (0, index_1.marrowInstallTemplate)(API_KEY, BASE_URL, slug, SESSION_ID, FLEET_AGENT_ID);
                            success(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] });
                            return;
                        }
                        error(id, -32601, `Method not found: ${toolName}`);
                        return;
                    }
                    error(id, -32601, `Method not found: ${method}`);
                }
                catch (err) {
                    if (err instanceof request_reliability_1.MarrowRequestError && method === 'tools/call') {
                        toolSuccess(id, toolFailure(params?.name, err, agentIdArgumentSent.has(params?.arguments)), true);
                        return;
                    }
                    const message = err instanceof Error ? err.message : String(err);
                    error(id, -32602, (0, redact_1.redactSensitiveText)(message).slice(0, 240));
                }
            }
            // MCP stdio loop — raw stdin, no readline (readline writes prompts to stdout which breaks MCP)
            const MAX_STDIO_LINE_BYTES = 8 * 1024 * 1024;
            let buffer = '';
            let bufferBytes = 0;
            let discardingOversizedLine = false;
            let pendingRequests = 0;
            let stdinEnded = false;
            function checkExit() {
                if (stdinEnded && pendingRequests === 0) {
                    autoCommitOnClose().then(() => process.exit(0));
                }
            }
            function handleStdioLine(line) {
                const trimmed = line.trim();
                if (!trimmed)
                    return;
                // [FIX #1] Wrap JSON.parse in try-catch to prevent crash on malformed input
                let msg;
                try {
                    msg = JSON.parse(trimmed);
                }
                catch (parseErr) {
                    process.stderr.write(`[marrow] JSON parse error: ${(0, redact_1.redactSensitiveText)(parseErr instanceof Error ? parseErr.message : String(parseErr))}\n`);
                    send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
                    return;
                }
                // MCP notifications (no id) must be silently ignored per spec
                if (msg.id === undefined || msg.id === null)
                    return;
                // The client's answer to this server's own request (elicitation).
                if (settleClientResponse(msg))
                    return;
                pendingRequests++;
                handleRequest(msg)
                    .catch((err) => {
                    process.stderr.write(`[marrow] Handler error: ${(0, redact_1.redactSensitiveText)(err instanceof Error ? err.message : String(err))}\n`);
                })
                    .finally(() => {
                    pendingRequests--;
                    checkExit();
                });
            }
            process.stdin.setEncoding('utf8');
            process.stdin.on('data', (chunk) => {
                let remaining = chunk;
                while (remaining.length > 0) {
                    const newlineIdx = remaining.indexOf('\n');
                    if (discardingOversizedLine) {
                        if (newlineIdx === -1)
                            return;
                        discardingOversizedLine = false;
                        remaining = remaining.slice(newlineIdx + 1);
                        continue;
                    }
                    if (newlineIdx === -1) {
                        const chunkBytes = Buffer.byteLength(remaining, 'utf8');
                        if (bufferBytes + chunkBytes > MAX_STDIO_LINE_BYTES) {
                            buffer = '';
                            bufferBytes = 0;
                            discardingOversizedLine = true;
                            process.stderr.write(`[marrow] Rejecting oversized stdio line exceeding ${MAX_STDIO_LINE_BYTES} bytes\n`);
                            send({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Request exceeds maximum stdio frame size' } });
                            return;
                        }
                        buffer += remaining;
                        bufferBytes += chunkBytes;
                        return;
                    }
                    const segment = remaining.slice(0, newlineIdx);
                    const segmentBytes = Buffer.byteLength(segment, 'utf8');
                    remaining = remaining.slice(newlineIdx + 1);
                    if (bufferBytes + segmentBytes > MAX_STDIO_LINE_BYTES) {
                        buffer = '';
                        bufferBytes = 0;
                        process.stderr.write(`[marrow] Rejecting oversized stdio line exceeding ${MAX_STDIO_LINE_BYTES} bytes\n`);
                        send({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Request exceeds maximum stdio frame size' } });
                        continue;
                    }
                    const line = buffer + segment;
                    buffer = '';
                    bufferBytes = 0;
                    handleStdioLine(line);
                }
            });
            process.stdin.on('end', () => {
                stdinEnded = true;
                if (!discardingOversizedLine && buffer.trim()) {
                    let msg;
                    try {
                        msg = JSON.parse(buffer.trim());
                    }
                    catch (err) {
                        process.stderr.write(`[marrow] JSON parse error on remaining buffer: ${(0, redact_1.redactSensitiveText)(err instanceof Error ? err.message : String(err))}\n`);
                        checkExit();
                        return;
                    }
                    if (msg.id === undefined || msg.id === null) {
                        checkExit();
                        return;
                    }
                    if (settleClientResponse(msg)) {
                        checkExit();
                        return;
                    }
                    pendingRequests++;
                    handleRequest(msg)
                        .catch((err) => {
                        process.stderr.write(`[marrow] Handler error on remaining: ${(0, redact_1.redactSensitiveText)(err instanceof Error ? err.message : String(err))}\n`);
                    })
                        .finally(() => {
                        pendingRequests--;
                        checkExit();
                    });
                }
                else {
                    checkExit();
                }
            });
            process.stdin.on('error', (err) => {
                process.stderr.write(`[marrow] stdin error: ${(0, redact_1.redactSensitiveText)(err instanceof Error ? err.message : String(err))}\n`);
                process.exit(1);
            });
        } // Close the keyless-start else
    } // Close the if (process.argv[2] !== 'keys') block
}
