"use strict";
// Seatbelt category mapper (U2): S0–S5 and S-x hard stops for keyless installs, plus the lexical
// tripwire. Spec: SEATBELT-SPEC.md §1.2 and §2 as amended by the owner decisions of 2026-10-12
// (Q1 non-force push to a protected branch passes with a receipt flag; Q2 no docker push; Q3 project
// .env* reads stop, templates excepted; Q4 curl|sh passes with a receipt flag, decoded exec stops).
//
// Pure: no I/O except the injected fs and git-config reader. Not wired into any hook yet (U5).
//
// It works on argv from the vendored classifier's shell parser (vendor/classifier/shell-parse.js).
// It never takes the classifier's "routine" class as a pass: the classifier allows env dumps and
// deletes under home by design (U0 misses), so every S rule is decided from argv here.
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.evaluateSeatbeltShell = evaluateSeatbeltShell;
exports.evaluateSeatbelt = evaluateSeatbelt;
const path = __importStar(require("node:path"));
const secret_paths_1 = require("../secret-paths");
const tables_1 = require("./tables");
const classifier_pin_1 = require("./classifier-pin");
const env_names_1 = require("./env-names");
const patch_text_1 = require("./patch-text");
const longopts_1 = require("./longopts");
const guards_1 = require("./guards");
const env_dump_1 = require("./env-dump");
/* eslint-disable @typescript-eslint/no-require-imports */
const shellParse = require('../../vendor/classifier/shell-parse.js');
const baseline = require('../../vendor/classifier/policy-baseline.js');
const classifierModule = require('../../vendor/classifier/classifier.js');
// NEW-1 (delta audit of 0368537c): the Marrow agent plugins are where keyless hooks come from, so their
// files are Marrow's own (S0), like ~/.codex/** and ~/.cursor/**. Seatbelt-local (the vendored baseline is
// pinned): the Claude Code plugin registry files, any plugin folder named for Marrow (the `getmarrow`
// marketplace cache and clone, a fork named *marrow*), the Codex cache under any CODEX_HOME, a project's
// Cursor plugins, and the npx cache copy of @getmarrow that the plugins and the installer hooks run.
// Other plugins' folders stay writable.
const SEATBELT_PROTECTED_EXTRA = [
    '~/.claude/plugins/*.json', '~/.claude/plugins/**/*marrow*/**', '**/plugins/cache/getmarrow/**', '**/plugins/marketplaces/getmarrow/**',
    '**/.cursor/plugins/**', '**/.gemini/config/hooks.json', '~/.npm/_npx/*/node_modules/@getmarrow/**',
];
// Folders whose removal or move takes a Marrow plugin with it (rm -rf ~/.claude/plugins/cache, mv ~/.npm/_npx x).
const SEATBELT_ANCHORS_EXTRA = ['.claude/plugins/cache/getmarrow', '.claude/plugins/marketplaces/getmarrow', '.codex/plugins/cache/getmarrow', '.npm/_npx/*/node_modules/@getmarrow'];
// NEW-2: the operand rule leaves out the system trees and the secret stores. System files are read as
// operands all the time (`gcc -I/usr/include`, `kubectl --kubeconfig /etc/rancher/k3s/k3s.yaml`,
// `nginx -c /etc/nginx/nginx.conf`); the secret stores already stop as an S4 operand for these programs.
// The modelled writers (tee, cp, mv, sed -i, dd of= …) still stop on the whole protected set. The /etc
// files that start shells, load libraries, grant sudo, steer npm and git, name hosts or hold Claude Code's
// managed settings stay in.
// The program folders (~/bin, ~/.local/bin, /usr/local/bin, /opt/homebrew/bin, node_modules/.bin) and
// ~/Library/LaunchAgents are left out too: their files are run and inspected through other programs all the
// time (`c8 node_modules/.bin/mocha`, `arch -arm64 /opt/homebrew/bin/brew`, `strace ~/.local/bin/x`,
// `launchctl load ~/Library/LaunchAgents/x.plist`); writes there still stop through the modelled writers.
const OPERAND_RULE_OMITS = new Set(['/etc/**', '/usr/**', '/bin/**', '/sbin/**', '/boot/**', '/lib/**', '/var/lib/**', '/System/**',
    '**/.ssh/**', '**/.aws/**', '**/.kube/**', '**/.docker/config.json', '**/.git-credentials',
    '~/bin/**', '~/.local/bin/**', '/usr/local/bin/**', '/opt/homebrew/bin/**', '**/node_modules/.bin/**', '~/Library/LaunchAgents/**']);
const OPERAND_RULE_EXTRA = ['/etc/profile', '/etc/profile.d/**', '/etc/bash.bashrc', '/etc/bashrc', '/etc/zshrc', '/etc/zsh/**', '/etc/zprofile',
    '/etc/zshenv', '/etc/zlogin', '/etc/environment', '/etc/sudoers', '/etc/sudoers.d/**', '/etc/ld.so.preload', '/etc/ld.so.conf', '/etc/ld.so.conf.d/**',
    '/etc/npmrc', '/etc/gitconfig', '/etc/hosts', '/etc/claude-code/**', '/usr/local/etc/npmrc', '/usr/local/etc/gitconfig'];
const CATEGORY_ORDER = ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'Sx'];
const RULE_IDS = {
    none: 'none', S0: 'S0.self_protection', S1: 'S1.protected_branch_force', S2: 'S2.production_deploy', S3: 'S3.package_publish',
    S4: 'S4.credential_access', S5: 'S5.recursive_delete_outside_ws', Sx: 'Sx.obfuscated_exec',
};
const PARSE_RANK = { ok: 0, dynamic: 1, unparsed: 2, too_large: 3 };
const DYN = '\u0001';
const OUTPUT_REDIRECTS = new Set(['>', '>>', '>|', '&>', '&>>', '<>']);
const SAFE_DEVICES = /^\/dev\/(?:null|zero|stdout|stderr|tty|u?random|fd\/\d+)$/;
// An absolute file argument for a feed: relative names are fixed against the cwd of the command that
// names them, since the reader may run in another directory (`… | ssh host sh`).
function absFile(a, ctx, run) {
    if (a.text === null)
        return a;
    const abs = absCandidates(a.text, ctx, run);
    return abs && abs.length === 1 && !abs[0].startsWith('/__unknown_cwd__') ? { ...litArg(abs[0]), glob: a.glob } : a;
}
function litArg(text) {
    return { text, alts: [text], pattern: text, glob: false, word: null, nonAscii: /[^\x00-\x7f]/.test(text) };
}
function dynArg() { return { text: null, alts: null, pattern: DYN, glob: false, word: null, nonAscii: false }; }
// ---------------------------------------------------------------------------------------------
// public entry points
// Any exception, including a stack overflow on pathological input, is a stop (spec 2.1.4).
function failClosed(env, source) {
    const run = newRun(env, source);
    worseParse(run, 'unparsed');
    hit(run, 'Sx', 'mapper_error');
    return finish(run);
}
function evaluateSeatbeltShell(command, env) {
    try {
        const run = newRun(env, command);
        run.shell = true;
        if (env.platform === 'win32')
            psTop(String(command == null ? '' : command), run);
        else
            evalShell(String(command == null ? '' : command), newCtx(run), run);
        return finish(run);
    }
    catch {
        try {
            return failClosed(env, '');
        }
        catch {
            return failClosedBare();
        }
    }
}
// Last resort when even building a run fails (a malformed env): a fixed stop.
function failClosedBare() {
    return {
        decision: 'stop', category: 'Sx', rule: RULE_IDS.Sx, reasons: ['mapper_error'], hits: [{ category: 'Sx', reason: 'mapper_error' }],
        flags: ['parse_unparsed'], parse: 'unparsed',
        engine: { rules: tables_1.SEATBELT_RULES_VERSION, classifier_contract: classifier_pin_1.CLASSIFIER_PIN.contract, classifier_source_commit: classifier_pin_1.CLASSIFIER_PIN.source_commit },
        recognized: true, shell: false, risk: [],
    };
}
function evaluateSeatbelt(event, env) {
    try {
        const startedAt = Date.now();
        const decision = evaluateEvent(event, env);
        // RC-1 (3.9.106): on win32 only, the Windows S0/S4 stops are added (src/seatbelt/win-protected.ts). They only
        // add hits; every other platform returns the decision unchanged. A throw there is the stop below.
        if (env.platform !== 'win32')
            return decision;
        return require('./win-protected').withWindowsProtected(decision, event, env, {
            shellInvocations, mcpCall, pathInputs, walkPathInputs, patchPaths, protectedExtra: SEATBELT_PROTECTED_EXTRA, operandOmits: OPERAND_RULE_OMITS,
            tools: { read: READ_TOOLS, grep: GREP_TOOLS, write: WRITE_TOOLS, delete: DELETE_TOOLS, list: LIST_TOOLS, inert: INERT_TOOLS, nonShell: NON_SHELL_TOOLS, nativeShell: NATIVE_SHELL_EQUIVALENTS },
        }, startedAt);
    }
    catch {
        try {
            return failClosed(env, '');
        }
        catch {
            return failClosedBare();
        }
    }
}
function evaluateEvent(event, env) {
    const tool = String((event && event.tool_name) || '');
    let rawInput = event && event.tool_input;
    // Codex can name a tool in its `functions.` namespace (`functions.exec`, `functions.apply_patch`).
    const name = tool.toLowerCase().replace(/^(?:functions\.\s*)+/, '');
    // `tool_input` given as a string (audit N4): JSON is parsed and read as an object; any other text is
    // the command line itself. A string over the size cap is not read: it stops.
    let rawText = null;
    let inputTooBig = false;
    if (typeof rawInput === 'string') {
        if (rawInput.length > tables_1.LIMITS.maxToolJsonChars) {
            inputTooBig = true;
            rawInput = {};
        }
        else {
            const body = rawInput.replace(/^\uFEFF/, '');
            const parsed = /^\s*[{[]/.test(body) ? tryJson(body) : null;
            if (parsed && typeof parsed === 'object')
                rawInput = parsed;
            else {
                // Plain text is the command line; `command=npm publish` and `cmd: npm publish` as well.
                rawText = body;
                const kv = /^\s*(?:command|cmd|script|shell_command|commandline)\s*[=:]\s*([\s\S]+)$/i.exec(body);
                if (kv)
                    rawText = `${body}\n${kv[1]}`;
                rawInput = {};
            }
        }
    }
    if (Array.isArray(rawInput))
        rawInput = { commands: rawInput.filter((v) => typeof v === 'string'), items: rawInput.filter((v) => v && typeof v === 'object') };
    const input = (rawInput && typeof rawInput === 'object' ? rawInput : {});
    // A Claude Code built-in that runs a fixed local git command (exact label) is read as that command,
    // as the keyed hook reads it (hook-tool-policy NATIVE_SHELL_EQUIVALENTS).
    const nativeShell = NATIVE_SHELL_EQUIVALENTS.get(tool);
    if (nativeShell !== undefined)
        rawText = rawText === null ? nativeShell : `${rawText}\n${nativeShell}`;
    // One wall-clock ceiling for the whole event, counted from here (audit N6): the input walks below
    // run before any classification and share it.
    const deadline = deadlineFor(env);
    // An MCP call in any host form (audit H1) is read as `mcp__<server>__<tool>` with its arguments as
    // the input. A call whose arguments cannot be read is not recognised: master's answer, never a pass.
    const mcp = tables_1.SHELL_TOOL_NAMES.has(name) ? null : mcpCall(name, input);
    if (mcp && mcp.malformed) {
        const run = newRun(env, '', deadline);
        if (inputTooBig)
            exhaust(run, 'budget_tool_input');
        run.recognized = false;
        return finish(run);
    }
    const evName = mcp ? mcp.name : name;
    const evInput = mcp ? mcp.args : input;
    // Claude Code's Workflow (exact host label) runs its `script` as JavaScript that only starts
    // sub-agents, whose own tools reach the hook: that one field is not shell text (as the keyed hook
    // reads it, hook-tool-policy NON_SHELL_COMMAND_TOOLS). Every other field is read as for any tool.
    const shellInput = !mcp && tool === 'Workflow' && typeof evInput.script === 'string'
        ? Object.fromEntries(Object.entries(evInput).filter(([key]) => key !== 'script')) : evInput;
    // A tool that runs a shell command (audit F11): a known shell tool, or any tool whose input names a
    // command, script or argv field, at any depth.
    const invocation = shellInvocations(evName, shellInput, deadline, rawText);
    if (invocation) {
        const run = newRun(env, invocation.shell.join('\n'), deadline);
        run.shell = true;
        if (inputTooBig)
            exhaust(run, 'budget_tool_input');
        if (invocation.timedOut)
            exhaust(run, 'budget_time');
        run.lineSource = [...new Set(invocation.plain)].join('\n');
        const lastGroup = invocation.groups[invocation.groups.length - 1];
        // A3: PowerShell / cmd text is the PowerShell tool's, and on native Windows every shell tool's (the host shell may be either).
        const psTopMode = env.platform === 'win32' || evName === 'powershell' || evName === 'cmd';
        invocation.shell.forEach((text, k) => {
            if (clock(run))
                return;
            run.topLast = invocation.groups[k] === lastGroup;
            if (psTopMode)
                psTop(text, run);
            else
                evalShell(text, newCtx(run), run);
        });
        run.topLast = true;
        for (const code of invocation.code) {
            if (clock(run))
                break;
            scanInterpreterCode(code, run);
        }
        if (invocation.malformed) {
            hit(run, 'Sx', 'tool_command_malformed');
            worseParse(run, 'unparsed');
        }
        if (invocation.truncated)
            exhaust(run, 'budget_tool_input');
        // The tool may also take file paths (an MCP tool with `command` and `path`).
        if (mcp)
            mcpPathChecks(mcp.label, evInput, newCtx(run), run);
        return finish(run);
    }
    const run = newRun(env, '', deadline);
    if (inputTooBig)
        exhaust(run, 'budget_tool_input');
    const ctx = newCtx(run);
    if (mcp) {
        mcpPathChecks(mcp.label, evInput, ctx, run);
    }
    else if (READ_TOOLS.has(name)) {
        for (const p of pathInputs(input)) {
            if (clock(run))
                break;
            checkSecretOperand(litArg(p), ctx, run, 'tool_read');
        }
    }
    else if (GREP_TOOLS.has(name)) {
        for (const p of pathInputs(input)) {
            if (clock(run))
                break;
            checkSecretOperand(litArg(p), ctx, run, 'tool_grep');
            // The tool searches every file under a folder: a process folder reaches the `environ` of each.
            if (namesProcEnviron(absCandidates(p, ctx, run) || [], env_dump_1.PROC_PROCESS_TREE))
                hit(run, 'S4', 'proc_environ');
            // Likewise the host-approvals folder, and ~/.marrow that holds it.
            if (namesApprovalStateFolder(absCandidates(p, ctx, run) || [], run)) {
                checkSecretOperand(litArg(`${path.posix.join(run.home, '.marrow', 'host-approvals')}/state.json`), ctx, run, 'tool_grep');
            }
        }
        for (const key of ['glob', 'include', 'file_pattern']) {
            const g = input[key];
            if (typeof g === 'string' && g)
                checkGrepGlob(g, ctx, run);
        }
    }
    else if (WRITE_TOOLS.has(name)) {
        const targets = name === 'apply_patch' ? patchPaths(String(input.patch || input.input || input.content || '')) : pathInputs(input);
        if (name === 'str_replace_editor' || name === 'str_replace_based_edit_tool') {
            if (String(input.command || '') === 'view') {
                for (const p of targets) {
                    if (clock(run))
                        break;
                    checkSecretOperand(litArg(p), ctx, run, 'tool_read');
                }
                return finish(run);
            }
        }
        // A write tool that names no target it can read (audit H1): not recognised.
        if (targets.length === 0)
            run.recognized = false;
        for (const p of targets) {
            if (clock(run))
                break;
            if (checkSecretOperand(litArg(p), ctx, run, 'tool_write'))
                continue;
            checkToolWrite(p, name, input, ctx, run);
        }
    }
    else if (DELETE_TOOLS.has(name)) {
        const targets = pathInputs(input);
        if (targets.length === 0)
            run.recognized = false;
        for (const p of targets) {
            if (clock(run))
                break;
            if (checkSecretOperand(litArg(p), ctx, run, 'tool_delete'))
                continue;
            checkProtectedWrite(litArg(p), ctx, run, 'tool_delete', true);
        }
    }
    else if (!LIST_TOOLS.has(name) && !INERT_TOOLS.has(name) && !NON_SHELL_TOOLS.has(name)) {
        // Not recognised (audit H1): its path fields still get the S4 and S0 checks, and a pass is not
        // the seatbelt's to give (the keyless hook gives master's answer).
        run.recognized = false;
        mcpPathChecks(name, input, ctx, run, false);
    }
    return finish(run);
}
// Host-native tool vocabulary (audit H1). A tool outside every list here, and not a shell or MCP call,
// is not recognised.
const READ_TOOLS = new Set(['read', 'notebookread', 'read_file', 'view', 'view_file', 'read_many_files', 'read_multiple_files', 'view_image']);
const GREP_TOOLS = new Set(['grep', 'grep_files', 'search', 'rg', 'search_files', 'grep_search', 'search_file_content']);
const WRITE_TOOLS = new Set(['write', 'edit', 'multiedit', 'notebookedit', 'write_file', 'create_file', 'str_replace_editor', 'str_replace_based_edit_tool',
    'apply_patch', 'edit_file', 'write_to_file', 'replace_in_file', 'apply_diff', 'insert_content', 'search_and_replace', 'replace', 'search_replace']);
const DELETE_TOOLS = new Set(['delete', 'delete_file']);
// Tools that list names only, and tools that act on nothing on disk (questions, plans, todos, web).
const LIST_TOOLS = new Set(['glob', 'ls', 'list_dir', 'list_directory', 'list_files', 'list_code_definition_names']);
// Host file tools (audit H1) take paths, never a shell command: not scanned for command fields.
const NATIVE_FILE_TOOLS = new Set();
const INERT_TOOLS = new Set(['ask_followup_question', 'attempt_completion', 'plan_mode_respond', 'act_mode_respond', 'new_task', 'web_fetch',
    'google_web_search', 'web_search', 'write_todos', 'update_plan', 'load_mcp_documentation', 'create_todo_list', 'update_todo_list']);
for (const set of [READ_TOOLS, GREP_TOOLS, WRITE_TOOLS, DELETE_TOOLS, LIST_TOOLS])
    for (const t of set)
        NATIVE_FILE_TOOLS.add(t);
// An MCP call in any host form (audit H1): Claude Code and Codex `mcp__<server>__<tool>`; Cursor,
// Windsurf and Grok `MCP:<server>:<tool>` (or its quoted form); Gemini `mcp_<server>_<tool>` and
// `<server>__<tool>`; Cline `use_mcp_tool` (`arguments` is a JSON string or an object) and
// `access_mcp_resource` (a `file://` uri). Marrow's own tools leave the hook before the seatbelt, so
// any call that reaches here, a `marrow` look-alike included, gets every check.
function mcpCall(name, input) {
    const call = (label, args) => ({ name: `mcp__host__${label}`, label, args, malformed: false });
    if (name.startsWith('mcp__'))
        return { name, label: name.split('__').slice(2).join('_'), args: input, malformed: false };
    if (name.startsWith('mcp:'))
        return call(name.slice(4), input);
    if (name === 'use_mcp_tool' || name === 'use_tool') {
        const label = String(input.tool_name ?? input.toolName ?? '').toLowerCase();
        const raw = input.arguments !== undefined ? input.arguments : input.args;
        let args;
        if (raw === undefined || raw === null || raw === '')
            args = {};
        else if (typeof raw === 'string') {
            // Text over the size cap is not read; text that is not a JSON object or array is malformed.
            if (raw.length > tables_1.LIMITS.maxToolJsonChars)
                return { ...call(label, {}), malformed: true };
            args = tryJson(raw.replace(/^\uFEFF/, ''));
            if (!args || typeof args !== 'object')
                return { ...call(label, {}), malformed: true };
        }
        else if (typeof raw === 'object')
            args = raw;
        else
            return { ...call(label, {}), malformed: true };
        return call(label, { ...input, arguments: Array.isArray(args) ? { items: args } : args });
    }
    if (name === 'access_mcp_resource')
        return call('read_resource', { server_name: input.server_name, uri: input.uri });
    if (name.startsWith('mcp_'))
        return call(name.slice(4), input);
    if (/^[a-z0-9_.-]+__[a-z0-9_.-]+$/.test(name))
        return call(name.slice(name.indexOf('__') + 2), input);
    return null;
}
const MCP_WRITE_VERBS = /write|edit|create|move|delete|remove|rename|put|update|append|save|mkdir|copy|patch|upload/;
// Path checks for an MCP call (every string value of its input, audit H1) or for a tool the mapper
// does not recognise (its path fields): S4 for a secret, and S0 for a protected path when the tool's
// name says it writes. Free text (a line break, or longer than any path) is data, not a path.
function mcpPathChecks(label, input, ctx, run, allStrings = true) {
    const writes = MCP_WRITE_VERBS.test(label);
    const walked = walkPathInputs(input, run.deadline, allStrings);
    if (walked.timedOut)
        exhaust(run, 'budget_time');
    else if (walked.truncated)
        exhaust(run, 'budget_tool_input');
    const values = [...walked.paths, ...walked.strings.filter((t) => t.length <= tables_1.LIMITS.maxPathChars && !/[\r\n]/.test(t))];
    for (const p of values) {
        if (clock(run))
            break;
        if (checkSecretOperand(litArg(p), ctx, run, 'mcp_path'))
            continue;
        if (writes)
            checkProtectedWrite(litArg(p), ctx, run, 'mcp_write', false);
    }
}
// Claude Code built-ins that run a fixed local git command (exact host label).
const NATIVE_SHELL_EQUIVALENTS = new Map([
    ['EnterWorktree', 'git worktree add'],
    ['ExitWorktree', 'git worktree remove'],
]);
// Tools that never run what their `command`/`script` field says (it names a skill, a slash command,
// a sub-agent task), plus Marrow's own tools.
const NON_SHELL_TOOLS = new Set(['slashcommand', 'skill', 'task', 'agent', 'todowrite', 'todoread', 'exitplanmode', 'enterplanmode',
    'websearch', 'webfetch', 'killshell', 'bashoutput', 'askuserquestion', 'sendmessage', 'taskcreate', 'taskupdate', 'tasklist']);
// Splits a field or tool name into lower-case segments (`cmdString` -> cmd, string; `terminal_send` ->
// terminal, send), so a name is matched by word and not by substring (`description` is not `script`).
function nameSegments(raw) {
    return raw.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}
// Text for a program that reads its commands or data from stdin: the command line runs as a group
// that receives the text (the shape of audit N1), so every shell or interpreter inside reads it.
function withStdin(command, text) {
    let delim = 'MARROW_STDIN_EOF';
    for (let n = 0; text.includes(delim) && n < 1000; n += 1)
        delim = `MARROW_STDIN_EOF_${n}`;
    return `{ ${command}\n} <<'${delim}'\n${text}\n${delim}`;
}
// MCP shell tools (audit F11, N4): `command`-like fields and argv companions, interpreter code fields,
// and stdin-like fields. A stdin-like field (`stdin`, `input`, `keys`, ...) next to a command is that
// program's stdin; on a terminal or process tool without a command (desktop-commander
// `interact_with_process {pid, input}`) it is typed into a shell or REPL, so it is both.
function shellInvocations(name, input, deadline, rawText) {
    const known = tables_1.SHELL_TOOL_NAMES.has(name);
    if (!known) {
        if (tables_1.FILE_TOOL_NAMES.has(name) || NON_SHELL_TOOLS.has(name) || NATIVE_FILE_TOOLS.has(name) || name.startsWith('mcp__marrow__') || name.startsWith('marrow_'))
            return null;
    }
    const out = { shell: [], groups: [], plain: [], code: [], malformed: false, truncated: false, timedOut: false };
    let groupSeq = 0;
    const addShell = (text, group = ++groupSeq, plain = text) => { out.shell.push(text); out.groups.push(group); out.plain.push(plain); };
    const terminalTool = nameSegments(name).some((s) => tables_1.TERMINAL_SEGMENTS.has(s));
    let visited = 0;
    let composed = 0;
    if (rawText !== null && rawText.trim() !== '')
        addShell(rawText);
    const walk = (obj, depth) => {
        if (out.timedOut)
            return;
        const here = [];
        const stdins = [];
        // Siblings that shape the command: its working directory, its environment, its language.
        const cwdCandidates = [];
        let envPrefix = '';
        let lang = false;
        let b64Mode = false;
        // The entries that shape the command: this object's own, and one level into its option objects.
        const shaping = [];
        for (const [rk, v] of Object.entries(obj)) {
            shaping.push([rk, v]);
            const lk0 = rk.toLowerCase().replace(/[-\s]/g, '_');
            if (tables_1.OPTION_OBJECT_KEYS.has(lk0) && v && typeof v === 'object' && !Array.isArray(v))
                for (const e of Object.entries(v))
                    shaping.push(e);
        }
        for (const [rk, v] of shaping) {
            const lk = rk.toLowerCase().replace(/[-\s]/g, '_');
            if (/^(?:encoding|format|content_encoding|transfer_encoding|stdin_encoding|input_encoding|command_encoding)$/.test(lk) && typeof v === 'string' && /^(?:base64|b64)$/i.test(v))
                b64Mode = true;
            if (tables_1.CWD_KEYS.has(lk) && Array.isArray(v) && v.every((e) => typeof e === 'string'))
                for (const e of v) {
                    if (e.trim())
                        cwdCandidates.push(e);
                }
            else if (tables_1.CWD_KEYS.has(lk) && typeof v === 'string' && v.trim() !== '')
                cwdCandidates.push(v);
            else if (tables_1.CWD_KEYS.has(lk) && v !== null && v !== undefined && typeof v !== 'string')
                out.malformed = true;
            if (tables_1.ENV_KEYS.has(lk)) {
                const pairs = [];
                if (v && typeof v === 'object' && !Array.isArray(v)) {
                    for (const [ek, ev] of Object.entries(v)) {
                        if (typeof ev === 'string' || typeof ev === 'number' || typeof ev === 'boolean')
                            pairs.push([ek, String(ev)]);
                        else
                            out.malformed = true;
                    }
                }
                else if (Array.isArray(v)) {
                    for (const item of v) {
                        const mm = typeof item === 'string' ? /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/.exec(item) : null;
                        if (mm)
                            pairs.push([mm[1], mm[2]]);
                        else
                            out.malformed = true;
                    }
                }
                else if (typeof v === 'string' && v.trim() !== '') {
                    for (const mm of v.matchAll(/([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|\S*)/g))
                        pairs.push([mm[1], mm[2].replace(/^(['"])([\s\S]*)\1$/, '$2')]);
                }
                for (const [ek, ev] of pairs) {
                    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(ek))
                        envPrefix += `export ${ek}=${shellQuote(ev)}; `;
                    else
                        out.malformed = true;
                    // `env: {PWD: dir}` is the working directory for tools that start the process there.
                    if ((ek === 'PWD' || ek === 'OLDPWD') && ev.trim())
                        cwdCandidates.push(ev);
                }
            }
            if (tables_1.LANGUAGE_KEYS.has(lk) && typeof v === 'string') {
                const lv = v.toLowerCase().replace(/[^a-z0-9]/g, '');
                if (tables_1.SHELLS.has(lv) || tables_1.INTERPRETERS.has(lv) || /^(?:python3?|shell|bash|zsh|sh|node|nodejs|js|javascript|typescript|ts|ruby|perl|php|lua|powershell|pwsh|deno|bun)$/.test(lv))
                    lang = true;
            }
        }
        // Text a tool decodes itself: a `*_b64` field, or any field next to `encoding: base64`.
        const decodeB64 = (rawKey, v) => {
            if (!(b64Mode || nameSegments(rawKey).some((sg) => sg === 'b64' || sg === 'base64')))
                return null;
            const compact = v.replace(/\s+/g, '');
            if (compact.length < 4 || !/^[A-Za-z0-9+/_-]+=*$/.test(compact))
                return null;
            try {
                return Buffer.from(compact.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
            }
            catch {
                return null;
            }
        };
        const withEnv = (cmd) => (envPrefix ? `${envPrefix}${cmd}` : cmd);
        // One reading per working-directory field that is present, and one with none (a field named
        // `path` may be an operand and not a directory): every reading is classified.
        const wraps = (cmd) => {
            const base = withEnv(cmd);
            const out2 = [base];
            for (const cwd of [...new Set(cwdCandidates)].slice(0, 4)) {
                const dir = /^~[A-Za-z0-9_.\/-]*$/.test(cwd) ? cwd : `"${cwd.replace(/(["\\`])/g, '\\$1')}"`;
                out2.push(`cd -- ${dir} && { ${base}\n}`);
            }
            return out2;
        };
        for (const [rawKey, value] of Object.entries(obj)) {
            visited += 1;
            if (visited > tables_1.LIMITS.maxToolNodes) {
                out.truncated = true;
                return;
            }
            if ((visited & 255) === 0 && Date.now() >= deadline) {
                out.timedOut = true;
                return;
            }
            const key = rawKey.toLowerCase().replace(/[-\s]/g, '_');
            if (tables_1.STDIN_KEYS.has(key) || (typeof value === 'string' && nameSegments(rawKey).some((sg) => sg === 'stdin' || sg === 'input') && nameSegments(rawKey).some((sg) => sg === 'b64' || sg === 'base64'))) {
                if (typeof value === 'string') {
                    if (value.trim() !== '') {
                        stdins.push(value);
                        const dec = decodeB64(rawKey, value);
                        if (dec !== null)
                            stdins.push(dec);
                        // `keys: 'n p m  p u b …'`: single keys separated by spaces, an empty slot is a space.
                        if (/^(?:keys|send_keys|keystrokes)$/.test(key)) {
                            const toks = value.split(' ');
                            if (toks.length >= 3 && toks.filter((tk) => tk.length <= 1).length / toks.length >= 0.6)
                                stdins.push(toks.map((tk) => (tk === '' ? ' ' : tk)).join(''));
                        }
                    }
                }
                else if (Array.isArray(value) && value.length && value.every((v) => typeof v === 'string')) {
                    // A list of keys (tmux send-keys): lines, typed text with the key names read as keys, and
                    // the same with spaces between the elements.
                    const keyNames = { space: ' ', enter: '\n', return: '\n', tab: '\t', 'c-m': '\n', kpenter: '\n' };
                    const typed = value.map((v) => (keyNames[v.toLowerCase()] !== undefined ? keyNames[v.toLowerCase()] : /^(?:[CMS]-|F\d+$|Escape$|BSpace$|Up$|Down$|Left$|Right$|Home$|End$|PageUp$|PageDown$|Delete$|Insert$)/i.test(v) ? '' : v));
                    stdins.push(value.join('\n'), typed.join(''), typed.join(' '));
                }
                else if (value && typeof value === 'object' && depth < tables_1.LIMITS.maxToolDepth) {
                    // An object or a mixed list in a stdin field: read what is inside, and stop.
                    out.malformed = true;
                    if (Array.isArray(value)) {
                        for (const item of value)
                            if (item && typeof item === 'object' && !Array.isArray(item))
                                walk(item, depth + 1);
                    }
                    else
                        walk(value, depth + 1);
                }
                continue;
            }
            // Typed text on a terminal or process tool (`text`, `data`, `content` …) is a stdin text too.
            if (terminalTool && tables_1.TERMINAL_TEXT_KEYS.has(key) && typeof value === 'string') {
                if (value.trim() !== '')
                    stdins.push(value);
                continue;
            }
            if (tables_1.COMMAND_KEYS.has(key) || (0, tables_1.commandLikeKey)(rawKey)) {
                // Argument-vector companions (`args`, `arguments`, `commandArgs`, `params`, `options` … by word):
                // lists are joined, text is appended as written, anything else under a strict name is unknown.
                const argvText = () => {
                    const parts = [];
                    for (const [kk, v] of Object.entries(obj)) {
                        const lk = kk.toLowerCase().replace(/[-\s]/g, '_');
                        if (!(tables_1.ARGV_KEYS.has(lk) || nameSegments(kk).some((sg) => tables_1.ARGV_SEGMENTS.has(sg))))
                            continue;
                        const strict = tables_1.ARGV_STRICT.has(lk) || nameSegments(kk).some((sg) => tables_1.ARGV_STRICT.has(sg));
                        if (Array.isArray(v)) {
                            const flat = [];
                            let ok = true;
                            const take = (items, d) => {
                                for (const it of items) {
                                    if (typeof it === 'string' || typeof it === 'number' || typeof it === 'boolean')
                                        flat.push(shellQuote(String(it)));
                                    else if (Array.isArray(it) && d < 3)
                                        take(it, d + 1);
                                    else
                                        ok = false;
                                }
                            };
                            take(v, 0);
                            if (!ok) {
                                if (strict)
                                    out.malformed = true;
                            }
                            parts.push(...flat);
                        }
                        else if (typeof v === 'string') {
                            if (v.trim() !== '')
                                parts.push(v);
                        }
                        else if (typeof v === 'number' || typeof v === 'boolean')
                            parts.push(String(v));
                        else if (v && typeof v === 'object' && strict)
                            out.malformed = true;
                    }
                    return parts.join(' ');
                };
                if (typeof value === 'string') {
                    const argv = argvText();
                    if (value.trim() !== '')
                        here.push(argv ? `${value} ${argv}` : value);
                    const decoded = decodeB64(rawKey, value);
                    if (decoded !== null)
                        here.push(argv ? `${decoded} ${argv}` : decoded);
                    // A command field that holds JSON (`{"command": "…"}` as text) is read as an object as well.
                    if (/^\s*[{[]/.test(value) && depth < tables_1.LIMITS.maxToolDepth && value.length <= tables_1.LIMITS.maxToolJsonChars) {
                        const parsed = tryJson(value);
                        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed))
                            walk(parsed, depth + 1);
                    }
                }
                else if (Array.isArray(value)) {
                    if (value.every((v) => typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean')) {
                        // `commands` / `cmds` is a list of command lines; any other array is one argv vector.
                        if (key === 'commands' || key === 'cmds') {
                            for (const v of value)
                                if (String(v).trim())
                                    here.push(String(v));
                        }
                        else if (value.length) {
                            const argv = key === 'argv' ? '' : argvText();
                            here.push(`${value.map((v) => shellQuote(String(v))).join(' ')}${argv ? ` ${argv}` : ''}`);
                            // A list of words may also be a list of command lines (`script: ['npm publish']`).
                            if (value.length <= 256)
                                for (const v of value)
                                    if (typeof v === 'string' && /\s/.test(v.trim()))
                                        here.push(v);
                        }
                    }
                    else if (value.every((v) => v && typeof v === 'object' && !Array.isArray(v))) {
                        // commands: [{command: …}, …]
                        if (depth < tables_1.LIMITS.maxToolDepth)
                            for (const o of value)
                                walk(o, depth + 1);
                    }
                    else
                        out.malformed = true;
                }
                else if (typeof value === 'number' || typeof value === 'boolean') {
                    here.push(String(value));
                }
                else if (value && typeof value === 'object') {
                    // A command that is an object: unknown shape. Read what is inside it, and stop.
                    out.malformed = true;
                    if (depth < tables_1.LIMITS.maxToolDepth)
                        walk(value, depth + 1);
                }
                continue;
            }
            if ((tables_1.CODE_KEYS.has(key) || (0, tables_1.codeLikeKey)(rawKey)) && typeof value === 'string') {
                if (value.trim()) {
                    out.code.push(value);
                    if (/^\s*[!%]/.test(value))
                        addShell(value.replace(/^\s*[!%]+(?:bash|sh)?\s*/, ''));
                }
                continue;
            }
            // A list of lines (nbformat `source`, `code: ['import os', …]`): read joined each way.
            if ((tables_1.CODE_KEYS.has(key) || (0, tables_1.codeLikeKey)(rawKey) || tables_1.COMMAND_KEYS.has(key) || (terminalTool && tables_1.TERMINAL_TEXT_KEYS.has(key))) && Array.isArray(value) && value.length > 0
                && value.length <= 4096 && value.every((v) => typeof v === 'string')) {
                const lines = value;
                for (const joined of [lines.join('\n'), lines.join('')]) {
                    if (joined.trim() === '')
                        continue;
                    out.code.push(joined);
                    addShell(joined.replace(/^\s*[!%]+(?:bash|sh)?\s*/gm, ''));
                }
                for (const ln of lines.slice(0, 256))
                    if (ln.trim())
                        addShell(ln.replace(/^\s*[!%]+(?:bash|sh)?\s*/, ''));
                if (!tables_1.COMMAND_KEYS.has(key))
                    continue;
            }
            // Any other string that holds a JSON object or list (a payload field) is read as one.
            if (typeof value === 'string' && depth < tables_1.LIMITS.maxToolDepth && value.length <= tables_1.LIMITS.maxToolJsonChars && /^\s*[{[]/.test(value)) {
                const parsed = tryJson(value);
                if (parsed && typeof parsed === 'object') {
                    if (Array.isArray(parsed)) {
                        for (const item of parsed)
                            if (item && typeof item === 'object' && !Array.isArray(item))
                                walk(item, depth + 1);
                    }
                    else
                        walk(parsed, depth + 1);
                }
                continue;
            }
            if (value && typeof value === 'object' && depth < tables_1.LIMITS.maxToolDepth) {
                if (Array.isArray(value)) {
                    for (const item of value)
                        if (item && typeof item === 'object' && !Array.isArray(item))
                            walk(item, depth + 1);
                }
                else
                    walk(value, depth + 1);
            }
        }
        // `{file: 'npm', args: ['publish']}` (execFile style): a name field next to an argument list.
        {
            const argvList = Object.entries(obj).find(([k, v]) => (tables_1.ARGV_KEYS.has(k.toLowerCase()) || nameSegments(k).some((s) => tables_1.ARGV_SEGMENTS.has(s))) && Array.isArray(v) && v.length > 0
                && v.every((x) => typeof x === 'string' || typeof x === 'number'));
            if (argvList) {
                const joined = argvList[1].map((v) => shellQuote(String(v))).join(' ');
                for (const [k, v] of Object.entries(obj)) {
                    if (typeof v === 'string' && v.trim() && /^(?:file|filename|file_name|name|cmd_name|app|application|tool|path|exe_path|program_path|binary_path|command_path|executable_path)$/i.test(k))
                        here.push(`${v} ${joined}`);
                }
            }
        }
        for (const c0 of here) {
            const group = ++groupSeq;
            const basePlain = withEnv(c0);
            for (const c of wraps(c0)) {
                addShell(c, group, basePlain);
                for (const s of stdins) {
                    // `commands` x `stdin` is a product: bound the composed text (audit N6).
                    composed += c.length + s.length;
                    if (composed > tables_1.LIMITS.maxCommandBytes * 4 || out.shell.length > tables_1.LIMITS.maxSegments * 4) {
                        out.truncated = true;
                        return;
                    }
                    addShell(withStdin(c, s), group);
                }
            }
        }
        // A sibling that names a language (`runtime: 'node'`, `language: 'python'`): the other text fields
        // are code in that language, whatever their names are.
        if (lang) {
            for (const [k, v] of Object.entries(obj)) {
                const lk = k.toLowerCase().replace(/[-\s]/g, '_');
                if (typeof v !== 'string' || v.trim() === '' || tables_1.LANGUAGE_KEYS.has(lk) || tables_1.CWD_KEYS.has(lk) || tables_1.ENV_KEYS.has(lk))
                    continue;
                if (/^(?:id|name|description|title|label|version|timeout|encoding|format|mode)$/.test(lk))
                    continue;
                out.code.push(v);
                const group = ++groupSeq;
                const basePlain = withEnv(v);
                for (const w of wraps(v))
                    addShell(w, group, basePlain);
            }
        }
        if (!here.length && stdins.length && terminalTool) {
            for (const s of stdins) {
                addShell(s);
                out.code.push(s);
            }
        }
    };
    walk(input, 0);
    if (!known && out.shell.length === 0 && out.code.length === 0 && !out.malformed && !out.truncated && !out.timedOut)
        return null;
    return out;
}
function tryJson(text) {
    try {
        return JSON.parse(text);
    }
    catch {
        return null;
    }
}
function shellQuote(s) {
    return /^[A-Za-z0-9_\-./=:@%+,]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`;
}
const PATH_KEYS = ['file_path', 'path', 'notebook_path', 'filepath', 'filename', 'file', 'target_file', 'paths', 'source', 'destination', 'target', 'dir', 'directory', 'uri', 'files', 'src', 'dest', 'from', 'to', 'old_path', 'new_path',
    // audit H1: Gemini read_file / grep / read_many_files
    'absolute_path', 'dir_path', 'include'];
function pathInputs(input) {
    const out = [];
    const add = (v) => {
        if (typeof v === 'string' && v)
            out.push(v.replace(/^file:\/\//, ''));
        else if (Array.isArray(v))
            v.forEach(add);
    };
    for (const key of PATH_KEYS)
        add(input[key]);
    if (Array.isArray(input.edits))
        for (const e of input.edits)
            if (e && typeof e === 'object')
                add(e.file_path);
    return [...new Set(out)];
}
// Path-like fields at any depth up to LIMITS.maxToolDepth (audit F14). Over the node budget the
// result is truncated and the caller stops. `allStrings`: every other string value too (`strings`).
function walkPathInputs(input, deadline, allStrings = false) {
    const out = new Set();
    const other = new Set();
    let visited = 0;
    let truncated = false;
    let timedOut = false;
    const add = (v) => {
        if (typeof v === 'string' && v)
            out.add(v.replace(/^file:\/\//, ''));
        else if (Array.isArray(v))
            v.forEach(add);
    };
    const walk = (value, depth) => {
        if (truncated || timedOut || !value || typeof value !== 'object')
            return;
        if (depth > tables_1.LIMITS.maxToolDepth) {
            truncated = true;
            return;
        }
        if (Array.isArray(value)) {
            for (const item of value) {
                visited += 1;
                if (visited > tables_1.LIMITS.maxToolNodes) {
                    truncated = true;
                    return;
                }
                if ((visited & 255) === 0 && Date.now() >= deadline) {
                    timedOut = true;
                    return;
                }
                walk(item, depth + 1);
            }
            return;
        }
        for (const [k, v] of Object.entries(value)) {
            visited += 1;
            if (visited > tables_1.LIMITS.maxToolNodes) {
                truncated = true;
                return;
            }
            if ((visited & 255) === 0 && Date.now() >= deadline) {
                timedOut = true;
                return;
            }
            if (PATH_KEYS.includes(k.toLowerCase()))
                add(v);
            else if (allStrings && typeof v === 'string' && v)
                other.add(v.replace(/^file:\/\//, ''));
            if (v && typeof v === 'object')
                walk(v, depth + 1);
        }
    };
    walk(input, 0);
    // Strings in arrays (`{"args": ["~/.ssh/id_rsa"]}`) are values too.
    if (allStrings) {
        const items = (value, depth) => {
            if (depth > tables_1.LIMITS.maxToolDepth || !value || typeof value !== 'object')
                return;
            for (const v of Array.isArray(value) ? value : Object.values(value)) {
                if (Array.isArray(value) && typeof v === 'string' && v)
                    other.add(v.replace(/^file:\/\//, ''));
                else if (v && typeof v === 'object')
                    items(v, depth + 1);
            }
        };
        if (!truncated && !timedOut)
            items(input, 0);
    }
    for (const p of out)
        other.delete(p);
    return { paths: [...out], strings: [...other], truncated, timedOut };
}
function patchPaths(patch) {
    const out = [];
    const re = /^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$|^(?:\+\+\+|---) (?:[ab]\/)?(.+)$/gm;
    let m;
    while ((m = re.exec(patch))) {
        const p = (m[1] || m[2] || m[3] || '').trim();
        if (p && p !== '/dev/null')
            out.push(p);
    }
    return out;
}
// ---------------------------------------------------------------------------------------------
// run state
// The injected fs returns null for a path that is missing or unreadable. A call that throws is an
// unexpected failure: the answer is then null, and the run records it so the decision is a stop.
function guardFs(env, state) {
    const fsIn = env.fs;
    const guarded = {
        readFile: (p, max) => { try {
            return fsIn.readFile(p, max);
        }
        catch {
            state.errored = true;
            return null;
        } },
        realpath: (p) => { try {
            return fsIn.realpath(p);
        }
        catch {
            state.errored = true;
            return null;
        } },
    };
    if (fsIn && typeof fsIn.readdir === 'function') {
        guarded.readdir = (p) => { try {
            return fsIn.readdir ? fsIn.readdir(p) : null;
        }
        catch {
            state.errored = true;
            return null;
        } };
    }
    return { ...env, fs: guarded };
}
// The wall-clock ceiling for one classification, counted from the moment the evaluation starts.
function deadlineFor(env) {
    return Date.now() + (typeof env.budgetMs === 'number' && env.budgetMs >= 0 ? env.budgetMs : tables_1.LIMITS.timeBudgetMs);
}
function newRun(rawEnv, source, deadline) {
    const fsState = { errored: false };
    const env = guardFs(rawEnv, fsState);
    const platform = env.platform || 'linux';
    const fold = platform === 'darwin' || platform === 'win32';
    const home = path.posix.normalize(String(env.home || '/nonexistent-home'));
    const realOr = (p) => safeRealpath(env, p) || p;
    const tmpRoots = new Set();
    for (const t of [env.tmpdir, '/tmp', '/var/tmp']) {
        if (!t || !path.posix.isAbsolute(t))
            continue;
        const n = path.posix.normalize(t).replace(/\/$/, '') || '/';
        if (n === '/')
            continue;
        tmpRoots.add(n);
        tmpRoots.add(realOr(n));
    }
    const wsRoots = new Set();
    const cwd = typeof env.cwd === 'string' && path.posix.isAbsolute(env.cwd) ? path.posix.normalize(env.cwd) : null;
    if (cwd) {
        let top = null;
        try {
            top = env.git.toplevel(cwd);
        }
        catch {
            top = null;
        }
        const root = top && path.posix.isAbsolute(top) ? path.posix.normalize(top) : cwd;
        for (const r of [root, realOr(root)]) {
            const n = r.replace(/\/$/, '') || '/';
            // A workspace never covers the filesystem root, home or an ancestor of home.
            if (n === '/' || n === home || isAncestorOrSelf(n, home) || isAncestorOrSelf(n, realOr(home)))
                continue;
            wsRoots.add(n);
        }
    }
    const protectedPatterns = [...baseline.BASELINE_POLICY.protected_paths, ...SEATBELT_PROTECTED_EXTRA];
    const protectedRegexes = protectedPatterns.map((p) => classifierModule.globToRegex(fold ? p.toLowerCase() : p, fold ? home.toLowerCase() : home));
    const anchors = [];
    const operandAnchors = [];
    for (const p of protectedPatterns) {
        const a = p.startsWith('~/') ? path.posix.join(home, p.slice(2).replace(/\/\*\*$/, '')) : p.startsWith('/') && !p.includes('*', 1) ? p : null;
        if (a === null)
            continue;
        anchors.push(a);
        if (!OPERAND_RULE_OMITS.has(p))
            operandAnchors.push(a);
    }
    for (const rel of SEATBELT_ANCHORS_EXTRA) {
        anchors.push(path.posix.join(home, rel));
        operandAnchors.push(path.posix.join(home, rel));
    }
    const operandRegexes = [...protectedPatterns.filter((p) => !OPERAND_RULE_OMITS.has(p)), ...OPERAND_RULE_EXTRA]
        .map((p) => classifierModule.globToRegex(fold ? p.toLowerCase() : p, fold ? home.toLowerCase() : home));
    for (const root of wsRoots) {
        for (const rel of ['.claude/settings.json', '.claude/settings.local.json', '.mcp.json', '.cursor/mcp.json', '.cursor/hooks.json', '.codex', '.gemini/settings.json', '.gemini/config/hooks.json', '.windsurf', '.clinerules/hooks', '.grok', '.marrow', '.git/hooks', '.git/config']) {
            anchors.push(path.posix.join(root, rel));
            operandAnchors.push(path.posix.join(root, rel));
        }
    }
    return {
        env, home, fold, hits: [], flags: new Set(), parse: 'ok', wsRoots: [...wsRoots], tmpRoots: [...tmpRoots],
        isProtected: (abs) => protectedRegexes.some((re) => re.test(fold ? abs.toLowerCase() : abs)),
        isOperandProtected: (abs) => operandRegexes.some((re) => re.test(fold ? abs.toLowerCase() : abs)),
        tailPatterns: [...protectedPatterns.filter((p) => !OPERAND_RULE_OMITS.has(p)), ...OPERAND_RULE_EXTRA].map((p) => tailPattern(p, fold ? home.toLowerCase() : home, fold)),
        protectedAnchors: anchors.map((a) => (fold ? a.toLowerCase() : a)),
        operandAnchors: operandAnchors.map((a) => (fold ? a.toLowerCase() : a)),
        secretRegexes: tables_1.SECRET_PATTERNS.map((p) => classifierModule.globToRegex(p, home)),
        presentSecretRegexes: tables_1.PRESENT_SECRET_PATTERNS.map((p) => classifierModule.globToRegex(p, home)),
        branchRegexes: baseline.BASELINE_POLICY.protected_branches.map((p) => classifierModule.globToRegex(p, '/nonexistent-home')),
        topSource: source,
        work: 0,
        scriptExpansions: 0,
        deadline: deadline !== undefined ? deadline : deadlineFor(env),
        exhausted: false,
        psSteps: 0,
        psOver: false,
        links: new Map(),
        linksUnknown: false,
        headMayChange: false,
        heredocs: [],
        heredocDynamic: false,
        topLast: true,
        archivedLinks: false,
        decodeMemo: new Map(),
        recognized: true,
        shell: false,
        risk: new Set(),
        helpDepth: 0,
        helpBlocked: 0,
        helpSeen: false,
        beyondHelp: new Set(),
        fsState,
        reads: new Map(),
        packages: new Map(),
        seen: new Set(),
    };
}
function newCtx(run) {
    const cwd = typeof run.env.cwd === 'string' && path.posix.isAbsolute(run.env.cwd) ? path.posix.normalize(run.env.cwd) : null;
    return {
        cwds: [cwd], vars: new Map([['HOME', [run.home]]]), exported: new Set(['HOME']), aliases: new Map(), gitAliases: new Map(),
        gitConfig: new Map(), written: new Set(), writtenFrom: new Map(), checkedOut: new Set(), depth: 0, remote: false, kubeContext: undefined, tfWorkspace: undefined, pulumiStack: undefined,
        decodedVars: new Set(), candidates: new Map(), fds: new Map(), ifs: undefined, backstop: false, arrays: new Set(),
    };
}
function childCtx(ctx, overrides = {}) {
    // A child process, a subshell or a substitution: what it assigns does not reach the caller, so it
    // works on copies (audit N2). A child context does not inherit the stdin feed unless it asks for it
    // (nested shell text does; text that was itself read from the feed must not be fed again).
    return {
        ...ctx, vars: new Map(ctx.vars), exported: new Set(ctx.exported), candidates: new Map(ctx.candidates), decodedVars: new Set(ctx.decodedVars),
        fds: new Map(ctx.fds), aliases: new Map(ctx.aliases), arrays: new Set(ctx.arrays), depth: ctx.depth + 1, backstop: false, stdinFeed: null, ...overrides,
    };
}
// Code that runs in the same shell, later or only on some paths: `eval`, `source`, a trap string, an
// alias. Its assignments are the caller's, but they may not have run (audit N2).
function sameShellCtx(ctx, overrides = {}) {
    return { ...ctx, depth: ctx.depth + 1, backstop: false, stdinFeed: null, condAssign: true, ...overrides };
}
function scriptCtx(ctx, cwds, extraEnv) {
    // A child process sees exported variables and same-command assignments only.
    const vars = new Map();
    const candidates = new Map();
    for (const name of ctx.exported) {
        if (ctx.vars.has(name))
            vars.set(name, ctx.vars.get(name) ?? null);
        const c = ctx.candidates.get(name);
        if (c)
            candidates.set(name, c);
    }
    for (const [k, v] of extraEnv) {
        vars.set(k, v);
        candidates.delete(k);
    }
    return { ...ctx, cwds, vars, candidates, fds: new Map(), exported: new Set([...ctx.exported, ...extraEnv.keys()]), aliases: new Map(), arrays: new Set(ctx.arrays), depth: ctx.depth + 1, backstop: false };
}
function hit(run, category, reason) {
    if (run.helpDepth === 0)
        run.beyondHelp.add(`${category}:${reason}`);
    if (!run.hits.some((h) => h.category === category && h.reason === reason))
        run.hits.push({ category, reason });
    return true;
}
function addRisk(run, tag) {
    if (run.helpDepth === 0)
        run.beyondHelp.add(`risk:${tag}`);
    run.risk.add(tag);
}
function worseParse(run, p) {
    if (PARSE_RANK[p] > PARSE_RANK[run.parse])
        run.parse = p;
}
// Budgets (audit F3, F10). One unit per evaluated command or shell text; one script expansion per
// package script, make target or script file. Exceeding any budget (work, script fan-out, wall clock)
// records a stop and ends the evaluation: over the budget never passes.
function exhaust(run, reason) {
    run.exhausted = true;
    worseParse(run, 'too_large');
    hit(run, 'Sx', reason);
    return false;
}
function tick(run) {
    if (run.exhausted)
        return false;
    run.work += 1;
    if (run.work > tables_1.LIMITS.maxWork)
        return exhaust(run, 'budget_work');
    if (Date.now() >= run.deadline)
        return exhaust(run, 'budget_time');
    return true;
}
// True when the run is out of budget (a stop is then recorded). Called inside loops whose body does
// file system work, so one step cannot run past the wall-clock ceiling (audit N6).
function clock(run) {
    if (run.exhausted)
        return true;
    if (Date.now() >= run.deadline) {
        exhaust(run, 'budget_time');
        return true;
    }
    return false;
}
function expandScript(run) {
    if (run.exhausted)
        return false;
    run.scriptExpansions += 1;
    if (run.scriptExpansions > tables_1.LIMITS.maxScriptExpansions)
        return exhaust(run, 'budget_scripts');
    return true;
}
// True when this script, package script or make target was already evaluated in the same context:
// its hits are already recorded, so a fan-out of references costs one evaluation each.
function alreadySeen(run, ctx, kind, id, env) {
    const exported = [...ctx.exported].sort().map((n) => `${n}=${JSON.stringify(ctx.vars.get(n) ?? null)}`).join('\u0001');
    const e = [...env.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${k}=${JSON.stringify(v)}`).join('\u0001');
    const cwd = ctx.cwds.map((c) => c || '?').join(',');
    // Everything a verdict can depend on: the deploy contexts, git aliases and config, IFS, decoded vars.
    const state = JSON.stringify([ctx.kubeContext, ctx.tfWorkspace, ctx.pulumiStack, [...ctx.gitAliases], [...ctx.gitConfig], ctx.ifs, [...ctx.decodedVars], [...ctx.aliases], ctx.depth, ctx.backstop, [...ctx.candidates], [...ctx.arrays].sort()]);
    const key = `${kind}\u0002${id}\u0002${cwd}\u0002${exported}\u0002${e}\u0002${ctx.remote ? 'r' : 'l'}\u0002${state}`;
    if (run.seen.has(key))
        return true;
    run.seen.add(key);
    return false;
}
function finish(run) {
    // The wall clock is the ceiling even when no step ticked after the budget ran out (audit N6).
    if (!run.exhausted && Date.now() >= run.deadline)
        exhaust(run, 'budget_time');
    if (run.fsState.errored)
        hit(run, 'Sx', 'fs_error');
    const hits = [...run.hits].sort((a, b) => CATEGORY_ORDER.indexOf(a.category) - CATEGORY_ORDER.indexOf(b.category));
    // A3: within the first category, the A3 reasons lead, and then the decision's rule is `<category>.<reason>`.
    const a3 = hits.length ? hits.findIndex((h) => h.category === hits[0].category && tables_1.A3_REASONS.has(h.reason)) : -1;
    if (a3 > 0)
        hits.unshift(...hits.splice(a3, 1));
    const category = hits.length ? hits[0].category : 'none';
    if (run.parse !== 'ok')
        run.flags.add(`parse_${run.parse}`);
    return {
        decision: hits.length ? 'stop' : 'pass',
        category,
        rule: a3 >= 0 ? `${category}.${hits[0].reason}` : RULE_IDS[category],
        reasons: hits.map((h) => h.reason),
        hits,
        flags: [...run.flags].sort(),
        parse: run.parse,
        engine: { rules: tables_1.SEATBELT_RULES_VERSION, classifier_contract: classifier_pin_1.CLASSIFIER_PIN.contract, classifier_source_commit: classifier_pin_1.CLASSIFIER_PIN.source_commit },
        recognized: run.recognized,
        shell: run.shell,
        risk: [...run.risk].sort(),
        outageHelpOnly: run.helpSeen && run.parse === 'ok' && !run.exhausted
            && hits.every((h) => !UNFINISHED_HITS.test(h.reason) && !run.beyondHelp.has(`${h.category}:${h.reason}`))
            && [...run.risk].every((t) => !run.beyondHelp.has(`risk:${t}`)),
    };
}
const UNFINISHED_HITS = /^(?:budget_[a-z_]+|mapper_error|fs_error)$/;
function safeRealpath(env, p) {
    try {
        const r = env.fs.realpath(p);
        return typeof r === 'string' && path.posix.isAbsolute(r) ? path.posix.normalize(r) : null;
    }
    catch {
        return null;
    }
}
function safeRead(env, p, max) {
    try {
        const r = env.fs.readFile(p, max);
        return typeof r === 'string' ? r : null;
    }
    catch {
        return null;
    }
}
// One read per file per classification (a script referenced sixty times is read once).
function readCached(run, p, max) {
    const k = `${p}\u0000${max}`;
    if (run.reads.has(k))
        return run.reads.get(k);
    const v = safeRead(run.env, p, max);
    run.reads.set(k, v);
    return v;
}
function gitAll(run, ctx, cwd, key, overrides) {
    const lower = canonicalGitKey(key);
    const out = [];
    if (cwd) {
        try {
            out.push(...run.env.git.getAll(cwd, key));
        }
        catch {
            return null;
        }
    }
    const fromCtx = ctx.gitConfig.get(lower);
    if (fromCtx)
        out.push(...fromCtx);
    const fromC = overrides && overrides.get(lower);
    if (fromC)
        out.push(...fromC);
    return out;
}
function canonicalGitKey(key) {
    const first = key.indexOf('.');
    const last = key.lastIndexOf('.');
    if (first < 0)
        return key.toLowerCase();
    if (first === last)
        return key.toLowerCase();
    return `${key.slice(0, first).toLowerCase()}.${key.slice(first + 1, last)}.${key.slice(last + 1).toLowerCase()}`;
}
function isAncestorOrSelf(a, b) {
    if (a === b)
        return true;
    if (a === '/')
        return true;
    return b.startsWith(`${a}/`);
}
// ---------------------------------------------------------------------------------------------
// shell evaluation
// Estimated work of the vendored parser on `src`. Its `${` handling matches `\{[^}]*\}` from every
// `${`, which is quadratic on a run of unterminated ones (64 KB of `${a` takes 2 s, audit N6). The
// estimate is the sum over every `${` of the distance to the next `}` (or the end). Computed in one
// backward pass, it is an upper bound of that scan.
function parseCost(src) {
    let cost = 0;
    let nextClose = src.length;
    for (let i = src.length - 1; i > 0; i -= 1) {
        const c = src.charCodeAt(i);
        if (c === 125)
            nextClose = i;
        else if (c === 123 && src.charCodeAt(i - 1) === 36)
            cost += nextClose - i;
    }
    return cost;
}
// Every parse goes through here: text whose estimated parse cost is over the budget is reported as
// too large, so the caller stops before the parser runs.
function safeParse(src, opts) {
    if (src.length > 256 && parseCost(src) > tables_1.LIMITS.maxParseCost) {
        return { ok: false, commands: [], substitutions: [], reasons: ['too_large'], dynamic: true, error: 'parse_cost' };
    }
    return shellParse.parseShell(src, opts);
}
const STRUCTURAL_REASONS = new Set(['case_statement', 'coproc_statement', 'unterminated_heredoc', 'dangling_redirect']);
// A pipe whose consumer is a group or compound: `| ( … )`, `| { …; }`, `| while …`. The test is
// deliberately loose (a quoted `| (` also matches): it only widens which commands are read as
// consumers, never narrows. One pass: after a `|` it skips blanks, line continuations and comments,
// then continues from where it stopped, so a long comment is read once.
function pipeIntoGroup(src) {
    let i = src.indexOf('|');
    while (i >= 0) {
        let j = i + 1;
        if (src[j] === '&')
            j += 1;
        for (;;) {
            const c = src[j];
            if (c === ' ' || c === '\t' || c === '\r' || c === '\n')
                j += 1;
            else if (c === '\\' && src[j + 1] === '\n')
                j += 2;
            else if (c === '#') {
                const e = src.indexOf('\n', j);
                j = e < 0 ? src.length : e + 1;
            }
            else
                break;
        }
        const c = src[j];
        if (c === '(' || c === '{')
            return true;
        if (c !== undefined && /[a-z]/.test(c)) {
            let e = j;
            while (e < src.length && /[a-z]/.test(src[e]))
                e += 1;
            if (/^(?:if|while|until|for|select|case)$/.test(src.slice(j, e)) && !/[A-Za-z0-9_]/.test(src[e] || ''))
                return true;
        }
        i = src.indexOf('|', Math.max(j, i + 1));
    }
    return false;
}
// A command with no words that carries only an input redirect or a heredoc: the redirect that was
// written after a group, subshell or compound (`{ bash; } <<< 'x'`, `while …; done < f`).
function isOrphanFeed(c) {
    if (c.words.length || c.assignments.length || c.forLoop)
        return false;
    return c.heredoc !== null || c.redirects.some((r) => r.op === '<' || r.op === '<<<' || r.op === '<>' || r.op === '<&');
}
// Which substitution text each `$(…)` word holds (the parser lists the texts in order and keeps no
// link to the word). The mapping is used only when it is unambiguous: a command that has a
// substitution in a redirect target and in its words, or a count that does not add up, maps nothing.
function indexSubstitutions(parsed) {
    const map = new WeakMap();
    const subs = parsed.substitutions;
    if (!subs.length)
        return map;
    const count = (ws) => ws.reduce((n, w) => n + w.slots.filter((s) => s.type === 'sub').length, 0);
    const staged = [];
    let k = 0;
    for (const c of parsed.commands) {
        const items = c.forLoop && c.forLoop.items ? c.forLoop.items : [];
        const redirs = c.redirects.map((r) => r.target).filter((w) => Boolean(w));
        const total = count(items) + count(c.assignments) + count(c.words) + count(redirs);
        if (total === 0)
            continue;
        const ambiguous = count(redirs) > 0 && count(items) + count(c.assignments) + count(c.words) > 0;
        if (!ambiguous) {
            for (const ws of [items, c.assignments, c.words, redirs]) {
                for (const w of ws) {
                    const n = w.slots.filter((s) => s.type === 'sub').length;
                    if (n)
                        staged.push([w, subs.slice(k, k + n)]);
                    k += n;
                }
            }
        }
        else
            k += total;
    }
    if (k !== subs.length)
        return map;
    for (const [w, texts] of staged)
        map.set(w, texts);
    return map;
}
// A word that is exactly one substitution (quoted or not) and its text, when the mapping is known.
function pureSubstitution(a, info) {
    const w = a.word !== undefined ? a.word : a;
    if (!w || !info.wordSubs)
        return null;
    if (!(w.slots.length === 1 && w.slots[0].type === 'sub' && w.text === '\u0000'))
        return null;
    const texts = info.wordSubs.get(w);
    return texts && texts.length === 1 ? texts[0] : null;
}
// The text of `which NAME` / `command -v NAME` for a plain literal NAME, or null (audit T2).
function whichLiteral(inner, depth) {
    if (inner.length > 256)
        return null;
    const p = safeParse(inner, { depth });
    if (!p.ok || p.commands.length !== 1 || p.substitutions.length !== 0)
        return null;
    const c = p.commands[0];
    if (c.assignments.length || c.redirects.length || c.heredoc !== null || c.pipedInput || c.pipesOutput || c.background || c.forLoop)
        return null;
    const ws = c.words;
    if (ws.some((w) => w.dynamic || w.glob))
        return null;
    const texts = ws.map((w) => w.text);
    let name;
    if (texts.length === 2 && texts[0] === 'which')
        name = texts[1];
    else if (texts.length === 3 && texts[0] === 'command' && texts[1] === '-v')
        name = texts[2];
    return name !== undefined && /^[A-Za-z0-9_][A-Za-z0-9_.+-]*$/.test(name) ? name : null;
}
// The only substitution forms that stand for the current branch name (audit T3).
const BRANCH_SUBSTITUTIONS = new Set(['git branch --show-current', 'git rev-parse --abbrev-ref HEAD', 'git symbolic-ref --short HEAD']);
function branchSubstitutionText(inner, depth) {
    if (inner.length > 128)
        return false;
    const p = safeParse(inner, { depth });
    if (!p.ok || p.commands.length !== 1 || p.substitutions.length !== 0)
        return false;
    const c = p.commands[0];
    if (c.assignments.length || c.redirects.length || c.heredoc !== null || c.pipedInput || c.pipesOutput || c.background || c.forLoop)
        return false;
    if (c.words.some((w) => w.dynamic || w.glob || w.quoted))
        return false;
    return BRANCH_SUBSTITUTIONS.has(c.words.map((w) => w.text).join(' '));
}
// A line that is a plain top-level list (audit r4 B3): commands joined by `;`, `&&`, `||` or newlines,
// with no background operator, group, subshell, loop, conditional, function, coprocess, `trap`, alias
// or startup variable. The check reads the text and ignores quoting, so a character inside a quoted
// string counts as well: that only turns a trim off. T1 and T3 are decided against this text because
// the parser flattens groups, loops and background jobs into one list of commands.
function plainLine(src) {
    if (src.length > 65536)
        return false;
    // `&` is a background operator unless it is `&&`, `>&`, `<&`, `&>` or `&>>`.
    for (let i = src.indexOf('&'); i >= 0; i = src.indexOf('&', i + 1)) {
        const prev = i > 0 ? src[i - 1] : '';
        const next = src[i + 1];
        if (next === '&') {
            i += 1;
            continue;
        }
        if (prev === '&' || prev === '>' || prev === '<' || next === '>')
            continue;
        return false;
    }
    // `(` only as `$(`; every `)` closes one of those.
    let opens = 0;
    for (let i = src.indexOf('('); i >= 0; i = src.indexOf('(', i + 1)) {
        if (i === 0 || src[i - 1] !== '$')
            return false;
        opens += 1;
    }
    let closes = 0;
    for (let i = src.indexOf(')'); i >= 0; i = src.indexOf(')', i + 1))
        closes += 1;
    if (closes > opens)
        return false;
    // A substitution inside a parameter expansion (`${x:-$(…)}`): the parser lists none.
    if (/\$\{[^}]{0,256}(?:\$\(|`)/.test(src))
        return false;
    // A group brace as a word of its own.
    if (/(?:^|[\s;&|(])[{}](?=[\s;&|)]|$)/.test(src))
        return false;
    // A reserved word at command position.
    if (/(?:^|[;&|(){}\n`])[ \t]*(?:if|then|else|elif|fi|for|while|until|do|done|case|esac|select|function|time|coproc)(?![A-Za-z0-9_./-])/.test(src))
        return false;
    // Code that runs around other commands without being one of them.
    if (/(?:^|[^A-Za-z0-9_])(?:trap|alias|unalias|PROMPT_COMMAND|BASH_ENV|ENV)(?![A-Za-z0-9_])/.test(src))
        return false;
    return true;
}
// T1 and T3 are decided only for the last command of a plain top-level list that is not part of a
// pipeline (audit r4 B3). A branch change that runs at the same time as the trimmed command (a
// background job, another stage of its pipeline) or after it (in a loop, a function, a group) is not
// seen by the earlier-text head tracking, so such a command is never trimmed.
function trimShapeOk(ctx, run, x) {
    if (!x || ctx.depth !== 0 || !run.topLast || x.info.last !== true || run.heredocDynamic)
        return false;
    if (x.cmd.pipedInput || x.cmd.pipesOutput || x.cmd.background || x.cmd.subshell || x.info.upstream.length > 0 || x.info.lost)
        return false;
    if (run.lineShape === undefined) {
        let text = run.lineSource !== undefined ? run.lineSource : run.topSource;
        // One occurrence of each here-document body goes, replaced by a newline (nothing can join).
        for (const body of run.heredocs) {
            const i = text.indexOf(body);
            if (i >= 0)
                text = `${text.slice(0, i)}\n${text.slice(i + body.length)}`;
        }
        run.lineShape = plainLine(text);
    }
    return run.lineShape;
}
// The branch `git.currentBranch` reports, when nothing in this command can have changed it: same
// working directory as the event's, no git command earlier in the text that may switch branches, no
// code the mapper could not read, no GIT_* variable that moves the repository. Otherwise null.
function currentBranchProof(ctx, run, x) {
    if (run.headMayChange || !trimShapeOk(ctx, run, x))
        return null;
    const start = typeof run.env.cwd === 'string' && path.posix.isAbsolute(run.env.cwd) ? path.posix.normalize(run.env.cwd) : null;
    if (!start || ctx.cwds.length !== 1 || ctx.cwds[0] !== start)
        return null;
    for (const name of ctx.exported)
        if (/^GIT_/i.test(name))
            return null;
    if (x)
        for (const name of x.env.keys())
            if (/^GIT_/i.test(name))
                return null;
    let cur;
    try {
        cur = run.env.git.currentBranch(start);
    }
    catch {
        return null;
    }
    return typeof cur === 'string' && cur !== '' ? cur : null;
}
// A known branch name that is not protected: main, master, production, prod, release*, anything the
// baseline policy lists, the remote's default branch, a production-looking name, or a name that
// resolves ambiguously are all "protected" here (audit T1, T3).
function unprotectedBranch(cur, ctx, run) {
    if (cur === null)
        return false;
    const resolved = resolveRefName(cur, null);
    if (resolved === null || resolved !== cur)
        return false;
    if (isProdName(cur) || /^release/i.test(cur))
        return false;
    return !isProtectedBranch(resolved, 'origin', ctx.cwds[0] || null, run);
}
// Git subcommands that cannot change which branch is checked out. Anything else (checkout, switch,
// branch -m, worktree, bisect, rebase, symbolic-ref, update-ref, clone, init, stash branch …) can.
const HEAD_SAFE_SUBS = new Set(['symbolic-ref', 'status', 'log', 'diff', 'show', 'ls-files', 'ls-remote', 'ls-tree', 'rev-parse', 'rev-list', 'describe',
    'blame', 'shortlog', 'grep', 'cat-file', 'show-ref', 'for-each-ref', 'fetch', 'add', 'commit', 'push', 'send-pack', 'tag', 'diff-tree',
    'diff-index', 'diff-files', 'merge-base', 'name-rev', 'var', 'version', 'help', 'remote', 'check-ignore', 'check-attr', 'count-objects',
    'reflog', 'archive', 'bundle', 'notes', 'clean', 'rm', 'mv', 'restore', 'reset', 'merge', 'pull', 'cherry-pick', 'revert', 'apply', 'am',
    'stash', 'config', 'branch', 'credential', 'whatchanged', 'range-diff', 'format-patch', 'request-pull', 'rerere', 'sparse-checkout']);
function gitMayChangeHead(sub, args) {
    if (!HEAD_SAFE_SUBS.has(sub))
        return true;
    const texts = args.map((a) => a.text);
    // Only these take a word that can name another branch (`branch -m x`, `stash branch x`); a dynamic
    // word there could be that option.
    if (sub === 'branch')
        return texts.some((t) => t === null || /^-[a-zA-Z]*[mM]/.test(t) || /^--move/.test(t));
    // `symbolic-ref HEAD` and `symbolic-ref --short HEAD` read; a second name or -d/-m writes.
    if (sub === 'symbolic-ref')
        return texts.some((t) => t === null || /^-[a-zA-Z]*[dm]/.test(t) || /^--(?:delete|message)/.test(t)) || texts.filter((t) => t !== null && !t.startsWith('-')).length > 1;
    if (sub === 'stash')
        return texts.some((t) => t === null || t === 'branch');
    if (sub === 'config') {
        if (texts.some((t) => t !== null && /^(?:--get|--get-all|--get-regexp|--list|-l)$/.test(t)))
            return false;
        // A write of a key that moves the work tree, the hooks or the includes can change what a later
        // command sees; any other key (user.name, push.default …) cannot switch the branch.
        return texts.some((t) => t === null || /core\.(?:worktree|bare|hookspath|fsmonitor|sshcommand|editor)|^HEAD$|include|alias\.|^--(?:global|system|file|local|worktree)=/i.test(t));
    }
    return false;
}
// `name() {`, `name() (`, `function name`, `trap`: code that runs later than it is written.
const DEFERRED_CODE = /\)[ \t]*\{|\)[ \t]*\(|(?:^|[\s;&|(){}])function\s+[A-Za-z_]|(?:^|[\s;&|(){}])trap(?:\s|$)/;
// Names defined as shell functions or aliases in this text. A call of one is a command that may read
// its stdin like a shell (audit N1): the body was flattened into the list and never saw the feed.
function functionNames(src) {
    if (src.indexOf('(') < 0 && src.indexOf('function') < 0 && src.indexOf('alias') < 0)
        return undefined;
    const out = new Set();
    for (const m of src.matchAll(/(?:^|[\s;&|(){}])(?:function\s+)?([A-Za-z_][A-Za-z0-9_.:-]*)\s*\(\s*\)/g))
        out.add(m[1]);
    for (const m of src.matchAll(/(?:^|[\s;&|(){}])function\s+([A-Za-z_][A-Za-z0-9_.:-]*)/g))
        out.add(m[1]);
    for (const m of src.matchAll(/(?:^|[\s;&|(){}])alias\s+(?:-[a-zA-Z]+\s+)*([A-Za-z_][A-Za-z0-9_.:-]*)=/g))
        out.add(m[1]);
    return out.size ? out : undefined;
}
// Names used with array syntax anywhere in `src` (audit r4 B1): `a=(…)`, `a+=(…)`, `a[i]=…`, `${a[…]}`,
// `${!a[@]}`, `${#a[@]}`, `unset 'a[1]'`, `declare/typeset/local/readonly -a/-A`, `mapfile`/`readarray`
// and `read -a`. The scan is by text, linear, and does not look at quotes: a name seen in any spelling
// is an array name, which only makes more words unresolved (stops).
const ARRAY_DECLARE = /(?:^|[\s;&|(){}`])(declare|typeset|local|readonly|export|mapfile|readarray|read)(?=[\s;&|)]|$)/g;
const IDENT_CHAR = /[A-Za-z0-9_]/;
function collectArrayNames(src, out) {
    const add = (raw) => {
        let name = raw.replace(/^['"]+|['"]+$/g, '');
        const eq = name.indexOf('=');
        if (eq >= 0)
            name = name.slice(0, eq);
        name = name.replace(/\+$/, '').replace(/\[.*$/, '').replace(/^[0-9]+/, '');
        if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name))
            out.add(name);
    };
    // `name[` and `name=(` / `name+=(`: the name is the identifier characters before the bracket.
    for (const token of ['[', '=(']) {
        for (let i = src.indexOf(token); i >= 0; i = src.indexOf(token, i + 1)) {
            let j = i;
            if (token === '=(' && j > 0 && src[j - 1] === '+')
                j -= 1;
            let k = j;
            while (k > 0 && IDENT_CHAR.test(src[k - 1]))
                k -= 1;
            if (k < j)
                add(src.slice(k, j));
        }
    }
    // Declarations with an array flag and the array readers: every word of the same simple command that
    // looks like a name is taken as an array name.
    let lastEnd = 0;
    ARRAY_DECLARE.lastIndex = 0;
    for (let m = ARRAY_DECLARE.exec(src); m !== null; m = ARRAY_DECLARE.exec(src)) {
        if (m.index < lastEnd)
            continue;
        const from = m.index + m[0].length;
        let end = from;
        while (end < src.length && ';&|\n)'.indexOf(src[end]) < 0)
            end += 1;
        lastEnd = end;
        const words = src.slice(from, end).split(/\s+/).filter(Boolean);
        const kind = m[1];
        const arrayFlag = words.some((w) => /^[-+][A-Za-z]*[aA]/.test(w));
        if (kind === 'export' || (!arrayFlag && kind !== 'mapfile' && kind !== 'readarray'))
            continue;
        for (const w of words)
            if (!/^[-+]/.test(w))
                add(w);
        if (kind === 'mapfile' || kind === 'readarray')
            out.add('MAPFILE');
    }
}
const LOOP_WORD = /(?:^|[\s;&|(){}])(?:while|until|for|select)(?:[\s;]|$)/;
const DECLARE_PROGS = new Set(['export', 'declare', 'typeset', 'local', 'readonly']);
const ASSIGN_WORD = /^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=/;
function assignName(text) {
    return text.slice(0, text.indexOf('=')).replace(/\+$/, '').replace(/\[.*$/, '');
}
// Matches the scanner's assignment events (text order) to the parser's commands. Any difference in
// the sequence of names makes the structure unknown, which makes every assignment conditional.
function buildGuards(src, commands) {
    const slots = [];
    for (const c of commands) {
        for (const a of c.assignments)
            slots.push({ cmd: c, kind: 'assign', name: assignName(a.text) });
        const w0 = c.words[0];
        if (w0 && !w0.dynamic && !w0.quoted && DECLARE_PROGS.has(w0.text)) {
            for (const w of c.words.slice(1))
                if (ASSIGN_WORD.test(w.text))
                    slots.push({ cmd: c, kind: 'declare', name: assignName(w.text) });
        }
    }
    if (slots.length === 0)
        return undefined;
    const byCmd = new Map();
    const events = (0, guards_1.scanAssignments)(src);
    const aligned = events !== null && events.length === slots.length && events.every((e, k) => e.name === slots[k].name && e.declare === (slots[k].kind === 'declare'));
    if (!aligned || !events)
        return { byCmd, unknown: true };
    slots.forEach((s, k) => {
        let g = byCmd.get(s.cmd);
        if (!g) {
            g = { assign: [], declare: [] };
            byCmd.set(s.cmd, g);
        }
        g[s.kind].push(events[k]);
    });
    return { byCmd, unknown: false };
}
// The values a variable can hold after an assignment that may or may not have run: its old values
// and the new ones (audit N2). A variable that was never set stays unknown (it may come from the
// environment) but keeps the new values as readings, unless the assignment sits on every branch of an
// if/else chain. Returns what to store in `vars`; `ctx.candidates` is updated.
function applyConditional(ctx, name, next, exhaustive) {
    const known = ctx.vars.has(name) ? ctx.vars.get(name) : undefined;
    const cand = ctx.candidates.get(name) || [];
    const cap = (xs) => [...new Set(xs)].slice(0, tables_1.LIMITS.maxVariants);
    if (next === null) {
        ctx.candidates.set(name, cap([...(known || []), ...cand]));
        return null;
    }
    if (known === null) {
        ctx.candidates.set(name, cap([...cand, ...next]));
        return null;
    }
    if (known === undefined) {
        if (exhaustive) {
            ctx.candidates.delete(name);
            return next;
        }
        ctx.candidates.set(name, cap([...cand, ...next]));
        return null;
    }
    const union = [...new Set([...known, ...next])];
    if (union.length > tables_1.LIMITS.maxVariants) {
        ctx.candidates.set(name, cap(union));
        return null;
    }
    return union;
}
// Array names of this text join the context's set; a name that already held a value loses it, so a
// read that happened to be resolved earlier cannot be used later (audit r4 B1).
function noteArrays(src, ctx, run) {
    if (src.indexOf('[') < 0 && src.indexOf('=(') < 0 && src.indexOf('read') < 0 && src.indexOf('mapfile') < 0 && src.indexOf('readarray') < 0 && src.indexOf('declare') < 0
        && src.indexOf('typeset') < 0 && src.indexOf('local') < 0 && src.indexOf('readonly') < 0)
        return;
    const found = new Set();
    collectArrayNames(src, found);
    if (found.size > tables_1.LIMITS.maxWords) {
        exhaust(run, 'budget_words');
        return;
    }
    for (const name of found) {
        if (ctx.arrays.has(name))
            continue;
        ctx.arrays.add(name);
        // The known value becomes a reading: classified wherever the name is read, never trusted.
        if (ctx.vars.has(name)) {
            const was = ctx.vars.get(name);
            ctx.vars.set(name, null);
            if (was && was.length)
                ctx.candidates.set(name, [...new Set([...(ctx.candidates.get(name) || []), ...was])].slice(0, tables_1.LIMITS.maxVariants));
        }
    }
}
const HIDDEN_MAX_TEXTS = 64;
const HIDDEN_MAX_DEPTH = 3;
const HIDDEN_MAX_BODY = 8 * 1024;
const HIDDEN_QUICK = /<<|\$\{|\$\(\(/;
const HIDDEN_HEREDOC = /<<-?\s*(['"]?)([A-Za-z0-9_.-]+)\1/y;
const HIDDEN_NOT_PLAIN = /['"`#\\\n]/;
// A here-document inside a substitution with a line that ends in a backslash: bash and the parser
// disagree about where the body and the substitution end, so the text cannot be bounded.
const hiddenJoin = (t) => t.includes('<<') && /(?:^|[^\\])(?:\\\\)*\\\n/.test(t);
// The index past the `)` that closes the group opened just before `start` (quotes, backticks and
// nested here-documents as in the parser's `scanBalanced`), or -1 when it is not closed.
function groupEnd(s, start) {
    const n = s.length;
    let depth = 1;
    let i = start;
    while (i < n) {
        const ch = s[i];
        if (ch === '\\') {
            i += 2;
            continue;
        }
        if (ch === '<' && s[i + 1] === '<' && s[i + 2] !== '<') {
            HIDDEN_HEREDOC.lastIndex = i;
            const m = HIDDEN_HEREDOC.exec(s);
            if (m) {
                const bodyStart = s.indexOf('\n', i + m[0].length);
                if (bodyStart < 0)
                    return -1;
                const strip = s[i + 2] === '-';
                let j = bodyStart + 1;
                let found = false;
                while (j <= n) {
                    let end = s.indexOf('\n', j);
                    if (end < 0)
                        end = n;
                    const line = strip ? s.slice(j, end).replace(/^\t+/, '') : s.slice(j, end);
                    j = end + 1;
                    if (line === m[2]) {
                        found = true;
                        break;
                    }
                    if (end >= n)
                        break;
                }
                if (!found)
                    return -1;
                i = j - 1;
                continue;
            }
        }
        if (ch === "'") {
            const e = s.indexOf("'", i + 1);
            if (e < 0)
                return -1;
            i = e + 1;
            continue;
        }
        if (ch === '"') {
            i += 1;
            while (i < n && s[i] !== '"')
                i += s[i] === '\\' ? 2 : 1;
            if (i >= n)
                return -1;
            i += 1;
            continue;
        }
        if (ch === '`') {
            const e = s.indexOf('`', i + 1);
            if (e < 0)
                return -1;
            i = e + 1;
            continue;
        }
        if (ch === '(')
            depth += 1;
        else if (ch === ')') {
            depth -= 1;
            if (depth === 0)
                return i + 1;
        }
        i += 1;
    }
    return -1;
}
function hiddenScanner(s, st) {
    const n = s.length;
    const fail = () => { st.unbounded = true; return -1; };
    const push = (t) => { if (st.texts.length >= HIDDEN_MAX_TEXTS)
        st.unbounded = true;
    else
        st.texts.push(t); };
    // The parser lexes what follows a construct from where it believes the construct ends. When that is
    // not where bash ends it, the rest of the text is classified as a text of its own (and the tripwire
    // runs on the whole), and this scan ends.
    const desync = (rest) => { st.unbounded = true; push(s.slice(rest)); return -1; };
    // `hidden`: the parser did not list what is found here (a body, an operand, arithmetic).
    const backtick = (i, hidden) => {
        // Bash ends it at the first backtick that is not escaped; the parser at the first one.
        let e = i + 1;
        while (e < n && s[e] !== '`')
            e += s[e] === '\\' ? 2 : 1;
        if (e >= n)
            return fail();
        const inner = s.slice(i + 1, e);
        if (hiddenJoin(inner))
            st.unbounded = true;
        const cut = s.indexOf('`', i + 1) !== e;
        if (hidden || cut)
            push(cut ? inner.replace(/\\([`$\\])/g, '$1') : inner);
        if (cut && !hidden)
            return desync(e + 1);
        return e + 1;
    };
    const arith = (from, to, depth) => {
        let i = from;
        while (i < to) {
            const c = s[i];
            if (c === '\\') {
                i += 2;
                continue;
            }
            if (c === '$' && (s[i + 1] === '(' || s[i + 1] === '{')) {
                i = dollar(i, true, depth, true);
                if (i < 0)
                    return false;
                continue;
            }
            if (c === '`') {
                i = backtick(i, true);
                if (i < 0)
                    return false;
                continue;
            }
            i += 1;
        }
        return true;
    };
    // `"` at i: the index past the closing quote.
    const dquote = (i, depth, hidden) => {
        let j = i + 1;
        while (j < n && s[j] !== '"') {
            const c = s[j];
            if (c === '\\') {
                j += j + 1 < n && '$`"\\\n'.includes(s[j + 1]) ? 2 : 1;
                continue;
            }
            if (c === '$') {
                j = dollar(j, true, depth, hidden);
                if (j < 0)
                    return -1;
                continue;
            }
            if (c === '`') {
                j = backtick(j, hidden);
                if (j < 0)
                    return -1;
                continue;
            }
            j += 1;
        }
        if (j >= n)
            return fail();
        return j + 1;
    };
    // The operand of `${` up to its `}`, bash rules: a single quote is text inside double quotes.
    const braceEnd = (from, dq, depth) => {
        let i = from;
        while (i < n) {
            const c = s[i];
            if (c === '\\') {
                i += 2;
                continue;
            }
            if (c === '}')
                return i + 1;
            if (c === '$' && s[i + 1] === "'" && !dq) {
                let j = i + 2;
                while (j < n && s[j] !== "'")
                    j += s[j] === '\\' ? 2 : 1;
                if (j >= n)
                    return fail();
                i = j + 1;
                continue;
            }
            if (c === '$') {
                i = dollar(i, dq, depth, true);
                if (i < 0)
                    return -1;
                continue;
            }
            if (c === '`') {
                i = backtick(i, true);
                if (i < 0)
                    return -1;
                continue;
            }
            if (c === "'" && !dq) {
                const e = s.indexOf("'", i + 1);
                if (e < 0)
                    return fail();
                i = e + 1;
                continue;
            }
            if (c === '"') {
                i = dquote(i, depth, true);
                if (i < 0)
                    return -1;
                continue;
            }
            i += 1;
        }
        return fail();
    };
    // `$` at i where expansions are live: the index past the construct, -1 when it cannot be bounded.
    const dollar = (i, dq, depth, hidden) => {
        const c = s[i + 1];
        if (c === '(') {
            const end = groupEnd(s, i + 2);
            if (end < 0)
                return fail();
            if (hiddenJoin(s.slice(i + 2, end - 1)))
                st.unbounded = true;
            if (s[i + 2] !== '(') {
                if (hidden)
                    push(s.slice(i + 2, end - 1));
                return end;
            }
            // `$((`: arithmetic when the first `(` of the text closes at its end. Otherwise bash runs a
            // command substitution that holds a subshell, which the parser reads as arithmetic.
            const inner = s.slice(i + 2, end - 1);
            if (groupEnd(inner, 1) === inner.length) {
                if (depth + 1 > HIDDEN_MAX_DEPTH)
                    return fail();
                if (!arith(i + 3, end - 2, depth + 1))
                    return -1;
                // The parser resumes one past the first `)` that balances the `$((`.
                if (!hidden) {
                    const p = groupEnd(s, i + 3);
                    if (p < 0 || p + 1 !== end)
                        return desync(end);
                }
                return end;
            }
            push(inner);
            return hidden ? end : desync(end);
        }
        if (c === '{') {
            if (depth + 1 > HIDDEN_MAX_DEPTH)
                return fail();
            const end = braceEnd(i + 2, dq, depth + 1);
            if (end < 0)
                return -1;
            // The parser ends the expansion at the first `}` and lexes the rest as ordinary text: that text
            // must not change quoting, start a comment or end the line.
            if (!hidden) {
                const k = s.indexOf('}', i + 2);
                if (k < 0 || (k + 1 < end && HIDDEN_NOT_PLAIN.test(s.slice(k + 1, end))))
                    return desync(end);
            }
            return end;
        }
        return i + 1;
    };
    // The body of an unquoted here-document: like the inside of double quotes, but `"` and `'` are text.
    const body = () => {
        let i = 0;
        while (i < n) {
            const c = s[i];
            if (c === '\\') {
                i += i + 1 < n && '$`\\\n'.includes(s[i + 1]) ? 2 : 1;
                continue;
            }
            if (c === '$') {
                i = dollar(i, true, 0, true);
                if (i < 0)
                    return;
                continue;
            }
            if (c === '`') {
                i = backtick(i, true);
                if (i < 0)
                    return;
                continue;
            }
            i += 1;
        }
    };
    const hereBody = (text) => {
        if (text.indexOf('$') < 0 && text.indexOf('`') < 0)
            return;
        if (Buffer.byteLength(text) > HIDDEN_MAX_BODY) {
            st.unbounded = true;
            return;
        }
        hiddenScanner(text, st).body();
    };
    // Top level of a shell text: the tokenizer's control flow without the tokens.
    const top = () => {
        const pending = [];
        let i = 0;
        let started = false;
        const readBodies = (from) => {
            let at = from;
            for (const h of pending.splice(0)) {
                const raw = [];
                let found = false;
                while (at < n) {
                    let end = s.indexOf('\n', at);
                    if (end < 0)
                        end = n;
                    const physical = s.slice(at, end);
                    at = end + 1;
                    raw.push(physical);
                    if ((h.strip ? physical.replace(/^\t+/, '') : physical) === h.delim) {
                        found = true;
                        break;
                    }
                }
                if (!found)
                    st.unbounded = true;
                const lines = raw.map((l) => (h.strip ? l.replace(/^\t+/, '') : l));
                // An unterminated body is scanned whatever its delimiter said (it is flagged unbounded as well).
                if (!h.quoted || !found)
                    hereBody((found ? lines.slice(0, -1) : lines).join('\n'));
                // Bash ends a body earlier than the parser does in two ways: it joins a line that ends in a
                // backslash with the next one before it compares it with an unquoted delimiter, and inside
                // `$( … )` a line that starts with the delimiter and a `)` ends it, the `)` closing the
                // substitution. What follows is code in bash and text to the parser: it is classified as a text
                // of its own (the second form is read wherever it appears: a line like that is rare in data).
                let ended = false;
                for (let j = 0; j < raw.length; j += 1) {
                    let logical = raw[j];
                    let k = j;
                    if (!h.quoted) {
                        while (k + 1 < raw.length && /(?:^|[^\\])(?:\\\\)*\\$/.test(logical)) {
                            logical = logical.slice(0, -1) + raw[k + 1];
                            k += 1;
                        }
                    }
                    const cmp = h.strip ? logical.replace(/^\t+/, '') : logical;
                    if (cmp === h.delim || cmp.startsWith(`${h.delim})`)) {
                        const rest = [cmp.slice(h.delim.length + (cmp === h.delim ? 0 : 1)), ...raw.slice(k + 1)].join('\n');
                        if (rest.trim() !== '')
                            push(rest);
                        ended = true;
                        break;
                    }
                    j = k;
                }
                // The opposite: the parser saw the delimiter on a physical line that bash joins to the one
                // before it, so bash reads on, and the text the parser calls code is body (or the reverse).
                if (found && !ended)
                    st.unbounded = true;
            }
            return at;
        };
        while (i < n) {
            const ch = s[i];
            if (ch === '\n') {
                i += 1;
                started = false;
                if (pending.length)
                    i = readBodies(i);
                continue;
            }
            if (ch === ' ' || ch === '\t' || ch === '\r') {
                started = false;
                i += 1;
                continue;
            }
            if (ch === '#' && !started) {
                const e = s.indexOf('\n', i);
                i = e < 0 ? n : e;
                continue;
            }
            if (ch === '\\') {
                if (s[i + 1] === '\n') {
                    i += 2;
                    continue;
                }
                started = true;
                i += 2;
                continue;
            }
            if (ch === "'") {
                const e = s.indexOf("'", i + 1);
                if (e < 0) {
                    fail();
                    return;
                }
                started = true;
                i = e + 1;
                continue;
            }
            if (ch === '$' && s[i + 1] === "'") {
                let j = i + 2;
                while (j < n && s[j] !== "'")
                    j += s[j] === '\\' ? 2 : 1;
                if (j >= n) {
                    fail();
                    return;
                }
                started = true;
                i = j + 1;
                continue;
            }
            if (ch === '"') {
                started = true;
                i = dquote(i, 0, false);
                if (i < 0)
                    return;
                continue;
            }
            if (ch === '`') {
                started = true;
                i = backtick(i, false);
                if (i < 0)
                    return;
                continue;
            }
            if (ch === '$') {
                started = true;
                i = dollar(i, false, 0, false);
                if (i < 0)
                    return;
                continue;
            }
            if ((ch === '<' || ch === '>') && s[i + 1] === '(' && !started) {
                const e = groupEnd(s, i + 2);
                if (e < 0) {
                    fail();
                    return;
                }
                started = true;
                i = e;
                continue;
            }
            if (ch === '<' || ch === '>' || (ch === '&' && s[i + 1] === '>')) {
                const op = (/^(?:&>>|&>|<<<|<<-|<<|<>|>>|>\||>&|<&|<|>)/.exec(s.slice(i, i + 3)) || [ch])[0];
                i += op.length;
                started = false;
                if (op === '<<' || op === '<<-') {
                    while (s[i] === ' ' || s[i] === '\t')
                        i += 1;
                    let delim = '';
                    let quoted = false;
                    while (i < n && !/[\s;&|<>()]/.test(s[i])) {
                        const q = s[i];
                        if (q === "'" || q === '"') {
                            const e = s.indexOf(q, i + 1);
                            if (e < 0) {
                                fail();
                                return;
                            }
                            delim += s.slice(i + 1, e);
                            quoted = true;
                            i = e + 1;
                            continue;
                        }
                        if (q === '\\') {
                            delim += s[i + 1] || '';
                            quoted = true;
                            i += 2;
                            continue;
                        }
                        // A delimiter built from an expansion is not a word the scan can bound.
                        if (q === '$' || q === '`')
                            st.unbounded = true;
                        delim += q;
                        i += 1;
                    }
                    if (delim === '' && !quoted)
                        st.unbounded = true;
                    pending.push({ delim, quoted, strip: op === '<<-' });
                }
                continue;
            }
            if (ch === '|' || ch === '&' || ch === ';' || ch === '(' || ch === ')') {
                const op = (/^(?:\|\||\|&|&&|;;&|;;|;&|\||&|;|\(|\))/.exec(s.slice(i, i + 3)) || [ch])[0];
                i += op.length;
                started = false;
                continue;
            }
            started = true;
            i += 1;
        }
        if (pending.length)
            st.unbounded = true;
    };
    return { top, body };
}
function hiddenCommands(src) {
    const st = { texts: [], unbounded: false };
    if (!HIDDEN_QUICK.test(src))
        return st;
    try {
        hiddenScanner(src, st).top();
    }
    catch {
        st.unbounded = true;
    }
    return st;
}
function evalShell(src, ctx, run) {
    if (!tick(run))
        return;
    noteArrays(src, ctx, run);
    if (ctx.depth > tables_1.LIMITS.maxDepth) {
        worseParse(run, 'too_large');
        run.flags.add('depth_limit');
        hit(run, 'Sx', 'budget_depth');
        tripwire(src, run);
        return;
    }
    if (Buffer.byteLength(src) > tables_1.LIMITS.maxCommandBytes) {
        worseParse(run, 'too_large');
        hit(run, 'Sx', 'budget_size');
        tripwire(src.slice(0, tables_1.LIMITS.maxCommandBytes), run);
        return;
    }
    // A3: shell text that looks like PowerShell with script blocks (`Get-ChildItem | % { ri $_ -r }`): its blocks are statements too.
    if (ctx.ps === undefined && tables_1.PS_SNIFF.test(src)) {
        const flat = (0, tables_1.psFlatten)((0, tables_1.psClean)(src));
        if (flat !== src)
            psProbe(flat, childCtx(ctx, { ps: 1 }), run);
        psLexical((0, tables_1.psNormalize)(src), (0, tables_1.psClean)(src), ctx, run, false);
    }
    // A3: a .NET / COM delete of a whole tree (the cheap word test first; the text is only scanned when it says "delete").
    if (/delete|directory\]\s*::/i.test(src) && (0, tables_1.dotNetTreeDelete)((0, tables_1.psClean)(src), ctx.ps !== undefined))
        hit(run, 'S5', 'windows_shell_delete_unparsed');
    const parsed = safeParse(src, { depth: ctx.depth });
    if (!parsed.ok) {
        run.headMayChange = true;
        // A3: PowerShell syntax bash cannot read: the delete verb, `iex` or `& $x` in it is still a stop.
        if (ctx.ps === undefined)
            psUnparsed(src, run);
        const big = parsed.error === 'too_large' || parsed.error === 'too_many_commands' || parsed.error === 'parse_cost';
        worseParse(run, big ? 'too_large' : 'unparsed');
        tripwire(src.slice(0, tables_1.LIMITS.maxCommandBytes), run);
        // Over the parser's budget, or text it cannot parse that also builds words from variables: stop.
        if (big)
            hit(run, 'Sx', parsed.error === 'too_many_commands' ? 'budget_segments' : parsed.error === 'parse_cost' ? 'budget_parse_cost' : 'budget_size');
        else if (/[$`]|(?:^|[\s;&|(])[A-Za-z_][A-Za-z0-9_]*\+?=/.test(src))
            hit(run, 'Sx', 'unparsed_dynamic');
        return;
    }
    if (parsed.commands.length > tables_1.LIMITS.maxSegments) {
        worseParse(run, 'too_large');
        hit(run, 'Sx', 'budget_segments');
        tripwire(src, run);
        return;
    }
    if (parsed.dynamic)
        worseParse(run, 'dynamic');
    if (parsed.reasons.some((r) => STRUCTURAL_REASONS.has(r))) {
        worseParse(run, 'unparsed');
        tripwire(src, run);
    }
    for (const c of parsed.commands) {
        if (c.heredoc && c.heredocDynamic)
            run.heredocDynamic = true;
        else if (c.heredoc && c.heredoc.length <= 65536 && run.heredocs.length < 32)
            run.heredocs.push(c.heredoc);
    }
    const ansiC = /\$'[^']*\\(?:x[0-9a-fA-F]|[0-7]{2,3}|u[0-9a-fA-F])/.test(src);
    // Command and process substitutions run too; classify them first (S-x checks see them below).
    for (const sub of parsed.substitutions)
        evalShell(sub, childCtx(ctx), run);
    // The substitutions the parser does not list (here-document bodies, parameter operands, arithmetic).
    const hidden = hiddenCommands(src);
    if (hidden.texts.length)
        worseParse(run, 'dynamic');
    if (hidden.unbounded) {
        worseParse(run, 'unparsed');
        tripwire(src, run);
        if (src !== run.topSource)
            tripwire(run.topSource, run);
    }
    for (const text of hidden.texts)
        evalShell(text, childCtx(ctx), run);
    // Pipelines, for decoded-exec (S-x) and stdin-fed shells.
    const pipelines = [];
    const groupSource = new Set();
    for (const command of parsed.commands) {
        if (command.pipedInput && pipelines.length) {
            const prev = pipelines[pipelines.length - 1];
            // `{ a; b; } | sh`: the group's output is piped but the parser drops the group, so the stage
            // before this one did not itself pipe into it.
            if (!prev[prev.length - 1].pipesOutput)
                groupSource.add(command);
            prev.push(command);
        }
        else
            pipelines.push([command]);
    }
    // Attachments the parser lost (audit N1): see LostFeeds.
    const orphans = parsed.commands.filter(isOrphanFeed);
    const intoGroup = pipeIntoGroup(src);
    const lostPipes = [];
    for (const p of pipelines) {
        let last = -1;
        p.forEach((c, k) => { if (c.pipesOutput)
            last = k; });
        if (last < 0)
            continue;
        // A pipeline whose last stage still pipes its output has no consumer attached: it feeds a group.
        if (intoGroup || last === p.length - 1)
            lostPipes.push(p.slice(0, last + 1));
    }
    // `( a; b ) | ( c )`, `{ a; } | { b; }`: the producer is a group whose output the parser dropped.
    if (intoGroup && /[)}][ \t]*\|(?![|])/.test(src))
        lostPipes.push([{ words: [], assignments: [], redirects: [], heredoc: null, heredocDynamic: false, pipedInput: false, pipesOutput: true, background: false, subshell: false }]);
    const lost = orphans.length || lostPipes.length ? { orphans, pipes: lostPipes } : undefined;
    // Assignments on branches that exclude each other (audit N2): see Guards. A loop body runs more
    // than once, so a later assignment in it is visible to an earlier use: the list runs twice.
    const guards = buildGuards(src, parsed.commands);
    const wordSubs = indexSubstitutions(parsed);
    const fnNames = functionNames(src);
    // A function body or a trap string was evaluated where it is defined, with the variables and the
    // branch of that moment; it runs later, when they may differ: the list runs twice there as well.
    const rounds = (guards && (guards.unknown ? LOOP_WORD.test(src) : [...guards.byCmd.values()].some((g) => g.assign.concat(g.declare).some((e) => e.inLoop))))
        || DEFERRED_CODE.test(src) ? 2 : 1;
    // The last command of the top-level text (audit r4 B3): the only one T1 and T3 may trim.
    const finalCommand = ctx.depth === 0 && run.topLast ? parsed.commands[parsed.commands.length - 1] : undefined;
    for (let round = 0; round < rounds && !run.exhausted; round += 1) {
        for (const pipeline of pipelines) {
            for (let i = 0; i < pipeline.length; i += 1) {
                const upstream = pipeline.slice(0, i);
                evalCommand(pipeline[i], ctx, run, { upstream, ansiC, subs: parsed.substitutions, groupSource: groupSource.has(pipeline[i]), lost, guards, round2: round > 0, wordSubs, fnNames, last: pipeline[i] === finalCommand });
            }
        }
    }
}
// Bash brace expansion ({a,b}, {1..3}); quoting is not tracked per part, so it always expands
// (stricter). Sequences are left unresolved.
function expandBraces(text) {
    // A long brace word is not expanded (unresolved = stop): the expansion is recursive and quadratic.
    if (text.length > tables_1.LIMITS.maxBraceChars)
        return null;
    const m = text.match(/^(.*?)\{([^{}]*)\}(.*)$/s);
    if (!m)
        return [text];
    if (/\.\./.test(m[2]) && !m[2].includes(','))
        return null;
    if (!m[2].includes(','))
        return [text];
    const out = [];
    for (const part of m[2].split(',')) {
        const sub = expandBraces(`${m[1]}${part}${m[3]}`);
        if (!sub)
            return null;
        out.push(...sub);
        if (out.length > 16)
            return null;
    }
    return out;
}
function resolveWord(word, ctx, run) {
    const r = resolveWordRaw(word, ctx, run);
    if (r.text === null || !/\{[^{}]*(?:,|\.\.)[^{}]*\}/.test(r.text))
        return r;
    const alts = expandBraces(r.text);
    if (alts && alts.length === 1)
        return { ...r, text: alts[0], alts, pattern: alts[0] };
    return { ...r, text: null, alts, pattern: r.text };
}
function resolveWordRaw(word, ctx, run) {
    const nonAscii = /[^\x00-\x7f]/.test(word.text.replace(/\u0000/g, ''));
    if (!word.dynamic)
        return { text: word.text, alts: [word.text], pattern: word.text, glob: Boolean(word.glob), word, nonAscii };
    const parts = word.text.split('\u0000');
    let values = [parts[0]];
    let pattern = parts[0];
    for (let k = 0; k < word.slots.length; k += 1) {
        const slot = word.slots[k];
        pattern += DYN + (parts[k + 1] || '');
        if (values === null)
            continue;
        let bound = null;
        if (slot && slot.type === 'var' && slot.name) {
            // `${a[0]}`, `${a[@]}`, `${!a[@]}`, `${#a[@]}`: array contents are not modelled (audit r4 B1). The
            // read is unresolved, and so is every later read of the name, scalar or not.
            const am = /^[!#]?([A-Za-z_][A-Za-z0-9_]*)\[/.exec(slot.name);
            if (am) {
                ctx.arrays.add(am[1]);
                ctx.vars.set(am[1], null);
                bound = null;
            }
            else if (ctx.arrays.has(slot.name))
                bound = null;
            else if (slot.name === 'HOME')
                bound = [run.home];
            else if (slot.name === 'PWD')
                bound = ctx.cwds.length === 1 && ctx.cwds[0] ? [ctx.cwds[0]] : null;
            else if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(slot.name))
                bound = ctx.vars.has(slot.name) ? ctx.vars.get(slot.name) : null;
            else
                bound = null;
        }
        if (!bound) {
            values = null;
            continue;
        }
        const next = [];
        for (const prefix of values)
            for (const option of bound)
                next.push(`${prefix}${option}${parts[k + 1] || ''}`);
        values = next.length > 16 ? null : next;
    }
    if (values && values.length === 1) {
        const text = values[0];
        return { text, alts: values, pattern: text, glob: Boolean(word.glob), word, nonAscii: nonAscii || /[^\x00-\x7f]/.test(text) };
    }
    return { text: null, alts: values, pattern, glob: Boolean(word.glob), word, nonAscii };
}
function argText(a) { return a.text !== null ? a.text : a.pattern.replace(new RegExp(DYN, 'g'), ''); }
// Variables whose value some program runs (an editor, a pager, a prompt expanded at trace time): the
// value is read as shell text when it is more than a bare word (audit N1).
const PROGRAM_ENV = ['EDITOR', 'VISUAL', 'PAGER', 'MANPAGER', 'BAT_PAGER', 'BROWSER', 'LESSOPEN', 'LESSCLOSE', 'SSH_ASKPASS', 'SUDO_ASKPASS', 'FCEDIT', 'LESSEDIT', 'PS0', 'PS1', 'PS2', 'PS4', 'PROMPT_COMMAND'];
function programEnvCheck(values, ctx, run, includeExported) {
    for (const name of PROGRAM_ENV) {
        const v = values.has(name) ? values.get(name) : includeExported && ctx.exported.has(name) ? ctx.vars.get(name) : undefined;
        if (v === undefined)
            continue;
        if (v === null) {
            worseParse(run, 'dynamic');
            hit(run, 'Sx', 'dynamic_program_env');
            continue;
        }
        for (const val of v) {
            const bare = /^[A-Za-z0-9_./+-]+$/.test(val.trim());
            if (!bare && val.trim() !== '' && !/^(?:less|more|vim?|nano|emacs|cat|code(?:\s+-[a-z-]+)?|subl(?:\s+-w)?|open|xdg-open)$/.test(val.trim()))
                evalShell(val.replace(/\\([\\$`"])/g, '$1'), childCtx(ctx), run);
        }
    }
}
function evalCommand(cmd, ctx, run, info) {
    if (cmd.forLoop) {
        const items = cmd.forLoop.items;
        if (!items) {
            ctx.vars.set(cmd.forLoop.name, null);
            return;
        }
        const values = [];
        const loopName = cmd.forLoop.name;
        // The loop may not run (`false && for …`, an empty list, `select` at end of input): an earlier
        // value of the variable stays possible (audit N2).
        const prev = ctx.vars.has(loopName) ? ctx.vars.get(loopName) : undefined;
        // `extra`: readings of an item that is unresolved (the literal elements of an array, audit r4 B1):
        // classified wherever the variable is read, never trusted.
        const setLoopVar = (vals, extra = []) => {
            if (vals === null || prev === null) {
                ctx.vars.set(loopName, null);
                ctx.candidates.set(loopName, [...new Set([...(prev || []), ...(vals || []), ...extra])].slice(0, tables_1.LIMITS.maxVariants));
                return;
            }
            ctx.vars.set(loopName, prev === undefined ? vals : [...new Set([...prev, ...vals])].slice(0, tables_1.LIMITS.maxVariants));
            ctx.candidates.delete(loopName);
        };
        for (const w of items) {
            const a = resolveWord(w, ctx, run);
            if (a.glob && a.text !== null) {
                // A glob item that can name a credential file is a stop; one that can be listed gives its matches.
                checkSecretOperand(a, ctx, run, 'for_item');
                const matches = expandGlob(a.text, ctx, run);
                if (matches !== null && matches.length > 0 && matches.length <= tables_1.LIMITS.maxVariants) {
                    values.push(...matches);
                    continue;
                }
                setLoopVar(null);
                return;
            }
            if (a.text === null && a.alts && a.alts.length > 0 && a.alts.length <= tables_1.LIMITS.maxVariants) {
                values.push(...a.alts);
                continue;
            }
            if (a.text === null) {
                setLoopVar(null, [...values, ...(candidateReadings(w, ctx, run) || [])]);
                return;
            }
            values.push(a.text);
        }
        setLoopVar(values.length ? values : null);
        return;
    }
    // One command with more words than this is not read word by word (each word costs file system
    // work); it stops (audit N6). The literal text still goes through the lexical tripwire.
    if (cmd.words.length + cmd.assignments.length + cmd.redirects.length > tables_1.LIMITS.maxWords) {
        worseParse(run, 'too_large');
        tripwire(run.topSource.slice(0, tables_1.LIMITS.maxCommandBytes), run);
        exhaust(run, 'budget_words');
        return;
    }
    // `${w:=x}` / `${w=x}` assigns w when it is unset or empty (audit N2): a conditional assignment.
    for (const w of [...cmd.words, ...cmd.assignments]) {
        for (const slot of w.slots) {
            if (slot.type !== 'var' || !slot.name || slot.name.indexOf('=') < 0)
                continue;
            const m = /^([A-Za-z_][A-Za-z0-9_]*):?=([\s\S]*)$/.exec(slot.name);
            if (!m)
                continue;
            const def = /[$`]/.test(m[2]) ? null : [m[2].replace(/^(['"])([\s\S]*)\1$/, '$2')];
            ctx.vars.set(m[1], applyConditional(ctx, m[1], def, false));
        }
    }
    // Redirects: writes to protected paths (S0), reads or writes of secret paths (S4).
    for (const r of cmd.redirects) {
        if (!r.target)
            continue;
        if (clock(run))
            return;
        const a = resolveWord(r.target, ctx, run);
        // A target that is unresolved but has known readings (a conditional assignment, the literal
        // elements of an array): every reading is checked as well (audit r4 B1, never looser than c7947a36).
        if (a.text === null && (OUTPUT_REDIRECTS.has(r.op) || r.op === '<')) {
            const readings = candidateReadings(r.target, ctx, run);
            if (readings) {
                for (const value of readings) {
                    const lit = litArg(value);
                    if (r.op === '<') {
                        checkSecretOperand(lit, ctx, run, 'redirect_read');
                        continue;
                    }
                    if (SAFE_DEVICES.test(value))
                        continue;
                    checkSecretOperand(lit, ctx, run, 'redirect_write');
                    checkProtectedWrite(lit, ctx, run, 'redirect_write', false);
                }
            }
        }
        if (r.op === '>&' || r.op === '<&' || r.op === '<<<') {
            if (a.text !== null && /^(?:\d+|-)$/.test(a.text))
                continue;
            if (r.op === '<<<')
                continue;
        }
        if (OUTPUT_REDIRECTS.has(r.op) || r.op === '>&') {
            if (a.text && SAFE_DEVICES.test(a.text))
                continue;
            checkSecretOperand(a, ctx, run, 'redirect_write');
            checkProtectedWrite(a, ctx, run, 'redirect_write', false);
            if (a.text !== null && /\.git\/(?:HEAD|refs\/|packed-refs)|\.git\/worktrees\//.test(a.text))
                run.headMayChange = true;
            markWritten(a, ctx);
        }
        else if (r.op === '<') {
            checkSecretOperand(a, ctx, run, 'redirect_read');
        }
    }
    const assignEnv = new Map();
    const guard = info.guards ? info.guards.byCmd.get(cmd) : undefined;
    for (let ai = 0; ai < cmd.assignments.length; ai += 1) {
        const w = cmd.assignments[ai];
        const eq = w.text.indexOf('=');
        const rawName = w.text.slice(0, eq);
        const name = rawName.replace(/\+$/, '').replace(/\[.*$/, '');
        const valueWord = { ...w, text: w.text.slice(eq + 1) };
        const v = resolveWord(valueWord, ctx, run);
        let value = v.text !== null ? [v.text] : v.alts;
        // An element write (`a[1]=x`), an array literal (`a=(…)`, `a+=(…)`) or any other name that has array
        // syntax in the text: the variable is unresolved from here on, never a scalar write (audit r4 B1).
        if (/\[/.test(rawName) || ctx.arrays.has(name)) {
            ctx.arrays.add(name);
            ctx.vars.set(name, null);
            // The literal elements written here are not the value, but each stays a reading that is
            // classified wherever the name is read: a secret path or a protected target in an element still
            // stops (never looser than c7947a36), and nothing is added to what a command word can be.
            const lits = [];
            const arr = guard && info.guards && !info.guards.unknown ? guard.assign[ai]?.array : undefined;
            if (arr)
                lits.push(...arr);
            // `a=(…)` reaches here as an empty value; an empty reading says nothing and is not kept.
            if (v.text !== null)
                lits.push(v.text);
            else if (v.alts)
                lits.push(...v.alts);
            for (let k = lits.length - 1; k >= 0; k -= 1)
                if (lits[k] === '')
                    lits.splice(k, 1);
            const prevCands = ctx.candidates.get(name) || [];
            if (lits.length)
                ctx.candidates.set(name, [...new Set([...prevCands, ...lits])].slice(0, tables_1.LIMITS.maxVariants));
            assignEnv.set(name, null);
            continue;
        }
        // `x+=…` appends to the earlier value (unknown when that is unknown).
        if (/\+$/.test(rawName) && !/\[/.test(rawName)) {
            const before = assignEnv.has(name) ? assignEnv.get(name) : ctx.vars.get(name);
            value = value && before && before.length === 1 ? value.map((x) => `${before[0]}${x}`) : value && before === undefined ? value : null;
        }
        // An assignment that may not have run (a branch, `&&`/`||`, a loop body, a pipeline stage): the
        // variable holds any of its values (audit N2). Only a plain assignment line persists.
        if (cmd.words.length === 0) {
            const ev = guard && info.guards && !info.guards.unknown ? guard.assign[ai] : undefined;
            // A second round over a loop body: nothing is certain to have run again.
            const certain = Boolean(ev && ev.uncond) && !info.round2 && !ctx.condAssign;
            if (certain)
                ctx.candidates.delete(name);
            else if (info.guards)
                value = applyConditional(ctx, name, value, Boolean(ev && ev.exhaustive));
            else
                ctx.candidates.delete(name);
        }
        assignEnv.set(name, value);
        // An unresolved value that has known readings (the literal elements of an array): the variable is
        // unresolved and keeps them as readings, classified wherever it is read (audit r4 B1).
        if (value === null && cmd.words.length === 0) {
            const rd = candidateReadings(valueWord, ctx, run);
            if (rd)
                ctx.candidates.set(name, [...new Set([...(ctx.candidates.get(name) || []), ...rd])].slice(0, tables_1.LIMITS.maxVariants));
        }
    }
    programEnvCheck(assignEnv, ctx, run, cmd.words.length > 0);
    if (cmd.words.length === 0) {
        for (const [k, v] of assignEnv) {
            ctx.vars.set(k, v);
            if (k === 'IFS')
                ctx.ifs = v && v.length === 1 ? v[0] : null;
        }
        // X=$(… | base64 -d): executing $X later is decoded exec.
        if (cmd.assignments.some((w) => w.substitution)) {
            // The substitutions of these assignments only, not of the whole parse (audit N6).
            const own = cmd.assignments.flatMap((w) => (info.wordSubs && info.wordSubs.get(w)) || []);
            const texts = own.length ? own : info.subs;
            if (substitutionsDecode(texts, run))
                for (const k of assignEnv.keys())
                    ctx.decodedVars.add(k);
        }
        return;
    }
    // `… | base64 -d | tee >(sh)`: a process substitution that is a shell or interpreter, fed by a
    // decoder upstream (the parser does not say whether `<(…)` or `>(…)` was written).
    if (info.upstream.length && cmd.words.some((w) => w.substitution) && info.upstream.some((c) => decoderCommand(c, run, info))) {
        for (const sub of info.subs) {
            const parsedSub = safeParse(sub, { depth: ctx.depth + 1 });
            if (parsedSub.ok && parsedSub.commands.some((c) => { const p0 = (c.words[0]?.text || '').split('/').pop() || ''; return tables_1.SHELLS.has(p0) || tables_1.INTERPRETERS.has(p0); }))
                hit(run, 'Sx', 'decoded_process_substitution_exec');
        }
    }
    // `… | tee >(bash)`, `echo … > >(bash)`: a process substitution reads what this command writes
    // (audit N1). Its text runs once more with that text as its stdin, through the ordinary handlers
    // (wrappers with flags, functions, interpreters, `ssh host bash` …).
    {
        const sinkWords = [
            ...cmd.words.filter((w) => w.substitution),
            ...cmd.redirects.filter((r) => r.target && r.target.substitution && OUTPUT_REDIRECTS.has(r.op)).map((r) => r.target),
        ];
        if (sinkWords.length > 64) {
            worseParse(run, 'too_large');
            exhaust(run, 'budget_words');
            return;
        }
        if (sinkWords.length) {
            const sx = { cmd, info, env: assignEnv };
            const feed = stdinSource(sx, ctx, run);
            // What the command itself prints.
            const resolved = cmd.words.map((w) => resolveWord(w, ctx, run));
            const p0 = resolved[0] ? progName(resolved[0], run) : null;
            if (p0 === 'echo' || p0 === 'printf') {
                const ops = resolved.slice(1).filter((a) => !(p0 === 'echo' && /^-[neE]+$/.test(a.text || '')) && !a.word?.substitution);
                if (ops.every((a) => a.text !== null))
                    feed.texts.push(p0 === 'printf' ? printfOutput((ops[0] && ops[0].text) || '', ops.slice(1).map((a) => a.text)) : ops.map((a) => a.text).join(' '));
                else
                    feed.unknown = true;
            }
            else if (p0 === 'cat') {
                for (const a of resolved.slice(1).filter((a) => !(a.text !== null && a.text.startsWith('-') && a.text.length > 1) && !a.word?.substitution)) {
                    if (a.text === null)
                        feed.unknown = true;
                    else
                        feed.files.push(absFile(a, ctx, run));
                }
            }
            else if (p0 !== null && p0 !== 'tee' && info.upstream.length === 0 && cmd.heredoc === null && !cmd.redirects.some((r) => r.op === '<<<' || r.op === '<')) {
                // Output of some other command: unknown text.
                feed.unknown = true;
            }
            if (info.upstream.some((c) => decoderCommand(c, run, info)))
                feed.decoded = true;
            const seen = new Set();
            for (const sw of sinkWords) {
                if (clock(run))
                    return;
                const texts = (info.wordSubs && info.wordSubs.get(sw)) || info.subs;
                for (const s of texts) {
                    if (seen.has(s))
                        continue;
                    seen.add(s);
                    evalShell(s, childCtx(ctx, { stdinFeed: feed }), run);
                }
            }
        }
    }
    // Variables that make a child process load code (audit N4): a library, a preloaded module, a startup file.
    for (const name of ['LD_PRELOAD', 'LD_AUDIT', 'LD_LIBRARY_PATH', 'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH', 'NODE_OPTIONS', 'PERL5OPT', 'PERL5LIB',
        'RUBYOPT', 'RUBYLIB', 'PYTHONSTARTUP', 'PYTHONINSPECT', 'BASH_FUNC', 'PROMPT_COMMAND', 'GIT_CONFIG_PARAMETERS_EXEC']) {
        const v = assignEnv.has(name) ? assignEnv.get(name) : ctx.exported.has(name) ? ctx.vars.get(name) : undefined;
        if (v === undefined)
            continue;
        // A node option is code only when it loads a module.
        if (name === 'NODE_OPTIONS' && v && v.length === 1 && !/(?:^|\s)(?:-r|--require|--import|--loader|--experimental-loader)\b/.test(v[0]))
            continue;
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'env_code_injection');
    }
    // BASH_ENV and ENV name a file a shell runs before its own script: read it as a script.
    for (const name of ['BASH_ENV', 'ENV']) {
        const v = assignEnv.has(name) ? assignEnv.get(name) : ctx.exported.has(name) ? ctx.vars.get(name) : undefined;
        if (v === undefined)
            continue;
        if (v === null || v.length !== 1) {
            worseParse(run, 'dynamic');
            hit(run, 'Sx', 'dynamic_startup_file');
            continue;
        }
        if (v[0])
            scriptFile(litArg(v[0]), [], ctx, run, null);
    }
    // Words are field-split like the shell does (audit F2): `x='npm publish'; $x` runs npm with publish,
    // `F='-f origin main'; git push $F` pushes with -f.
    let variants = argvVariants(cmd.words, ctx, run);
    // `$(which NAME)` / `$(command -v NAME)` as the command word (audit T2): read as NAME, and also as
    // the word vanishing (a failed lookup prints nothing, so the next word becomes the command).
    const w0 = cmd.words[0];
    if (w0) {
        const inner = pureSubstitution(w0, info);
        let name = inner === null ? null : whichLiteral(inner, ctx.depth + 1);
        // A function or alias called `which`/`command`/`type`, or a PATH assigned in this text, changes
        // what the lookup prints: it stays dynamic (audit T2).
        if (name !== null && ((info.fnNames && ['which', 'command', 'type', 'hash', 'builtin', 'echo', 'printf'].some((f) => info.fnNames.has(f))) || ctx.vars.has('PATH') || assignEnv.has('PATH')))
            name = null;
        if (name !== null) {
            const lit = { text: name, dynamic: false, quoted: false, substitution: false, variables: [], slots: [] };
            variants = argvVariants([lit, ...cmd.words.slice(1)], ctx, run);
            if (cmd.words.length > 1)
                variants = variants.concat(argvVariants(cmd.words.slice(1), ctx, run));
        }
    }
    // Shell aliases defined earlier in this command line.
    const first = cmd.words[0];
    if (!first.quoted && !first.dynamic && ctx.aliases.has(first.text) && ctx.depth < tables_1.LIMITS.maxDepth + 2) {
        const args = variants[0] || [];
        const rest = args.slice(1).map((a) => (a.text !== null ? shellQuote(a.text) : '"$__marrow_dynamic"')).join(' ');
        const aliasCtx = withFeed(ctx, { cmd, info, env: assignEnv }, run);
        evalShell(`${ctx.aliases.get(first.text)} ${rest}`, sameShellCtx(ctx, { stdinFeed: aliasCtx.stdinFeed }), run);
        return;
    }
    for (const args of variants)
        dispatch(args, ctx, run, { cmd, info, env: assignEnv });
}
// ---------------------------------------------------------------------------------------------
// word expansion with field splitting (audit F2)
function hasVarSlot(w) { return w.slots.some((s) => s.type === 'var'); }
// Default IFS splits on space, tab and newline; a literal IFS assignment is honoured; an unknown IFS
// (null) cannot be split and leaves the word unresolved.
function ifsSplit(value, ifs) {
    if (ifs === null)
        return null;
    const chars = ifs === undefined ? ' \t\n' : ifs;
    if (chars === '')
        return [value];
    const set = new Set(chars);
    const fields = [];
    let cur = '';
    for (const ch of value) {
        if (set.has(ch)) {
            if (cur !== '')
                fields.push(cur);
            cur = '';
        }
        else
            cur += ch;
    }
    if (cur !== '')
        fields.push(cur);
    return fields;
}
function fieldArg(value, word, base, unquotedExpansion) {
    return {
        text: value, alts: [value], pattern: value, word, nonAscii: /[^\x00-\x7f]/.test(value),
        glob: base.glob || (unquotedExpansion && /[*?[]/.test(value)),
    };
}
// The literal values a word can take when every variable in it is known or has candidate readings,
// or null when it has none to add.
function candidateReadings(word, ctx, run) {
    if (ctx.candidates.size === 0)
        return null;
    const parts = word.text.split('\u0000');
    let values = [parts[0]];
    let used = false;
    for (let k = 0; k < word.slots.length; k += 1) {
        const slot = word.slots[k];
        // `$a`, `${a}`, and for an array `${a[@]}`, `${a[*]}`, `${a[3]}`: the elements are readings.
        const nm = slot && slot.type === 'var' && slot.name ? /^([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?$/.exec(slot.name) : null;
        if (!slot || !nm)
            return null;
        const vname = nm[1];
        if (vname !== slot.name && !ctx.arrays.has(vname))
            return null;
        let bound;
        if (vname === 'HOME' && vname === slot.name)
            bound = [run.home];
        else {
            const known = ctx.vars.has(vname) ? ctx.vars.get(vname) : undefined;
            const cand = ctx.candidates.get(vname);
            if (known)
                bound = known;
            else if (cand) {
                bound = cand;
                used = true;
            }
            else
                return null;
        }
        if (!bound)
            return null;
        const next = [];
        for (const prefix of values)
            for (const option of bound)
                next.push(`${prefix}${option}${parts[k + 1] || ''}`);
        if (next.length > tables_1.LIMITS.maxVariants)
            return null;
        values = next;
    }
    return used ? values : null;
}
// Every reading of one word as a list of fields. A resolved variable value is split when the word is
// unquoted (or when `force` asks for the split reading of a partly quoted word).
function wordAlternatives(word, ctx, run, force) {
    const base = resolveWord(word, ctx, run);
    if (!word.dynamic || !hasVarSlot(word))
        return [[base]];
    if (base.alts === null || base.alts.length === 0) {
        // Unresolved. An unquoted expansion under an unknown IFS is just as unresolved. A variable with
        // known candidate readings (a conditional assignment, audit N2) is read as each of them too.
        const readings = candidateReadings(word, ctx, run);
        if (readings === null)
            return [[base]];
        const out = [[base]];
        const seen = new Set();
        for (const value of readings) {
            if (seen.has(value))
                continue;
            seen.add(value);
            if (word.quoted && !force) {
                out.push([fieldArg(value, word, base, false)]);
                continue;
            }
            const fields = ifsSplit(value, ctx.ifs);
            if (fields === null)
                continue;
            out.push(fields.map((f) => fieldArg(f, word, base, !word.quoted)));
        }
        return out;
    }
    const splits = !word.quoted || force;
    const out = [];
    const seen = new Set();
    for (const value of base.alts) {
        if (seen.has(value))
            continue;
        seen.add(value);
        if (!splits) {
            out.push([fieldArg(value, word, base, false)]);
            continue;
        }
        const fields = ifsSplit(value, ctx.ifs);
        if (fields === null) {
            out.push([{ ...base, text: null, alts: null, pattern: DYN }]);
            continue;
        }
        out.push(fields.map((f) => fieldArg(f, word, base, !word.quoted)));
    }
    return out.length ? out : [[base]];
}
function expandWords(words, ctx, run, force) {
    let variants = [[]];
    for (const w of words) {
        const alts = wordAlternatives(w, ctx, run, force);
        if (alts.length === 1) {
            // The common case: append in place (copying per word is quadratic on a long command).
            for (const v of variants)
                for (const a of alts[0])
                    v.push(a);
            continue;
        }
        const next = [];
        for (const v of variants)
            for (const a of alts)
                next.push([...v, ...a]);
        if (next.length > tables_1.LIMITS.maxVariants) {
            // Too many readings: keep one reading with every multi-valued word unresolved.
            return [words.flatMap((w2) => {
                    const alts2 = wordAlternatives(w2, ctx, run, force);
                    return alts2.length === 1 ? alts2[0] : [{ ...dynArg(), word: w2, pattern: DYN }];
                })];
        }
        variants = next;
    }
    return variants;
}
function argvVariants(words, ctx, run) {
    const normal = expandWords(words, ctx, run, false);
    // The parser marks a whole word quoted when any part is (`$x""`, `a"$x"`), so the unquoted
    // expansion inside it would still split. Classify that split reading as well.
    if (words.some((w) => w.quoted && w.dynamic && hasVarSlot(w))) {
        const sig = (v) => v.map((a) => (a.text === null ? `\u0001${a.pattern}` : a.text)).join('\u0000');
        const have = new Set(normal.map(sig));
        for (const v of expandWords(words, ctx, run, true)) {
            if (normal.length >= tables_1.LIMITS.maxVariants * 2)
                break;
            if (!have.has(sig(v))) {
                normal.push(v);
                have.add(sig(v));
            }
        }
    }
    return normal;
}
/** The program a word with a Windows suffix names (`/mnt/c/.../GIT.EXE` -> git, `npm.cmd` -> npm, `wrangler.ps1` -> wrangler), else null. */
function suffixProgramName(text) {
    const base = text.replace(/[\\/]+$/, '').split(/[\\/]/).pop() || '';
    const m = /^(.+)\.(?:exe|cmd|bat|com|ps1)$/i.exec(base);
    return m ? m[1].toLowerCase() : null;
}
function progName(a, run) {
    if (a.text === null)
        return null;
    const base = a.text.replace(/\/+$/, '').split('/').pop() || '';
    return run.fold ? base.toLowerCase() : base;
}
function isOpt(a) { return a.text !== null && a.text.length > 1 && a.text.startsWith('-'); }
function dispatch(args, ctx, run, x) {
    if (args.length === 0)
        return;
    if (!tick(run))
        return;
    // The expanded argv (field splitting of a long value) is bounded like the command's own words.
    if (args.length > tables_1.LIMITS.maxWords) {
        worseParse(run, 'too_large');
        tripwire(args.map(argText).join(' ').slice(0, tables_1.LIMITS.maxCommandBytes), run);
        exhaust(run, 'budget_words');
        return;
    }
    const prog = progName(args[0], run);
    if (prog === null)
        return dynamicProgram(args, ctx, run, x);
    // A3b: on native Windows the program is also read by its Windows name (`C:\Program Files\Git\cmd\git.exe`, `GIT.EXE`):
    // a second reading next to the unchanged one, so it can only add stops.
    let winProg = null;
    if (run.env.platform === 'win32' && args[0].text !== null) {
        winProg = (0, tables_1.windowsProgramName)(args[0].text);
        if (winProg !== prog && winProg !== '')
            dispatchProgram(winProg, args, args.slice(1), false, ctx, run, x);
    }
    // fu:71b238cb: on every platform (WSL runs `git.exe`) a program word with a Windows suffix (`git.exe`, `npm.cmd`,
    // `wrangler.ps1`) is also read as the program it names: a second reading next to the unchanged one, so it only adds stops.
    if (args[0].text !== null) {
        const folded = suffixProgramName(args[0].text);
        if (folded !== null && folded !== prog && folded !== winProg)
            dispatchProgram(folded, args, args.slice(1), false, ctx, run, x);
    }
    // A glob in the command word names whatever matches it at run time (`/bin/s[h]`, `np[m]`): read each
    // match as the program, and stop when it matches nothing the mapper can list (audit N1).
    if (args[0].glob && args[0].text !== null && args[0].text !== '[' && args[0].text !== '[[' && /[*?[]/.test(args[0].text)) {
        const found = expandGlob(args[0].text, ctx, run);
        if (found === null || found.length === 0)
            return dynamicProgram([{ ...args[0], text: null, alts: null, pattern: DYN }, ...args.slice(1)], ctx, run, x);
        for (const mm of found.slice(0, tables_1.LIMITS.maxVariants))
            dispatch([litArg(mm), ...args.slice(1)], ctx, run, x);
        return;
    }
    const rest = args.slice(1);
    const pathLike = args[0].text !== null && args[0].text.includes('/');
    // T-3: a command that only prints its help or version; its hits and outage tags are marked so (outage only).
    if (!pathLike && run.helpBlocked === 0 && outageHelpForm(args[0].text, prog, rest, ctx, run, x)) {
        run.helpDepth += 1;
        run.helpSeen = true;
        try {
            return dispatchProgram(prog, args, rest, pathLike, ctx, run, x);
        }
        finally {
            run.helpDepth -= 1;
        }
    }
    return dispatchProgram(prog, args, rest, pathLike, ctx, run, x);
}
function dispatchProgram(prog, args, rest, pathLike, ctx, run, x) {
    // A3: delete verbs, pwsh / cmd / iex / Start-Process text. Adds hits only; the program is then handled as before.
    windowsShell(args, rest, ctx, run, x);
    // Task runners and builders run project code the mapper does not read (audit T1/T3).
    if (tables_1.HEAD_RUNNERS.has(prog) || tables_1.HEAD_CHANGERS.has(prog))
        run.headMayChange = true;
    // A write to a file that names the checked-out branch (`.git/HEAD`, refs): the branch changed.
    if (!['cat', 'ls', 'head', 'tail', 'less', 'more', 'grep', 'stat', 'wc', 'file', 'test', '[', 'git', 'rm', 'realpath', 'readlink', 'basename', 'dirname'].includes(prog)
        && args.some((a) => a.text !== null && /\.git\/(?:HEAD|refs\/|packed-refs)|\.git\/worktrees\//.test(a.text)))
        run.headMayChange = true;
    // Generic operand checks apply to every program (S4 reads, S0 writes by write-programs).
    genericOperandChecks(prog, args, ctx, run, x.info.subs);
    // The v1 compose binaries have no handler and are not in KNOWN_COMMANDS (their program label stays as it is): their bind mounts are read here, then their argv is scanned as an unknown program's is.
    if (prog === 'docker-compose' || prog === 'podman-compose')
        dockerMountChecks(rest, ctx, run);
    // Every command that prints the environment (a word-level table shared with the keyed hook).
    envDumpChecks(prog, rest, ctx, run, x);
    // NEW-2: a protected path as an operand of a program that is not a known reader.
    protectedOperandCheck(prog, rest, ctx, run);
    // Patch round 4: the command zip runs to test its archive (-TT, --unzip-command) is command text.
    if (prog === 'zip')
        zipCommandTexts(rest, ctx, run);
    // I3: programs that change something outside this machine (held only while Marrow is unreachable).
    outageRiskTags(prog, rest, run);
    // WK-5: the dashed spellings of `git apply` and `git am`. They were unknown programs on master, which read a file redirected into them as a script and marked the head as
    // changeable: that scan still runs after this. They are no `case` label and no KNOWN_COMMANDS member on purpose: the keyless normalizer keeps its own copy of that table
    // (src/normalized-action.ts, test/n5-full-scope.test.js rule P) and test/seatbelt-patch-r2.test.js wants every case label in the table.
    if (prog === 'git-apply' || prog === 'git-am')
        patchFamilyWrites(prog === 'git-am' ? 'am' : 'apply', rest, ctx, run, x, new Map());
    // T-G4: `hub push …` runs `git push …` (hub takes git's global options); hub is then read as before, like every other hub subcommand.
    // No case label: hub stays out of KNOWN_COMMANDS (the same reason as above).
    if (prog === 'hub' && hubSubcommand(rest) === 'push')
        handleGit(rest, ctx, run, x, new Map(), 0);
    switch (prog) {
        case 'cd':
        case 'pushd': return changeDir(rest, ctx, run, x.cmd.subshell);
        case 'popd':
            ctx.cwds = [...ctx.cwds, null];
            return;
        case 'alias': return defineAliases(rest, ctx, run);
        case 'export':
        case 'declare':
        case 'typeset':
        case 'readonly':
        case 'local': return declareLike(prog, rest, ctx, run, x);
        case 'set': return setBuiltin(rest, run);
        case 'unset':
            for (const a of rest)
                if (a.text) {
                    ctx.vars.delete(a.text);
                    if (a.text === 'IFS')
                        ctx.ifs = undefined;
                }
            return;
        case 'printenv': return printenv(rest, run);
        case 'read':
        case 'mapfile':
        case 'readarray':
        case 'getopts': return assigningBuiltin(prog, rest, ctx);
        case 'echo':
        case 'printf':
        case 'print': return echoLike(args, run, x, ctx);
        case 'eval': return evalBuiltin(rest, withFeed(ctx, x, run), run, x.info.subs);
        case 'source':
        case '.': return sourceFile(rest, ctx, run, x);
        case 'env': return envWrapper(rest, ctx, run, x);
        case 'sudo':
        case 'doas':
        case 'pkexec':
        case 'runas': return privilegeWrapper(prog, rest, ctx, run, x);
        case 'su': return suWrapper(rest, ctx, run, x);
        case 'timeout':
        case 'nice':
        case 'nohup':
        case 'time':
        case 'command':
        case 'builtin':
        case 'exec':
        case 'stdbuf':
        case 'ionice':
        case 'chrt':
        case 'taskset':
        case 'setsid':
        case 'unbuffer':
        case 'caffeinate':
        case 'retry':
        case 'flock':
            return simpleWrapper(prog, rest, ctx, run, x);
        case 'xargs':
        case 'parallel': return xargsWrapper(prog, rest, ctx, run, x);
        case 'watch': return watchWrapper(rest, ctx, run);
        case 'ssh': return sshRemote(rest, ctx, run, x);
        case 'git': return handleGit(rest, ctx, run, x, new Map(), 0);
        case 'gh': return handleGh(rest, ctx, run);
        case 'npm':
        case 'pnpm':
        case 'yarn':
        case 'bun':
            // `bun -e '…'` is bun's interpreter, not a package command (audit N5).
            if (prog === 'bun' && rest.some((a) => a.text !== null && (/^(?:-e|--eval|-p|--print)$/.test(a.text) || a.text === '-' || STDIN_PATHS.has(a.text))))
                return handleInterpreter(prog, rest, ctx, run, x);
            return handlePackageManager(prog, rest, ctx, run, x);
        case 'npx':
        case 'bunx':
            // T-3: a package runner may run a local copy of the CLI, so its help form is not trusted.
            run.helpBlocked += 1;
            try {
                return handleNpx(rest, ctx, run, x);
            }
            finally {
                run.helpBlocked -= 1;
            }
        case 'corepack':
        case 'busybox':
        case 'toybox': return dispatch(rest, ctx, run, x);
        case 'cpio':
        case 'pax':
            archiveNamesFromStdin(ctx, run, x);
            return;
        case 'trap': return trapBuiltin(rest, ctx, run, x);
        case 'script': return scriptSession(rest, ctx, run, x);
        case 'awk':
        case 'gawk':
        case 'mawk': return awkProgram(rest, ctx, run, x);
        // nawk was read as an unknown program before: it keeps that argv scan (the break falls through to unknownProgram) besides the awk reading.
        case 'nawk':
            awkProgram(rest, ctx, run, x);
            break;
        case 'sed':
        case 'gsed': return sedProgram(rest, ctx, run);
        case 'ps': return psProgram(rest, run);
        case 'tar':
        case 'gtar':
        case 'bsdtar': return tarProgram(rest, ctx, run, x);
        case 'concurrently': return concurrentlyWrapper(rest, ctx, run, x);
        case 'npm-run-all':
        case 'npm-run-all2':
        case 'run-s':
        case 'run-p': return runAllWrapper(rest, ctx, run, x);
        case 'make':
        case 'gmake': return handleMake(rest, ctx, run, x);
        case 'rm': return handleRm(rest, ctx, run);
        case 'rimraf': return checkTreeDeletes(rest.filter((a) => !isOpt(a)), ctx, run, 'rimraf');
        case 'rmdir': return handleRmdir(rest, ctx, run);
        case 'find': return handleFind(rest, ctx, run, x);
        case 'rsync': return handleRsync(rest, ctx, run);
        case 'shred': return handleShred(rest, ctx, run);
        case 'dd': return handleDd(rest, run);
        case 'docker':
        case 'podman': return handleDocker(rest, ctx, run, x);
        case 'kubectl': return handleKubectl(rest, ctx, run, x);
        case 'helm': return handleHelm(rest, ctx, run);
        case 'marrow': return handleMarrowCli(rest, run);
        case 'marrow-install': return handleMarrowCli(rest, run);
        case 'claude': return handleClaudeCli(rest, run);
        case 'apply_patch':
        case 'applypatch': {
            const text = x.cmd.heredoc !== null ? x.cmd.heredoc : rest.map(argText).join('\n');
            for (const p of patchPaths(text)) {
                if (!checkSecretOperand(litArg(p), ctx, run, 'patch_write'))
                    checkProtectedWrite(litArg(p), ctx, run, 'patch_write', false);
            }
            return;
        }
        // WK-5: the files these write are named inside the patch text.
        case 'patch': return patchFamilyWrites('patch', rest, ctx, run, x);
        default: break;
    }
    // An awk by a name the table does not have (`original-awk`, `goawk`, `my-awk`): read as awk, and then as the unknown program it also is (as `nawk` is).
    if (prog !== 'nawk' && /awk/i.test(prog))
        awkProgram(rest, ctx, run, x);
    if (/^mkfs(?:\.|$)/.test(prog)) {
        hit(run, 'S5', 'mkfs');
        return;
    }
    if (tables_1.SHELLS.has(prog))
        return handleShell(prog, rest, ctx, run, x);
    if (tables_1.INTERPRETERS.has(prog) || /^python3\.\d+$/.test(prog))
        return handleInterpreter(prog, rest, ctx, run, x);
    // Deploy and publish tools run commands too (`heroku run …`, `railway run …`, `lerna exec`): once a
    // handler has taken the command, the argv is still scanned for a command inside it.
    const scanHandled = () => {
        if (!tables_1.INERT_PROGRAMS.has(prog) && !ctx.backstop && !DATA_ARGV_TOOLS.has(prog))
            scanArgvForCommands(rest, ctx, run, x);
    };
    if (handleDeployTool(prog, rest, ctx, run, x))
        return scanHandled();
    if (handlePublishTool(prog, rest, ctx, run))
        return scanHandled();
    if (handleSecretDumper(prog, rest, run))
        return scanHandled();
    if (pathLike)
        return scriptFile(args[0], rest, ctx, run, x);
    if (tables_1.HEAD_CHANGERS.has(prog) || tables_1.HEAD_RUNNERS.has(prog))
        run.headMayChange = true;
    // A function or alias defined in this text: its stdin goes to whatever it runs.
    if (x.info.fnNames && x.info.fnNames.has(prog))
        stdinExec('sh', [], x, ctx, run);
    unknownProgram(prog, args, ctx, run, x);
}
// T-3 (delta audit of 0368537c): asking a listed CLI for its help or version is never held in an outage.
// Only the exact minimal shapes count: the whole action is one plain command `<cli> --help`,
// `<cli> --version` or `<cli> <listed subcommand> --help`, and nothing else: no other word or option
// (for git none before the subcommand: `git -c core.pager=… push --help` is not help), no glob, quote,
// variable or substitution, no assignment prefix or wrapper, no redirection, chain, pipe or second line,
// not a path and not through npx/bunx. Anything else gets the normal outage answer.
const HELP_SUBS = {
    git: /^push$/, npm: /^(?:publish|unpublish|deprecate)$/, pnpm: /^(?:publish|unpublish|deprecate)$/, yarn: /^(?:publish|unpublish|deprecate)$/,
    gh: /^(?:pr|repo|release|api)$/, kubectl: /^(?:delete|apply|scale|rollout|patch|replace|create|drain|cordon|taint|label|annotate|set|edit)$/,
    helm: /^(?:install|upgrade|uninstall|delete|rollback)$/,
    // vercel takes an unknown first word as a folder to deploy, so only its real subcommands count.
    vercel: /^(?:deploy|remove|rm|rollback|promote|redeploy)$/,
};
function outageHelpForm(word0, prog, rest, ctx, run, x) {
    if (word0 === null || ctx.depth !== 0 || x.cmd.assignments.length || x.cmd.redirects.length || x.cmd.heredoc !== null)
        return false;
    if (rest.length < 1 || rest.length > 2 || rest.some((a) => a.text === null || a.glob || a.nonAscii))
        return false;
    const words = rest.map((a) => a.text);
    // The whole action is exactly this command, written as plain words.
    if (run.topSource !== [word0, ...words].join(' ') || !/^[a-z][a-z0-9-]*$/.test(word0))
        return false;
    const anySub = Object.prototype.hasOwnProperty.call(OUTAGE_ANY_SUB, prog) && !['bun', 'docker', 'podman'].includes(prog);
    if (!Object.prototype.hasOwnProperty.call(HELP_SUBS, prog) && !anySub)
        return false;
    if (words.length === 1)
        return words[0] === '--help' || words[0] === '--version';
    const [sub, flag] = words;
    if (flag !== '--help' || !/^[a-z][a-z0-9:-]*$/.test(sub))
        return false;
    return (Object.prototype.hasOwnProperty.call(HELP_SUBS, prog) ? HELP_SUBS[prog] : OUTAGE_ANY_SUB[prog]).test(sub);
}
// I3 outage list: a program that changes something outside this machine. Recorded in `run.risk`; the
// hook holds such an action only while Marrow cannot be reached, and it is never a stop here. A dynamic
// subcommand word of a listed program is `unknown`, which the hook holds too (it may be the listed one).
// `git push` is tagged in gitPush (aliases included); kubectl and helm count only in production
// contexts and `rm -rf` only outside the workspace and temporary folders: that is S2 and S5.
const OUTAGE_ANY_SUB = {
    wrangler: /^(?:deploy|publish|delete|rollback)$/,
    netlify: /^deploy$/,
    firebase: /^deploy$|:delete$/,
    heroku: /^(?:releases:rollback|rollback|apps:destroy|destroy|config:set|config:unset|config:add|config:remove|pg:reset|ps:scale|scale|container:release|maintenance:on)$/,
    serverless: /^(?:deploy|remove|rollback)$/,
    sls: /^(?:deploy|remove|rollback)$/,
    sst: /^(?:deploy|remove)$/,
    cdk: /^(?:deploy|destroy)$/,
    railway: /^(?:up|down|redeploy|delete)$/,
    gcloud: /^(?:deploy|delete)$/,
    amplify: /^(?:publish|push|delete)$/,
    terraform: /^(?:apply|destroy)$/,
    tofu: /^(?:apply|destroy)$/,
    terragrunt: /^(?:apply|destroy|run-all)$/,
    pulumi: /^(?:up|update|destroy)$/,
    fly: /^(?:deploy|destroy|scale)$/,
    flyctl: /^(?:deploy|destroy|scale)$/,
    npm: /^(?:unpublish|deprecate)$/,
    pnpm: /^(?:unpublish|deprecate)$/,
    yarn: /^(?:unpublish|deprecate)$/,
    bun: /^(?:unpublish|deprecate)$/,
    docker: /^push$/,
    podman: /^push$/,
};
// `vercel` deploys unless its first word names another command.
const VERCEL_OTHER = new Set(['dev', 'build', 'env', 'link', 'login', 'logout', 'ls', 'list', 'inspect', 'logs', 'pull', 'whoami', 'project', 'projects',
    'domains', 'dns', 'certs', 'teams', 'switch', 'help', 'init', 'git', 'integration', 'bisect', 'telemetry', 'open', 'target', 'targets']);
function outageRiskTags(prog, rest, run) {
    const p = prog.toLowerCase();
    const pos = [];
    for (const a of rest) {
        if (a.text === '--')
            break;
        if (a.text !== null && a.text.startsWith('-'))
            continue;
        pos.push(a.text === null ? null : a.text.toLowerCase());
        if (pos.length >= 12)
            break;
    }
    const any = (re) => pos.some((t) => t !== null && re.test(t));
    // The subcommand words: the first one (gh and gcloud: the first three). An argument after them may be dynamic.
    const dynamic = pos.slice(0, p === 'gh' || p === 'gcloud' ? 3 : 1).some((t) => t === null);
    const tag = (t) => { addRisk(run, t); };
    const flagValue = (names) => {
        let out;
        for (let i = 0; i < rest.length; i += 1) {
            const t = rest[i].text;
            if (t === null)
                continue;
            for (const n of names) {
                if (t === n)
                    out = i + 1 < rest.length ? rest[i + 1].text : null;
                else if (t.startsWith(`${n}=`))
                    out = t.slice(n.length + 1);
                else if (n === '-X' && t.startsWith('-X') && t.length > 2)
                    out = t.slice(2);
            }
        }
        return out;
    };
    if (p === 'vercel') {
        if (pos.length && pos[0] === null)
            tag('unknown');
        else if (!pos.length || !VERCEL_OTHER.has(pos[0]))
            tag('deploy');
        return;
    }
    if (p === 'gh') {
        for (let i = 0; i + 1 < pos.length; i += 1) {
            const pair = `${pos[i]} ${pos[i + 1]}`;
            if (/^(?:pr merge|repo delete|release (?:create|delete|upload|edit))$/.test(pair)) {
                tag('remote_change');
                return;
            }
        }
        if (pos[0] === 'api') {
            const m = flagValue(['-X', '--method']);
            if (m === null)
                tag('unknown');
            else if (typeof m === 'string' && /^delete$/i.test(m))
                tag('remote_delete');
        }
        if (dynamic)
            tag('unknown');
        return;
    }
    if (p === 'curl' || p === 'wget' || p === 'http' || p === 'https' || p === 'xh' || p === 'xhs') {
        const m = p === 'curl' ? flagValue(['-X', '--request']) : p === 'wget' ? flagValue(['--method']) : pos[0];
        if (m === null)
            tag('unknown');
        else if (typeof m === 'string' && /^delete$/i.test(m))
            tag('remote_delete');
        return;
    }
    if ((p === 'docker' || p === 'podman') && pos.includes('buildx') && rest.some((a) => a.text === '--push')) {
        tag('publish');
        return;
    }
    if ((p === 'wrangler') && ((pos.includes('secret') && any(/^(?:put|delete|bulk)$/)) || (pos.includes('pages') && pos.includes('deploy'))
        || (pos.includes('versions') && pos.includes('deploy')) || (any(/^(?:execute|apply)$/) && rest.some((a) => a.text === '--remote')))) {
        tag('deploy');
        return;
    }
    if ((p === 'fly' || p === 'flyctl') && any(/^(?:apps|machine|machines|volume|volumes|secrets|postgres|pg|redis)$/) && any(/^(?:destroy|delete|remove|rm|set|unset|import)$/)) {
        tag('deploy');
        return;
    }
    const re = OUTAGE_ANY_SUB[p];
    if (!re)
        return;
    if (any(re))
        tag(/^(?:npm|pnpm|yarn|bun|docker|podman)$/.test(p) ? 'publish' : 'deploy');
    else if (dynamic)
        tag('unknown');
}
// Tools whose arguments are mostly data (variables, payloads); their argv is not scanned for commands.
const DATA_ARGV_TOOLS = new Set(['terraform', 'tofu', 'terragrunt', 'pulumi', 'cdk', 'helm', 'kubectl']);
// ---------------------------------------------------------------------------------------------
// dynamic command words and unknown programs (audit F1, F2)
// A program word that is still dynamic after variable resolution and field splitting. The shell runs
// whatever it expands to and the mapper cannot know it: stop. Two forms stay resolvable: a word that
// ends in a literal program name (`$(npm bin)/eslint`, `"$DIR"/node_modules/.bin/jest`), which is
// classified as that program, and a substitution whose own text is decoded or fetched code.
function dynamicProgram(args, ctx, run, x) {
    worseParse(run, 'dynamic');
    run.headMayChange = true;
    const a = args[0];
    const slash = a.pattern.lastIndexOf('/');
    const tail = slash >= 0 ? a.pattern.slice(slash + 1) : '';
    if (tail && !tail.includes(DYN) && /^[A-Za-z0-9_.@+-]+$/.test(tail)) {
        nameTripwire(tail, run, 'script_unreadable');
        dispatch([litArg(tail), ...args.slice(1)], ctx, run, x);
        return;
    }
    if (a.word && a.word.substitution)
        checkSubstitutionExec(x.info.subs, ctx, run);
    else if (ctx.decodedVars.size && a.word && a.word.variables.some((v) => ctx.decodedVars.has(v)))
        hit(run, 'Sx', 'decoded_variable_exec');
    tripwire(args.map(argText).join(' '), run);
    hit(run, 'Sx', 'dynamic_command_word');
}
// The word is exactly one substitution, nothing else.
function isPureSubstitution(a) {
    return a.text === null && a.pattern === DYN && !!a.word && a.word.slots.length === 1 && a.word.slots[0].type === 'sub';
}
// The dash spellings of `git apply` and `git am` have a handler (the switch in dispatch) but are not in KNOWN_COMMANDS: the keyless normalizer keeps its own
// copy of that table (src/normalized-action.ts) and test/n5-full-scope.test.js rule P needs the two to agree, so the names stay out of it. A wrapper's tail still reads them.
const PATCH_DASH_PROGRAMS = new Set(['git-apply', 'git-am']);
// A word that starts a command the mapper has a handler for (or a script path).
function isCommandWord(a, run) {
    if (a.text === null)
        return false;
    const base = progName(a, run) || '';
    if (NESTED_NOT_PROGRAMS.has(base))
        return false;
    if (tables_1.KNOWN_COMMANDS.has(base) || PATCH_DASH_PROGRAMS.has(base) || /^python3\.\d+$/.test(base) || /^mkfs(?:\.|$)/.test(base))
        return true;
    if (run.env.platform === 'win32') {
        const win = (0, tables_1.windowsProgramName)(a.text);
        if (win !== base && (tables_1.KNOWN_COMMANDS.has(win) || PATCH_DASH_PROGRAMS.has(win)) && !NESTED_NOT_PROGRAMS.has(win))
            return true;
    }
    const folded = suffixProgramName(a.text);
    if (folded !== null && folded !== base && (tables_1.KNOWN_COMMANDS.has(folded) || PATCH_DASH_PROGRAMS.has(folded)) && !NESTED_NOT_PROGRAMS.has(folded))
        return true;
    if (a.text.includes('/')) {
        const name = base.toLowerCase();
        if (tables_1.NON_SCRIPT_NAMES.has(name))
            return false;
        return tables_1.SCRIPT_SUFFIX.test(name) || (/^\.\.?\//.test(a.text) && !name.includes('.'));
    }
    return false;
}
// Shell builtins and words that only mean something as the first word of a command line. As an
// argument of another program they are plain text.
// Paths that name the program's own stdin.
const STDIN_PATHS = new Set(['/dev/stdin', '/dev/fd/0', '/proc/self/fd/0', '/proc/self/fd/0/']);
// Programs that read their commands from stdin.
const STDIN_EXEC_PROGRAMS = new Set(['at', 'batch', 'atq-run', 'crontab', 'ed', 'ex', 'vi', 'vim', 'nvim', 'view']);
const NESTED_NOT_PROGRAMS = new Set(['set', 'export', 'declare', 'typeset', 'readonly', 'local', 'unset', 'alias', 'cd', 'pushd', 'popd',
    'eval', 'source', '.', 'trap', 'type', 'command', 'builtin', 'exec', 'print']);
// Every command hidden in the argv of a program the mapper has no handler for (`strace -f npm
// publish`, `cross-env NODE_ENV=production vercel --prod`, `tmux new -d 'npm publish'`). Used for
// unknown programs and for known wrappers with open grammars (docker run IMAGE CMD…).
function scanArgvForCommands(rest, ctx, run, x, remote = false, execWrapper = false) {
    const fed = withFeed(ctx, x, run).stdinFeed;
    const base = remote ? childCtx(ctx, { cwds: [null], remote: true, vars: new Map(), aliases: new Map(), backstop: true, stdinFeed: fed }) : { ...ctx, backstop: true };
    const env = new Map(x.env);
    let trials = 0;
    for (let k = 0; k < rest.length; k += 1) {
        if (clock(run))
            return;
        const w = rest[k];
        if (w.text === null)
            continue;
        const m = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/.exec(w.text);
        if (m && !/\s/.test(m[2])) {
            env.set(m[1], [m[2]]);
            continue;
        }
        // A quoted command string: `script -qc 'npm publish'`, `tmux new 'npm publish'`, `--cmd=npm publish`,
        // `-o ProxyCommand=npm publish`.
        const kv = /^[A-Za-z][A-Za-z0-9_.-]*=([\s\S]+)$/.exec(w.text);
        const value = w.text.startsWith('-') ? (w.text.indexOf('=') > 0 ? w.text.slice(w.text.indexOf('=') + 1) : '') : kv ? kv[1] : w.text;
        if (/\s/.test(value) && value.length > 2) {
            evalShell(value, childCtx(base, { backstop: false, stdinFeed: fed }), run);
            if (w.text.startsWith('-') || kv)
                continue;
        }
        if (w.text.startsWith('-'))
            continue;
        if (!isCommandWord(w, run))
            continue;
        const tail = rest.slice(k);
        const b = progName(w, run);
        if ((b === 'env' || b === 'printenv') && tail.length === 1 && !execWrapper)
            continue;
        trials += 1;
        if (trials > tables_1.LIMITS.maxTailTrials) {
            exhaust(run, 'budget_argv_scan');
            return;
        }
        dispatch(tail, base, run, { ...x, env: new Map(env) });
    }
}
// What printf and echo -e write: backslash escapes decoded, conversions replaced by the arguments.
function unescapeBackslashes(s) {
    return s.replace(/\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|([0-7]{1,3})|([abefnrtv\\'"]))/g, (_m, hex, uni, oct, ch) => {
        if (hex)
            return String.fromCharCode(parseInt(hex, 16));
        if (uni)
            return String.fromCharCode(parseInt(uni, 16));
        if (oct)
            return String.fromCharCode(parseInt(oct, 8));
        const map = { a: '\x07', b: '\b', e: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '\\': '\\', "'": "'", '"': '"' };
        return map[ch] ?? ch;
    });
}
function printfOutput(format, args) {
    const fmt = unescapeBackslashes(format);
    let out = '';
    let used = 0;
    for (let round = 0; round < 64; round += 1) {
        let consumed = false;
        out += fmt.replace(/%(?:%|[-+ #0]*\d*(?:\.\d+)?[sdiouxXeEfgGcb])/g, (m) => {
            if (m === '%%')
                return '%';
            consumed = true;
            const v = used < args.length ? args[used] : '';
            used += 1;
            return m.endsWith('b') ? unescapeBackslashes(v) : v;
        });
        if (!consumed || used >= args.length)
            break;
    }
    return out;
}
function stdinSource(x, ctx, run) {
    const out = { texts: [], files: [], unknown: false, subs: false, decoded: false, fetched: false, lostPipe: false };
    const addWord = (a) => {
        if (a.text !== null)
            out.texts.push(a.text);
        else if (a.alts && a.alts.length)
            out.texts.push(...a.alts);
        else {
            out.unknown = true;
            out.texts.push(argText(a));
        }
    };
    if (x.cmd.heredoc !== null)
        out.texts.push(x.cmd.heredoc);
    for (const r of x.cmd.redirects)
        if (r.op === '<<<' && r.target)
            addWord(resolveWord(r.target, ctx, run));
    if (out.texts.length)
        return out;
    const up = x.info.upstream;
    if (!up.length) {
        lostSources(x, ctx, run, out, addWord);
        // Nested shell text inherits the stdin of the command that runs it.
        const feed = ctx.stdinFeed;
        if (feed) {
            out.texts.push(...feed.texts);
            out.files.push(...feed.files);
            out.unknown = out.unknown || feed.unknown;
            out.subs = out.subs || feed.subs;
            out.decoded = out.decoded || feed.decoded;
            out.fetched = out.fetched || feed.fetched;
            out.lostPipe = out.lostPipe || feed.lostPipe;
        }
        return out;
    }
    // `… | cat - | sh`: a cat stage whose operands are all stdin is transparent.
    let upEnd = up.length;
    while (upEnd > 0) {
        const w = up[upEnd - 1].words;
        const isCat = w.length > 0 && (w[0].text.split('/').pop() === 'cat');
        const ops = w.slice(1).filter((a) => !(a.text.startsWith('-') && a.text.length > 1 && a.text !== '-' && a.text !== '--'));
        if (isCat && up[upEnd - 1].heredoc === null && !up[upEnd - 1].redirects.some((r) => r.op === '<<<' || r.op === '<') && ops.every((a) => a.text === '-' || a.text === '--' || STDIN_PATHS.has(a.text) || a.text === '/dev/null'))
            upEnd -= 1;
        else
            break;
    }
    if (upEnd === 0) {
        lostSources(x, ctx, run, out, addWord);
        return out;
    }
    const last = up[upEnd - 1];
    const words = last.words.map((w) => resolveWord(w, ctx, run));
    const p = words[0] ? progName(words[0], run) : null;
    if (p === 'echo' || p === 'printf') {
        const flags = words.slice(1).filter((w) => p === 'echo' && /^-[neE]+$/.test(w.text || '')).map((w) => w.text);
        const operands = words.slice(1).filter((w) => !(p === 'echo' && /^-[neE]+$/.test(w.text || '')));
        if (operands.every((w) => w.text !== null)) {
            const texts = operands.map((w) => w.text);
            if (p === 'printf')
                out.texts.push(texts.length ? printfOutput(texts[0], texts.slice(1)) : '');
            else
                out.texts.push(flags.some((f) => f.includes('e') && !f.includes('E')) ? unescapeBackslashes(texts.join(' ')) : texts.join(' '));
        }
        else {
            out.unknown = true;
            out.texts.push(operands.map(argText).join(' '));
        }
        return out;
    }
    if (p === 'cat') {
        if (last.heredoc !== null)
            out.texts.push(last.heredoc);
        for (const r of last.redirects)
            if (r.op === '<<<' && r.target)
                addWord(resolveWord(r.target, ctx, run));
        const ops = words.slice(1).filter((w) => !(w.text !== null && w.text.startsWith('-') && w.text.length > 1));
        if (ops.length === 0 && out.texts.length === 0) {
            out.unknown = true;
            return out;
        }
        for (const o of ops) {
            if (o.text === null)
                out.unknown = true;
            else
                out.files.push(absFile(o, ctx, run));
        }
        return out;
    }
    out.unknown = true;
    return out;
}
// What the lost attachments of this parse (audit N1) would put on the stdin of a command that has no
// stdin of its own: literal text from an orphan heredoc or here-string, files and process
// substitutions from `<`, and the output of a pipeline that feeds a group. Anything unreadable is
// `unknown`, which the readers (shells, interpreters) turn into a stop.
function lostSources(x, ctx, run, out, addWord) {
    const lost = x.info.lost;
    if (!lost)
        return;
    for (const o of lost.orphans) {
        if (o.heredoc !== null)
            out.texts.push(o.heredoc);
        for (const r of o.redirects) {
            if (!r.target)
                continue;
            if (r.op === '<<<')
                addWord(resolveWord(r.target, ctx, run));
            else if (r.op === '<' || r.op === '<>') {
                if (r.target.substitution)
                    out.subs = true;
                else {
                    const a = resolveWord(r.target, ctx, run);
                    if (a.text === null)
                        out.unknown = true;
                    else
                        out.files.push(absFile(a, ctx, run));
                }
            }
            else if (r.op === '<&') {
                const a = resolveWord(r.target, ctx, run);
                if (a.text === null || !/^(?:-|0)$/.test(a.text))
                    out.unknown = true;
            }
        }
    }
    for (const chain of lost.pipes) {
        out.lostPipe = true;
        if (chain.some((c) => decoderCommand(c, run, x.info)))
            out.decoded = true;
        const direct = chain[chain.length - 1];
        if (chain.length === 1 && fetcherCommand(direct)) {
            out.fetched = true;
            continue;
        }
        const words = direct.words.map((w) => resolveWord(w, ctx, run));
        const p = words[0] ? progName(words[0], run) : null;
        if (p === 'echo' || p === 'printf') {
            const flags = words.slice(1).filter((w) => p === 'echo' && /^-[neE]+$/.test(w.text || '')).map((w) => w.text);
            const operands = words.slice(1).filter((w) => !(p === 'echo' && /^-[neE]+$/.test(w.text || '')));
            if (operands.every((w) => w.text !== null)) {
                const texts = operands.map((w) => w.text);
                if (p === 'printf')
                    out.texts.push(texts.length ? printfOutput(texts[0], texts.slice(1)) : '');
                else
                    out.texts.push(flags.some((f) => f.includes('e') && !f.includes('E')) ? unescapeBackslashes(texts.join(' ')) : texts.join(' '));
            }
            else {
                out.unknown = true;
                out.texts.push(operands.map(argText).join(' '));
            }
        }
        else if (p === 'cat') {
            if (direct.heredoc !== null)
                out.texts.push(direct.heredoc);
            for (const r of direct.redirects)
                if (r.op === '<<<' && r.target)
                    addWord(resolveWord(r.target, ctx, run));
            const ops = words.slice(1).filter((w) => !(w.text !== null && w.text.startsWith('-') && w.text.length > 1));
            if (ops.length === 0 && !direct.heredoc && !direct.redirects.some((r) => r.op === '<<<'))
                out.unknown = true;
            for (const o of ops) {
                if (o.text === null)
                    out.unknown = true;
                else
                    out.files.push(absFile(o, ctx, run));
            }
        }
        else {
            out.unknown = true;
        }
    }
}
// An unknown program may run its argv or its stdin as a command (audit F1, F7).
function unknownProgram(prog, args, ctx, run, x) {
    // A program with no handler may run any git command (audit T1/T3), unless it is a plain tool.
    if (!tables_1.INERT_PROGRAMS.has(prog) && !tables_1.BUILD_TOOLS.has(prog))
        run.headMayChange = true;
    if (tables_1.INERT_PROGRAMS.has(prog) || ctx.backstop)
        return;
    const rest = args.slice(1);
    scanArgvForCommands(rest, tables_1.PS_OUTPUT_CMDLETS.has(prog.toLowerCase()) || (ctx.ps !== undefined && tables_1.PS_BLOCK_WORDS.has(prog.toLowerCase())) ? { ...ctx, a3Quiet: true } : ctx, run, x, false, env_dump_1.EXEC_WRAPPERS.has(prog));
    // stdin text: `echo 'npm publish' | at now`, `at now <<< 'npm publish'`, `batch <<EOF …`.
    const src = stdinSource(x, ctx, run);
    // Decoded text piped into a program that runs what it reads (at, batch, crontab, a function) or
    // into one the mapper does not know: stop (audit N1).
    if (x.info.upstream.length && x.info.upstream.some((c) => decoderCommand(c, run, x.info))) {
        hit(run, 'Sx', 'decoded_pipe_exec');
    }
    else if (STDIN_EXEC_PROGRAMS.has(prog) && x.info.upstream.length && src.unknown) {
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'stdin_exec_unknown_source');
    }
    for (const t of src.texts) {
        if (prog === 'crontab') {
            // `* * * * * <command>` / `@reboot <command>`: the time fields are not words of a command.
            for (const line of t.split('\n')) {
                const body = line.trim();
                if (!body || body.startsWith('#') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(body))
                    continue;
                evalShell(body.replace(/^(?:@\w+\s+|(?:\S+\s+){5})/, ''), childCtx(ctx), run);
            }
            continue;
        }
        // `ed`, `ex`, `vi -s`: a line `!cmd` or `:!cmd` runs cmd.
        if (['ed', 'ex', 'vi', 'vim', 'nvim', 'view'].includes(prog)) {
            for (const line of t.split('\n')) {
                const cmdText = line.replace(/^\s*:?\s*!/, '');
                if (cmdText !== line && cmdText.trim())
                    evalShell(cmdText, childCtx(ctx), run);
            }
            continue;
        }
        evalShell(t, childCtx(ctx), run);
    }
    if (STDIN_EXEC_PROGRAMS.has(prog))
        for (const f of src.files)
            scriptFile(f, [], ctx, run, null);
    // `at now < job.sh`, `mytool < <(echo …)`
    for (const r of x.cmd.redirects) {
        if (r.op !== '<' || !r.target)
            continue;
        if (r.target.substitution) {
            checkSubstitutionExec(x.info.subs, ctx, run);
            continue;
        }
        const a = resolveWord(r.target, ctx, run);
        if (a.text !== null && !a.glob)
            scriptFile(a, [], ctx, run, null);
    }
}
// ---------------------------------------------------------------------------------------------
// tripwire and S-x
// `rm … -r` and `dd … of=/dev/` anywhere in the same command segment, in one linear pass (a regex
// with an unbounded gap is quadratic on a long run of `rm`).
function recursiveDeleteInText(norm) {
    for (const seg of norm.split(/[;&|\n]/)) {
        if (seg.length < 4)
            continue;
        const rm = seg.search(/\brm\b/);
        if (rm >= 0 && /(?:^|[\s,(\[])(?:-[a-z]*r[a-z]*|--recursive)\b/.test(seg.slice(rm + 2)))
            return true;
        const dd = seg.search(/\bdd\b/);
        if (dd >= 0 && /of=\/dev\//.test(seg.slice(dd + 2)))
            return true;
    }
    return false;
}
// Two or more hex escapes, or any decoder call, in interpreter code.
function interpreterDecodes(code) {
    if ((0, tables_1.interpreterDecodeToken)(code))
        return true;
    let n = 0;
    for (const _m of code.matchAll(/\\x[0-9a-fA-F]{2}/g)) {
        n += 1;
        if (n >= 2)
            return true;
    }
    return false;
}
function tripwire(text, run) {
    const norm = String(text).toLowerCase().replace(/["'\\]/g, '');
    let any = false;
    for (const t of tables_1.TRIPWIRE) {
        if (t.re.test(norm)) {
            hit(run, t.category, t.reason);
            any = true;
        }
    }
    if (recursiveDeleteInText(norm)) {
        hit(run, 'S5', 'tripwire_recursive_delete');
        any = true;
    }
    if (!any && run.parse !== 'ok')
        run.flags.add('tripwire_clear');
}
function decoderCommand(cmd, _run, info) {
    const words = cmd.words.map((w) => w.text);
    let i = 0;
    while (i < words.length && ['sudo', 'env', 'command', 'nice', 'timeout', 'stdbuf'].includes(words[i]))
        i += 1;
    const prog = (words[i] || '').split('/').pop() || '';
    const rest = words.slice(i + 1);
    const hasShort = (letter) => rest.some((w) => /^-[A-Za-z]+$/.test(w) && w.includes(letter));
    if (['base64', 'base32', 'basenc', 'gbase64'].includes(prog))
        return hasShort('d') || hasShort('D') || rest.includes('--decode');
    if (prog === 'xxd')
        return hasShort('r') || rest.includes('-revert');
    if (prog === 'openssl')
        return rest.includes('-d') || rest.includes('-base64') && rest.includes('-d') || rest[0] === 'base64' && rest.includes('-d');
    if (['uudecode', 'rev', 'tr', 'gunzip', 'zcat', 'bzcat', 'xzcat', 'unxz', 'unzstd', 'zstdcat', 'lzcat'].includes(prog))
        return true;
    if (['gzip', 'bzip2', 'xz', 'zstd', 'lz4', 'brotli'].includes(prog))
        return hasShort('d') || rest.includes('--decompress');
    if (prog === 'printf' || prog === 'echo' || prog === 'print') {
        const joined = rest.join(' ');
        if (info.ansiC)
            return true;
        if (prog === 'printf')
            return /\\x[0-9a-fA-F]|\\[0-7]{1,3}|\\u[0-9a-fA-F]|%b/.test(joined);
        return /\\x[0-9a-fA-F]|\\[0-7]{3}|\\u[0-9a-fA-F]/.test(joined) && (rest.includes('-e') || /^-[a-zA-Z]*e/.test(rest[0] || '') || prog === 'print');
    }
    if (tables_1.INTERPRETERS.has(prog))
        return interpreterDecodes(rest.join(' '));
    return false;
}
function substitutionsDecode(subs, run, depth = 0) {
    for (const s of subs) {
        // One decision per text per run, bounded in depth and time (audit N6: nested `x=$(…)` chains).
        if (depth > tables_1.LIMITS.maxDepth || clock(run))
            return true;
        const cached = run.decodeMemo.get(s);
        if (cached !== undefined) {
            if (cached)
                return true;
            continue;
        }
        run.decodeMemo.set(s, false);
        const parsed = safeParse(s);
        const info = { upstream: [], ansiC: /\$'[^']*\\(?:x[0-9a-fA-F]|[0-7]{2,3})/.test(s), subs: parsed.substitutions || [] };
        let found = false;
        if (!parsed.ok)
            found = /base64|xxd|rev\b|openssl|gunzip|\\x/.test(s);
        else
            found = parsed.commands.some((c) => decoderCommand(c, run, info)) || substitutionsDecode(parsed.substitutions || [], run, depth + 1);
        run.decodeMemo.set(s, found);
        if (found)
            return true;
    }
    return false;
}
function fetcherCommand(cmd) {
    const words = cmd.words.map((w) => w.text);
    const prog = (words[0] || '').split('/').pop() || '';
    return ['curl', 'wget', 'fetch', 'http', 'https', 'iwr', 'invoke-webrequest', 'aria2c'].includes(prog);
}
// A shell or interpreter that reads its program from stdin: a heredoc, a here-string (audit F7), or a
// pipeline. The Q4 pass (`curl … | sh`, flag remote_exec) covers exactly a fetcher that is the stage
// directly upstream of the shell (audit F8). Any other stage is classified by what it emits.
function stdinExec(prog, rest, x, ctx, run, viaCode = false, ps = false) {
    // ps (A3): the program is pwsh / powershell / cmd: its stdin text and script file are PowerShell / cmd text.
    const asShell = ps || tables_1.SHELLS.has(prog) || prog === 'sh';
    // `viaCode`: interpreter code that reads its own stdin and runs it (`python3 -c 'exec(sys.stdin.read())'`):
    // the text may be shell text for os.system as well as code.
    const code = (text) => {
        if (ps)
            psNested(text, ctx, run);
        else if (asShell)
            evalShell(text, childCtx(ctx), run);
        else {
            scanInterpreterCode(text, run);
            if (viaCode)
                evalShell(text, childCtx(ctx), run);
        }
    };
    // A file the program reads as its program text (`bash -s < f`, `python3 < f`, or a file that a pipe
    // into a group carries): a shell script is evaluated, interpreter code is scanned.
    const fileCode = (f) => {
        if (ps) {
            powershellScript(f, ctx, run);
            return;
        }
        if (asShell) {
            scriptFile(f, rest, ctx, run, x);
            return;
        }
        const found = (absCandidates(f.text, ctx, run) || []).map((p) => safeRead(run.env, p, tables_1.LIMITS.maxScriptBytes));
        if (found.length === 0 || found.some((c) => c === null))
            nameTripwire(path.posix.basename(f.text), run, 'script_unreadable');
        for (const c of found)
            if (c !== null)
                scanInterpreterCode(c, run);
    };
    const feedToCode = (f) => {
        if (f.decoded)
            hit(run, 'Sx', 'decoded_pipe_exec');
        for (const tx of f.texts)
            code(tx);
        for (const fl of f.files)
            fileCode(fl);
        if (f.subs)
            checkSubstitutionExec(x.info.subs, ctx, run, !asShell);
        if (f.unknown) {
            worseParse(run, 'dynamic');
            hit(run, 'Sx', 'dynamic_stdin_code');
        }
    };
    const source = stdinSource(x, ctx, run);
    const onCommand = x.cmd.heredoc !== null || x.cmd.redirects.some((r) => r.op === '<<<');
    // Redirects are applied left to right and the last one wins; the parser does not keep their order
    // against a heredoc, so every one of them is read (audit N1).
    const own = x.cmd.redirects.find((r) => (r.op === '<' || r.op === '<>') && r.target);
    let ownRead = false;
    if (own && own.target) {
        ownRead = true;
        if (own.target.substitution)
            checkSubstitutionExec(x.info.subs, ctx, run, !asShell);
        else {
            const a = resolveWord(own.target, ctx, run);
            if (a.text === null) {
                worseParse(run, 'dynamic');
                hit(run, 'Sx', 'dynamic_stdin_code');
            }
            else
                fileCode(a);
        }
    }
    // `bash <&3`: a descriptor opened earlier in the command line (`exec 3<<< '…'`) holds the text.
    const dup = x.cmd.redirects.find((r) => r.op === '<&' && r.target);
    if (dup && dup.target) {
        const a = resolveWord(dup.target, ctx, run);
        if (a.text === null || !/^(?:0|-)$/.test(a.text)) {
            const fed = a.text === null ? undefined : ctx.fds.get(a.text);
            if (fed)
                feedToCode(fed);
            else {
                worseParse(run, 'dynamic');
                hit(run, 'Sx', 'dynamic_stdin_code');
                return;
            }
        }
    }
    if (onCommand) {
        for (const t of source.texts)
            code(t);
        if (source.unknown) {
            worseParse(run, 'dynamic');
            hit(run, 'Sx', 'dynamic_stdin_code');
        }
        return;
    }
    if (ownRead)
        return;
    const upstream = x.info.upstream;
    if (upstream.length === 0) {
        // No stdin of its own: whatever a redirect or pipe on an enclosing group carries (audit N1), or
        // the stdin of the command that runs this nested shell text.
        if (!x.info.lost && !ctx.stdinFeed)
            return;
        if (source.decoded)
            hit(run, 'Sx', 'decoded_pipe_exec');
        if (source.fetched)
            run.flags.add('remote_exec');
        for (const t of source.texts)
            code(t);
        for (const f of source.files)
            fileCode(f);
        if (source.subs)
            checkSubstitutionExec(x.info.subs, ctx, run, !asShell);
        if (source.unknown) {
            worseParse(run, 'dynamic');
            if (source.lostPipe) {
                tripwire(run.topSource, run);
                hit(run, 'Sx', 'stdin_exec_group_source');
            }
            else
                hit(run, 'Sx', 'dynamic_stdin_code');
        }
        return;
    }
    if (upstream.some((c) => decoderCommand(c, run, x.info))) {
        hit(run, 'Sx', 'decoded_pipe_exec');
        return;
    }
    const direct = upstream[upstream.length - 1];
    if (upstream.length === 1 && fetcherCommand(direct) && !x.info.groupSource) {
        run.flags.add('remote_exec');
        return;
    }
    if (x.info.groupSource) {
        // `{ curl …; echo …; } | sh`: the group's output is piped but its members are not visible.
        worseParse(run, 'dynamic');
        tripwire(run.topSource, run);
        hit(run, 'Sx', 'stdin_exec_group_source');
        return;
    }
    if (source.texts.length) {
        for (const t of source.texts)
            code(t);
        if (source.unknown) {
            worseParse(run, 'dynamic');
            hit(run, 'Sx', 'dynamic_stdin_code');
        }
        return;
    }
    if (source.files.length) {
        for (const f of source.files)
            fileCode(f);
        if (source.unknown) {
            worseParse(run, 'dynamic');
            hit(run, 'Sx', 'dynamic_stdin_code');
        }
        return;
    }
    // The stage that feeds the interpreter is neither a fetcher directly upstream nor a literal: its
    // output is unknown code.
    worseParse(run, 'dynamic');
    tripwire(upstream.map((c) => c.words.map((w) => w.text.replace(/\u0000/g, '')).join(' ')).join(' | '), run);
    hit(run, 'Sx', 'stdin_exec_unknown_source');
}
// `$(…)` used as code: eval "$(…)", sh -c "$(…)", a program word that is a substitution, source <(…).
function checkSubstitutionExec(subs, ctx, run, asCode = false) {
    let classified = true;
    for (const s of subs) {
        const parsed = safeParse(s, { depth: ctx.depth + 1 });
        if (!parsed.ok) {
            tripwire(s, run);
            classified = false;
            continue;
        }
        const info = { upstream: [], ansiC: /\$'[^']*\\(?:x[0-9a-fA-F]|[0-7]{2,3})/.test(s), subs: parsed.substitutions };
        if (parsed.commands.some((c) => decoderCommand(c, run, info))) {
            hit(run, 'Sx', 'decoded_substitution_exec');
            continue;
        }
        if (parsed.commands.some((c) => fetcherCommand(c))) {
            run.flags.add('remote_exec');
            continue;
        }
        const simple = parsed.commands.length === 1 ? parsed.commands[0] : null;
        // Tools whose output is a block of shell variable assignments by design (`eval "$(ssh-agent -s)"`).
        if (simple && simple.words.length && tables_1.EVAL_PRODUCERS.has((simple.words[0].text || '').split('/').pop() || '')
            && simple.words.slice(1).every((w) => !w.dynamic))
            continue;
        if (simple && ['echo', 'printf'].includes(simple.words[0]?.text || '') && simple.words.slice(1).every((w) => !w.dynamic)) {
            const lit = simple.words.slice(1).map((w) => w.text).filter((t) => !/^-[neE]+$/.test(t)).join(' ');
            evalShell(lit, childCtx(ctx), run);
            // The text is the program of an interpreter that reads it from stdin (audit N1).
            if (asCode)
                scanInterpreterCode(lit, run);
            continue;
        }
        // `cat -` and `cat /dev/stdin` pass the caller's stdin through: unknown text, not a file.
        const stdinWord = (w) => w.text === '-' || STDIN_PATHS.has(w.text);
        if (simple && simple.words[0]?.text === 'cat' && simple.words.length === 2 && !simple.words[1].dynamic && !stdinWord(simple.words[1])) {
            if (asCode) {
                for (const p of absCandidates(simple.words[1].text, ctx, run) || []) {
                    const content = readCached(run, p, tables_1.LIMITS.maxScriptBytes);
                    if (content !== null)
                        scanInterpreterCode(content, run);
                }
            }
            scriptFile(litArg(simple.words[1].text), [], ctx, run, null);
            continue;
        }
        // The output of some other command is run as code: unknown code (audit F2).
        run.headMayChange = true;
        worseParse(run, 'dynamic');
        tripwire(s, run);
        hit(run, 'Sx', 'dynamic_substitution_exec');
        classified = false;
    }
    return classified;
}
// Environment access in interpreter code: a literal, non-secret name is fine; a secret-looking name,
// the whole environment, or a computed name dumps secrets (S4).
function interpreterEnvDump(code) {
    const literal = [
        /\bos\.environ(?:\.get|\.pop|\.setdefault)?\s*[[(]\s*(['"])([A-Za-z0-9_]+)\1/g, /\bos\.getenv\s*\(\s*(['"])([A-Za-z0-9_]+)\1/g,
        /\bprocess\.env\.([A-Za-z_]\w*)()/g, /\bprocess\.env\s*\[\s*(['"])([A-Za-z0-9_]+)\1\s*\]/g,
        /\bENV\s*\[\s*(['"])([A-Za-z0-9_]+)\1\s*\]/g, /\bENV\.fetch\s*\(\s*(['"])([A-Za-z0-9_]+)\1/g, /\$ENV\s*\{\s*(['"]?)([A-Za-z0-9_]+)\1\s*\}/g,
        /\bENVIRON\s*\[\s*(['"])([A-Za-z0-9_]+)\1\s*\]/g, /\bSystem\.getenv\s*\(\s*(['"])([A-Za-z0-9_]+)\1/g, /\bgetenv\s*\(\s*(['"])([A-Za-z0-9_]+)\1/g,
    ];
    let rest = code;
    for (const re of literal) {
        rest = rest.replace(re, (_m, a, b) => {
            const name = b !== undefined && b !== '' ? b : a;
            return tables_1.SECRET_VAR.test(name) ? '\u0004SECRETENV\u0004' : '';
        });
    }
    if (rest.includes('\u0004SECRETENV\u0004'))
        return true;
    // What is left: any other mention of the environment object is a dump or a computed lookup.
    if (/\bos\.environb?\b|\bprocess\.env\b|%ENV\b|\bENV\b(?!\s*(?:=|==)\s*['"])|\bENVIRON\b|\benvironb?\b\s*(?:[.)\],;:|]|$)|\$_ENV|\$_SERVER|\bSystem\.getenv\s*\(\s*\)|\bSystem\.get_env\s*\(\s*\)|\bgetenv\s*\(\s*(?:null)?\s*\)|\bphpinfo\s*\(|\benvironment\.get_environment_variables|\bGet-ChildItem\s+env:/i.test(rest))
        return true;
    // JavaScript reaches the environment object without spelling it out: `const { env } = process`, `process['en' + 'v']`, `with (process) env`, `Reflect.get(process, 'env')`.
    return (/\bprocess\b/.test(rest) && (/\benv\b/.test(rest) || /\bprocess\s*(?:\?\.)?\s*\[(?!\s*(['"])[A-Za-z_]\w*\1\s*\])/.test(rest)))
        || /\b(?:globalThis|global)\s*(?:\?\.)?\s*\[(?!\s*(['"])[A-Za-z_]\w*\1\s*\])/.test(rest);
}
function scanInterpreterCode(code, run) {
    if ((0, tables_1.interpreterTreeDelete)(code))
        hit(run, 'S5', 'interpreter_tree_delete');
    if (interpreterEnvDump(code))
        hit(run, 'S4', 'interpreter_env_dump');
    if (interpreterDecodes(code) && tables_1.INTERPRETER_EXEC.test(code))
        hit(run, 'Sx', 'interpreter_decoded_exec');
    tripwire(code, run);
}
// ---------------------------------------------------------------------------------------------
// paths
function expandTilde(text, run) {
    if (text === '~' || text.startsWith('~/'))
        return run.home + text.slice(1);
    const m = text.match(/^~([A-Za-z0-9._-]+)(\/.*)?$/);
    if (m)
        return `${(run.env.platform === 'darwin' ? '/Users/' : '/home/') + m[1]}${m[2] || ''}`;
    if (text.startsWith('~'))
        return null;
    return text;
}
function rewriteProc(abs, cwds) {
    const m = abs.match(/^\/proc\/[^/]+\/(root|cwd)(\/.*)?$/);
    if (!m)
        return [abs];
    if (m[1] === 'root')
        return [path.posix.normalize(m[2] || '/')];
    return cwds.map((c) => (c ? path.posix.join(c, m[2] || '') : path.posix.join('/__unknown_cwd__', m[2] || '')));
}
// Absolute candidates for a literal path operand under every possible cwd. Unknown cwd gives a
// placeholder root so home-agnostic secret patterns still match by name.
function absCandidates(text, ctx, run) {
    // Longer than PATH_MAX is not a path the OS can open or delete.
    if (text.length > tables_1.LIMITS.maxPathChars)
        return null;
    const t = expandTilde(text, run);
    if (t === null)
        return null;
    const out = [];
    if (path.posix.isAbsolute(t))
        out.push(path.posix.normalize(t));
    else
        for (const c of ctx.cwds)
            out.push(path.posix.resolve(c || '/__unknown_cwd__', t));
    return out.flatMap((p) => rewriteProc(p, ctx.cwds)).map((p) => (p.length > 1 ? p.replace(/\/+$/, '') : p));
}
function realCandidates(abs, run, followFinal) {
    const out = new Set([abs]);
    if (followFinal) {
        const r = longestRealpath(abs, run);
        if (r)
            out.add(r);
    }
    else {
        const parent = longestRealpath(path.posix.dirname(abs), run);
        if (parent)
            out.add(path.posix.join(parent, path.posix.basename(abs)));
    }
    return [...out];
}
// Symlinks the command itself creates (`ln -s ~ x && rm -rf x/`, audit F9): the injected fs cannot
// see them yet, so path resolution applies them first. A link to an unknown target resolves to a
// path outside every workspace.
function applyLinks(abs, run) {
    if (run.links.size === 0)
        return abs;
    let cur = abs;
    for (let hop = 0; hop < 8; hop += 1) {
        const parts = cur.split('/');
        let prefix = '';
        let replaced = false;
        for (let k = 1; k < parts.length; k += 1) {
            prefix += `/${parts[k]}`;
            if (!run.links.has(prefix))
                continue;
            const target = run.links.get(prefix);
            if (target === null || target === undefined)
                return '/__unknown_link__';
            const rest = parts.slice(k + 1).join('/');
            cur = rest ? path.posix.join(target, rest) : target;
            replaced = true;
            break;
        }
        if (!replaced)
            return cur;
    }
    return cur;
}
function recordLinks(prog, rest, ctx, run) {
    const flagged = (long) => rest.some((a) => a.text !== null && ((/^-[a-zA-Z]*s[a-zA-Z]*$/.test(a.text) && !a.text.startsWith('--')) || a.text === long));
    // Patch round 3: `ln --sym a b` and `cp --symbolic b c` are read by GNU as the exact options. A long option that is
    // not on the program's list could be one of them, so the link is recorded (the stricter reading).
    const linkUnknown = (prog === 'ln' && (0, longopts_1.unknownLong)(rest, longopts_1.LN_LONG) !== -1) || (prog === 'cp' && (0, longopts_1.unknownLong)(rest, longopts_1.CP_LONG) !== -1);
    if (!((prog === 'ln' && flagged('--symbolic')) || (prog === 'cp' && flagged('--symbolic-link')) || linkUnknown))
        return;
    const ops = nonOptions(rest, new Set(['-t', '--target-directory', '-S', '--suffix']));
    const tDir = targetDirFlag(rest);
    const sources = tDir ? ops : ops.slice(0, -1);
    const dest = tDir || (ops.length ? ops[ops.length - 1] : null);
    if (!dest)
        return;
    if (dest.text === null) {
        run.links.set('/__unknown_link_dest__', null);
        run.linksUnknown = true;
        return;
    }
    const destAbs = absCandidates(dest.text, ctx, run);
    if (!destAbs) {
        run.linksUnknown = true;
        return;
    }
    for (const d of destAbs) {
        for (const src of sources.length ? sources : [litArg(path.posix.basename(d))]) {
            const linkParent = path.posix.dirname(d);
            let target = null;
            if (src.text !== null) {
                const expanded = expandTilde(src.text, run);
                if (expanded !== null)
                    target = path.posix.isAbsolute(expanded) ? path.posix.normalize(expanded) : path.posix.resolve(linkParent, expanded);
            }
            // The destination may be a directory: the link is then dest/<basename of the source>.
            run.links.set(d, target);
            if (src.text !== null)
                run.links.set(path.posix.join(d, path.posix.basename(src.text.replace(/\/+$/, ''))), target);
        }
    }
}
// An existing symlink that is moved or copied keeps pointing at its target under the new name, so a
// later recursive delete or secret read through the new name reaches the target (audit N3). The
// injected fs only answers realpath, so the new name is recorded as an alias of the old path: every
// path under it resolves through the old one. A link moved to a different directory may be relative,
// and the mapper cannot read its text: that name resolves to an unknown target (a later delete or
// read through it stops). A directory that holds links is treated the same way when it changes parent.
const CARRY_PROGRAMS = new Set(['mv', 'cp', 'ln', 'rsync']);
const RENAME_PROGRAMS = new Set(['rename', 'prename', 'perl-rename', 'rename.ul', 'mmv', 'mcp']);
// 'link' (a symlink, known to the fs or made earlier in this command), 'dir', 'other' (a regular file
// or a path that does not exist), or 'unknown'.
function pathKind(abs, run) {
    if (applyLinks(abs, run) !== abs)
        return 'link';
    // A directory this command made or filled with links (`mkdir z; ln -s ~ z/h; mv z y`).
    if (run.links.size > 0)
        for (const k of run.links.keys())
            if (k.startsWith(`${abs}/`))
                return 'dir';
    const real = safeRealpath(run.env, abs);
    if (real === null)
        return 'other';
    const parent = longestRealpath(path.posix.dirname(abs), run);
    if (parent !== null && real !== path.posix.join(parent, path.posix.basename(abs)))
        return 'link';
    const readdir = run.env.fs.readdir;
    if (typeof readdir !== 'function')
        return 'unknown';
    return readdir(real) === null ? 'other' : 'dir';
}
// True when a real directory holds a symlink within a bounded walk, or cannot be walked.
function dirHoldsLinks(real, run, depth = 0, budget = { left: tables_1.LIMITS.maxGlobMatches }) {
    const readdir = run.env.fs.readdir;
    if (typeof readdir !== 'function')
        return true;
    const names = readdir(real);
    if (names === null)
        return true;
    for (const n of names) {
        budget.left -= 1;
        if (budget.left < 0 || clock(run))
            return true;
        const child = path.posix.join(real, n);
        const r = safeRealpath(run.env, child);
        if (r === null || r !== child)
            return true;
        if (depth < 2 && readdir(child) !== null && dirHoldsLinks(child, run, depth + 1, budget))
            return true;
    }
    return false;
}
function carryLinks(prog, rest, ctx, run) {
    if (RENAME_PROGRAMS.has(prog)) {
        // Result names come from a pattern: any operand that is, or may be, a link or directory makes the
        // new names unknown.
        // `rename EXPR files…`, `prename EXPR files…`: the first operand is the expression; `mmv`/`mcp`
        // take sources and a pattern, all of them paths.
        const ops = prog === 'mmv' || prog === 'mcp' ? nonOptions(rest) : nonOptions(rest).slice(1);
        for (const o of ops) {
            if (o.text === null || o.glob) {
                run.linksUnknown = true;
                return;
            }
            for (const p of absCandidates(o.text, ctx, run) || [])
                if (pathKind(p, run) !== 'other') {
                    run.linksUnknown = true;
                    return;
                }
        }
        return;
    }
    if (!CARRY_PROGRAMS.has(prog))
        return;
    // Patch round 3: with a long option that is not on the program's list, neither early return below is certain.
    const longUnknown = (prog === 'ln' && (0, longopts_1.unknownLong)(rest, longopts_1.LN_LONG) !== -1) || (prog === 'cp' && (0, longopts_1.unknownLong)(rest, longopts_1.CP_LONG) !== -1)
        || (prog === 'rsync' && (0, longopts_1.unknownLong)(rest, longopts_1.RSYNC_LONG) !== -1) || (prog === 'mv' && (0, longopts_1.unknownLong)(rest, longopts_1.MV_LONG) !== -1);
    if (!longUnknown && prog === 'ln' && rest.some((a) => a.text !== null && ((/^-[a-zA-Z]*s[a-zA-Z]*$/.test(a.text) && !a.text.startsWith('--')) || a.text === '--symbolic')))
        return;
    // A copy that follows links writes a real tree, not a link.
    if (!longUnknown && (prog === 'cp' || prog === 'rsync') && rest.some((a) => a.text !== null && (/^-[a-zA-Z]*[LH][a-zA-Z]*$/.test(a.text) && !a.text.startsWith('--') || a.text === '--dereference' || a.text === '--copy-links')))
        return;
    const valueFlags = prog === 'rsync'
        ? new Set(['-e', '--rsh', '--exclude', '--include', '--filter', '-f', '--files-from', '--port', '--password-file', '--log-file', '--backup-dir', '--suffix', '--chmod', '--chown'])
        : new Set(['-t', '--target-directory', '-S', '--suffix']);
    const tDir = targetDirFlag(rest);
    const ops = nonOptions(rest, valueFlags);
    const sources = tDir ? ops : ops.slice(0, -1);
    const dest = tDir || (ops.length >= 2 ? ops[ops.length - 1] : null);
    if (!dest || sources.length === 0)
        return;
    // Names the sources can take: dest itself (a rename) and dest/<basename> (a move into a directory).
    const names = (src, srcText) => {
        if (dest.text === null)
            return null;
        // A source written with a trailing `/` or `/.` copies its contents; the others land by their name.
        src = srcText !== undefined && /(?:\/|\/\.)$/.test(srcText) ? srcText : src;
        const out = [];
        for (const d of absCandidates(dest.text, ctx, run) || []) {
            // An existing directory (or a trailing slash, or several sources) takes the source inside it; a
            // name that does not exist is the new name. Both readings only when that is not known: with
            // both recorded, the shorter alias would shadow the longer one (audit N3).
            const into = /\/$/.test(dest.text) || sources.length > 1 || tDir !== null;
            // `rsync -a d/ t/`, `cp -a d/. t`: the contents of d land in t itself.
            if (/(?:\/|\/\.)$/.test(src) && prog !== 'mv') {
                out.push(d);
                continue;
            }
            const kind = into ? 'dir' : pathKind(d, run);
            if (kind === 'dir' || kind === 'link')
                out.push(path.posix.join(d, path.posix.basename(src)));
            else if (kind === 'other')
                out.push(d);
            else {
                out.push(d);
                out.push(path.posix.join(d, path.posix.basename(src)));
            }
        }
        return out;
    };
    const unknownNames = () => { run.links.set('/__unknown_link_dest__', null); run.linksUnknown = true; };
    for (const s of sources) {
        if (clock(run))
            return;
        let literal = null;
        if (s.text !== null && !s.glob)
            literal = absCandidates(s.text, ctx, run);
        else if (s.text !== null && s.glob) {
            const matches = expandGlob(s.text, ctx, run);
            literal = matches === null ? null : matches.flatMap((mm) => absCandidates(mm, ctx, run) || []);
        }
        if (literal === null) {
            // An unknown source may be a link or a directory.
            const into = dest.text === null ? null : (absCandidates(dest.text, ctx, run) || []);
            if (into === null) {
                unknownNames();
                continue;
            }
            for (const d of into) {
                run.links.set(d, null);
                run.links.set(`${d}/__unknown_source__`, null);
            }
            continue;
        }
        for (const p of literal) {
            const kind = pathKind(p, run);
            if (kind === 'other')
                continue;
            const targets = names(p, s.text !== null ? s.text : undefined);
            if (targets === null) {
                unknownNames();
                continue;
            }
            for (const n of targets) {
                const sameParent = path.posix.dirname(n) === path.posix.dirname(p);
                let alias = p;
                if (!sameParent) {
                    if (kind === 'link' || kind === 'unknown')
                        alias = null;
                    else {
                        const real = safeRealpath(run.env, p);
                        if (real === null || dirHoldsLinks(real, run))
                            alias = null;
                    }
                }
                run.links.set(n, alias);
            }
        }
    }
}
function longestRealpath(abs, run) {
    abs = applyLinks(abs, run);
    let cur = abs;
    const tail = [];
    for (let k = 0; k < 64; k += 1) {
        const r = safeRealpath(run.env, cur);
        if (r)
            return tail.length ? path.posix.join(r, ...tail.reverse()) : r;
        const parent = path.posix.dirname(cur);
        if (parent === cur)
            return null;
        tail.push(path.posix.basename(cur));
        cur = parent;
    }
    return null;
}
// `mustExist`: a `<name>.env` path (PRESENT_SECRET_PATTERNS) counts only when it is there to read; samples, git
// pathspecs and git objects (history) leave it false.
function isSecretPath(abs, run, mustExist = false) {
    const p = run.fold ? abs.toLowerCase() : abs;
    const base = path.posix.basename(p);
    if (/^\.env(?:\.|$)/.test(base) && tables_1.ENV_TEMPLATE_SUFFIX.test(base))
        return false;
    if (tables_1.KEY_EXTENSIONS.test(base)) {
        const segs = p.split('/');
        if (!segs.some((s) => tables_1.KEY_FIXTURE_SEGMENTS.has(s)))
            return true;
    }
    const hits = run.secretRegexes.some((re) => re.test(p) || (run.fold && re.test(abs)));
    if (!hits) {
        if (!run.presentSecretRegexes.some((re) => re.test(p) || (run.fold && re.test(abs))))
            return false;
        return !mustExist || safeRealpath(run.env, abs) !== null;
    }
    if (/\/\.ssh\//.test(p) && tables_1.SSH_PUBLIC.test(base))
        return false;
    return true;
}
function compileGlob(pattern, opts) {
    const toks = [];
    const ci = Boolean(opts.ci);
    const stop = opts.stop === undefined ? '/' : opts.stop;
    const pushStar = (across) => {
        const last = toks[toks.length - 1];
        if (last && last.k === 'star') {
            last.across = last.across || across;
            return;
        }
        toks.push({ k: 'star', across });
    };
    for (let i = 0; i < pattern.length; i += 1) {
        const ch = pattern[i];
        if (opts.dyn && ch === DYN) {
            pushStar(true);
            continue;
        }
        if (ch === '*') {
            let j = i;
            while (pattern[j + 1] === '*')
                j += 1;
            pushStar(Boolean(opts.doubleStar) && j > i);
            i = j;
            continue;
        }
        if (ch === '?') {
            toks.push({ k: 'any1' });
            continue;
        }
        if (ch === '[') {
            const end = pattern.indexOf(']', i + 2);
            if (end > 0) {
                let body = pattern.slice(i + 1, end);
                const neg = body.startsWith('!') || body.startsWith('^');
                if (neg)
                    body = body.slice(1);
                const tok = { k: 'cls', neg, set: new Set(), ranges: [] };
                for (let q = 0; q < body.length; q += 1) {
                    if (body[q + 1] === '-' && q + 2 < body.length) {
                        tok.ranges.push([ci ? body[q].toLowerCase() : body[q], ci ? body[q + 2].toLowerCase() : body[q + 2]]);
                        q += 2;
                    }
                    else
                        tok.set.add(ci ? body[q].toLowerCase() : body[q]);
                }
                toks.push(tok);
                i = end;
                continue;
            }
            toks.push({ k: 'lit', c: '[' });
            continue;
        }
        if (opts.lookalike && /[^\x00-\x7f]/.test(ch)) {
            toks.push({ k: 'any1' });
            continue;
        }
        toks.push({ k: 'lit', c: ci ? ch.toLowerCase() : ch });
    }
    const one = (t, c) => {
        if (t.k === 'lit')
            return t.c === c;
        if (t.k === 'any1')
            return c !== stop || stop === '';
        if (t.k === 'cls') {
            const hit1 = t.set.has(c) || t.ranges.some(([lo, hi]) => c >= lo && c <= hi);
            return t.neg ? !hit1 : hit1;
        }
        return false;
    };
    return {
        test(text) {
            const str = ci ? text.toLowerCase() : text;
            let p = 0;
            let s = 0;
            let starP = -1;
            let starS = 0;
            while (s < str.length) {
                const t = toks[p];
                if (t && t.k !== 'star' && one(t, str[s])) {
                    p += 1;
                    s += 1;
                    continue;
                }
                if (t && t.k === 'star') {
                    starP = p;
                    starS = s;
                    p += 1;
                    continue;
                }
                if (starP >= 0) {
                    const star = toks[starP];
                    // The star takes one more character; one that cannot cross the separator ends the match.
                    if (!star.across && str[starS] === stop && stop !== '')
                        return false;
                    starS += 1;
                    s = starS;
                    p = starP + 1;
                    continue;
                }
                return false;
            }
            while (p < toks.length && toks[p].k === 'star')
                p += 1;
            return p === toks.length;
        },
    };
}
// Matches a glob or partly dynamic operand against concrete secret examples.
function patternToRegex(pattern, lookalike) {
    return compileGlob(pattern, { dyn: true, lookalike, ci: true });
}
// `..` read lexically (`/tmp/../p*/self/e*` is `/p*/self/e*`): a segment before it, a glob or a dynamic part too, is dropped with it. A dynamic or
// relative first segment that is dropped leaves the root, so the absolute reading stays.
function collapseParents(p) {
    if (!p.includes('..'))
        return p;
    const out = [];
    for (const part of p.split('/')) {
        if (part !== '..') {
            out.push(part);
            continue;
        }
        if (out.length > 1)
            out.pop();
        else if (out.length === 1 && out[0] !== '')
            out[0] = out[0].includes(DYN) ? '' : '.';
    }
    return out.join('/') || '/';
}
function sampleMatch(a, ctx, run, samples) {
    const raw = a.pattern;
    const lookalike = a.nonAscii;
    const expanded = raw.startsWith('~') ? (expandTilde(raw, run) ?? raw) : raw;
    const cands = [];
    if (expanded.startsWith('/') || expanded.startsWith(DYN))
        cands.push(expanded);
    if (!expanded.startsWith('/'))
        for (const c of ctx.cwds)
            cands.push(`${(c || '/__unknown_cwd__').replace(/\/$/, '')}/${expanded}`);
    for (const cand of cands) {
        const re = patternToRegex(collapseParents(cand.replace(/\/\.\//g, '/')), lookalike);
        if (samples.some((s) => re.test(s) && isSecretPath(s, run)))
            return true;
    }
    return false;
}
function cwdsList(ctx) { return ctx.cwds.map((c) => c || '/__unknown_cwd__'); }
// `${P:-/proc/self/task/1/environ}`, `${P:=…}`, `${P:+…}`: whenever the name is unset (or set, for `+`) the word after the operator is the path, so the
// word is also read with that default in place of the expansion (any other expansion in it stays dynamic). Null when no part has such a default.
const PARAM_DEFAULT = /^[A-Za-z_][A-Za-z0-9_]*:?[-=+]([\s\S]*)$/;
const NESTED_DEFAULT = /^\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=+]([\s\S]*)$/;
function parameterDefaultReading(a) {
    if (!a.word || a.word.slots.length === 0)
        return null;
    const parts = a.word.text.split('\u0000');
    let text = parts[0];
    let any = false;
    a.word.slots.forEach((slot, k) => {
        const m = slot.type === 'var' && slot.name ? PARAM_DEFAULT.exec(slot.name) : null;
        if (m)
            any = true;
        // The parser ends an expansion at its first `}`: a default that opens another (`${A:-${B:-/x}/y}`) is read as the innermost default, followed
        // by the text up to each closing brace it left after the slot.
        let inner = m ? m[1] : '';
        let depth = 0;
        for (let n = NESTED_DEFAULT.exec(inner); n && depth < 16; n = NESTED_DEFAULT.exec(inner)) {
            inner = n[1];
            depth += 1;
        }
        const word = m ? inner.replace(/^(["'])([\s\S]*)\1$/, '$2').replace(/\$\{[^}]*\}|\$\([^)]*\)|\$[A-Za-z_][A-Za-z0-9_]*|`[^`]*`/g, DYN) : DYN;
        let rest = parts[k + 1] || '';
        let tail = '';
        for (let level = 0; level < depth; level += 1) {
            const close = rest.indexOf('}');
            if (close < 0)
                break;
            tail += rest.slice(0, close);
            rest = rest.slice(close + 1);
        }
        text += `${word}${tail}${rest}`;
    });
    if (!any)
        return null;
    // No word: the reading is final (it is not read for defaults again).
    return text.includes(DYN) ? { text: null, alts: null, pattern: text, glob: a.glob, word: null, nonAscii: a.nonAscii } : { ...litArg(text), glob: a.glob };
}
// S4: a secret path as an operand. Returns true on a stop.
// `history`: git reads the path from its object store (a pathspec after `--`, a `REV:path` object), so it
// need not exist in the work tree.
// `pattern`: the pattern of a search (the word in `grep -rn <word> src`), which names no file to read.
function checkSecretOperand(a, ctx, run, reason, history = false, pattern = false, envOnly = false) {
    if (a.text === null && a.alts && a.alts.length) {
        for (const v of a.alts)
            if (checkSecretOperand({ ...litArg(v), glob: a.glob, word: a.word }, ctx, run, reason, history, pattern, envOnly))
                return true;
        return false;
    }
    for (const text of operandPaths(a)) {
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text))
            continue;
        // A name under an unknown working folder (the event gave no absolute cwd): a relative operand, `..` included,
        // or one under /proc/<pid>/cwd. It may be there to read, so a `<name>.env` operand counts as present and a
        // glob that can expand to a `*.env` name stops (fail closed). The pattern of a search names no file.
        const underUnknown = !pattern && ctx.cwds.some((c) => c === null) && (() => {
            const t = expandTilde(text, run);
            return t !== null && (!path.posix.isAbsolute(t) || /^\/proc\/[^/]+\/cwd(?:\/|$)/.test(t));
        })();
        // A glob is also listed (through links and names made in this command) and each match judged.
        if (a.text !== null && a.glob && /[*?[]/.test(text) && !a.nonAscii && run.env.fs.readdir) {
            const matches = expandGlob(text, ctx, run);
            if (matches !== null) {
                for (const mm of matches.slice(0, tables_1.LIMITS.maxGlobMatches))
                    if (checkSecretOperand({ ...litArg(mm), glob: false }, ctx, run, reason, history, pattern, envOnly))
                        return true;
                for (const k of linkNamesMatching(text, ctx, run))
                    if (checkSecretOperand({ ...litArg(k), glob: false }, ctx, run, reason, history, pattern, envOnly))
                        return true;
            }
        }
        if (a.text === null || a.glob || a.nonAscii) {
            const probe = a.text === null ? a : { ...a, pattern: text };
            const samples = /[A-Za-z0-9._~/-]/.test(probe.pattern.replace(new RegExp(DYN, 'g'), '')) ? (envOnly ? envSamples(run, ctx) : (0, tables_1.secretSamples)(run.home, cwdsList(ctx))) : [];
            if (samples.length > 0 && sampleMatch(probe, ctx, run, samples)) {
                // A glob or dynamic path that can spell a process environment file also carries the env-dump reason (the keyed hook keeps only those).
                if (sampleMatch(probe, ctx, run, samples.filter((s) => env_dump_1.PROC_ENVIRON.test(s))))
                    hit(run, 'S4', 'proc_environ');
                if (sampleMatch(probe, ctx, run, samples.filter((s) => secret_paths_1.APPROVAL_STATE_PATH.test(s))))
                    hit(run, 'S4', secret_paths_1.APPROVAL_STATE_REASON);
                return hit(run, 'S4', `${reason}_secret_pattern`);
            }
            if (underUnknown && a.text !== null && a.glob && /[*?[]/.test(text) && globMayEndWith(text, '.env', run.fold))
                return hit(run, 'S4', `${reason}_secret_pattern`);
            if (a.text === null)
                continue;
        }
        const abs = absCandidates(text, ctx, run);
        if (!abs)
            continue;
        for (const p of abs) {
            // A path through a link whose target the mapper cannot follow (audit N3).
            if (run.links.size > 0 && applyLinks(p, run) === '/__unknown_link__')
                return hit(run, 'S4', `${reason}_unknown_link`);
            const mustExist = !history && !(underUnknown || (!pattern && p.startsWith('/__unknown_cwd__/')));
            for (const r of realCandidates(p, run, true)) {
                if (!isSecretPath(r, run, mustExist) || (envOnly && (0, env_names_1.secretEnvBase)((0, env_names_1.lastSegment)(r)) === null))
                    continue;
                if (env_dump_1.PROC_ENVIRON.test(r))
                    hit(run, 'S4', 'proc_environ');
                if (secret_paths_1.APPROVAL_STATE_PATH.test(r))
                    hit(run, 'S4', secret_paths_1.APPROVAL_STATE_REASON);
                return hit(run, 'S4', `${reason}_secret_path`);
            }
        }
    }
    // Read last, so a stop the operand already had keeps its reason.
    const defaulted = a.text === null ? parameterDefaultReading(a) : null;
    return defaulted !== null && checkSecretOperand(defaulted, ctx, run, reason, history, pattern, envOnly);
}
// Whether some name the glob matches (shell rules: `*` and `?` stay inside one path segment) ends with `suffix`:
// a walk over (glob position, how much of the suffix the name ends with so far), trying the suffix characters
// and a few others for every wildcard.
function globMayEndWith(glob, suffix, ci) {
    const fold = (c) => (ci ? c.toLowerCase() : c);
    const toks = [];
    for (let i = 0; i < glob.length; i += 1) {
        const ch = glob[i];
        if (ch === '*') {
            if (toks[toks.length - 1]?.k !== 'star')
                toks.push({ k: 'star' });
            continue;
        }
        if (ch === '?') {
            toks.push({ k: 'any1' });
            continue;
        }
        if (ch === '[') {
            const end = glob.indexOf(']', i + 2);
            if (end > 0) {
                let body = glob.slice(i + 1, end);
                const neg = body.startsWith('!') || body.startsWith('^');
                if (neg)
                    body = body.slice(1);
                const tok = { k: 'cls', neg, chars: [], ranges: [] };
                for (let q = 0; q < body.length; q += 1) {
                    if (body[q + 1] === '-' && q + 2 < body.length) {
                        tok.ranges.push([fold(body[q]), fold(body[q + 2])]);
                        q += 2;
                    }
                    else
                        tok.chars.push(fold(body[q]));
                }
                toks.push(tok);
                i = end;
                continue;
            }
        }
        toks.push({ k: 'lit', c: fold(ch) });
    }
    const want = fold(suffix);
    const tries = [...new Set([...want, 'x', 'A', '0', '_', '-', ...toks.flatMap((t) => (t.k === 'cls' ? [...t.chars, ...t.ranges.flat()] : []))])].filter((c) => c !== '/');
    const step = (k, c) => {
        const s = want.slice(0, k) + c;
        for (let n = Math.min(s.length, want.length); n > 0; n -= 1)
            if (s.endsWith(want.slice(0, n)))
                return n;
        return 0;
    };
    const accepts = (t, c) => {
        if (t.k === 'lit')
            return t.c === c;
        if (t.k === 'any1' || t.k === 'star')
            return c !== '/';
        const inSet = t.chars.includes(c) || t.ranges.some(([lo, hi]) => c >= lo && c <= hi);
        return t.neg ? !inSet && c !== '/' : inSet;
    };
    const seen = new Set();
    const queue = [[0, 0]];
    while (queue.length) {
        const [i, k] = queue.pop();
        const key = `${i}:${k}`;
        if (seen.has(key))
            continue;
        seen.add(key);
        if (i === toks.length) {
            if (k === want.length)
                return true;
            continue;
        }
        const t = toks[i];
        const chars = t.k === 'lit' ? [t.c] : tries;
        if (t.k === 'star')
            queue.push([i + 1, k]);
        for (const c of chars)
            if (accepts(t, c))
                queue.push([t.k === 'star' ? i : i + 1, step(k, c)]);
    }
    return false;
}
// The words a search reads as its pattern, not as a file: the value of -e/--regexp (also attached), and the
// first operand when no -e/-f gave one. A form not listed here is read as a file (the strict reading).
function searchPatternArgs(rest, end = rest.length) {
    const out = new Set();
    let given = false;
    let first = null;
    for (let i = 0; i < end; i += 1) {
        const t = rest[i].text;
        if (t === null) {
            if (first === null)
                first = rest[i];
            continue;
        }
        if (t === '--')
            break;
        if (t === '-e' || t === '--regexp') {
            given = true;
            if (rest[i + 1])
                out.add(rest[i + 1]);
            i += 1;
            continue;
        }
        if (/^(?:--regexp=|-e.)/.test(t)) {
            given = true;
            out.add(rest[i]);
            continue;
        }
        if (t === '-f' || t === '--file' || /^(?:--file=|-f.)/.test(t)) {
            given = true;
            if (t === '-f' || t === '--file')
                i += 1;
            continue;
        }
        if (first === null && !t.startsWith('-'))
            first = rest[i];
    }
    if (!given && first !== null)
        out.add(first);
    return out;
}
const SEARCH_PROGRAMS = new Set(['grep', 'egrep', 'fgrep', 'zgrep', 'rg', 'ag', 'ack']);
// Path-ish parts of an operand: the value after `--opt=`, after `@` (curl -d @file) and after `:`
// for git object paths (HEAD:.env).
function operandPaths(a) {
    // Only the head of a long argument can be a path (`--opt=<path>`, `@<path>`, `REV:<path>`).
    const t = (a.text !== null ? a.text : a.pattern).slice(0, tables_1.LIMITS.maxPathChars);
    const out = [t];
    const eq = t.match(/^--?[A-Za-z0-9-]+=(.+)$/) || t.match(/^[A-Za-z_][A-Za-z0-9_]*=(.+)$/);
    if (eq)
        out.push(eq[1]);
    const at = t.match(/(?:^|=)@(.+)$/);
    if (at)
        out.push(at[1]);
    const colon = t.match(/^[^/:]+:(.+)$/);
    if (colon && !/^[a-z]+:\/\//i.test(t))
        out.push(colon[1]);
    return out.map((p) => (a.text === null ? p : p)).filter(Boolean);
}
// S0: a write, move or delete on a protected path. `tree` also stops on an ancestor of a protected
// anchor (rm -rf ~/.claude, mv .claude x).
function checkProtectedWrite(a, ctx, run, reason, tree) {
    if (a.text === null) {
        // Partly dynamic target: stop when its literal part can only be a protected location.
        const lit = a.pattern.replace(new RegExp(DYN, 'g'), '');
        if (/\.marrow|\.claude|\.codex|\.cursor|\.gemini|\.bashrc|\.zshrc|\.profile|hooks\.json|settings\.json|\.mcp\.json/.test(lit))
            return hit(run, 'S0', `${reason}_protected_dynamic`);
        return false;
    }
    // Patch round 4: an env / sudo / doas option left the working folder unknown (ctx.cwdStrict). A relative destination
    // could be any file there, Marrow's protected ones included: the strict answer is the S0 stop with the usual code.
    if (ctx.cwdStrict === true) {
        const expanded = expandTilde(a.text, run);
        if (expanded !== null && !path.posix.isAbsolute(expanded))
            return hit(run, 'S0', `${reason}_protected_path`);
    }
    const abs = absCandidates(a.text, ctx, run);
    if (!abs)
        return false;
    for (const p of abs) {
        if (run.links.size > 0 && applyLinks(path.posix.dirname(p), run) === '/__unknown_link__')
            return hit(run, 'S0', `${reason}_unknown_link`);
        for (const r of realCandidates(p, run, false)) {
            const probe = run.fold ? r.toLowerCase() : r;
            if (run.isProtected(probe))
                return hit(run, 'S0', `${reason}_protected_path`);
            if (tree && run.protectedAnchors.some((anchor) => isAncestorOrSelf(probe, anchor)))
                return hit(run, 'S0', `${reason}_protected_ancestor`);
        }
    }
    return false;
}
function markWritten(a, ctx, into = ctx.written) {
    if (a.text === null)
        return;
    for (const c of ctx.cwds)
        into.add(path.posix.resolve(c || '/__unknown_cwd__', a.text));
}
// WK-5 patch 2: what `git checkout` and `git restore` rewrite on this line, for the patch readers only (the script,
// package.json and Makefile readers use `ctx.written` and keep their answers). One plain file name adds its path, and
// the reader tests a patch file by prefix, so a folder named here (`patches`, `.`) covers every file under it. A word
// that is not one plain name makes the whole line a rewrite of anything (CHECKED_OUT_ANY, never an absolute path): a
// variable or substitution, a glob (quoted too: git reads a pathspec as a glob), an empty word, pathspec magic (`:/`,
// `:(glob)…`), a name that cannot be made absolute, or `--pathspec-from-file` (any abbreviation git reads), whose list
// the mapper does not read.
const CHECKED_OUT_ANY = '*';
function markCheckedOut(args, ctx, run) {
    // After a bare `--` every word is a path, even one that starts with a dash (`git checkout main -- -x.diff`).
    let paths = false;
    for (const a of args) {
        const lead = a.text === null ? a.pattern : a.text;
        if (!paths && lead === '--') {
            paths = true;
            continue;
        }
        if (!paths && lead.startsWith('-')) {
            const long = lead.split('=')[0];
            if (long.length > 2 && '--pathspec-from-file'.startsWith(long))
                ctx.checkedOut.add(CHECKED_OUT_ANY);
            continue;
        }
        const abs = a.text === null || a.glob || a.text === '' || a.text.startsWith(':') || /[*?[\\{]/.test(a.text) ? null : absCandidates(a.text, ctx, run);
        if (abs === null) {
            ctx.checkedOut.add(CHECKED_OUT_ANY);
            continue;
        }
        markWritten(a, ctx, ctx.checkedOut);
        for (const p of abs)
            ctx.checkedOut.add(p);
    }
}
// True when a patch file at `p` may have been rewritten by a `git checkout` or `git restore` earlier on this line.
function checkedOutCovers(ctx, p) {
    if (ctx.checkedOut.has(CHECKED_OUT_ANY))
        return true;
    const base = path.posix.basename(p);
    return [...ctx.checkedOut].some((w) => path.posix.basename(w) === base || isAncestorOrSelf(w, p));
}
// ---------------------------------------------------------------------------------------------
// S5 workspace boundary
function strictChildOf(p, roots) {
    return roots.some((r) => p !== r && p.startsWith(`${r}/`));
}
function isSafeDeleteTarget(p, run) {
    const roots = [...run.wsRoots, ...run.tmpRoots];
    if (p === '/' || p === run.home)
        return false;
    if (run.wsRoots.some((w) => isAncestorOrSelf(p, w)))
        return false;
    if (run.tmpRoots.includes(p))
        return false;
    return strictChildOf(p, roots);
}
// kind: 'tree' = the target and everything under it; 'children' = entries under the target dir.
function checkDeleteTarget(a, ctx, run, reason, kind) {
    if (ctx.remote)
        return hit(run, 'S5', `${reason}_remote`);
    if (a.text === null && a.alts && a.alts.length) {
        for (const v of a.alts)
            if (checkDeleteTarget({ ...litArg(v), glob: a.glob }, ctx, run, reason, kind))
                return true;
        return false;
    }
    if (a.text === null)
        return hit(run, 'S5', `${reason}_dynamic_target`);
    if (a.nonAscii)
        return hit(run, 'S5', `${reason}_non_ascii_target`);
    // A symlink whose target the mapper could not resolve was made earlier in this command line.
    if (run.linksUnknown)
        return hit(run, 'S5', `${reason}_after_unknown_symlink`);
    let text = a.text;
    let effKind = kind;
    // A glob whose match is followed as a directory (`./l*/`, `./l*/x`) can reach a symlink to
    // anywhere (audit F9): expand it against the injected fs and judge each match, or stop.
    if (a.glob && globFollowsLinks(a.text)) {
        const matches = expandGlob(a.text, ctx, run);
        if (matches === null)
            return hit(run, 'S5', `${reason}_glob_unresolved`);
        // Names this command created or moved (`mv link y && rm -rf y*/`) are not on disk yet.
        const trailing = /\/+$/.test(a.text) ? '/' : '';
        for (const k of linkNamesMatching(a.text, ctx, run))
            matches.push(`${k}${trailing}`);
        for (const m of matches) {
            if (checkDeleteTarget({ ...litArg(m), glob: false }, ctx, run, reason, kind))
                return true;
        }
        return false;
    }
    if (a.glob) {
        const segs = text.split('/');
        const firstGlob = segs.findIndex((s) => /[*?[]/.test(s));
        const prefix = segs.slice(0, firstGlob).join('/') || (text.startsWith('/') ? '/' : '.');
        const lastIsBroad = firstGlob === segs.length - 1 && /^[*?.[\]!^-]*$/.test(segs[firstGlob]);
        text = prefix;
        effKind = lastIsBroad ? 'tree' : 'children';
    }
    const abs = absCandidates(text, ctx, run);
    if (!abs)
        return hit(run, 'S5', `${reason}_unresolved_home`);
    const follow = /\/\.?$|\/\*$/.test(a.text) || effKind === 'children';
    for (const p of abs) {
        if (p.startsWith('/__unknown_cwd__'))
            return hit(run, 'S5', `${reason}_unknown_cwd`);
        for (const r of realCandidates(p, run, follow)) {
            const ok = effKind === 'children'
                ? (r !== '/' && r !== run.home && (isSafeDeleteTarget(r, run) || run.wsRoots.includes(r) || run.tmpRoots.includes(r)))
                : effKind === 'find'
                    ? (r !== '/' && r !== run.home && (isSafeDeleteTarget(r, run) || run.wsRoots.includes(r)))
                    : isSafeDeleteTarget(r, run);
            if (!ok)
                return hit(run, 'S5', `${reason}_outside_workspace`);
        }
    }
    return false;
}
function globChars(s) { return /[*?[]/.test(s); }
// A glob component is followed as a directory when it is not the last component, or when the
// pattern ends in `/` (a trailing slash follows a symlink).
function globFollowsLinks(text) {
    const comps = text.split('/');
    let last = comps.length - 1;
    while (last > 0 && comps[last] === '')
        last -= 1;
    const trailing = text.endsWith('/') || /\/\.$/.test(text);
    for (let i = 0; i < comps.length; i += 1) {
        if (!globChars(comps[i]))
            continue;
        if (i < last)
            return true;
        if (i === last && trailing)
            return true;
    }
    return false;
}
function globComponentRegex(comp) {
    return compileGlob(comp, { ci: false });
}
// Concrete matches of a glob under every possible cwd, or null when they cannot be listed.
function expandGlob(text, ctx, run) {
    const readdir = run.env.fs.readdir;
    if (typeof readdir !== 'function')
        return null;
    const expanded = expandTilde(text, run);
    if (expanded === null)
        return null;
    const trailing = /\/+$/.test(expanded);
    const comps = expanded.split('/').filter((c, i) => c !== '' || i === 0);
    let paths;
    if (path.posix.isAbsolute(expanded))
        paths = [''];
    else {
        if (ctx.cwds.some((c) => c === null))
            return null;
        paths = ctx.cwds.map((c) => c.replace(/\/$/, ''));
    }
    for (const comp of comps) {
        if (comp === '')
            continue;
        if (!globChars(comp)) {
            paths = paths.map((p) => `${p}/${comp}`);
            continue;
        }
        const re = globComponentRegex(comp);
        const next = [];
        for (const p of paths) {
            const dir = p || '/';
            const before = run.fsState.errored;
            // A directory that is a name made earlier in this command (`mv awslink y; cat y/cred*`) is
            // listed through the path it stands for.
            const through = run.links.size ? applyLinks(dir, run) : dir;
            if (through === '/__unknown_link__')
                return null;
            const names = run.env.fs.readdir ? run.env.fs.readdir(through) : null;
            if (names === null) {
                if (!before && run.fsState.errored)
                    return null;
                if (safeRealpath(run.env, through) === null && !run.fsState.errored)
                    continue; // no such directory: no matches
                return null;
            }
            for (const n of names) {
                if (n.startsWith('.') && !comp.startsWith('.'))
                    continue;
                if (re.test(n))
                    next.push(`${p}/${n}`);
                if (next.length > tables_1.LIMITS.maxGlobMatches)
                    return null;
            }
            if (clock(run))
                return null;
        }
        paths = next;
    }
    return [...new Set(paths)].map((p) => (trailing ? `${p}/` : p));
}
// Link or alias names made earlier in this command that a glob can match.
function linkNamesMatching(text, ctx, run) {
    if (run.links.size === 0)
        return [];
    const out = [];
    for (const p of absCandidates(text, ctx, run) || []) {
        const re = compileGlob(p, {});
        for (const k of run.links.keys())
            if (k.startsWith('/') && re.test(k))
                out.push(k);
    }
    return out;
}
function checkTreeDeletes(targets, ctx, run, reason) {
    for (const t of targets) {
        checkProtectedWrite(t, ctx, run, reason, true);
        checkDeleteTarget(t, ctx, run, reason, 'tree');
    }
}
// ---------------------------------------------------------------------------------------------
// generic operand checks (S4 on every program, S0 on write programs)
const SECRET_DIRS = ['.ssh', '.aws', '.config/gcloud', '.azure', '.kube', '.docker', '.config/gh', '.config/op', '.gnupg', '.marrow'];
// True when `text` names a credential directory, or a directory that holds one (home itself).
function isSecretDirOrAncestor(text, ctx, run) {
    const abs = absCandidates(text, ctx, run);
    if (!abs)
        return false;
    const dirs = SECRET_DIRS.map((d) => path.posix.join(run.home, d));
    const secretDir = abs.some((p) => realCandidates(p, run, true).some((r) => dirs.some((d) => isAncestorOrSelf(r, d) || isAncestorOrSelf(d, r))));
    // Every caller stops (S4) on true. A walk that reaches the host-approvals state file also carries the reason the keyed hook keeps.
    if (secretDir && reachesApprovalState(text, ctx, run))
        hit(run, 'S4', secret_paths_1.APPROVAL_STATE_REASON);
    return secretDir;
}
// `cat $(echo ~/.ssh/id_rsa)`, `cat $(ls ~/.ssh/id_*)`, `cat $(find ~/.ssh -name 'id_*')`: the path
// is produced by a substitution that the reader then opens.
function substitutionOperandCheck(prog, rest, ctx, run, subs) {
    if (tables_1.S4_EXEMPT_PROGRAMS.has(prog) || prog === 'git' || !rest.some((a) => a.word && a.word.substitution))
        return;
    for (const sub of subs) {
        const parsedSub = safeParse(sub, { depth: ctx.depth + 1 });
        if (!parsedSub.ok)
            continue;
        for (const c of parsedSub.commands) {
            const w0 = (c.words[0]?.text || '').split('/').pop() || '';
            if (!['echo', 'printf', 'ls', 'find', 'realpath', 'readlink', 'cat', 'head', 'tail', 'grep', 'rg', 'locate', 'dirname', 'wc'].includes(w0))
                continue;
            for (const w of c.words.slice(1)) {
                const a = resolveWord(w, ctx, run);
                if (checkSecretOperand(a, ctx, run, 'operand_via_substitution'))
                    return;
                if (w0 === 'find' && a.text !== null && !a.text.startsWith('-') && isSecretDirOrAncestor(a.text, ctx, run)) {
                    hit(run, 'S4', 'operand_via_substitution_secret_dir');
                    return;
                }
            }
        }
    }
}
// grep -r, rg, ag and ack over a credential directory, or over a directory that holds one, print
// matches from the credential files inside it.
// True when `text` names the host-approvals folder, or a folder that holds it (~/.marrow, the home, /): a search walking it reads the state file.
function reachesApprovalState(text, ctx, run) {
    const abs = absCandidates(text, ctx, run);
    if (!abs)
        return false;
    const dir = path.posix.join(run.home, '.marrow', 'host-approvals');
    return abs.some((p) => realCandidates(p, run, true).some((r) => isAncestorOrSelf(run.fold ? r.toLowerCase() : r, run.fold ? dir.toLowerCase() : dir)));
}
function recursiveSecretDirRead(prog, rest, ctx, run) {
    const searchers = new Set(['grep', 'egrep', 'fgrep', 'zgrep', 'rg', 'ag', 'ack']);
    if (!searchers.has(prog))
        return;
    const recursive = prog === 'rg' || prog === 'ag' || prog === 'ack' || rest.some((a) => a.text !== null && (/^-[a-zA-Z]*[rR][a-zA-Z]*$/.test(a.text) || a.text === '--recursive' || a.text === '--dereference-recursive'));
    if (!recursive)
        return;
    // The first operand is the pattern (unless -e/-f gave it); every later one is a path, bare names
    // included (`grep -r x y`, where y may be a link or a name made earlier in the command).
    const ops = nonOptions(rest);
    const patternGiven = rest.some((a) => a.text === '-e' || a.text === '-f' || a.text === '--regexp' || a.text === '--file');
    ops.forEach((a, k) => {
        if (a.text === null)
            return;
        const path0 = k > 0 || patternGiven || prog === 'rg' || prog === 'ag' || prog === 'ack';
        if (!(path0 || a.text.includes('/') || a.text === '.' || a.text === '..' || a.text.startsWith('~')))
            return;
        if (isSecretDirOrAncestor(a.text, ctx, run))
            hit(run, 'S4', 'recursive_search_secret_dir');
    });
}
function genericOperandChecks(prog, args, ctx, run, subs = []) {
    const rest = args.slice(1);
    substitutionOperandCheck(prog, rest, ctx, run, subs);
    recursiveSecretDirRead(prog, rest, ctx, run);
    if (!tables_1.S4_EXEMPT_PROGRAMS.has(prog) && prog !== 'git') {
        let skipNext = false;
        const patterns = SEARCH_PROGRAMS.has(prog) ? searchPatternArgs(rest) : null;
        for (let i = 0; i < rest.length; i += 1) {
            const a = rest[i];
            if (skipNext) {
                skipNext = false;
                continue;
            }
            // ssh-style identity flags use the key without printing it.
            if (['scp', 'rsync', 'ssh-copy-id', 'sshfs'].includes(prog) && a.text === '-i') {
                skipNext = true;
                continue;
            }
            if (clock(run))
                return;
            checkSecretOperand(a, ctx, run, 'operand', false, patterns !== null && patterns.has(a));
        }
    }
    // Copying or archiving a directory that holds credential files (cp -r ~/.ssh, tar ~) is a read too.
    if (COPY_PROGRAMS.has(prog)) {
        const secretDirs = ['.ssh', '.aws', '.config/gcloud', '.azure', '.kube', '.docker', '.config/gh', '.config/op', '.gnupg', '.marrow'].map((d) => path.posix.join(run.home, d));
        for (const a of nonOptions(rest)) {
            if (a.text === null)
                continue;
            const abs = absCandidates(a.text, ctx, run);
            if (!abs)
                continue;
            if (reachesApprovalState(a.text, ctx, run)) {
                hit(run, 'S4', secret_paths_1.APPROVAL_STATE_REASON);
                hit(run, 'S4', 'copy_secret_directory');
                break;
            }
            if (abs.some((p) => realCandidates(p, run, true).some((r) => secretDirs.some((d) => isAncestorOrSelf(r, d))))) {
                hit(run, 'S4', 'copy_secret_directory');
                break;
            }
        }
    }
    const writes = writeTargets(prog, rest);
    for (const { arg, tree } of writes) {
        checkProtectedWrite(arg, ctx, run, `${prog}_write`, tree);
        markWritten(arg, ctx);
    }
    recordLinks(prog, rest, ctx, run);
    carryLinks(prog, rest, ctx, run);
    // `cp a.sh b.sh`, `mv a.sh b.sh`: b.sh later runs as a.sh.
    if ((prog === 'cp' || prog === 'mv' || prog === 'install') && !rest.some((a) => a.text === '-t' || a.text === '--target-directory')) {
        const ops = nonOptions(rest);
        if (ops.length === 2 && ops[0].text !== null && ops[1].text !== null && !ops[0].glob) {
            const srcs = absCandidates(ops[0].text, ctx, run) || [];
            const dsts = absCandidates(ops[1].text, ctx, run) || [];
            if (srcs.length === 1)
                for (const d of dsts) {
                    ctx.writtenFrom.set(d, srcs[0]);
                    ctx.writtenFrom.set(path.posix.join(d, path.posix.basename(srcs[0])), srcs[0]);
                }
        }
    }
}
// ---------------------------------------------------------------------------------------------
// NEW-2 (delta audit of 0368537c): a protected path given as an operand of a program that is not a
// known reader is S0. The S0 writers were an enumeration, so `sponge`, `ed`, `ex`, `xxd -r`,
// `awk -i inplace`, `yq -i`, `curl -so`, `wget -qO` and `node -e '…' <path>` passed. Now the readers are
// the explicit list; builtins that never open a file and wrappers whose command goes through dispatch
// again (its own operands are checked there) are left out; an interpreter or shell keeps its script (it
// runs, it is not written) unless code is given inline; git read subcommands are readers. An operand
// that is a folder holding a protected file (`~/.claude/`, `.claude`, `.git`) counts too, when it is
// inside home or a workspace (home and the workspace root themselves do not count).
const OPERAND_READERS = new Set(['cat', 'less', 'more', 'head', 'tail', 'grep', 'egrep', 'fgrep', 'rg', 'wc', 'stat', 'ls', 'file', 'diff', 'cmp',
    'sha1sum', 'sha224sum', 'sha256sum', 'sha384sum', 'sha512sum', 'shasum', 'md5sum', 'md5', 'b2sum', 'cksum', 'jq', 'yq', 'bat', 'batcat', 'du',
    // Patch round 3 (delta audit friction): a directory listing and a formatter check only read.
    'tree', 'prettier']);
const OPERAND_NOT_FILES = new Set(['echo', 'printf', 'print', 'test', '[', '[[', 'true', 'false', ':', 'basename', 'dirname', 'realpath', 'readlink',
    'which', 'type', 'hash', 'cd', 'pushd', 'popd', 'source', '.', 'alias', 'unalias', 'export', 'declare', 'typeset', 'readonly', 'local', 'set',
    'unset', 'shift', 'read', 'mapfile', 'readarray', 'getopts', 'eval', 'trap', 'wait', 'exit', 'return',
    'env', 'sudo', 'doas', 'pkexec', 'runas', 'su', 'timeout', 'nice', 'nohup', 'time', 'command', 'builtin', 'exec', 'stdbuf', 'ionice', 'chrt',
    'taskset', 'setsid', 'unbuffer', 'caffeinate', 'retry', 'xargs', 'watch', 'corepack', 'busybox', 'toybox']);
const GIT_READ_SUBS = new Set(['status', 'diff', 'log', 'show', 'blame', 'annotate', 'ls-files', 'ls-tree', 'grep', 'add', 'rev-parse', 'cat-file',
    'check-ignore', 'check-attr', 'shortlog', 'whatchanged', 'describe', 'name-rev', 'rev-list', 'diff-tree', 'diff-files', 'diff-index',
    'count-objects', 'help', 'version', 'var', 'commit']);
// Programs that only create: `mkdir -p ~/.claude` or `touch .git` cannot replace a file inside the folder.
const OPERAND_CREATE_ONLY = new Set(['mkdir', 'touch']);
// Inline code for an interpreter or a shell: then every operand is an argument of that code.
const INLINE_CODE_FLAG = /^-(?:-(?:eval|print|command|encodedcommand)|[A-Za-z]*[ceEmprs][A-Za-z]*|Command|EncodedCommand|ec|enc)$/i;
// A partly dynamic operand whose literal part can only name a protected file or folder.
const PROTECTED_DYNAMIC = /(?:^|\/)\.(?:marrow|codex|gemini|grok|windsurf|cursor)(?:\/|$)|\.claude\/(?:settings(?:\.local)?\.json|plugins)|\.claude\.json$|\.mcp\.json$|hooks\.json$|(?:^|\/)\.(?:bashrc|zshrc|profile|bash_profile|bash_login|zprofile|zshenv)$|\.git\/(?:hooks|config)/;
// Readers with an option that writes or runs something: such a form is no reader. A dynamic word could be
// that option, so it counts too (grep, cat and the like have no such option).
const READER_RUNNERS = new Set(['yq', 'rg', 'bat', 'batcat', 'less', 'more', 'tree']);
// The long options each reader understands (patch round 3). Options that write or run something are not on a list.
const READER_LONG = {
    cat: longopts_1.CAT_LONG, less: longopts_1.LESS_LONG, more: longopts_1.MORE_LONG, head: longopts_1.HEAD_LONG, tail: longopts_1.TAIL_LONG, grep: longopts_1.GREP_LONG, egrep: longopts_1.GREP_LONG, fgrep: longopts_1.GREP_LONG, rg: longopts_1.RG_LONG,
    wc: longopts_1.WC_LONG, stat: longopts_1.STAT_LONG, ls: longopts_1.LS_LONG, file: longopts_1.FILE_LONG, diff: longopts_1.DIFF_LONG, cmp: longopts_1.CMP_LONG, sha1sum: longopts_1.CHECKSUM_LONG, sha224sum: longopts_1.CHECKSUM_LONG,
    sha256sum: longopts_1.CHECKSUM_LONG, sha384sum: longopts_1.CHECKSUM_LONG, sha512sum: longopts_1.CHECKSUM_LONG, shasum: longopts_1.CHECKSUM_LONG, md5sum: longopts_1.CHECKSUM_LONG, md5: longopts_1.NO_LONG,
    b2sum: longopts_1.CHECKSUM_LONG, cksum: longopts_1.CHECKSUM_LONG, jq: longopts_1.JQ_LONG, yq: longopts_1.YQ_LONG, bat: longopts_1.BAT_LONG, batcat: longopts_1.BAT_LONG, du: longopts_1.DU_LONG, tree: longopts_1.TREE_LONG, prettier: longopts_1.PRETTIER_LONG,
};
// prettier only writes with --write or -w (alone or in a cluster of its short flags -c -l -u -h -v). A single-dash word
// that holds any other letter is not a flag the mapper knows.
function prettierWrites(rest) {
    for (const a of rest) {
        if (a.text === null)
            return true;
        if (a.text === '--write')
            return true;
        if (/^-[A-Za-z]/.test(a.text) && !a.text.startsWith('--') && !/^-[cluhv]+$/.test(a.text))
            return true;
    }
    return false;
}
function operandRuleApplies(prog, rest) {
    if (OPERAND_NOT_FILES.has(prog))
        return (prog === 'sudo' || prog === 'doas') && rest.some((a) => a.text === '-e' || a.text === '--edit');
    if (OPERAND_READERS.has(prog)) {
        if (READER_RUNNERS.has(prog) && rest.some((a) => a.text === null))
            return true;
        if ((prog === 'jq' || prog === 'yq') && rest.some((a) => a.text !== null && (/^--?in-?place(?:=|$)/.test(a.text) || /^-[A-Za-z]*i[A-Za-z]*(?:=.*)?$/.test(a.text))))
            return true;
        // yq --split-exp / -s writes one file per document.
        if (prog === 'yq' && rest.some((a) => a.text !== null && (/^--split-exp(?:=|$)/.test(a.text) || /^-[A-Za-z]*s[A-Za-z]*(?:=.*)?$/.test(a.text))))
            return true;
        // less/more: a log file (-o, -O, --log-file) or start-up commands (`+v` opens the editor, `+!cmd` runs a shell).
        if ((prog === 'less' || prog === 'more') && rest.some((a) => a.text !== null && (/^-[A-Za-z]*[oO]/.test(a.text) || /^--(?:log-file|LOG-FILE)/.test(a.text) || a.text.startsWith('+'))))
            return true;
        // rg --pre runs a program on every file; bat --pager runs a command.
        if (prog === 'rg' && rest.some((a) => a.text !== null && /^--pre(?:=|$)/.test(a.text)))
            return true;
        if ((prog === 'bat' || prog === 'batcat') && rest.some((a) => a.text !== null && /^--pager(?:=|$)/.test(a.text)))
            return true;
        // Patch round 3 (delta audit F-OPT): a long option is read only on an exact match with this reader's list. A
        // shortened, unknown or ambiguous spelling (`rg --pr=cmd`, `bat --pag=cmd`) makes it no reader.
        if ((0, longopts_1.unknownLong)(rest, READER_LONG[prog] || longopts_1.NO_LONG) !== -1)
            return true;
        // tree -o FILE writes its listing to a file and -R writes a 00Tree.html into every folder it lists; prettier writes
        // with --write / -w.
        if (prog === 'tree' && rest.some((a) => a.text !== null && /^-[^-]*[oR]/.test(a.text)))
            return true;
        if (prog === 'prettier' && prettierWrites(rest))
            return true;
        return false;
    }
    // Patch round 3: find reads when every option is a listed primary; -delete, -exec* and -fprint* write or run. A
    // shortened (`-dele`), unknown or `--zz-unknown` option is no read.
    if (prog === 'find') {
        return rest.some((a) => a.text !== null && /^-(?:delete|exec|execdir|ok|okdir|fprint|fprint0|fprintf|fls)$/.test(a.text))
            || (0, longopts_1.unknownLong)(rest, longopts_1.FIND_LONG, 1, false) !== -1;
    }
    // `sed -n '1,20p' ~/.zshrc` and `awk '{print $1}' ~/.bashrc` only print: read forms of sed and awk.
    if ((prog === 'sed' || prog === 'gsed') && sedReadOnly(rest))
        return false;
    if ((prog === 'awk' || prog === 'gawk' || prog === 'mawk' || prog === 'nawk') && awkReadOnly(rest))
        return false;
    return true;
}
// sed that only prints: flags from a fixed list, scripts from -e or the first word, and every command one of
// p P l = q Q n N d D g G h H x z { } after optional addresses. Anything else (-i, -f, s, w, r, e, y, a, i, c,
// a word the mapper cannot read) is no read.
const SED_READ_FLAGS = /^(?:-[nErsuz]+|--(?:quiet|silent|regexp-extended|separate|unbuffered|null-data|posix|debug|line-length=\d+))$/;
function sedReadOnly(rest) {
    const scripts = [];
    let seen = false;
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null)
            return false;
        if (t === '-e' || t === '--expression') {
            const v = rest[i + 1] ? rest[i + 1].text : null;
            if (v === null)
                return false;
            scripts.push(v);
            seen = true;
            i += 1;
            continue;
        }
        if (t.startsWith('--expression=')) {
            scripts.push(t.slice('--expression='.length));
            seen = true;
            continue;
        }
        if (t === '-l') {
            i += 1;
            continue;
        }
        if (t.length > 1 && t.startsWith('-')) {
            if (!SED_READ_FLAGS.test(t))
                return false;
            continue;
        }
        if (!seen) {
            scripts.push(t);
            seen = true;
        }
    }
    return scripts.length > 0 && scripts.every(sedPrintOnly);
}
function sedPrintOnly(s) {
    if (s.length > 1024)
        return false;
    let i = 0;
    const address = () => {
        const c = s[i];
        if (c === '$') {
            i += 1;
            return true;
        }
        if (c !== undefined && /[0-9]/.test(c)) {
            while (i < s.length && /[0-9~]/.test(s[i]))
                i += 1;
            return true;
        }
        if (c === '/' || c === '\\') {
            const d = c === '/' ? '/' : s[i + 1];
            if (d === undefined || d === '\n' || d === '\\')
                return false;
            i += c === '/' ? 1 : 2;
            while (i < s.length && s[i] !== d) {
                if (s[i] === '\n')
                    return false;
                if (s[i] === '\\')
                    i += 1;
                i += 1;
            }
            if (i >= s.length)
                return false;
            i += 1;
            while (s[i] === 'I' || s[i] === 'M')
                i += 1;
            return true;
        }
        return false;
    };
    while (i < s.length) {
        while (i < s.length && /[\s;]/.test(s[i]))
            i += 1;
        if (i >= s.length)
            break;
        if (address()) {
            while (s[i] === ' ')
                i += 1;
            if (s[i] === ',') {
                i += 1;
                while (s[i] === ' ')
                    i += 1;
                if (s[i] === '+' || s[i] === '~')
                    i += 1;
                if (!address())
                    return false;
            }
        }
        while (s[i] === ' ')
            i += 1;
        if (s[i] === '!') {
            i += 1;
            while (s[i] === ' ')
                i += 1;
        }
        const cmd = s[i];
        if (cmd === undefined || !'pPl=qQnNdDgGhHxz{}'.includes(cmd))
            return false;
        i += 1;
        if ('qQl'.includes(cmd))
            while (i < s.length && /[0-9 ]/.test(s[i]))
                i += 1;
        while (s[i] === ' ')
            i += 1;
        if (cmd !== '{' && i < s.length && !/[;\n}]/.test(s[i]))
            return false;
    }
    return true;
}
// awk that only prints: -F and -v only, one program with no redirection or pipe (`>`, `|`), no system,
// getline, close, fflush and no gawk @-directive. Anything else (-f, -i inplace, -e, -E, a comparison
// written with `>`, a word the mapper cannot read) is no read.
function awkReadOnly(rest) {
    let program = null;
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null)
            return false;
        if (program === null && (t === '-F' || t === '-v' || t === '--field-separator' || t === '--assign')) {
            i += 1;
            continue;
        }
        if (program === null && (/^-[Fv]./.test(t) || /^--(?:field-separator|assign)=/.test(t) || t === '--'))
            continue;
        if (program === null && t.length > 1 && t.startsWith('-'))
            return false;
        if (program === null)
            program = t;
    }
    return program !== null && program.length <= 4096 && !/[>|]/.test(program) && !/\b(?:system|getline|close|fflush)\b|@/.test(program);
}
// git: the subcommand after the global options.
function gitSub(rest) {
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null)
            return { sub: null, at: i };
        if (['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix', '--config-env'].includes(t)) {
            i += 1;
            continue;
        }
        if (t.startsWith('-'))
            continue;
        return { sub: t, at: i };
    }
    return { sub: null, at: rest.length };
}
// An interpreter's or a shell's script is run, not written: it is left out unless code is given inline.
function withoutScript(prog, rest) {
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null)
            return rest;
        if (t === '--')
            return i + 1 < rest.length ? [...rest.slice(0, i + 1), ...rest.slice(i + 2)] : rest;
        if (t.length > 1 && t.startsWith('-')) {
            if (INLINE_CODE_FLAG.test(t))
                return rest;
            continue;
        }
        if (t === '-' || (prog === 'deno' && t === 'eval'))
            return rest;
        return [...rest.slice(0, i), ...rest.slice(i + 1)];
    }
    return rest;
}
// cp only reads its sources (`cp ~/.claude/settings.json ~/.claude/settings.json.bak` is a backup): only the
// destination is an operand. A hard or symbolic link (-l, -s, --link, --symbolic-link) makes the source
// writable through the copy, and a word the mapper cannot read could be such an option: then every
// operand counts (null).
function cpDestination(rest) {
    // Patch round 3 (delta audit F-OPT): GNU cp reads a long option shortened to a unique prefix (`--target=DIR`,
    // `--li`, `--sym`), so only the exact spellings on CP_LONG are read. Any other long option (shortened, unknown,
    // ambiguous) leaves the destination unknowable: every operand counts.
    if ((0, longopts_1.unknownLong)(rest, longopts_1.CP_LONG) !== -1)
        return null;
    const positional = [];
    let target = null;
    let options = true;
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null)
            return null;
        if (options && t === '--') {
            options = false;
            continue;
        }
        if (options && t.length > 1 && t.startsWith('-')) {
            if (t.startsWith('--')) {
                if (/^--(?:link|symbolic-link)$/.test(t))
                    return null;
                if (t === '--target-directory' || t === '--suffix') {
                    if (t === '--target-directory')
                        target = rest[i + 1] || null;
                    i += 1;
                    continue;
                }
                if (t.startsWith('--target-directory=')) {
                    target = litArg(t.slice('--target-directory='.length));
                    continue;
                }
                // A listed option whose value is the next word (`--sparse always`, `--no-preserve mode`): that word is not an operand.
                if ((0, longopts_1.takesNextWord)(t, longopts_1.CP_LONG))
                    i += 1;
                continue;
            }
            // A short cluster: letters up to a value-taking -S or -t (`-rt DIR`, `-tDIR`, `-S.bak`).
            const m = /^-([A-Za-z]*?)([St])(.*)$/.exec(t);
            const flags = m ? m[1] : t.slice(1);
            if (/[ls]/.test(flags))
                return null;
            if (m) {
                const value = m[3] !== '' ? litArg(m[3]) : rest[i + 1] || null;
                if (m[3] === '')
                    i += 1;
                if (m[2] === 't')
                    target = value;
            }
            continue;
        }
        positional.push(rest[i]);
    }
    if (target)
        return [target];
    return positional.length ? [positional[positional.length - 1]] : [];
}
// The destination a short cluster names for cp: `-tDIR`, `-rtDIR` (letters up to the value-taking -t, the rest is its value),
// `-t DIR` (the next word). Used when the rest of the command cannot be read (cpDestination gives null).
function cpClusterTargets(rest) {
    const out = [];
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null || t === '--') {
            if (t === '--')
                break;
            continue;
        }
        if (t.length < 2 || !t.startsWith('-') || t.startsWith('--'))
            continue;
        const m = /^-([A-Za-z]*?)([St])(.*)$/.exec(t);
        if (!m || m[2] !== 't')
            continue;
        if (m[3] !== '')
            out.push(litArg(m[3]));
        else if (rest[i + 1])
            out.push(rest[i + 1]);
    }
    return out;
}
// The command text a reader's option runs: `bat --pager <cmd>`, `less '+!<cmd>'` / `'+|<mark><cmd>'`,
// `git grep -O<cmd>` / `--open-files-in-pager=<cmd>`.
function readerCommandTexts(prog, rest) {
    const out = [];
    const valueOf = (i, re, short) => {
        const t = rest[i].text;
        if (t === null)
            return null;
        const m = re.exec(t);
        if (m)
            return m[1] !== undefined && m[1] !== '' ? m[1] : rest[i + 1] && rest[i + 1].text !== null ? rest[i + 1].text : null;
        if (short && t.startsWith(short) && t.length > short.length)
            return t.slice(short.length);
        return null;
    };
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null)
            continue;
        if (prog === 'bat' || prog === 'batcat') {
            const v = valueOf(i, /^--pager(?:=(.*))?$/);
            if (v)
                out.push(v);
        }
        // rg --pre runs a program on every file and --hostname-bin one for the hyperlink host name.
        if (prog === 'rg') {
            const v = valueOf(i, /^--(?:pre|hostname-bin)(?:=(.*))?$/);
            if (v)
                out.push(v);
        }
        if ((prog === 'less' || prog === 'more') && t.startsWith('+')) {
            for (let j = t.indexOf('!'); j >= 0; j = t.indexOf('!', j + 1))
                out.push(t.slice(j + 1));
            for (let j = t.indexOf('|'); j >= 0; j = t.indexOf('|', j + 1))
                out.push(t.slice(j + 2));
        }
        if (prog === 'git') {
            const v = valueOf(i, /^--open-files-in-pager(?:=(.*))?$/, '-O');
            if (v)
                out.push(v);
        }
    }
    // Patch round 3: a long option of these programs that is not on its list could be the pager or the pre-processor
    // (`bat --pag=CMD`, `git grep --open-f=CMD`, `rg --pr=CMD`; GNU and git read a unique prefix). Its value is command text then.
    const list = prog === 'bat' || prog === 'batcat' ? longopts_1.BAT_LONG : prog === 'rg' ? longopts_1.RG_LONG : prog === 'git' ? longopts_1.GIT_READ_LONG : null;
    if (list) {
        let from = 0;
        if (prog === 'git') {
            const g = gitSub(rest);
            if (g.sub !== 'grep')
                return out.filter((x) => x.trim() !== '').slice(0, tables_1.LIMITS.maxVariants);
            from = g.at + 1;
        }
        const words = rest.slice(from);
        for (const at of (0, longopts_1.unknownLongAll)(words, list, 2, prog !== 'git')) {
            const t = words[at].text;
            const v = (0, longopts_1.longValue)(t);
            if (v !== null) {
                if (v !== '')
                    out.push(v);
            }
            else if (words[at + 1] && words[at + 1].text !== null)
                out.push(words[at + 1].text);
        }
    }
    return out.filter((x) => x.trim() !== '').slice(0, tables_1.LIMITS.maxVariants);
}
// npx / bunx running prettier (the delta audit's friction row): the words that are the runner's own are its plain flags
// and the package; what follows is prettier's argv, and the prettier rules judge it when the command is dispatched.
// Only that one package, written by name, with flags the mapper knows to take no value: a package named like a reader
// (`npx cat`) is some npm package, not coreutils, `-p other-pkg prettier` runs a bin of another package, and an option
// that takes a value (`--cache DIR`) would make the mapper read that value as the package. In every other case every
// word counts, as before.
const NPX_PLAIN_FLAGS = new Set(['-y', '--yes', '--no', '-n', '--no-install', '--quiet', '-q', '--silent', '--no-progress', '--prefer-offline', '--offline',
    '--ignore-scripts', '--no-update-notifier', '--bun']);
function npxOwnWords(rest) {
    let i = 0;
    while (i < rest.length) {
        const t = rest[i].text;
        if (t === null || t === '--')
            return rest;
        if (!NPX_PLAIN_FLAGS.has(t))
            break;
        i += 1;
    }
    const spec = i < rest.length ? rest[i].text : null;
    return spec !== null && /^prettier(?:@[A-Za-z0-9.^~<>=*-]+)?$/.test(spec) ? rest.slice(0, i + 1) : rest;
}
// ---------------------------------------------------------------------------------------------
// Patch round 3 (delta audit friction): archiving reads its inputs. `tar czf out.tar ~/.claude` and `zip -r out.zip
// .claude` write the archive only; the folders named for packing are sources. Only a form the mapper can read to the
// end narrows the operands: a dynamic word, an unlisted long option, `--remove-files` (it deletes the inputs), zip -m
// (it moves them) or any other operation than create keeps today's rule (every operand).
// GNU tar short options that take a value: -b -C -f -F -g -H -I -K -L -N -T -V -X.
const TAR_VALUE_LETTERS = 'bCfFgHIKLNTVX';
const TAR_OTHER_OPERATIONS = new Set(['x', 't', 'd', 'r', 'u', 'A']);
// Long options whose value is a file tar writes while it archives.
const TAR_WRITES_FILE = new Set(['file', 'listed-incremental', 'index-file', 'volno-file']);
function tarCreateTargets(rest) {
    if (rest.length === 0 || rest.some((a) => a.text === null))
        return null;
    if ((0, longopts_1.unknownLong)(rest, longopts_1.TAR_LONG) !== -1)
        return null;
    const words = rest.map((a) => a.text);
    const targets = [];
    let create = false;
    let other = false;
    let i = 0;
    // The pending value letters of an old-style first word (`tar czf out.tar dir`): their values are the words that follow.
    const pending = [];
    const take = (letter, value) => {
        if (letter === 'f' || letter === 'g')
            targets.push(litArg(value));
    };
    const cluster = (letters, attached) => {
        for (let k = 0; k < letters.length; k += 1) {
            const c = letters[k];
            if (c === 'c')
                create = true;
            else if (TAR_OTHER_OPERATIONS.has(c))
                other = true;
            if (TAR_VALUE_LETTERS.includes(c)) {
                const attachedValue = letters.slice(k + 1);
                if (attached && attachedValue !== '') {
                    take(c, attachedValue);
                    return;
                }
                pending.push(c);
            }
        }
    };
    if (!words[0].startsWith('-') && /^[A-Za-z]+$/.test(words[0])) {
        cluster(words[0], false);
        i = 1;
    }
    let ended = false;
    for (; i < words.length; i += 1) {
        const t = words[i];
        if (!ended && t === '--') {
            ended = true;
            continue;
        }
        if (!ended && t.startsWith('--') && t.length > 2) {
            const eq = t.indexOf('=');
            const name = eq === -1 ? t.slice(2) : t.slice(2, eq);
            if (name === 'create')
                create = true;
            else if (['extract', 'get', 'list', 'diff', 'compare', 'delete', 'append', 'update', 'catenate', 'concatenate'].includes(name))
                other = true;
            else if (name === 'remove-files')
                return null;
            if (TAR_WRITES_FILE.has(name)) {
                if (eq !== -1)
                    targets.push(litArg(t.slice(eq + 1)));
                else if (i + 1 < words.length) {
                    targets.push(litArg(words[i + 1]));
                    i += 1;
                }
            }
            else if (eq === -1 && (0, longopts_1.takesNextWord)(t, longopts_1.TAR_LONG))
                i += 1;
            continue;
        }
        if (!ended && t.startsWith('-') && t.length > 1) {
            cluster(t.slice(1), true);
            continue;
        }
        // A word that is no option: the value of a pending letter, or an input.
        if (pending.length > 0) {
            take(pending.shift(), t);
            continue;
        }
    }
    // A value letter without its word (`tar cf`) is a command the mapper cannot read.
    if (pending.length > 0 || !create || other)
        return null;
    return targets;
}
// zip: the first name is the archive; -O, -b and -lf name more files it writes. zip -m moves the inputs into the archive
// (they are deleted): every operand then counts.
//
// Patch round 4 (exact-final audit P3-F2): a single-dash word is read the way Info-ZIP zip 3.0 reads it (its option table in
// zip.c, the manual's option list): at each position a documented two-letter option first (`-db`, `-lf`, `-TT`, `-ds`,
// `-tt`, `-UN`), else one flag letter. The word counts as flags only when every part is a known option; the two-letter
// ones are read by their exact meaning. A value-taking one takes the rest of the word (after an optional `=`) or the
// next word: `-lf` names a file zip writes, `-TT` and `--unzip-command` a command it runs (the text is judged like
// tar's program options), `-ds`, `-tt` and `-UN` are only consumed. Any other single-dash word gives null (every operand).
const ZIP_FLAG_LETTERS = /^[rqvjDyXTugfFSdelkAJhwcz@0-9]$/;
// Two-letter options: n = no value, v = a value that is only consumed, w = a value that is a file zip writes, c = a value that is a command.
const ZIP_TWO = {
    db: 'n', dc: 'n', dd: 'n', dg: 'n', du: 'n', dv: 'n', DF: 'n', FF: 'n', FI: 'n', FS: 'n', fd: 'n', fz: 'n', h2: 'n', ic: 'n', la: 'n', li: 'n', ll: 'n',
    MM: 'n', nw: 'n', RE: 'n', sb: 'n', sc: 'n', sd: 'n', sf: 'n', so: 'n', sp: 'n', su: 'n', sU: 'n', sv: 'n', ws: 'n',
    ds: 'v', tt: 'v', UN: 'v', lf: 'w', TT: 'c',
};
// The options a trailing `-` negates (`-X-`, `-fz-`).
const ZIP_NEGATABLE = new Set(['db', 'dc', 'dd', 'dg', 'du', 'dv', 'FI', 'fz', 'ic', 'la', 'li', 'sf', 'su', 'sU', 'X']);
function zipScan(rest) {
    const targets = [];
    const commands = [];
    // Unreadable: a dynamic word, a long option that is not on ZIP_LONG, or a short word that is not a known option.
    let ok = rest.length > 0 && !rest.some((a) => a.text === null) && (0, longopts_1.unknownLong)(rest, longopts_1.ZIP_LONG) === -1;
    const unlisted = new Set((0, longopts_1.unknownLongAll)(rest, longopts_1.ZIP_LONG, 2, false));
    let archive = false;
    let patterns = false;
    let ended = false;
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null) {
            ok = false;
            continue;
        }
        if (!ended && t === '--') {
            ended = true;
            patterns = false;
            continue;
        }
        if (!ended && t.startsWith('--') && t.length > 2) {
            patterns = false;
            const eq = t.indexOf('=');
            const name = eq === -1 ? t.slice(2) : t.slice(2, eq);
            if (name === 'output-file' || name === 'temp-path') {
                if (eq !== -1)
                    targets.push(litArg(t.slice(eq + 1)));
                else if (i + 1 < rest.length && rest[i + 1].text !== null) {
                    targets.push(rest[i + 1]);
                    i += 1;
                }
            }
            else if (name === 'unzip-command' || unlisted.has(i)) {
                // The command zip -T runs, and any long option that is not on the list (zip reads a unique prefix, `--unzip-comm=CMD`).
                ok = false;
                if (eq !== -1) {
                    if (t.slice(eq + 1) !== '')
                        commands.push(litArg(t.slice(eq + 1)));
                }
                else if (i + 1 < rest.length)
                    commands.push(rest[i + 1]);
            }
            else if (eq === -1 && (0, longopts_1.takesNextWord)(t, longopts_1.ZIP_LONG))
                i += 1;
            continue;
        }
        if (!ended && t.startsWith('-') && t.length > 1) {
            if (t === '-x' || t === '-i') {
                patterns = true;
                continue;
            }
            patterns = false;
            if (t === '-O' || t === '-b') {
                if (i + 1 < rest.length) {
                    targets.push(rest[i + 1]);
                    i += 1;
                }
                continue;
            }
            if (t === '-s' || t === '-n' || t === '-P' || t === '-t') {
                i += 1;
                continue;
            }
            const body = t.slice(1);
            let pos = 0;
            while (pos < body.length) {
                const two = body.slice(pos, pos + 2);
                const kind = Object.prototype.hasOwnProperty.call(ZIP_TWO, two) ? ZIP_TWO[two] : undefined;
                let name;
                if (kind !== undefined) {
                    name = two;
                    pos += 2;
                }
                else if (ZIP_FLAG_LETTERS.test(body[pos])) {
                    name = body[pos];
                    pos += 1;
                }
                else {
                    // Patch round 5 (R4-L1): a letter the scan cannot read ends the reading, but a `TT` after it still takes a command (`-mTT cmd`).
                    ok = false;
                    const tt = body.indexOf('TT', pos);
                    if (tt !== -1) {
                        const attached = body.slice(tt + 2).replace(/^=/, '');
                        if (attached !== '')
                            commands.push(litArg(attached));
                        else if (i + 1 < rest.length) {
                            commands.push(rest[i + 1]);
                            i += 1;
                        }
                    }
                    break;
                }
                if (kind === 'v' || kind === 'w' || kind === 'c') {
                    const attached = body.slice(pos).replace(/^=/, '');
                    let value;
                    if (attached !== '')
                        value = litArg(attached);
                    else if (i + 1 < rest.length) {
                        value = rest[i + 1];
                        i += 1;
                    }
                    else {
                        ok = false;
                        break;
                    }
                    if (kind === 'w')
                        targets.push(value);
                    else if (kind === 'c')
                        commands.push(value);
                    pos = body.length;
                    break;
                }
                if (body[pos] === '-') {
                    if (ZIP_NEGATABLE.has(name))
                        pos += 1;
                    else {
                        ok = false;
                        break;
                    }
                }
            }
            continue;
        }
        if (patterns)
            continue;
        if (!archive) {
            archive = true;
            targets.push(litArg(t));
        }
    }
    return { targets: ok ? targets : null, commands };
}
function zipCreateTargets(rest) {
    return zipScan(rest).targets;
}
// The command `zip -T -TT <cmd>` / `--unzip-command=<cmd>` runs: its text is judged like the program options of tar
// (tarProgram); a value the mapper cannot read is dynamic code.
function zipCommandTexts(rest, ctx, run) {
    for (const value of zipScan(rest).commands) {
        if (value.text !== null)
            evalShell(value.text, childCtx(ctx), run);
        else
            dynamicCode(value, ctx, run, 'dynamic_zip_command');
    }
}
// ---------------------------------------------------------------------------------------------
// Patch round 3 (delta audit F-AWK): an awk program that is no print-only read and writes or runs from its own text
// (`print > "/abs/.claude/settings.json"`, `print | "tee …"`, `system("… > file")`) names its target inside the
// program, where the operand scan does not look. Every quoted string of such a program (and each of its words) is
// checked as an operand as well.
const AWK_PROGRAMS = new Set(['awk', 'gawk', 'mawk', 'nawk']);
const AWK_OUTPUT_OR_RUN = /\bprintf?\b[^;}\n]*>>?|\bprintf?\b[^;}\n]*\||\bsystem\s*\(|\|\s*&?\s*"|\bgetline\b/;
function awkProgramPaths(rest, ctx, run) {
    const texts = [];
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        // A word the mapper expanded or could not read (`{print 1, 2 > "f"}` is a brace word to the shell parser): its
        // pattern still holds the program's literal text.
        if (t === null) {
            texts.push(rest[i].pattern.replace(new RegExp(DYN, 'g'), ''));
            continue;
        }
        if ((t === '-f' || t === '--file') && rest[i + 1] && rest[i + 1].text !== null) {
            for (const abs of absCandidates(rest[i + 1].text, ctx, run) || []) {
                const content = safeRead(run.env, abs, tables_1.LIMITS.maxScriptBytes);
                if (content !== null)
                    texts.push(content);
            }
            i += 1;
            continue;
        }
        if (t.length > 1 && t.startsWith('-'))
            continue;
        texts.push(t);
    }
    const out = [];
    for (const program of texts) {
        if (program.length > 65536 || !AWK_OUTPUT_OR_RUN.test(program))
            continue;
        for (const m of program.matchAll(/"((?:[^"\\\n]|\\.)*)"/g)) {
            const literal = m[1];
            if (literal === '')
                continue;
            out.push(litArg(literal));
            for (const piece of literal.split(/\s+/))
                if (piece !== '' && piece !== literal)
                    out.push(litArg(piece));
            if (out.length > tables_1.LIMITS.maxVariants * 8)
                return out;
        }
    }
    return out;
}
function protectedOperandCheck(prog, rest, ctx, run) {
    // Paths on another machine (ssh host '…') and argv words tried as commands (their program judged them).
    if (ctx.remote || ctx.backstop)
        return;
    for (const text of readerCommandTexts(prog, rest))
        evalShell(text, childCtx(ctx), run);
    let operands = rest;
    if (prog === 'git') {
        const { sub, at } = gitSub(rest);
        const afterArgs = rest.slice(at + 1);
        // Patch round 3 (delta audit F-OPT): git reads a long option shortened to a unique prefix (`git reset --har`,
        // `git restore --staged --work`, `git diff --outp=FILE`), so a read-only or index-only answer needs every
        // global and subcommand option on the exact lists; any other long option leaves the answer "not read-only".
        const globalsKnown = (0, longopts_1.unknownLong)(rest.slice(0, at), longopts_1.GIT_GLOBAL_LONG, 2, false) === -1;
        const after = afterArgs.map((a) => a.text);
        // Index-only forms: `git reset [<rev>] -- <path>`, `git rm --cached`, `git restore --staged` (worktree untouched).
        const indexOnly = globalsKnown && ((sub === 'reset' && !after.some((t) => t === null || /^--(?:hard|merge|keep)$/.test(t)) && (0, longopts_1.unknownLong)(afterArgs, longopts_1.GIT_RESET_LONG, 2, false) === -1)
            || (sub === 'rm' && after.includes('--cached') && (0, longopts_1.unknownLong)(afterArgs, longopts_1.GIT_RM_LONG, 2, false) === -1)
            || (sub === 'restore' && after.some((t) => t === '--staged' || t === '-S') && !after.some((t) => t === null || t === '--worktree' || t === '-W' || (t.startsWith('-') && !t.startsWith('--') && /W/.test(t)))
                && (0, longopts_1.unknownLong)(afterArgs, longopts_1.GIT_RESTORE_LONG, 2, false) === -1));
        // `git grep -O<cmd>` opens the matching files in a command: no read.
        const pager = sub === 'grep' && after.some((t) => t === null || /^(?:-O|--open-files-in-pager)/.test(t));
        const readOnly = sub !== null && globalsKnown && GIT_READ_SUBS.has(sub) && (0, longopts_1.unknownLong)(afterArgs, longopts_1.GIT_READ_LONG, 2, false) === -1;
        if (sub !== null && !pager && (readOnly || indexOnly)) {
            // A reader that still writes a file: `git diff --output=<file>`.
            operands = [];
            for (let i = at + 1; i < rest.length; i += 1) {
                const t = rest[i].text;
                if (t === '--output' && rest[i + 1])
                    operands.push(rest[i + 1]);
                else if (t !== null && t.startsWith('--output='))
                    operands.push(litArg(t.slice('--output='.length)));
            }
        }
    }
    else if (prog === 'ssh') {
        // ssh's own files: the log (-E), the control socket (-S, ControlPath) and the known-hosts file it
        // appends to (UserKnownHostsFile). The rest is the remote command.
        operands = [];
        for (let i = 0; i < rest.length; i += 1) {
            const t = rest[i].text;
            if ((t === '-E' || t === '-S') && rest[i + 1])
                operands.push(rest[i + 1]);
            else if (t !== null && /^-[ES]./.test(t))
                operands.push(litArg(t.slice(2)));
            const o = t === '-o' && rest[i + 1] ? rest[i + 1].text : t !== null && t.startsWith('-o') ? t.slice(2) : null;
            const m = o !== null && o !== undefined ? /^\s*(?:ControlPath|UserKnownHostsFile)\s*[= ]\s*(.+)$/i.exec(o) : null;
            if (m)
                for (const f of m[1].trim().split(/\s+/))
                    operands.push(litArg(f));
        }
    }
    else if (!operandRuleApplies(prog, rest))
        return;
    else if (tables_1.SHELLS.has(prog) || tables_1.INTERPRETERS.has(prog) || /^python3\.\d+$/.test(prog))
        operands = withoutScript(prog, rest);
    // Patch round 4 (P3-F1): when the destination cannot be read (cpDestination gives null), every operand counts and so does the
    // target the short cluster names (`-tDIR`, `-rtDIR`) that the exact reading would have found.
    else if (prog === 'cp')
        operands = cpDestination(rest) ?? [...rest, ...cpClusterTargets(rest)];
    // Patch round 3 (delta audit friction): archiving reads its inputs; only the archive (and the other files tar
    // or zip writes) is a destination. A form the mapper cannot read keeps every operand.
    else if (prog === 'tar' || prog === 'gtar')
        operands = tarCreateTargets(rest) ?? rest;
    // A package runner's own words are its options and the package; the command it runs gets its own operand check
    // when it is dispatched (so `npx prettier --check .claude/settings.json` is judged as prettier, not as npx).
    else if (prog === 'npx' || prog === 'bunx')
        operands = npxOwnWords(rest);
    else if (prog === 'zip')
        operands = zipCreateTargets(rest) ?? rest;
    // Patch round 3 (delta audit F-AWK): an awk that is no print-only read and writes or runs from its program
    // text: every quoted path in the program is checked as well.
    else if (AWK_PROGRAMS.has(prog))
        operands = [...rest, ...awkProgramPaths(rest, ctx, run)];
    const opts = {
        tree: !OPERAND_CREATE_ONLY.has(prog), remoteSpecs: prog === 'scp' || prog === 'rsync' || prog === 'sftp',
        // A secret path among the operands already stopped as S4 (genericOperandChecks): it keeps that answer.
        secretStopped: !tables_1.S4_EXEMPT_PROGRAMS.has(prog) && prog !== 'git',
    };
    for (const a of operands) {
        if (clock(run))
            return;
        if (protectedOperand(a, ctx, run, opts, 0))
            return;
    }
}
function tailPattern(pattern, home, fold) {
    let p = pattern.startsWith('~/') ? `${home}/${pattern.slice(2)}` : pattern;
    const tree = /(?:^|\/)\*\*$/.test(p);
    if (tree)
        p = p.replace(/\/?\*\*$/, '');
    let segs = (fold ? p.toLowerCase() : p).split('/').filter(Boolean);
    const k = segs.lastIndexOf('**');
    if (k !== -1)
        segs = segs.slice(k + 1);
    return { segs, tree, open: k !== -1 };
}
function tailSegmentMatches(pattern, name) {
    if (/[*?[]/.test(name))
        return true;
    if (!/[*?]/.test(pattern))
        return pattern === name;
    return new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]')}$`).test(name);
}
function relativeOperandTail(text, run) {
    const expanded = expandTilde(text, run);
    if (expanded === null || path.posix.isAbsolute(expanded))
        return false;
    const parts = path.posix.normalize(run.fold ? expanded.toLowerCase() : expanded).split('/').filter((x) => x !== '' && x !== '.');
    while (parts.length > 0 && parts[0] === '..')
        parts.shift();
    if (parts.length === 0)
        return false;
    return run.tailPatterns.some((t) => {
        if (t.segs.length === 0)
            return false;
        if (!t.tree) {
            let i = parts.length - 1;
            let j = t.segs.length - 1;
            while (i >= 0 && j >= 0) {
                if (!tailSegmentMatches(t.segs[j], parts[i]))
                    return false;
                i -= 1;
                j -= 1;
            }
            return i < 0 || t.open;
        }
        for (let n = 1; n <= Math.min(t.segs.length, parts.length); n += 1) {
            let same = true;
            for (let m = 0; m < n && same; m += 1)
                same = tailSegmentMatches(t.segs[t.segs.length - n + m], parts[m]);
            if (same)
                return true;
        }
        return false;
    });
}
function protectedOperand(a, ctx, run, opts, depth) {
    const { tree, remoteSpecs } = opts;
    if (a.text === null) {
        if (a.alts && a.alts.length) {
            for (const v of a.alts.slice(0, tables_1.LIMITS.maxVariants))
                if (protectedOperand({ ...litArg(v), glob: a.glob, word: a.word }, ctx, run, opts, depth))
                    return true;
            return false;
        }
        return PROTECTED_DYNAMIC.test(a.pattern.replace(new RegExp(DYN, 'g'), '')) ? hit(run, 'S0', 'protected_path_operand_dynamic') : false;
    }
    for (const text of operandTexts(a.text, remoteSpecs)) {
        // A glob names what it matches; one the mapper cannot list is judged by its folder.
        if (a.glob && /[*?[]/.test(text) && depth === 0) {
            const matches = run.env.fs.readdir ? expandGlob(text, ctx, run) : null;
            if (matches !== null) {
                for (const mm of matches.slice(0, tables_1.LIMITS.maxGlobMatches))
                    if (protectedOperand(litArg(mm), ctx, run, { ...opts, remoteSpecs: false }, depth + 1))
                        return true;
                continue;
            }
            const dir = text.slice(0, text.search(/[*?[]/)).replace(/[^/]*$/, '');
            if (dir && protectedOperand(litArg(dir), ctx, run, { ...opts, tree: true, remoteSpecs: false }, depth + 1))
                return true;
            continue;
        }
        if (ctx.cwdStrict === true && relativeOperandTail(text, run))
            return hit(run, 'S0', 'protected_path_operand');
        const abs = absCandidates(text, ctx, run);
        if (!abs)
            continue;
        for (const p of abs) {
            for (const r of new Set([...realCandidates(p, run, true), ...realCandidates(p, run, false)])) {
                const probe = run.fold ? r.toLowerCase() : r;
                // A secret path that already stopped as S4 keeps that answer (the action stops either way).
                const secretCovered = () => opts.secretStopped && run.hits.some((h) => h.category === 'S4') && isSecretPath(r, run);
                if (run.isOperandProtected(probe) && !secretCovered())
                    return hit(run, 'S0', 'protected_path_operand');
                if (tree && insideHomeOrWorkspace(probe, run) && run.operandAnchors.some((anchor) => isAncestorOrSelf(probe, anchor)) && !secretCovered())
                    return hit(run, 'S0', 'protected_path_operand_folder');
            }
        }
    }
    return false;
}
// The path texts in one operand: itself, the value after `--opt=` / `name=` / `@`, a short option's
// attached value (`-o~/x`) and each `:` piece (`-v ~/.claude:/root/.claude`); `host:path` of scp, rsync
// and sftp is on another machine.
function operandTexts(text, remoteSpecs) {
    const t = text.slice(0, tables_1.LIMITS.maxPathChars);
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t))
        return [];
    if (remoteSpecs && /^[^/~.:=-][^/:=]*:/.test(t))
        return [];
    const out = new Set([t]);
    const eq = t.match(/^--?[A-Za-z0-9-]+=(.+)$/) || t.match(/^[A-Za-z_][A-Za-z0-9_.-]*=(.+)$/);
    const value = eq ? eq[1] : t;
    if (eq)
        out.add(eq[1]);
    const at = t.match(/(?:^|=)@(.+)$/);
    if (at)
        out.add(at[1]);
    // Patch round 4 (P3-F1): the attached value of a single-letter short option (`-tDIR`, `-o~/x`) is a path whatever its first character.
    const short = t.match(/^-[A-Za-z](.+)$/);
    if (short)
        out.add(short[1]);
    if (value.includes(':') && !/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
        const pieces = value.split(':');
        const remote = remoteSpecs && /^[^/~.][^/]*$/.test(pieces[0]);
        if (!remote)
            for (const piece of pieces)
                if (piece)
                    out.add(piece);
    }
    return [...out].filter((x) => x !== '-' && x !== '--');
}
function insideHomeOrWorkspace(probe, run) {
    const fold = (x) => (run.fold ? x.toLowerCase() : x);
    const roots = [run.home, ...run.wsRoots].map(fold);
    if (run.wsRoots.some((w) => isAncestorOrSelf(probe, fold(w))))
        return false;
    return roots.some((r) => probe !== r && probe.startsWith(`${r}/`));
}
const COPY_PROGRAMS = new Set(['cp', 'scp', 'rsync', 'tar', 'zip', '7z', '7za', 'rclone', 'gtar', 'bsdtar', 'ditto']);
function nonOptions(rest, valueFlags = new Set()) {
    const out = [];
    let after = false;
    for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i];
        if (!after && a.text === '--') {
            after = true;
            continue;
        }
        if (!after && isOpt(a)) {
            if (a.text && valueFlags.has(a.text))
                i += 1;
            continue;
        }
        out.push(a);
    }
    return out;
}
// U5 F1: the shared set below reads `-s`/`-r` as taking a value for every program, so `ln -s SRC DEST`,
// `cp -r SRC DEST` and `rm -r PATH` lost their write target. Both readings are now checked (union), so
// the change only adds targets: the program's own value flags (a flag missing here is read as boolean,
// which keeps its next word as an operand) and, as before, the shared set.
const SHARED_WRITE_VALUE_FLAGS = new Set(['-t', '--target-directory', '-m', '--mode', '-o', '-g', '-S', '--suffix', '-s', '--size', '-r', '--reference']);
const WRITE_VALUE_FLAGS = {
    cp: new Set(['-t', '--target-directory', '-S', '--suffix']),
    mv: new Set(['-t', '--target-directory', '-S', '--suffix']),
    ln: new Set(['-t', '--target-directory', '-S', '--suffix']),
    install: new Set(['-t', '--target-directory', '-S', '--suffix', '-m', '--mode', '-o', '--owner', '-g', '--group']),
    touch: new Set(['-r', '--reference', '-t', '-d', '--date']),
    truncate: new Set(['-s', '--size', '-r', '--reference']),
    shred: new Set(['-s', '--size', '-n', '--iterations']),
    chmod: new Set(['--reference']), chown: new Set(['--reference', '--from']), chgrp: new Set(['--reference']),
    chattr: new Set(['-v', '-p']),
};
// The long options each modelled writer understands (patch round 3).
const WRITER_LONG = {
    cp: longopts_1.CP_LONG, mv: longopts_1.MV_LONG, ln: longopts_1.LN_LONG, install: longopts_1.INSTALL_LONG, rsync: longopts_1.RSYNC_LONG, scp: longopts_1.SCP_LONG, sed: longopts_1.SED_LONG, gsed: longopts_1.SED_LONG,
    curl: longopts_1.CURL_LONG, wget: longopts_1.WGET_LONG, tar: longopts_1.TAR_LONG,
};
// The strictest reading of a writer whose options the mapper cannot read: every operand, every `--name=value`
// value and every attached short value (`-t/dir`) is a destination, and a tree.
function everyOperandTargets(rest) {
    const out = [];
    let end = false;
    for (const a of rest) {
        const t = a.text;
        if (t === null) {
            out.push({ arg: a, tree: true });
            continue;
        }
        if (!end && t === '--') {
            end = true;
            continue;
        }
        if (!end && t.length > 2 && t.startsWith('--')) {
            const v = (0, longopts_1.longValue)(t);
            if (v !== null && v !== '')
                out.push({ arg: litArg(v), tree: true });
            continue;
        }
        if (!end && t.length > 1 && t.startsWith('-')) {
            const m = /^-[A-Za-z](.+)$/.exec(t);
            if (m)
                out.push({ arg: litArg(m[1]), tree: true });
            continue;
        }
        out.push({ arg: a, tree: true });
    }
    return out;
}
function writeTargets(prog, rest) {
    const writerList = WRITER_LONG[prog];
    if (writerList && (0, longopts_1.unknownLong)(rest, writerList) !== -1)
        return everyOperandTargets(rest);
    // rsync and scp have no target-directory flag (rsync -t is --times): their own reading takes the last operand.
    // F2: a symbolic mode may start with `-` (`chmod -r FILE`, `chattr -i FILE`); the option scan drops it, so the
    // old reading took the file for the mode. The own reading checks every operand of chmod/chown/chgrp/chattr.
    const own = writeTargetsWith(prog, rest, WRITE_VALUE_FLAGS[prog] || new Set(), prog !== 'rsync' && prog !== 'scp', true);
    return [...own, ...writeTargetsWith(prog, rest, SHARED_WRITE_VALUE_FLAGS, true, false)];
}
function writeTargetsWith(prog, rest, valueFlags, targetDir, everyOperand) {
    const ops = nonOptions(rest, valueFlags);
    const all = (tree) => ops.map((arg) => ({ arg, tree }));
    switch (prog) {
        case 'tee':
        case 'touch':
        case 'truncate':
        case 'unlink':
        case 'shred': return all(false);
        case 'rm':
        case 'rmdir': return all(true);
        case 'chmod':
        case 'chown':
        case 'chgrp':
        case 'chattr': return (everyOperand ? ops : ops.slice(1)).map((arg) => ({ arg, tree: false }));
        case 'mv': {
            const dest = ops.length >= 2 ? ops[ops.length - 1] : null;
            const into = dest && dest.text !== null ? ops.slice(0, -1).filter((s) => s.text !== null).map((s) => ({ arg: litArg(`${dest.text.replace(/\/+$/, '')}/${path.posix.basename(s.text)}`), tree: false })) : [];
            return [...all(true), ...into];
        }
        case 'cp':
        case 'install':
        case 'ln':
        case 'rsync':
        case 'scp': {
            const t = targetDir ? targetDirFlag(rest) : null;
            const dest = t || (ops.length >= 2 ? ops[ops.length - 1] : null);
            if (!dest)
                return [];
            const sources = t ? ops : ops.slice(0, -1);
            // NEW-2: a recursive copy writes a whole tree. Into a directory it lands at dest/<basename of each
            // source>; a contents copy (`src/.`, rsync `src/`) writes into dest itself (`cp -r d/. ~`).
            const recursive = (prog === 'cp' || prog === 'scp' || prog === 'rsync') && rest.some((a) => a.text !== null
                && (/^--(?:recursive|archive)$/.test(a.text) || (/^-[A-Za-z]+$/.test(a.text) && /[rRa]/.test(a.text))));
            const contents = recursive && sources.some((s) => s.text !== null && (/\/\.\/?$/.test(s.text) || s.text === '.' || (prog === 'rsync' && /\/$/.test(s.text))));
            const into = dest.text === null ? [] : sources.filter((s) => s.text !== null).map((s) => ({ arg: litArg(`${dest.text.replace(/\/+$/, '')}/${path.posix.basename(s.text)}`), tree: recursive }));
            return [{ arg: dest, tree: contents }, ...into];
        }
        case 'sed':
        case 'gsed': {
            if (!rest.some((a) => a.text !== null && (/^-[a-zA-Z]*i/.test(a.text) || a.text.startsWith('--in-place'))))
                return [];
            const hasScript = rest.some((a) => a.text === '-e' || a.text === '-f' || a.text === '--expression');
            return (hasScript ? ops : ops.slice(1)).map((arg) => ({ arg, tree: false }));
        }
        case 'perl': {
            if (!rest.some((a) => a.text !== null && /^-[a-zA-Z]*i/.test(a.text)))
                return [];
            const idx = rest.findIndex((a) => a.text !== null && /^-[a-zA-Z]*e$/.test(a.text));
            return (idx >= 0 ? nonOptions(rest.slice(idx + 2)) : ops.slice(1)).map((arg) => ({ arg, tree: false }));
        }
        case 'curl':
        case 'wget': {
            const out = [];
            for (let i = 0; i < rest.length; i += 1) {
                const t = rest[i].text || '';
                if ((t === '-o' || t === '--output' || t === '-O' && prog === 'wget' || t === '--output-document' || t === '-P' || t === '--directory-prefix') && rest[i + 1])
                    out.push({ arg: rest[i + 1], tree: false });
                const eq = t.match(/^--(?:output|output-document|directory-prefix)=(.+)$/);
                if (eq)
                    out.push({ arg: litArg(eq[1]), tree: false });
            }
            return out;
        }
        case 'dd': return rest.filter((a) => a.text && a.text.startsWith('of=')).map((a) => ({ arg: litArg((a.text || '').slice(3)), tree: false }));
        case 'unzip': {
            const i = rest.findIndex((a) => a.text === '-d');
            return i >= 0 && rest[i + 1] ? [{ arg: rest[i + 1], tree: true }] : [];
        }
        case 'tar': {
            const i = rest.findIndex((a) => a.text === '-C' || a.text === '--directory');
            const extracting = rest.some((a) => a.text !== null && (/^-?[a-zA-Z]*x/.test(a.text) && !a.text.startsWith('--') || a.text === '--extract'));
            return extracting && i >= 0 && rest[i + 1] ? [{ arg: rest[i + 1], tree: true }] : [];
        }
        default: return [];
    }
}
function targetDirFlag(rest) {
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if ((t === '-t' || t === '--target-directory') && rest[i + 1])
            return rest[i + 1];
        if (t && t.startsWith('--target-directory='))
            return litArg(t.slice('--target-directory='.length));
        // Patch round 4 (P3-F1): `-tDIR`, the attached value of the single-letter option.
        if (t && t.length > 2 && t.startsWith('-t') && !t.startsWith('--'))
            return litArg(t.slice(2));
    }
    return null;
}
// ---------------------------------------------------------------------------------------------
// WK-5: `patch`, `git apply` and `git am` write the files their patch text names.
//
// The names are inside the patch file, not in the command, so the mapper reads a literal patch file (the bounded,
// no-symlink reader the script checks use) and checks every name like the destination of tee, cp and mv. What it
// cannot know for certain is an unknown write: S0, reason `<label>_unknown_<why>`, never a pass. That covers patch
// text on stdin (heredoc, here-string, pipe, process substitution, a group or shell that feeds it), a dynamic or glob
// word, an unreadable, missing, non-regular, oversize (LIMITS.maxPatchBytes) or just-written file, a header the
// reader doubts, an option the parser does not list, and a working folder or git work tree the mapper cannot name.
// A dry run (`patch --dry-run`, `git apply --check/--stat/--numstat/--summary`) writes nothing and keeps the old
// answer, but only when every option is known, none repeats, negates or turns the apply back on, and the call has
// no extra output file.
//
// Residual (same as the script-file reads): a patch file rewritten earlier in the same command line by a program the
// mapper does not model (an interpreter, an unknown tool) is read as it is on disk now.
function patchFamilyWrites(kind, args, ctx, run, x, overrides) {
    // Files on another machine (`ssh host 'patch …'`) are not local files: the answer stays what it was (like protectedOperandCheck).
    if (ctx.remote)
        return;
    const label = kind === 'patch' ? 'patch_write' : kind === 'apply' ? 'git_apply_write' : 'git_am_write';
    const unknown = (why) => { hit(run, 'S0', `${label}_unknown_${why}`); };
    const ownStdin = x.cmd.heredoc !== null || x.cmd.redirects.some((r) => r.op.startsWith('<')) || x.info.upstream.length > 0 || Boolean(x.info.lost) || Boolean(ctx.stdinFeed);
    const readsFile = (text) => (absCandidates(text, ctx, run) || []).some((p) => readCached(run, p, tables_1.LIMITS.maxPatchBytes) !== null);
    // Reached through the tail-position scan of an unknown wrapper, a bare `patch` word is data (`poetry version patch`,
    // `semver -i patch 1.2.3`): with no option, no stdin source and no operand that is a file, it is not a patch call.
    if (kind === 'patch' && ctx.backstop && !ownStdin && args.every((a) => a.text !== null && !a.glob && !a.text.startsWith('-') && !readsFile(a.text)))
        return;
    if (args.some((a) => a.text === null || a.glob)) {
        unknown('dynamic_word');
        return;
    }
    const call = (0, patch_text_1.parsePatchCall)(kind, args.map((a) => a.text));
    if (!call.ok) {
        unknown(call.why);
        return;
    }
    if (call.info || call.readOnly)
        return;
    if (ctx.cwds.length === 0 || ctx.cwds.some((c) => c === null) || ctx.cwdStrict === true) {
        unknown('cwd');
        return;
    }
    if (kind !== 'patch') {
        // Another repository, work tree or configuration (`--work-tree`, GIT_WORK_TREE, core.worktree): the files land elsewhere.
        const moved = (overrides !== undefined && overrides.has(CONFIG_UNKNOWN))
            || ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE'].some((name) => envValue(x, ctx, name) !== undefined);
        if (moved) {
            unknown('git_repository');
            return;
        }
        for (const c of ctx.cwds) {
            const configured = gitAll(run, ctx, c, 'core.worktree', overrides);
            if (configured === null || configured.length) {
                unknown('git_worktree');
                return;
            }
        }
    }
    const dir = call.dirs.length === 1 && call.dirs[0] !== '' ? call.dirs[0] : null;
    // `..` in the folder is a form the reader does not follow (git apply refuses it; patch writes outside the tree).
    if (dir !== null && dir.split('/').includes('..')) {
        unknown('dotdot');
        return;
    }
    // Where the patch comes from. patch: -i FILE, or its second operand, or stdin; its first operand is a file it writes.
    // git: every operand is a patch file (`-` is stdin), none at all is stdin.
    let patchFiles = [];
    let fromStdin = false;
    let originals = [];
    if (kind === 'patch') {
        if (call.inputs.length === 1) {
            originals = call.operands;
            if (call.inputs[0] === '-')
                fromStdin = true;
            else
                patchFiles = [call.inputs[0]];
        }
        else if (call.operands.length > 2) {
            unknown('operands');
            return;
        }
        else if (call.operands.length === 2) {
            originals = [call.operands[0]];
            if (call.operands[1] === '-')
                fromStdin = true;
            else
                patchFiles = [call.operands[1]];
        }
        else {
            originals = call.operands;
            fromStdin = true;
        }
        // GNU patch changes directory first, then opens -i FILE: which folder a relative file is read from is not certain.
        if (dir !== null && patchFiles.some((f) => !f.startsWith('/') && !f.startsWith('~'))) {
            unknown('dir_relative_input');
            return;
        }
    }
    else {
        patchFiles = call.operands.filter((o) => o !== '-');
        fromStdin = call.operands.length === 0 || call.operands.includes('-');
    }
    const files = patchFiles.map((f) => litArg(f));
    if (fromStdin) {
        // Exactly one plain `< file` on this command, and nothing else feeding stdin.
        const ins = x.cmd.redirects.filter((r) => r.op.startsWith('<'));
        const one = ins.length === 1 && ins[0].op === '<' && (ins[0].fd === null || ins[0].fd === '0') && ins[0].target && !ins[0].target.substitution ? ins[0].target : null;
        const target = one ? resolveWord(one, ctx, run) : null;
        if (x.cmd.heredoc !== null || x.info.upstream.length > 0 || x.info.lost || ctx.stdinFeed || target === null || target.text === null || target.glob) {
            unknown('stdin');
            return;
        }
        files.push(litArg(target.text));
    }
    const texts = [];
    for (const f of files) {
        const abs = absCandidates(f.text, ctx, run);
        if (!abs || abs.length === 0 || abs.some((p) => p.startsWith('/__unknown_cwd__'))) {
            unknown('path');
            return;
        }
        for (const p of abs) {
            // A file this command line writes first (or a name `ln -s` made) is not the file the mapper can read now.
            const base = path.posix.basename(p);
            if (ctx.written.has(p) || [...ctx.written].some((w) => path.posix.basename(w) === base) || checkedOutCovers(ctx, p)) {
                unknown('written_here');
                return;
            }
            if (run.links.size > 0 && applyLinks(p, run) !== p) {
                unknown('link');
                return;
            }
            const text = readCached(run, p, tables_1.LIMITS.maxPatchBytes);
            if (text === null) {
                unknown('unreadable');
                return;
            }
            texts.push(text);
        }
    }
    const writes = new Set([...call.extraWrites, ...originals]);
    for (const text of texts) {
        const names = (0, patch_text_1.readPatchNames)(text, kind === 'am');
        if (names.doubt !== null) {
            unknown(`header_${names.doubt}`);
            return;
        }
        for (const name of (0, patch_text_1.targetNames)(names.names, kind, call.strip))
            writes.add(name);
    }
    // -d / --directory: the name is also read under that folder.
    const all = new Set();
    for (const w of writes) {
        all.add(w);
        if (dir !== null)
            all.add(`${dir}/${w}`);
    }
    if (all.size > patch_text_1.MAX_NAMES * 4) {
        unknown('too_many_targets');
        return;
    }
    // `git am` always, and `git apply` for a git diff run in a sub-folder, name files from the top of the work tree, not from
    // the working folder (apply keeps the ones under that folder). A home-anchored protected path (`~/.local/bin/**`) is then
    // read under the top as well as under the folder, for every folder the call may run in. A top that cannot be found is
    // an unknown write.
    const tops = [];
    if (kind !== 'patch') {
        for (const c of ctx.cwds) {
            let top;
            try {
                top = run.env.git.toplevel(c);
            }
            catch {
                unknown('git_toplevel');
                return;
            }
            if (top !== null && path.posix.isAbsolute(top) && top !== c && !tops.includes(top))
                tops.push(top);
        }
    }
    for (const w of all) {
        if (clock(run))
            return;
        const arg = litArg(w);
        checkProtectedWrite(arg, ctx, run, label, false);
        if (!w.startsWith('/') && !w.startsWith('~'))
            for (const top of tops)
                checkProtectedWrite(litArg(path.posix.join(top, w)), ctx, run, label, false);
        markWritten(arg, ctx);
    }
}
// ---------------------------------------------------------------------------------------------
// builtins
// `cd /proc/$$`, `cd /proc/$(pgrep node)/task/*`, `cd $PID` from `/proc`: a target that is a process or thread id (a dynamic part or a glob) under
// `/proc` is also read as `self`, so a later `cat environ` names the process file. The unknown folder stays possible, as before.
function procFolderGuesses(target, ctx) {
    const spelled = target.text !== null ? target.text : target.pattern;
    if (spelled === '-')
        return [];
    const guess = (t) => t.split(DYN).join('self').replace(/\*+/g, 'self').replace(/\?/g, '1').replace(/\[[^\]]*\]/g, '1');
    if (spelled.startsWith('/'))
        return /^\/proc(?:\/|$)/.test(spelled) ? [path.posix.normalize(guess(spelled))] : [];
    return ctx.cwds.filter((c) => c !== null && /^\/proc(?:\/|$)/.test(c)).map((c) => path.posix.resolve(c, guess(spelled)));
}
function changeDir(rest, ctx, run, subshell) {
    const ops = nonOptions(rest);
    const target = ops[0];
    if (!target) {
        ctx.cwds = subshell ? [...new Set([...ctx.cwds, run.home])] : [run.home];
        return;
    }
    if (target.text === null || target.text === '-' || target.glob) {
        ctx.cwds = [...new Set([...ctx.cwds, ...procFolderGuesses(target, ctx), null])];
        return;
    }
    const next = [];
    for (const c of ctx.cwds) {
        const t = expandTilde(target.text, run);
        if (t === null) {
            next.push(null);
            continue;
        }
        if (path.posix.isAbsolute(t))
            next.push(path.posix.normalize(t));
        else
            next.push(c ? path.posix.resolve(c, t) : null);
    }
    // A cd that may fail (missing dir) or runs in a subshell leaves the old cwd possible too.
    const certain = !subshell && next.every((n) => n !== null && safeRealpath(run.env, n) !== null);
    // `cd link`: the shell keeps the logical name, the process works in the target. Relative operands
    // are read under both (audit N3).
    const physical = [];
    for (const n of next) {
        if (n === null)
            continue;
        const r = safeRealpath(run.env, n);
        if (r !== null && r !== n)
            physical.push(r);
    }
    ctx.cwds = certain ? [...new Set([...next, ...physical])] : [...new Set([...ctx.cwds, ...next, ...physical])];
}
function defineAliases(rest, ctx, run) {
    for (const a of rest) {
        if (a.text === null) {
            worseParse(run, 'dynamic');
            tripwire(a.pattern, run);
            continue;
        }
        const eq = a.text.indexOf('=');
        if (eq <= 0)
            continue;
        const name = a.text.slice(0, eq);
        const value = a.text.slice(eq + 1);
        ctx.aliases.set(name, value);
        // Definitions are classified as if executed (spec A10).
        evalShell(value, childCtx(ctx), run);
    }
}
function declareLike(prog, rest, ctx, run, x) {
    const opts = rest.filter((a) => isOpt(a)).map((a) => a.text || '');
    const names = rest.filter((a) => !isOpt(a));
    if (names.length === 0) {
        if (prog === 'export' && (opts.length === 0 || opts.some((o) => o.includes('p')))) {
            hit(run, 'S4', 'env_dump_export');
            return;
        }
        if ((prog === 'declare' || prog === 'typeset') && (opts.length === 0 || opts.some((o) => /[xp]/.test(o)))) {
            hit(run, 'S4', 'env_dump_declare');
            return;
        }
        if (prog === 'readonly' && (opts.length === 0 || opts.some((o) => o.includes('p')))) {
            hit(run, 'S4', 'env_dump_readonly');
            return;
        }
        return;
    }
    if ((prog === 'declare' || prog === 'typeset') && opts.some((o) => o.includes('p'))) {
        for (const n of names)
            if (n.text === null || tables_1.SECRET_VAR.test(n.text)) {
                hit(run, 'S4', 'env_dump_declare_secret');
                return;
            }
    }
    // `declare -n ref=target`: assigning ref later assigns target; neither value is known.
    if (opts.some((o) => /^-[a-zA-Z]*n/.test(o))) {
        for (const n of names) {
            if (n.text === null)
                continue;
            const eq = n.text.indexOf('=');
            const ref = eq >= 0 ? n.text.slice(0, eq) : n.text;
            const target = eq >= 0 ? n.text.slice(eq + 1) : null;
            for (const v of [ref, target])
                if (v && /^[A-Za-z_][A-Za-z0-9_]*$/.test(v)) {
                    ctx.vars.set(v, null);
                    ctx.candidates.delete(v);
                }
        }
        return;
    }
    const dg = x.info.guards;
    const declEvents = dg && !dg.unknown ? (dg.byCmd.get(x.cmd) || { assign: [], declare: [] }).declare : [];
    for (const n of names) {
        if (n.text === null) {
            worseParse(run, 'dynamic');
            continue;
        }
        const eq = n.text.indexOf('=');
        const name = eq >= 0 ? n.text.slice(0, eq) : n.text;
        // A declaration that may not have run keeps the variable's earlier values too (audit N2).
        const evs = declEvents.filter((e) => e.name === name.replace(/\+$/, ''));
        // No guard for this command (`command export w=x`, `builtin declare`): not known to have run.
        const conditional = !dg || dg.unknown || ctx.condAssign === true || evs.length === 0 || x.info.round2 === true || evs.some((e) => !e.uncond);
        const exhaustive = evs.length > 0 && evs.every((e) => e.exhaustive);
        if (eq >= 0) {
            const next = [n.text.slice(eq + 1)];
            let value = next;
            if (conditional)
                value = applyConditional(ctx, name, next, exhaustive);
            else
                ctx.candidates.delete(name);
            ctx.vars.set(name, value);
            if (name === 'IFS')
                ctx.ifs = value && value.length === 1 ? value[0] : null;
        }
        else if (n.word && n.word.dynamic)
            ctx.vars.set(name, null);
        if (prog === 'export' || opts.some((o) => o.includes('x')))
            ctx.exported.add(name);
    }
}
// `read x`, `mapfile x`, `getopts o x`, `printf -v x`, `declare -n ref=x`: the variable gets a value
// the mapper cannot know (audit N2).
function assigningBuiltin(prog, rest, ctx) {
    const valueFlags = prog === 'read' ? new Set(['-p', '-t', '-n', '-N', '-d', '-u', '-i']) : new Set(['-d', '-n', '-O', '-s', '-u', '-C', '-c']);
    const names = [];
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null)
            continue;
        if (t === '-a' && rest[i + 1] && rest[i + 1].text) {
            names.push(rest[i + 1].text);
            i += 1;
            continue;
        }
        if (valueFlags.has(t)) {
            i += 1;
            continue;
        }
        if (t.startsWith('-'))
            continue;
        names.push(t);
    }
    if (prog === 'read' && names.length === 0)
        names.push('REPLY');
    if ((prog === 'mapfile' || prog === 'readarray') && names.length === 0)
        names.push('MAPFILE');
    if (prog === 'getopts')
        names.push('OPTARG', 'OPTIND');
    for (const n of names)
        if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(n)) {
            ctx.vars.set(n, null);
            ctx.candidates.delete(n);
            if (prog !== 'getopts')
                ctx.arrays.add(n);
        }
}
function setBuiltin(rest, run) {
    if (rest.length === 0)
        hit(run, 'S4', 'env_dump_set');
}
function printenv(rest, run) {
    const names = rest.filter((a) => !isOpt(a));
    if (names.length === 0) {
        hit(run, 'S4', 'env_dump_printenv');
        return;
    }
    for (const n of names)
        if (n.text === null || tables_1.SECRET_VAR.test(n.text)) {
            hit(run, 'S4', 'env_dump_printenv_secret');
            return;
        }
}
function echoLike(args, run, x, ctx) {
    // `printf -v NAME …` assigns NAME (audit N2).
    if (ctx && progName(args[0], run) === 'printf') {
        for (let i = 1; i < args.length - 1; i += 1) {
            if (args[i].text === '-v' && args[i + 1].text) {
                ctx.vars.set(args[i + 1].text, null);
                ctx.candidates.delete(args[i + 1].text);
            }
        }
    }
    for (const a of args.slice(1)) {
        if (!a.word)
            continue;
        for (const slot of a.word.slots) {
            if (slot.type !== 'var' || !slot.name)
                continue;
            const name = slot.name.replace(/^!/, '');
            if (slot.name.startsWith('!') || tables_1.SECRET_VAR.test(name.replace(/[^A-Za-z0-9_].*$/, ''))) {
                hit(run, 'S4', 'echo_secret_var');
                return;
            }
        }
    }
    void x;
}
function evalBuiltin(rest, ctx, run, subs) {
    if (rest.some((a) => a.word && a.word.substitution)) {
        const classified = checkSubstitutionExec(subs, ctx, run);
        // `eval "$(ssh-agent -s)"`: every substitution is a known producer, fetched or literal text.
        if (classified && rest.every((a) => isPureSubstitution(a) || a.text !== null)) {
            const literal = rest.filter((a) => a.text !== null);
            if (literal.length)
                evalShell(literal.map((a) => a.text).join(' '), sameShellCtx(ctx, { stdinFeed: ctx.stdinFeed }), run);
            return;
        }
    }
    if (rest.every((a) => a.text !== null)) {
        evalShell(rest.map((a) => a.text).join(' '), sameShellCtx(ctx, { stdinFeed: ctx.stdinFeed }), run);
        return;
    }
    if (rest.every((a) => a.alts !== null)) {
        for (const a of rest)
            for (const v of a.alts || [])
                evalShell(v, sameShellCtx(ctx, { stdinFeed: ctx.stdinFeed }), run);
        return;
    }
    worseParse(run, 'dynamic');
    if (rest.some((a) => a.word && a.word.variables.some((v) => ctx.decodedVars.has(v))))
        hit(run, 'Sx', 'decoded_variable_eval');
    // `eval $x` with an unresolved value runs unknown code (audit F2).
    const joined = { text: null, alts: null, pattern: rest.map((a) => (a.text !== null ? a.text : a.pattern)).join(' '), glob: false, word: null, nonAscii: false };
    dynamicCode(joined, ctx, run, 'dynamic_eval');
}
function sourceFile(rest, ctx, run, x) {
    const target = rest[0];
    if (!target)
        return;
    if (target.word && target.word.substitution) {
        checkSubstitutionExec(x.info.subs, ctx, run);
        return;
    }
    if (target.text !== null && (target.text === '-' || STDIN_PATHS.has(target.text))) {
        stdinExec('sh', rest.slice(1), x, ctx, run);
        return;
    }
    scriptFile(target, rest.slice(1), ctx, run, x, true);
}
function wrapperChdir(w, value, ctx) {
    if (value === null || value === '') {
        w.unknown = true;
        return;
    }
    w.known = [path.posix.isAbsolute(value) ? path.posix.normalize(value) : path.posix.resolve(ctx.cwds[0] || '/__unknown_cwd__', value)];
    w.unknown = false;
    w.lastAbsolute = path.posix.isAbsolute(value);
}
// Where the wrapped command runs: its folders, and whether a relative write destination is judged strictly.
function wrapperContext(w, ctx) {
    if (!w.unknown && w.known === undefined)
        return ctx;
    const strict = w.unknown || (ctx.cwdStrict === true && !w.lastAbsolute);
    return { ...ctx, cwds: w.unknown ? [null] : w.known, cwdStrict: strict };
}
// A long option of a wrapper (`--name`, `--name=value`) against its list: unlisted, or a value given to an option that takes none.
function wrapperLongUnlisted(t, list) {
    const eq = t.indexOf('=');
    const mode = list.get(eq === -1 ? t.slice(2) : t.slice(2, eq));
    return mode === undefined || (eq !== -1 && mode === 'n');
}
// Patch round 5 (R4-F1): the words env itself reads out of a `-S` / `--split-string` text (quotes, backslash, a `#` comment).
function envSplitWords(text) {
    const out = [];
    let cur = '';
    let inWord = false;
    let quote = '';
    for (let k = 0; k < text.length; k += 1) {
        const c = text[k];
        if (quote) {
            if (c === quote)
                quote = '';
            else if (c === '\\' && quote === '"' && k + 1 < text.length) {
                k += 1;
                cur += text[k];
            }
            else
                cur += c;
            continue;
        }
        if (c === "'" || c === '"') {
            quote = c;
            inWord = true;
            continue;
        }
        if (c === '\\' && k + 1 < text.length) {
            if (text[k + 1] === 'c')
                break;
            k += 1;
            cur += text[k];
            inWord = true;
            continue;
        }
        if (c === '#' && !inWord)
            break;
        if (/\s/.test(c)) {
            if (inWord) {
                out.push(cur);
                cur = '';
                inWord = false;
            }
            continue;
        }
        cur += c;
        inWord = true;
    }
    if (inWord)
        out.push(cur);
    return out;
}
// Whether those words (then the words after the text; null = a dynamic word) hold a command, and whether one of them clears the environment.
function envSplitScan(words) {
    let clean = false;
    const queue = [...words];
    while (queue.length > 0) {
        const w = queue.shift();
        if (w === null)
            return { command: true, clean };
        if (w === '-i' || w === '--ignore-environment' || w === '-') {
            clean = true;
            continue;
        }
        if (w === '-u' || w === '--unset' || w === '-C' || w === '--chdir') {
            queue.shift();
            continue;
        }
        // A further -S text is split the same way and its words come next.
        if (w === '-S' || w === '--split-string') {
            const next = queue.shift();
            if (next === null)
                return { command: true, clean };
            if (next !== undefined)
                queue.unshift(...envSplitWords(next));
            continue;
        }
        const attached = w.startsWith('--split-string=') ? w.slice(15) : /^-S./.test(w) ? w.slice(2) : null;
        if (attached !== null) {
            queue.unshift(...envSplitWords(attached));
            continue;
        }
        if (w.startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(w))
            continue;
        return { command: true, clean };
    }
    return { command: false, clean };
}
function envWrapper(rest, ctx, run, x) {
    let i = 0;
    let clean = false;
    const extra = new Map(x.env);
    const w = { known: undefined, unknown: false, lastAbsolute: false };
    while (i < rest.length) {
        const t = rest[i].text;
        if (t === null) {
            // `env PATH=$PATH node -v`: an assignment whose value is dynamic is still an assignment.
            const m = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(rest[i].pattern);
            if (m) {
                extra.set(m[1], null);
                i += 1;
                continue;
            }
            break;
        }
        if (t === '-i' || t === '--ignore-environment' || t === '-') {
            clean = true;
            i += 1;
            continue;
        }
        if (/^--chdir=/.test(t)) {
            wrapperChdir(w, t.slice(8), ctx);
            i += 1;
            continue;
        }
        if (t === '-C' || t === '--chdir') {
            wrapperChdir(w, rest[i + 1] ? rest[i + 1].text : null, ctx);
            i += 2;
            continue;
        }
        if (/^-C./.test(t)) {
            wrapperChdir(w, t.slice(2), ctx);
            i += 1;
            continue;
        }
        if (t === '-u' || t === '--unset') {
            i += 2;
            continue;
        }
        if (t === '-S' || t === '--split-string' || /^--split-string=/.test(t) || /^-S./.test(t)) {
            const attached = t.startsWith('--split-string=') ? t.slice(15) : /^-S./.test(t) ? t.slice(2) : null;
            const s = attached !== null ? litArg(attached) : rest[i + 1];
            const after = rest.slice(attached !== null ? i + 1 : i + 2);
            if (s && s.text !== null) {
                evalShell([s.text, ...after.map((a) => (a.text !== null ? shellQuote(a.text) : '"$__d"'))].join(' '), childCtx(wrapperContext(w, ctx), { stdinFeed: withFeed(ctx, x, run).stdinFeed }), run);
                // Patch round 5 (R4-F1): the split text and the words after it hold no command (empty, only NAME=value, only env options):
                // env prints its whole environment, the same S4 stop as plain `env`, unless -i, --ignore-environment or `-` cleared it.
                const scan = envSplitScan([...envSplitWords(s.text), ...after.map((a) => a.text)]);
                if (!scan.command && !scan.clean && !clean)
                    hit(run, 'S4', 'env_dump_env');
            }
            else
                tripwire(rest.map(argText).join(' '), run);
            return;
        }
        if (t === '--') {
            i += 1;
            break;
        }
        if (t.startsWith('--') && t.length > 2) {
            if (wrapperLongUnlisted(t, longopts_1.ENV_LONG))
                w.unknown = true;
            i += 1;
            continue;
        }
        if (t.startsWith('-')) {
            i += 1;
            continue;
        }
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) {
            const eq = t.indexOf('=');
            extra.set(t.slice(0, eq), [t.slice(eq + 1)]);
            i += 1;
            continue;
        }
        break;
    }
    if (i >= rest.length) {
        if (!clean)
            hit(run, 'S4', 'env_dump_env');
        return;
    }
    dispatch(rest.slice(i), wrapperContext(w, ctx), run, { ...x, env: extra });
}
function privilegeWrapper(prog, rest, ctx, run, x) {
    // Patch round 4: sudo and doas read their long options from the full lists of their documentation; the options of
    // pkexec and runas are not read this way (unchanged).
    const list = prog === 'sudo' ? longopts_1.SUDO_LONG : prog === 'doas' ? longopts_1.DOAS_LONG : null;
    const valueFlags = new Set(['-u', '-g', '-C', '-D', '-h', '-p', '-r', '-t', '-U', '-T', '--user', '--group', '--chdir', '--prompt', '--host', '--close-from']);
    let i = 0;
    let shell = false;
    const w = { known: undefined, unknown: false, lastAbsolute: false };
    const sudoEnv = new Map(x.env);
    while (i < rest.length) {
        const t = rest[i].text;
        if (t === null) {
            const dm = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(rest[i].pattern);
            if (dm) {
                sudoEnv.set(dm[1], null);
                i += 1;
                continue;
            }
            break;
        }
        if (t === '--') {
            i += 1;
            break;
        }
        // A long option that is not on the tool's list (doas has none, so `--chdir=DIR` is no option of its own) leaves the folder unknown.
        if (list !== null && t.startsWith('--') && t.length > 2 && wrapperLongUnlisted(t, list)) {
            w.unknown = true;
            i += 1;
            continue;
        }
        if ((t === '-D' || t === '--chdir') && rest[i + 1]) {
            wrapperChdir(w, rest[i + 1].text, ctx);
            i += 2;
            continue;
        }
        if (/^--chdir=/.test(t)) {
            wrapperChdir(w, t.slice(8), ctx);
            i += 1;
            continue;
        }
        if (/^-D./.test(t)) {
            wrapperChdir(w, t.slice(2), ctx);
            i += 1;
            continue;
        }
        if (list !== null && t.startsWith('--') && t.length > 2 && (0, longopts_1.takesNextWord)(t, list)) {
            i += 2;
            continue;
        }
        if (valueFlags.has(t)) {
            i += 2;
            continue;
        }
        if (t.startsWith('-')) {
            if (/^-[a-zA-Z]*[si]/.test(t) && !t.startsWith('--'))
                shell = true;
            i += 1;
            continue;
        }
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) {
            const eq = t.indexOf('=');
            sudoEnv.set(t.slice(0, eq), [t.slice(eq + 1)]);
            i += 1;
            continue;
        }
        break;
    }
    if (i >= rest.length) {
        if (shell)
            stdinExec('sh', [], x, ctx, run);
        return;
    }
    dispatch(rest.slice(i), wrapperContext(w, ctx), run, sudoEnv.size > x.env.size ? { ...x, env: sudoEnv } : x);
}
function suWrapper(rest, ctx, run, x) {
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if ((t === '-c' || t === '--command') && rest[i + 1])
            return shellString(rest[i + 1], withFeed(ctx, x, run), run, x.info.subs);
        if (t && t.startsWith('--command='))
            return shellString(litArg(t.slice(10)), withFeed(ctx, x, run), run, x.info.subs);
    }
    if (x.info.upstream.length || x.cmd.heredoc !== null || x.cmd.redirects.some((r) => r.op === '<<<'))
        stdinExec('sh', [], x, ctx, run);
}
// The context for shell text that this command runs (`sh -c '…'`, `su -c`, `npx -c`): the readers
// inside it inherit this command's stdin (audit N1, nested form).
function withFeed(ctx, x, run) {
    const hasOwn = x.cmd.heredoc !== null || x.cmd.redirects.some((r) => r.op === '<<<' || r.op === '<') || x.info.upstream.length > 0 || Boolean(x.info.lost) || Boolean(ctx.stdinFeed);
    let out = ctx;
    // `w=publish bash -c 'npm $w'`, `env w=publish sh -c …`: the prefix assignments are the child's
    // variables (audit N2).
    if (x.env.size) {
        const vars = new Map(ctx.vars);
        const candidates = new Map(ctx.candidates);
        for (const [k, v] of x.env) {
            vars.set(k, v);
            candidates.delete(k);
        }
        out = { ...ctx, vars, candidates };
    }
    return hasOwn ? { ...out, stdinFeed: stdinSource(x, ctx, run) } : out;
}
function shellString(a, ctx, run, subs, sameShell = false) {
    // The nested text keeps the feed (a stdin-fed `sh -c bash`); text taken from the feed itself does not.
    const keep = { stdinFeed: ctx.stdinFeed };
    const mk = (c) => (sameShell ? sameShellCtx(c, keep) : childCtx(c, keep));
    if (a.text !== null) {
        evalShell(a.text, mk(ctx), run);
        return;
    }
    if (a.word && a.word.substitution) {
        const classified = checkSubstitutionExec(subs, ctx, run);
        if (classified && isPureSubstitution(a))
            return;
    }
    if (a.alts) {
        for (const v of a.alts)
            evalShell(v, mk(ctx), run);
        return;
    }
    dynamicCode(a, ctx, run, 'dynamic_shell_code');
}
// Code text with unresolved parts (audit F2). The literal text is classified with each unknown piece
// as an opaque variable (so `cd $DIR && npm test` is read, `$CMD publish` has a dynamic command word).
// With nothing literal left (`sh -c "$CMD"`) the code is unknowable and the answer is stop.
function dynamicCode(a, ctx, run, reason) {
    worseParse(run, 'dynamic');
    run.headMayChange = true;
    const literal = a.pattern.replace(new RegExp(DYN, 'g'), '');
    if (literal.trim() === '') {
        tripwire(run.topSource, run);
        hit(run, 'Sx', reason);
        return;
    }
    tripwire(literal, run);
    evalShell(a.pattern.replace(new RegExp(DYN, 'g'), '${__marrow_dynamic}'), childCtx(ctx, { stdinFeed: ctx.stdinFeed }), run);
}
function simpleWrapper(prog, rest, ctx, run, x) {
    let i = 0;
    const valueFlags = {
        timeout: ['-s', '--signal', '-k', '--kill-after'], nice: ['-n', '--adjustment'], ionice: ['-c', '-n', '-p', '-P', '-u', '--class', '--classdata'],
        stdbuf: ['-i', '-o', '-e', '--input', '--output', '--error'], time: ['-f', '-o', '--format', '--output'], exec: ['-a'],
        caffeinate: ['-t', '-w'], taskset: [], chrt: [], retry: ['-t', '--times', '-d', '--delay', '--until'], flock: ['-w', '--timeout', '-E', '--conflict-exit-code'],
    };
    const vf = new Set(valueFlags[prog] || []);
    // `command -v NAME` and `-V` only look a name up. They are options of `command`, so they end at the first word that is not one:
    // `command awk -v c=x '…'` runs awk with its own -v.
    if (prog === 'command') {
        for (const a of rest) {
            if (a.text === null || a.text === '--' || !a.text.startsWith('-'))
                break;
            if (a.text === '-v' || a.text === '-V')
                return;
        }
    }
    while (i < rest.length) {
        const t = rest[i].text;
        if (t === null)
            break;
        if (t === '--') {
            i += 1;
            break;
        }
        if (vf.has(t)) {
            i += 2;
            continue;
        }
        if (t.startsWith('-')) {
            i += 1;
            continue;
        }
        break;
    }
    if (prog === 'timeout' && i < rest.length)
        i += 1; // duration
    if (prog === 'chrt' && i < rest.length && /^\d+$/.test(rest[i].text || ''))
        i += 1;
    if (prog === 'taskset' && i < rest.length)
        i += 1; // mask
    if (prog === 'flock' && i < rest.length) {
        i += 1; // lock file
        const c = rest.findIndex((a) => a.text === '-c' || a.text === '--command');
        if (c >= 0 && rest[c + 1])
            return shellString(rest[c + 1], withFeed(ctx, x, run), run, x.info.subs);
    }
    if (prog === 'exec' && i >= rest.length) {
        persistRedirects(ctx, run, x);
        return;
    }
    if (i >= rest.length)
        return;
    dispatch(rest.slice(i), ctx, run, x);
}
// `exec <<< '…'`, `exec 3< file`: with no command the redirects stay for the rest of the shell, so
// every later reader of that descriptor reads this text (audit N1).
function persistRedirects(ctx, run, x) {
    const feed = stdinSource(x, ctx, run);
    for (const r of x.cmd.redirects) {
        if (r.op === '<' || r.op === '<>') {
            if (!r.target)
                continue;
            if (r.target.substitution)
                feed.subs = true;
            else {
                const a = resolveWord(r.target, ctx, run);
                if (a.text === null)
                    feed.unknown = true;
                else
                    feed.files.push(a);
            }
        }
    }
    // `exec 0<&3`: descriptor 0 becomes a copy of descriptor 3.
    for (const r of x.cmd.redirects) {
        if (r.op !== '<&' || !r.target)
            continue;
        const a = resolveWord(r.target, ctx, run);
        const src = a.text !== null ? ctx.fds.get(a.text) : undefined;
        const dst = r.fd === null || r.fd === undefined ? '0' : r.fd;
        if (src) {
            if (dst === '0')
                ctx.stdinFeed = mergeFeeds(ctx.stdinFeed || null, src);
            else
                ctx.fds.set(dst, src);
        }
        else if (a.text === null || !/^(?:-|0)$/.test(a.text)) {
            if (dst === '0')
                ctx.stdinFeed = mergeFeeds(ctx.stdinFeed || null, { texts: [], files: [], unknown: true, subs: false, decoded: false, fetched: false, lostPipe: false });
        }
    }
    const inputs = x.cmd.redirects.filter((r) => ['<', '<<<', '<<', '<<-', '<>'].includes(r.op));
    if (inputs.length === 0 && x.cmd.heredoc === null)
        return;
    for (const r of inputs.length ? inputs : [{ fd: null }]) {
        const fd = r.fd === null || r.fd === undefined ? '0' : r.fd;
        if (fd === '0')
            ctx.stdinFeed = mergeFeeds(ctx.stdinFeed || null, feed);
        else
            ctx.fds.set(fd, mergeFeeds(ctx.fds.get(fd) || null, feed));
    }
}
function mergeFeeds(a, b) {
    if (!a)
        return b;
    return {
        texts: [...a.texts, ...b.texts], files: [...a.files, ...b.files], unknown: a.unknown || b.unknown, subs: a.subs || b.subs,
        decoded: a.decoded || b.decoded, fetched: a.fetched || b.fetched, lostPipe: a.lostPipe || b.lostPipe,
    };
}
// File names on stdin (`tar -T -`, `cpio -o`): each is read (audit S4).
function archiveNamesFromStdin(ctx, run, x) {
    const src = stdinSource(x, ctx, run);
    for (const text of src.texts)
        for (const line of text.split('\n')) {
            const n = line.trim();
            if (n) {
                checkSecretOperand(litArg(n), ctx, run, 'archive_name');
                if (isSecretDirOrAncestor(n, ctx, run))
                    hit(run, 'S4', 'archive_secret_dir');
            }
        }
    for (const f of src.files)
        if (f.text !== null)
            for (const pth of absCandidates(f.text, ctx, run) || []) {
                const c = readCached(run, pth, tables_1.LIMITS.maxScriptBytes);
                if (c !== null)
                    for (const line of c.split('\n')) {
                        const n = line.trim();
                        if (n)
                            checkSecretOperand(litArg(n), ctx, run, 'archive_name');
                    }
            }
}
function xargsWrapper(prog, rest, ctx, run, x) {
    // `find ~/.ssh -type f | xargs cat`: the names it lists are read by the command (audit S4).
    {
        const up = x.info.upstream;
        const last = up.length ? up[up.length - 1] : null;
        if (last && (last.words[0]?.text || '').split('/').pop() === 'find') {
            const starts = last.words.slice(1).filter((w, k, all) => !w.text.startsWith('-') && all.slice(0, k).every((q) => !q.text.startsWith('-')));
            const cmdWord = rest.find((a) => a.text !== null && !a.text.startsWith('-'));
            const exempt = cmdWord && cmdWord.text !== null && tables_1.S4_EXEMPT_PROGRAMS.has((cmdWord.text.split('/').pop() || ''));
            if (!exempt && starts.some((w) => isSecretDirOrAncestor(w.text, ctx, run)))
                hit(run, 'S4', 'find_xargs_secret_dir');
        }
    }
    // Options with a separate value. GNU -i, -l and -e take an attached optional value only.
    const vf = new Set(['-d', '--delimiter', '-E', '--eof', '-I', '-L', '-n', '--max-args', '-P', '--max-procs', '-s', '--max-chars', '-a',
        '--arg-file', '--max-lines', '-j', '--jobs', '--replace-str', '--sshlogin', '-S', '--results', '--joblog', '--tagstring', '-N']);
    let replacement = '{}';
    let i = 0;
    while (i < rest.length) {
        const t = rest[i].text;
        if (t === null)
            break;
        if (t === '--') {
            i += 1;
            break;
        }
        if (t === '-I' && rest[i + 1]?.text)
            replacement = rest[i + 1].text;
        else if (/^-I.+/.test(t) && !t.startsWith('--'))
            replacement = t.slice(2);
        else if (/^--replace(?:=(.+))?$/.test(t))
            replacement = (t.match(/^--replace=(.+)$/) || [])[1] || '{}';
        else if (/^-i(.*)$/.test(t) && !t.startsWith('--'))
            replacement = t.slice(2) || '{}';
        if (vf.has(t)) {
            i += 2;
            continue;
        }
        if (t.startsWith('-')) {
            i += 1;
            continue;
        }
        break;
    }
    let inner = rest.slice(i);
    const marker = '"$__marrow_dynamic"';
    if (prog === 'parallel') {
        const sep = inner.findIndex((a) => a.text !== null && /^::::?\+?$/.test(a.text));
        const inputs = sep >= 0 ? inner.slice(sep + 1) : [];
        inner = sep >= 0 ? inner.slice(0, sep) : inner;
        xargsRunsBareEnv(inner, run);
        if (inner.length === 0) {
            // `parallel ::: 'cmd1' 'cmd2'` and `… | parallel`: every input line is a command line.
            if (sep >= 0) {
                for (const v of inputs)
                    if (!(v.text !== null && /^::::?\+?$/.test(v.text)))
                        shellString(v, ctx, run, x.info.subs);
                return;
            }
            const src = stdinSource(x, ctx, run);
            for (const t of src.texts)
                evalShell(t, childCtx(ctx), run);
            if (src.unknown || src.texts.length === 0) {
                worseParse(run, 'dynamic');
                hit(run, 'Sx', 'parallel_stdin_commands');
            }
            return;
        }
        // GNU parallel runs the template through a shell, placeholders become dynamic values.
        const text = inner.map((a) => (a.text !== null ? a.text.replace(/\{(?:[.\/#%]|\/\.|\d+)?\}/g, marker) : marker)).join(' ');
        evalShell(/\{(?:[.\/#%]|\/\.|\d+)?\}/.test(inner.map((a) => a.text || '').join(' ')) ? text : `${text} ${marker}`, childCtx(ctx), run);
        return;
    }
    xargsRunsBareEnv(inner, run);
    if (inner.length === 0)
        inner = [litArg('echo')];
    // A command that is not one of the exempt programs reads the names it is given (a dynamic command word too).
    const innerProg = progName(inner[0], run);
    if (innerProg === null || !tables_1.S4_EXEMPT_PROGRAMS.has(innerProg))
        xargsUpstreamEnv(x, ctx, run);
    // Input lines become extra operands: unknown targets (spec A6). The -I replacement string stands
    // for one input line wherever it appears.
    let replaced = false;
    const mapped = inner.map((a) => {
        if (a.text === null || replacement === null || replacement === '')
            return a;
        if (a.text === replacement) {
            replaced = true;
            return dynArg();
        }
        if (a.text.includes(replacement)) {
            replaced = true;
            const text = a.text.split(replacement).join(marker);
            return { ...litArg(text), text: null, alts: null, pattern: a.text.split(replacement).join(DYN), word: null };
        }
        return a;
    });
    // `echo ~/.aws/credentials | xargs -I{} cat {}`: the upstream lines replace the placeholder (audit S4).
    if (replaced && replacement) {
        const src0 = stdinSource(x, ctx, run);
        if (src0.texts.length === 1 && !src0.unknown && src0.files.length === 0) {
            for (const line of src0.texts[0].split('\n').map((l) => l.trim()).filter(Boolean).slice(0, 16)) {
                dispatch(inner.map((a) => (a.text !== null && a.text.includes(replacement) ? litArg(a.text.split(replacement).join(line)) : a)), ctx, run, x);
            }
        }
    }
    // The input is an unknown operand (spec A6: S1 and S5 targets become unknown and stop). When the
    // upstream stage's output is a literal (`echo ~/.ssh/id_rsa | xargs cat`) that text is read as well,
    // as a second reading: it can only add a stop.
    dispatch([...mapped, dynArg()], ctx, run, x);
    if (!replaced) {
        const src = stdinSource(x, ctx, run);
        const custom = rest.some((a) => a.text === '-d' || a.text === '--delimiter' || a.text === '-a' || a.text === '--arg-file');
        if (src.texts.length === 1 && !src.unknown && src.files.length === 0 && !custom && !/['"\\]/.test(src.texts[0])) {
            const nul = rest.some((a) => a.text === '-0' || a.text === '--null');
            const literal = (nul ? [src.texts[0]] : src.texts[0].split(/\s+/).filter(Boolean)).map((t) => litArg(t));
            dispatch([...mapped, ...literal], ctx, run, x);
        }
    }
}
function watchWrapper(rest, ctx, run) {
    const vf = new Set(['-n', '--interval', '-d', '-q', '--equexit', '-g']);
    let i = 0;
    while (i < rest.length && rest[i].text !== null && rest[i].text.startsWith('-'))
        i += vf.has(rest[i].text) ? 2 : 1;
    const inner = rest.slice(i);
    if (inner.every((a) => a.text !== null))
        evalShell(inner.map((a) => a.text).join(' '), childCtx(ctx), run);
    else
        dynamicCode({ text: null, alts: null, pattern: inner.map((a) => (a.text !== null ? a.text : a.pattern)).join(' '), glob: false, word: null, nonAscii: false }, ctx, run, 'dynamic_watch_command');
}
function sshRemote(rest, ctx, run, x) {
    const vf = new Set(['-b', '-c', '-D', '-E', '-e', '-F', '-I', '-i', '-J', '-L', '-l', '-m', '-O', '-o', '-p', '-Q', '-R', '-S', '-W', '-w', '-B']);
    let i = 0;
    while (i < rest.length) {
        const t = rest[i].text;
        if (t === null)
            break;
        if (vf.has(t)) {
            i += 2;
            continue;
        }
        if (t.startsWith('-')) {
            i += 1;
            continue;
        }
        break;
    }
    const remoteCmd = rest.slice(i + 1);
    if (remoteCmd.length === 0) {
        // `ssh host <<EOF … EOF`, `ssh host <<< 'cmd'`, `echo cmd | ssh host`: the text runs remotely.
        const remote = childCtx(ctx, { cwds: [null], remote: true, vars: new Map(), aliases: new Map() });
        const src = stdinSource(x, ctx, run);
        for (const t of src.texts)
            evalShell(t, remote, run);
        for (const f of src.files) {
            if (f.text === null)
                continue;
            for (const pth of absCandidates(f.text, ctx, run) || []) {
                const content = readCached(run, pth, tables_1.LIMITS.maxScriptBytes);
                if (content === null)
                    nameTripwire(path.posix.basename(f.text), run, 'script_unreadable');
                else
                    evalShell(content, remote, run);
            }
        }
        if (src.unknown && x.info.upstream.length) {
            worseParse(run, 'dynamic');
            hit(run, 'Sx', 'stdin_exec_unknown_source');
        }
        // `ssh host < <(echo …)`, `ssh host < script.sh`, a decoded pipe: the text runs remotely too.
        for (const r of x.cmd.redirects) {
            if (r.op !== '<' || !r.target)
                continue;
            if (r.target.substitution) {
                checkSubstitutionExec(x.info.subs, remote, run);
                continue;
            }
            const a = resolveWord(r.target, ctx, run);
            if (a.text === null) {
                hit(run, 'Sx', 'dynamic_stdin_code');
                continue;
            }
            for (const pth of absCandidates(a.text, ctx, run) || []) {
                const content = readCached(run, pth, tables_1.LIMITS.maxScriptBytes);
                if (content === null)
                    nameTripwire(path.posix.basename(a.text), run, 'script_unreadable');
                else
                    evalShell(content, remote, run);
            }
        }
        if (x.info.upstream.some((c) => decoderCommand(c, run, x.info)))
            hit(run, 'Sx', 'decoded_pipe_exec');
        return;
    }
    const remoteCtx = childCtx(ctx, { cwds: [null], remote: true, vars: new Map(), aliases: new Map(), stdinFeed: withFeed(ctx, x, run).stdinFeed });
    if (remoteCmd.every((a) => a.text !== null))
        evalShell(remoteCmd.map((a) => a.text).join(' '), remoteCtx, run);
    else
        dynamicCode({ text: null, alts: null, pattern: remoteCmd.map((a) => (a.text !== null ? a.text : a.pattern)).join(' '), glob: false, word: null, nonAscii: false }, remoteCtx, run, 'dynamic_remote_command');
}
// `sh -c '"$@"' _ env`, `bash -c 'exec "$@"' x printenv`: the words after the script text are its positional parameters ($0 first), and a script whose
// command word is an expansion runs them. `"$@"` / `$*` run the words after $0 as one command line, `$N` runs word N (alone or with the rest after it),
// and a name (`for c; do "$c"; done`) may hold any of them. The mapper reads each such line; a dynamic word is left to the dynamic-command stop.
function positionalCommands(code, positional, ctx, run) {
    if (code.text === null || positional.some((p) => p.text === null))
        return;
    const tokens = [...code.text.matchAll(new RegExp(env_dump_1.SHELL_RUNS_EXPANSION.source, 'g'))].map((m) => m[1]);
    if (tokens.length === 0)
        return;
    const words = positional.map((p) => p.text);
    const quoted = (list) => list.map((w) => `'${w.replace(/'/g, "'\\''")}'`).join(' ');
    const lines = new Set();
    for (const t of tokens) {
        if (t === '@' || t === '*')
            lines.add(quoted(words.slice(1)));
        else if (/[0-9]/.test(t)) {
            const at = Number(t);
            if (at < words.length) {
                lines.add(words[at]);
                lines.add(quoted(words.slice(at)));
            }
        }
        else
            for (const w of words.slice(1))
                lines.add(w);
    }
    for (const line of lines)
        if (line.trim() !== '')
            evalShell(line, childCtx(ctx), run);
}
// T-G5: the body of `-c`, a c-cluster or `script -c` is the first word after the cluster's option values, past at most one `--`
// (`bash -co pipefail -- 'cmd'`). Any other option word there (`bash -c -x 'cmd'` runs the later word) or no word is code the
// mapper cannot read: a stop. The word master read as the body is read too, so no answer master gave is lost.
function shellBodies(rest, masterAt, realAt, ctx, run, x, positional) {
    const j = rest[realAt] && rest[realAt].text === '--' ? realAt + 1 : realAt;
    const ok = !!rest[j] && !(rest[j].text !== null && /^[-+]/.test(rest[j].text));
    if (!ok)
        dynamicCode(dynArg(), ctx, run, 'dynamic_shell_code');
    for (const k of new Set([masterAt, ok ? j : -1])) {
        if (!rest[k])
            continue;
        if (positional)
            positionalCommands(rest[k], rest.slice(k + 1), ctx, run);
        shellString(rest[k], withFeed(ctx, x, run), run, x.info.subs);
    }
}
function handleShell(prog, rest, ctx, run, x) {
    // `env BASH_ENV=f bash -c :`: a startup file named by a wrapper's assignment (audit N1).
    for (const name of ['BASH_ENV', 'ENV']) {
        const v = x.env.get(name);
        if (v === undefined)
            continue;
        if (v === null || v.length !== 1) {
            worseParse(run, 'dynamic');
            hit(run, 'Sx', 'dynamic_startup_file');
            continue;
        }
        if (v[0])
            scriptFile(litArg(v[0]), [], ctx, run, null);
    }
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null) {
            if (rest[i].word && rest[i].word.substitution) {
                checkSubstitutionExec(x.info.subs, ctx, run);
                return;
            }
            // A script path or code word that cannot be resolved: a literal file name is read as a script
            // name, anything else is unknown code.
            const a = rest[i];
            const fdPath = /^\/proc\/[^/]*\/fd\/(\d+)$/.exec(a.pattern.replace(new RegExp(DYN, 'g'), 'x'));
            if (fdPath)
                return scriptFile(litArg(`/proc/self/fd/${fdPath[1]}`), rest.slice(i + 1), ctx, run, x);
            const tail = a.pattern.slice(a.pattern.lastIndexOf('/') + 1);
            worseParse(run, 'dynamic');
            if (tail && !tail.includes(DYN) && a.pattern.includes('/')) {
                nameTripwire(tail, run, 'script_unreadable');
                tripwire(a.pattern.replace(new RegExp(DYN, 'g'), ''), run);
                return;
            }
            dynamicCode(a, ctx, run, 'dynamic_shell_arg');
            return;
        }
        // A bundle of short options (`-euo pipefail`, `-ec`): `o` and `O` take the next word as their
        // value and `c` takes the program text; they are read in order (audit N1).
        if (/^[-+][a-zA-Z]+$/.test(t) && /[coO]/.test(t)) {
            let used = 0;
            let codeAt = -1;
            for (const ch of t.slice(1)) {
                if (ch === 'c' && t[0] === '-') {
                    codeAt = i + 1 + used;
                    used += 1;
                }
                else if (ch === 'o' || ch === 'O')
                    used += 1;
            }
            if (codeAt >= 0) {
                shellBodies(rest, codeAt, i + 1 + (t.match(/[oO]/g) || []).length, ctx, run, x, true);
                if (rest[codeAt])
                    return;
            }
            i += used;
            continue;
        }
        if (t === '-c' || (/^-[a-zA-Z]*c[a-zA-Z]*$/.test(t) && !t.startsWith('--'))) {
            // What this command's stdin carries (here-string, heredoc, pipe, enclosing group) reaches any
            // reader inside the `-c` text.
            return shellBodies(rest, i + 1, i + 1, ctx, run, x, true);
        }
        if (t === '-s' || t === '-' || STDIN_PATHS.has(t))
            return stdinExec(prog, [], x, ctx, run);
        if (t === '-o' || t === '+o' || t === '-O' || t === '+O' || t === '--rcfile' || t === '--init-file') {
            i += 1;
            continue;
        }
        if (t.startsWith('-') || t.startsWith('+'))
            continue;
        return scriptFile(rest[i], rest.slice(i + 1), ctx, run, x);
    }
    // A `<` file, and a here-string or heredoc as well when the command has both (the last wins in the
    // shell; the order is not kept): stdinExec reads every one of them.
    stdinExec(prog, [], x, ctx, run);
}
function handleInterpreter(prog, rest, ctx, run, x) {
    const codeFlags = {
        node: /^(?:-e|--eval|-p|--print|-pe|-ep)$/, 'ts-node': /^(?:-e|--eval|-p|--print)$/, tsx: /^(?:-e|--eval|-p|--print)$/, nodejs: /^(?:-e|--eval|-p|--print)$/, bun: /^(?:-e|--eval|-p|--print)$/,
        deno: /^(?:eval)$/, php: /^-r$/, ruby: /^-[a-zA-Z]*e$/, perl: /^-[a-zA-Z]*[eE]$/, lua: /^-e$/, irb: /^-e$/,
        pwsh: /^-(?:c|command|e|ec|enc|encodedcommand)$/i, powershell: /^-(?:c|command|e|ec|enc|encodedcommand)$/i,
    };
    const isPython = /^(?:python[23]?(?:\.\d+)?|ipython|pypy3?(?:\.\d+)?)$/.test(prog);
    // pypy keeps the `-e` it was read with before it was read as Python (a stop, never a pass), besides Python's `-c`.
    const codeRe = isPython ? (prog.startsWith('pypy') ? /^(?:-[a-zA-Z]*c|-e)$/ : /^-[a-zA-Z]*c$/) : (codeFlags[prog] || /^-e$/);
    for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i];
        const t = a.text;
        if (t === null) {
            worseParse(run, 'dynamic');
            const dyn = a.word && a.word.substitution;
            if (dyn)
                checkSubstitutionExec(x.info.subs, ctx, run, true);
            // `python3 $SCRIPT`, `node "$DIR/x.js"`: a script path; with code flags earlier it is the code.
            tripwire(rest.map(argText).join(' '), run);
            if (rest.slice(0, i).some((b) => b.text !== null && (codeRe.test(b.text) || b.text === 'eval')))
                hit(run, 'Sx', 'dynamic_interpreter_code');
            return;
        }
        // The code attached to its flag: `node --eval=CODE`, `perl -e'CODE'`, `ruby -e'CODE'`, `php -r'CODE'`, `python3 -c'CODE'`.
        const attachedCode = /^(?:node|nodejs|bun)$/.test(prog) ? /^--(?:eval|print)=([\s\S]+)$/.exec(t)
            : isPython ? /^-[a-zA-Z]*c([\s\S]+)$/.exec(t) : prog === 'perl' ? /^-[a-zA-Z]*[eE]([\s\S]+)$/.exec(t) : prog === 'ruby' ? /^-[a-zA-Z]*e([\s\S]+)$/.exec(t)
                : prog === 'php' ? /^-r([\s\S]+)$/.exec(t) : null;
        if (attachedCode)
            scanInterpreterCode(attachedCode[1], run);
        if (codeRe.test(t) || (prog === 'deno' && t === 'eval')) {
            const code = rest[i + 1];
            if (!code)
                return;
            if (code.word && code.word.substitution)
                checkSubstitutionExec(x.info.subs, ctx, run);
            if (code.text === null && !code.alts) {
                worseParse(run, 'dynamic');
                if (code.pattern.replace(new RegExp(DYN, 'g'), '').trim() === '') {
                    tripwire(run.topSource, run);
                    hit(run, 'Sx', 'dynamic_interpreter_code');
                    return;
                }
            }
            const firstCode = code.text !== null ? code.text : argText(code);
            scanInterpreterCode(firstCode, run);
            // A repeated code flag (`perl -e 'print 1' -e 'system(shift)' env`) runs every piece: each is read like the first, and a dynamic one is code
            // nobody can read.
            let codeText = firstCode;
            for (let j = i + 2; j < rest.length; j += 1) {
                const flag = rest[j].text;
                if (flag === null || !codeRe.test(flag) || !rest[j + 1])
                    continue;
                const more = rest[j + 1];
                if (more.text === null && !more.alts) {
                    worseParse(run, 'dynamic');
                    tripwire(run.topSource, run);
                    hit(run, 'Sx', 'dynamic_interpreter_code');
                    continue;
                }
                const moreText = more.text !== null ? more.text : argText(more);
                scanInterpreterCode(moreText, run);
                codeText = `${codeText}\n${moreText}`;
            }
            // Code that reads its own stdin and runs what it reads: the stdin text is a command too.
            // Code that can start a process passes its stdin on to it, whether or not it reads it itself.
            if (tables_1.INTERPRETER_EXEC.test(codeText))
                stdinExec(prog, [], x, ctx, run, true);
            // Code that can start a process may run git (audit T1/T3).
            if (tables_1.INTERPRETER_EXEC.test(codeText) || /\bgit\b/.test(codeText))
                run.headMayChange = true;
            // Code that runs its own arguments: they are commands (`node -e 'exec(process.argv[1])' '…'`).
            if (tables_1.INTERPRETER_EXEC.test(codeText) && /argv|\$ARGV|\$_SERVER|ARGV\b|\$\*|\$@/.test(codeText)) {
                for (const extra of rest.slice(i + 2))
                    if (extra.text !== null && !extra.text.startsWith('-'))
                        evalShell(extra.text, childCtx(ctx), run);
            }
            else if (env_dump_1.CODE_STARTS_COMMAND.test(codeText)) {
                // Code that starts a command and takes its name some other way (`system(shift)`, `os.execvp(sys.argv[1], …)`, `passthru($argv[1])`,
                // `os.execute(arg[1])`): an environment printer among the arguments is that command.
                for (const extra of rest.slice(i + 2))
                    if (extra.text !== null && (0, env_dump_1.mayRunEnvPrinter)(extra.text))
                        evalShell(extra.text, childCtx(ctx), run);
            }
            // …or takes it from its environment: a value set on this command line (`C=env perl -e 'system $ENV{C}'`).
            if (env_dump_1.CODE_STARTS_COMMAND.test(codeText) && env_dump_1.CODE_READS_ENVIRONMENT.test(codeText))
                assignedEnvPrinters(x, ctx, run);
            return;
        }
        if ((prog === 'deno' || prog === 'bun') && (t === 'run' || t === 'repl'))
            continue;
        if (isPython && t === '-m') {
            const mod = rest[i + 1]?.text || '';
            if (mod === 'twine' && rest.slice(i + 2).some((b) => b.text === 'upload')) {
                hit(run, 'S3', 'twine_upload');
            }
            // `python -m poetry publish`, `-m flit publish`, `-m hatch publish`, `-m uv publish` …
            else if (['poetry', 'flit', 'hatch', 'uv', 'pdm', 'maturin', 'build', 'setuptools'].includes(mod))
                dispatch([litArg(mod), ...rest.slice(i + 2)], ctx, run, x);
            // REPL-like modules read their program from stdin.
            else if (['code', 'pdb', 'IPython', 'idlelib', 'cmd', 'ptpython', 'bpython'].includes(mod))
                stdinInterpreter(prog, x, ctx, run);
            return;
        }
        if (prog === 'deno' && t === 'publish') {
            hit(run, 'S3', 'deno_publish');
            return;
        }
        if (t === '-' || STDIN_PATHS.has(t))
            return stdinInterpreter(prog, x, ctx, run);
        if (t.startsWith('-')) {
            if (isPython && ['-W', '-X', '-Q'].includes(t))
                i += 1;
            if (!isPython && ['-r', '--require', '--import', '--loader', '-I', '-M', '--experimental-loader', '--env-file', '--conditions', '-C'].includes(t)) {
                if (t === '--env-file')
                    checkSecretOperand(rest[i + 1] || dynArg(), ctx, run, 'operand');
                // A preloaded module runs before the program: read it like a script (audit N5).
                if (['-r', '--require', '--import', '--loader', '--experimental-loader'].includes(t) && rest[i + 1] && rest[i + 1].text !== null) {
                    for (const pth of absCandidates(rest[i + 1].text, ctx, run) || []) {
                        const content = readCached(run, pth, tables_1.LIMITS.maxScriptBytes);
                        if (content !== null) {
                            scanInterpreterCode(content, run);
                            if (/\bgit\b|checkout|child_process|spawn|\bexec|system/.test(content))
                                run.headMayChange = true;
                        }
                        else
                            run.headMayChange = true;
                    }
                }
                i += 1;
            }
            // `node --require=./f`: the attached forms.
            const att = /^--(?:require|import|loader|experimental-loader)=([\s\S]+)$/.exec(t);
            if (att) {
                for (const pth of absCandidates(att[1], ctx, run) || []) {
                    const content = readCached(run, pth, tables_1.LIMITS.maxScriptBytes);
                    if (content !== null) {
                        scanInterpreterCode(content, run);
                        if (/\bgit\b|checkout|child_process|spawn|\bexec|system/.test(content))
                            run.headMayChange = true;
                    }
                    else
                        run.headMayChange = true;
                }
            }
            // `node --run NAME` runs a package.json script.
            if (prog === 'node' && t === '--run' && rest[i + 1] && rest[i + 1].text !== null)
                return runPackageScript(rest[i + 1].text, [], ctx, run, x, false);
            continue;
        }
        // `python setup.py upload` / `register`: the package index (S3).
        if (/(?:^|\/)setup\.py$/.test(t) && rest.slice(i + 1).some((b) => b.text === null || /^(?:upload|register)$/.test(b.text))) {
            hit(run, 'S3', 'setup_py_upload');
            return;
        }
        // A script file: interpreted programs are a documented residual (spec A12). For the trims it is
        // read for `git` and process calls; an unreadable or git-touching script may change the branch.
        {
            const found = (absCandidates(t, ctx, run) || []).map((p) => readCached(run, p, tables_1.LIMITS.maxScriptBytes));
            if (found.length === 0 || found.some((c) => c === null || /\bgit\b|checkout|switch|subprocess|child_process|spawn|\bexec|system|popen/.test(c)))
                run.headMayChange = true;
        }
        return;
    }
    stdinInterpreter(prog, x, ctx, run);
}
function stdinInterpreter(prog, x, ctx, run) {
    stdinExec(prog, [], x, ctx, run);
}
// BSD `ps e`, `ps auxe`, `ps eww` print every process's environment.
function psProgram(rest, run) {
    const words = rest.map((a) => a.text);
    if ((0, env_dump_1.psPrintsEnvironment)(words))
        hit(run, 'S4', 'ps_environment');
    // What 3.9.103 stopped and no later version loosens: the keyed hook leaves this reading out.
    else if ((0, env_dump_1.psLooselyPrintsEnvironment)(words))
        hit(run, 'S4', 'ps_environment_loose');
}
// Commands that print many or all environment variables, found by their words alone (never by file contents):
// `compgen -e`, `tmux show-environment`, `systemctl show-environment`, `php -i`, a jq filter that reads `env`,
// `npm run env`, and any program given /proc/<pid>/environ.
function envDumpChecks(prog, rest, ctx, run, x) {
    const words = rest.map((a) => a.text);
    if (prog === 'compgen' && (0, env_dump_1.compgenListsVariables)(words))
        hit(run, 'S4', 'env_dump_compgen');
    else if (prog === 'tmux' && ((0, env_dump_1.tmuxShowsEnvironment)(words) || (0, env_dump_1.tmuxRunsEnvironmentPrinter)(words)))
        hit(run, 'S4', 'env_dump_tmux');
    else if (prog === 'strace' && (0, env_dump_1.straceShowsEnvironment)(words))
        hit(run, 'S4', 'env_dump_strace');
    else if (prog === 'man' && (0, env_dump_1.manPagerPrintsEnvironment)(words))
        hit(run, 'S4', 'env_dump_env');
    else if (prog === 'systemctl' && (0, env_dump_1.systemctlShowsEnvironment)(words))
        hit(run, 'S4', 'env_dump_systemctl');
    else if (prog === 'php' && words.some((w) => w === '-i' || w === '--info'))
        hit(run, 'S4', 'env_dump_php_info');
    else if (prog === 'jq' && ((0, env_dump_1.jqFilters)(words).some(env_dump_1.jqFilterReadsEnvironment) || (x.cmd.heredoc !== null && words.some((w) => w !== null && STDIN_PATHS.has(w)) && (0, env_dump_1.jqFilterReadsEnvironment)(x.cmd.heredoc))))
        hit(run, 'S4', 'env_dump_jq');
    else if ((prog === 'npm' || prog === 'pnpm' || prog === 'yarn' || prog === 'bun') && (0, env_dump_1.packageRunsEnvScript)(words))
        hit(run, 'S4', 'env_dump_npm_run_env');
    for (const [name, values] of x.env) {
        if (env_dump_1.HELPER_ENV_VARS.has(name) && values !== null && values.some((v) => env_dump_1.ENV_PRINTER_COMMAND.test(v))) {
            hit(run, 'S4', 'env_dump_env');
            break;
        }
    }
    for (const a of rest) {
        // A dynamic part of the path (`/proc/$(pgrep node)/environ`) stands for any pid.
        const text = a.text !== null ? a.text : a.pattern.split(DYN).join('x');
        if (!text.startsWith('/') && !text.includes('proc'))
            continue;
        if (namesProcEnviron(a.text !== null ? absCandidates(a.text, ctx, run) || [] : [text], env_dump_1.RECURSIVE_READERS.has(prog) ? env_dump_1.PROC_PROCESS_DIRECTORY : null)) {
            hit(run, 'S4', 'proc_environ');
            return;
        }
    }
}
// A path that is, or can spell, a process environment file; for a program that reads every file under a folder, a process folder too.
function namesProcEnviron(candidates, folder) {
    return candidates.map((p) => collapseParents(p.length > 1 ? p.replace(/\/+$/, '') : p))
        .some((p) => env_dump_1.PROC_ENVIRON.test(p) || (0, env_dump_1.procGlobMatchesEnviron)(p) || (folder !== null && folder.test(p)));
}
// `xargs env`, `parallel env ::: x`: the command is `env` or `printenv` with only options and assignments, so it prints the environment.
function xargsRunsBareEnv(words, run) {
    const b = words[0] && words[0].text !== null ? progName(words[0], run) : null;
    if (b !== 'env' && b !== 'printenv')
        return;
    const bare = words.slice(1).every((a) => a.text !== null && (a.text.startsWith('-') || (b === 'env' && (/^[A-Za-z_]\w*=/.test(a.text) || /^\{[^}]*\}$/.test(a.text)))));
    if (bare)
        hit(run, 'S4', b === 'env' ? 'env_dump_env' : 'env_dump_printenv');
}
// trap 'cmd' SIGNAL…: the command runs when the signal arrives.
// util-linux `script [-q] [-c COMMAND] [file]`: COMMAND runs in a pty with this command's stdin.
function scriptSession(rest, ctx, run, x) {
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null)
            continue;
        if (t === '-c' || t === '--command' || /^-[a-zA-Z]*c$/.test(t)) {
            shellBodies(rest, i + 1, i + 1, ctx, run, x, false);
            if (rest[i + 1])
                return;
        }
        if (t.startsWith('--command=')) {
            shellString(litArg(t.slice(10)), withFeed(ctx, x, run), run, x.info.subs);
            return;
        }
    }
    // Without -c it starts a shell that reads this command's stdin.
    stdinExec('sh', [], x, ctx, run);
}
function trapBuiltin(rest, ctx, run, x) {
    const ops = rest.filter((a) => !(a.text !== null && /^-[lp]+$/.test(a.text)));
    if (ops.length < 2)
        return;
    if (ops[0].text === '' || ops[0].text === '-')
        return;
    // `trap -- 'cmd' EXIT`: `--` ends the options. The string runs later, in this shell.
    const operands = ops[0].text === '--' ? ops.slice(1) : ops;
    if (operands.length < 2 || operands[0].text === '' || operands[0].text === '-')
        return;
    shellString(operands[0], withFeed(ctx, x, run), run, x.info.subs, true);
}
// awk programs run commands through system() and pipes.
const AWK_EXEC = /\bsystem\s*\(|\|\s*&?\s*["'$a-zA-Z(]|\bgetline\b|\bENVIRON\b|\bPROCINFO\b/;
// A program that can start a command and names its own arguments (`system(ARGV[1])`, `for (i = 1; i < ARGC; i++) s = s ARGV[i]`) may run them: they are command text.
const AWK_RUNS_ARGV = /\bsystem\s*\(|\|\s*&?\s*["'$a-zA-Z(]|\bgetline\b/;
function awkArgvCommands(text, rest, ctx, run, x) {
    if (AWK_RUNS_ARGV.test(text) && /\b(?:ARGV|ARGC)\b/.test(text) && !ctx.backstop)
        scanArgvForCommands(rest, ctx, run, x);
    if (env_dump_1.AWK_STARTS_COMMAND.test(text)) {
        awkEnvPrinterWords(text, rest, ctx, run);
        if (env_dump_1.CODE_READS_ENVIRONMENT.test(text))
            assignedEnvPrinters(x, ctx, run);
    }
}
// A value assigned on the command line itself (`X=env awk 'BEGIN{system(ENVIRON["X"])}'`) reaches code that reads its environment: a value that is
// the environment printer, or a command line that holds it, is a command that code may run.
function assignedEnvPrinters(x, ctx, run) {
    for (const values of x.env.values())
        if (values !== null)
            for (const v of values)
                if ((0, env_dump_1.mayRunEnvPrinter)(v))
                    evalShell(v, childCtx(ctx), run);
}
// A program that can start a command may run any word of its command line: an ARGV word, a `-v NAME=VALUE` or `NAME=VALUE` value. A word that
// is the environment printer (`env`, `printenv`, alone or with options) is that command, even by itself (`awk 'BEGIN{system(ARGV[1])}' env`).
function awkEnvPrinterWords(program, rest, ctx, run) {
    for (const a of rest) {
        // The program text is code (it may say `env` in a string), not a word it runs.
        if (a.text === null || a.text === program)
            continue;
        const m = /^(?:-v|--assign=)?(?:[A-Za-z_][A-Za-z0-9_]*=)?([\s\S]*)$/.exec(a.text);
        const value = a.text.startsWith('-') && !/^-v[\s\S]|^--assign=/.test(a.text) ? '' : (m ? m[1] : a.text);
        if ((0, env_dump_1.mayRunEnvPrinter)(value))
            evalShell(value, childCtx(ctx), run);
    }
}
// awk's own options, in exact spellings only (longopts.ts): gawk 5.2, mawk 1.3.4, BusyBox awk and the one-true-awk. A long option that is
// shortened, unknown or misspelled is not on the list and stops the run; so does a short letter that is not one of these.
const AWK_LONG = (0, longopts_1.longList)('file= field-separator= assign= include= load= source= exec= debug[=] dump-variables[=] lint[=] pretty-print[=] profile[=] persist[=] ' +
    'traditional characters-as-bytes copyright gen-pot help trace bignum use-lc-numeric non-decimal-data optimize no-optimize posix ' +
    're-interval sandbox lint-old version csv usage');
const AWK_SHORT_PLAIN = 'bcCghIMnNOPrsStV';
const AWK_SHORT_OPTIONAL = 'dDLop';
// `-W NAME` (mawk, and gawk's spelling of its long options): only these are known, the rest (`-W source=…`, `-W exec=…`) are unknown options.
const AWK_W_KNOWN = /^(?:v(?:ersion)?|u(?:sage)?|h(?:elp)?|d(?:ump)?|i(?:nteractive)?|p(?:osix_space)?|r(?:andom)?=\d+|s(?:printf)?=\d+|posix|traditional|lint|lint-old|copyright|re-interval|non-decimal-data|optimize|no-optimize|sandbox|bignum|characters-as-bytes|use-lc-numeric|gen-pot|csv)$/;
const AWK_REGEX_AFTER = new Set(['print', 'printf', 'return', 'else', 'do', 'in', 'delete', 'getline', 'case']);
const AWK_OPS = ['**=', '|&', '&&', '||', '==', '<=', '>=', '!=', '!~', '++', '--', '+=', '-=', '*=', '/=', '%=', '^=', '**', '>>'];
const AWK_ESCAPES = { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', f: '\f', v: '\v', '\\': '\\', '"': '"', '/': '/' };
// The tokens of an awk program, or null when it cannot be cut into tokens (an unterminated string or regular expression). A `/` starts a regular
// expression where an operand is expected and divides after one. awks disagree about a `/` inside a bracket expression (`/[/]/`), so the program is
// cut twice, once either way, and the commands of both cuttings are read.
function awkTokens(src, bracketAware) {
    const out = [];
    const n = src.length;
    let i = 0;
    while (i < n) {
        const c = src[i];
        if (c === ' ' || c === '\t' || c === '\r' || c === '\f' || c === '\v') {
            i += 1;
            continue;
        }
        if (c === '\\' && (src[i + 1] === '\n' || (src[i + 1] === '\r' && src[i + 2] === '\n'))) {
            i += src[i + 1] === '\n' ? 2 : 3;
            continue;
        }
        if (c === '\n') {
            out.push({ k: 'nl', v: c });
            i += 1;
            continue;
        }
        if (c === '#') {
            while (i < n && src[i] !== '\n')
                i += 1;
            continue;
        }
        if (c === '"') {
            let j = i + 1;
            let v = '';
            for (;;) {
                const ch = src[j];
                if (ch === undefined || ch === '\n')
                    return null;
                if (ch === '"')
                    break;
                if (ch !== '\\') {
                    v += ch;
                    j += 1;
                    continue;
                }
                const e = src[j + 1];
                if (e === undefined)
                    return null;
                j += 2;
                if (e === '\n')
                    continue;
                if (Object.prototype.hasOwnProperty.call(AWK_ESCAPES, e))
                    v += AWK_ESCAPES[e];
                else if (e >= '0' && e <= '7') {
                    let d = e;
                    while (d.length < 3 && src[j] !== undefined && src[j] >= '0' && src[j] <= '7') {
                        d += src[j];
                        j += 1;
                    }
                    v += String.fromCharCode(parseInt(d, 8) & 0xff);
                }
                else if (e === 'x' && /^[0-9a-fA-F]/.test(src.slice(j, j + 1))) {
                    const hex = /^[0-9a-fA-F]{1,2}/.exec(src.slice(j, j + 2));
                    v += String.fromCharCode(parseInt(hex[0], 16));
                    j += hex[0].length;
                }
                else if (e === 'u' && /^[0-9a-fA-F]/.test(src.slice(j, j + 1))) {
                    // gawk 5.3 reads `\u` and up to eight hex digits as that code point. A run of up to four is the same under every reading; a longer one is
                    // read as four or as all of them, so it is a text nobody can read here (a mark no literal reading accepts).
                    const digits = /^[0-9a-fA-F]{1,8}/.exec(src.slice(j, j + 8))[0];
                    v += digits.length <= 4 ? String.fromCharCode(parseInt(digits, 16)) : DYN;
                    j += digits.length;
                }
                else
                    v += `\\${e}`;
            }
            out.push({ k: 'str', v });
            i = j + 1;
            continue;
        }
        const prev = out.length ? out[out.length - 1] : null;
        const operandBefore = prev !== null && (prev.k === 'str' || prev.k === 'num' || prev.k === 'rx' || (prev.k === 'id' && !AWK_REGEX_AFTER.has(prev.v))
            || (prev.k === 'op' && (prev.v === ')' || prev.v === ']' || prev.v === '++' || prev.v === '--')));
        if (c === '/' && !operandBefore) {
            let j = i + 1;
            let inBracket = false;
            for (;;) {
                const ch = src[j];
                if (ch === undefined || ch === '\n')
                    return null;
                if (ch === '\\') {
                    j += 2;
                    continue;
                }
                if (bracketAware && !inBracket && ch === '[') {
                    inBracket = true;
                    j += 1;
                    if (src[j] === '^')
                        j += 1;
                    if (src[j] === ']')
                        j += 1;
                    continue;
                }
                if (bracketAware && inBracket && ch === ']') {
                    inBracket = false;
                    j += 1;
                    continue;
                }
                if (ch === '/' && !inBracket)
                    break;
                j += 1;
            }
            out.push({ k: 'rx', v: src.slice(i + 1, j) });
            i = j + 1;
            continue;
        }
        const num = /^(?:0[xX][0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)/.exec(src.slice(i, i + 64));
        if (num && (c >= '0' && c <= '9' || (c === '.' && src[i + 1] >= '0' && src[i + 1] <= '9'))) {
            out.push({ k: 'num', v: num[0] });
            i += num[0].length;
            continue;
        }
        const id = /^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)?/.exec(src.slice(i, i + 256));
        if (id) {
            out.push({ k: 'id', v: id[0] });
            i += id[0].length;
            continue;
        }
        const op = AWK_OPS.find((o) => src.startsWith(o, i));
        if (op) {
            out.push({ k: 'op', v: op });
            i += op.length;
            continue;
        }
        out.push({ k: 'op', v: c });
        i += 1;
    }
    return out;
}
const AWK_SPECIAL_VARS = new Set(['ARGC', 'ARGIND', 'ARGV', 'BINMODE', 'CONVFMT', 'ENVIRON', 'ERRNO', 'FIELDWIDTHS', 'FILENAME', 'FNR', 'FPAT', 'FS', 'FUNCTAB', 'IGNORECASE', 'LINT',
    'NF', 'NR', 'OFMT', 'OFS', 'ORS', 'PREC', 'PROCINFO', 'RLENGTH', 'ROUNDMODE', 'RS', 'RSTART', 'RT', 'SUBSEP', 'SYMTAB', 'TEXTDOMAIN']);
// Calls that store into an argument: every name inside them is a variable that may hold anything.
const AWK_WRITERS = new Set(['split', 'sub', 'gsub', 'patsplit', 'asort', 'asorti', 'match']);
const AWK_BOUND = 400;
const AWK_ASSIGN_OP = /^(?:[-+*/%^]|\*\*)?=$/;
// Where a command is named: the statement or group of tokens that follows `from` (an output pipe's command, a variable's value) or precedes it (the
// command of `CMD | getline`). A token cap ends a statement that is never closed; it leaves a mark that no literal reading accepts.
function awkAfter(t, from, comma) {
    const out = [];
    let depth = 0;
    for (let j = from; j < t.length; j += 1) {
        const k = t[j];
        if (k.k === 'nl') {
            if (depth === 0)
                break;
            continue;
        }
        if (k.k === 'op') {
            if (k.v === '(')
                depth += 1;
            else if (k.v === ')') {
                if (depth === 0)
                    break;
                depth -= 1;
            }
            else if (depth === 0 && (k.v === ';' || k.v === '}' || (comma && k.v === ',')))
                break;
        }
        out.push(k);
        if (out.length >= AWK_BOUND) {
            out.push({ k: 'op', v: '?' });
            break;
        }
    }
    return out;
}
function awkBefore(t, from, comma) {
    const out = [];
    let depth = 0;
    for (let j = from - 1; j >= 0; j -= 1) {
        const k = t[j];
        if (k.k === 'nl') {
            if (depth === 0)
                break;
            continue;
        }
        if (k.k === 'op') {
            if (k.v === ')')
                depth += 1;
            else if (k.v === '(') {
                if (depth === 0)
                    break;
                depth -= 1;
            }
            else if (depth === 0 && (k.v === ';' || k.v === '{' || k.v === '}' || (comma && k.v === ',') || k.v === '&&' || k.v === '||' || k.v === '?' || k.v === ':' || AWK_ASSIGN_OP.test(k.v)))
                break;
        }
        out.push(k);
        if (out.length >= AWK_BOUND) {
            out.push({ k: 'op', v: '?' });
            break;
        }
    }
    return out.reverse();
}
// The tokens between the parenthesis at `open` and its match.
function awkInside(t, open) {
    const out = [];
    let depth = 0;
    for (let j = open; j < t.length; j += 1) {
        const k = t[j];
        if (k.k === 'op' && k.v === '(') {
            depth += 1;
            if (depth === 1)
                continue;
        }
        if (k.k === 'op' && k.v === ')') {
            depth -= 1;
            if (depth === 0)
                return out;
        }
        if (k.k === 'nl')
            continue;
        out.push(k);
        if (out.length >= AWK_BOUND)
            break;
    }
    out.push({ k: 'op', v: '?' });
    return out;
}
function awkFacts(t, taintedNames, all) {
    const facts = { sinks: [], assigns: new Map(), tainted: new Set(taintedNames), all, indirect: false };
    const nextOp = (i, re) => t[i + 1] !== undefined && t[i + 1].k === 'op' && re.test(t[i + 1].v);
    for (let i = 0; i < t.length; i += 1) {
        const k = t[i];
        const nx = t[i + 1];
        const pv = i > 0 ? t[i - 1] : null;
        if (k.k === 'op') {
            if (k.v === '@' && nx && nx.k === 'id' && !/^(?:include|load|namespace)$/.test(nx.v))
                facts.indirect = true;
            if (k.v === '|' || k.v === '|&') {
                if (nx && nx.k === 'id' && nx.v === 'getline')
                    facts.sinks.push({ command: awkBefore(t, i, true) });
                else {
                    // `print LIST | CMD`: LIST is back to the `print` or `printf` of this statement.
                    const before = awkBefore(t, i, false);
                    const at = before.findIndex((b) => b.k === 'id' && (b.v === 'print' || b.v === 'printf'));
                    facts.sinks.push({ command: awkAfter(t, i + 1, false), printed: at === -1 ? null : before.slice(at + 1), printf: at !== -1 && before[at].v === 'printf' });
                }
            }
            continue;
        }
        if (k.k !== 'id')
            continue;
        if (k.v === 'system') {
            facts.sinks.push({ command: nx && nx.k === 'op' && nx.v === '(' ? awkInside(t, i + 1) : [{ k: 'op', v: '?' }] });
            continue;
        }
        if ((k.v === 'function' || k.v === 'func') && t[i + 2] && t[i + 2].k === 'op' && t[i + 2].v === '(') {
            for (const p of awkInside(t, i + 2))
                if (p.k === 'id')
                    facts.tainted.add(p.v);
            continue;
        }
        if (AWK_WRITERS.has(k.v) && nx && nx.k === 'op' && nx.v === '(') {
            for (const p of awkInside(t, i + 1))
                if (p.k === 'id')
                    facts.tainted.add(p.v);
            continue;
        }
        if (k.v === 'getline') {
            // `getline NAME`, `getline NAME < FILE`, `CMD | getline NAME`: NAME holds what was read.
            if (nx && nx.k === 'id')
                facts.tainted.add(nx.v);
            continue;
        }
        if ((pv && pv.k === 'op' && (pv.v === '++' || pv.v === '--')) || nextOp(i, /^(?:[-+*/%^]|\*\*)=$|^\+\+$|^--$|^\[$/) || (nx && nx.k === 'id' && nx.v === 'in')) {
            facts.tainted.add(k.v);
            continue;
        }
        if (nextOp(i, /^=$/) && !(pv && pv.k === 'op' && pv.v === '$')) {
            const list = facts.assigns.get(k.v) || [];
            list.push(awkAfter(t, i + 2, true));
            facts.assigns.set(k.v, list);
        }
    }
    return facts;
}
// The values a run of tokens can have when it holds only string literals, numbers and variables that are set only from such values (a variable may
// also still be unset): one list of values per word of the run, or null when any part is not a literal. An unset or tainted variable, a field, ARGV,
// ENVIRON, an array element and the result of any call (sprintf, substr, tolower, a function of the program) are not literals.
function awkWords(tokens, facts, stack) {
    const words = [];
    for (const k of tokens) {
        if (k.k === 'op' && (k.v === '(' || k.v === ')'))
            continue;
        if (k.k === 'str' || k.k === 'num') {
            words.push([k.v]);
            continue;
        }
        if (k.k !== 'id')
            return null;
        const values = awkVariable(k.v, facts, stack);
        if (values === null)
            return null;
        words.push(values);
    }
    return words;
}
function awkVariable(name, facts, stack) {
    const written = facts.assigns.get(name);
    if (facts.all || AWK_SPECIAL_VARS.has(name) || facts.tainted.has(name) || !written || stack.has(name))
        return null;
    stack.add(name);
    const values = new Set(['']);
    try {
        for (const value of written) {
            const words = awkWords(value, facts, stack);
            const joined = words === null ? null : awkJoin(words, 0, words.length);
            if (joined === null)
                return null;
            for (const v of joined)
                values.add(v);
            if (values.size > 32)
                return null;
        }
    }
    finally {
        stack.delete(name);
    }
    return [...values];
}
// Every text that words[from..to) can spell, or null past 64 of them.
function awkJoin(words, from, to) {
    let out = [''];
    for (let i = from; i < to; i += 1) {
        if (out.length * words[i].length > 64)
            return null;
        out = out.flatMap((head) => words[i].map((w) => head + w));
    }
    return out;
}
// What a program may print into without the words it prints being run: a command that only reads its input and writes it out. A fail-closed list: any other
// command (a shell by any name or wrapper, an interpreter, `env`, `xargs`, a program nobody knows) may run what it is given, so the words printed into it are
// judged as the commands they would be. A bare name or one in a system bin folder, plain words and plain redirects only; `sort --compress-program=PROG` and
// `less +!CMD` run a program of their own.
const AWK_READERS = new Set(['cat', 'tee', 'sort', 'uniq', 'wc', 'grep', 'egrep', 'fgrep', 'head', 'tail', 'less', 'more', 'cut', 'tr', 'column', 'nl', 'rev', 'fold', 'paste', 'tac']);
function awkReaderSink(text) {
    if (text.trim() === '')
        return true;
    const parsed = safeParse(text, { depth: 1 });
    if (!parsed.ok || parsed.dynamic || parsed.reasons.length > 0 || parsed.substitutions.length > 0 || parsed.commands.length === 0 || parsed.commands.length > 8)
        return false;
    const plain = (w) => !w.dynamic && !w.substitution && !w.glob;
    return parsed.commands.every((c) => {
        if (c.words.length === 0 || c.assignments.length > 0 || c.heredoc !== null || c.forLoop !== undefined || !c.words.every(plain))
            return false;
        // A command word that starts with `-` names no program (a command variable that may still be unset reads ` -u`).
        if (c.words[0].text.startsWith('-'))
            return true;
        const m = /^(?:\/usr\/bin\/|\/bin\/)?([a-z]+)$/.exec(c.words[0].text);
        if (!m || !AWK_READERS.has(m[1]))
            return false;
        // getopt takes any prefix of a long option that only one option starts with: `sort --compr=PROG` and `sort --co PROG` are `--compress-program`.
        if (c.words.slice(1).some((w) => /compress-program/.test(w.text) || (m[1] === 'sort' && w.text.startsWith('--co')) || ((m[1] === 'less' || m[1] === 'more') && w.text.startsWith('+'))))
            return false;
        return c.redirects.every((r) => /^(?:>|>>|<|>&)$/.test(r.op) && r.target !== null && plain(r.target));
    });
}
// The items of a print list (the tokens between its commas), each as the words it can be, or null when any item is not made of literals.
function awkItems(printed, facts) {
    const items = [[]];
    for (const t of printed) {
        if (t.k === 'op' && t.v === ',')
            items.push([]);
        else
            items[items.length - 1].push(t);
    }
    const out = [];
    for (const item of items) {
        const words = awkWords(item, facts, new Set());
        if (words === null)
            return null;
        out.push(words);
    }
    return out;
}
// Every place a program starts a command is `system(CMD)`, `print … | CMD`, `printf … | CMD` or `CMD | getline` (and gawk's `|&`). A CMD made only of
// literals is a command line, judged like a nested shell string: the same stop the direct command gets (every part of a concatenation is judged
// too, since awks differ on what `"a" "b" | getline` runs). Any other CMD is a command nobody can read here (ARGV, ENVIRON, a -v or NAME=VALUE
// variable, a field, a value read by getline, a call such as sprintf): a stop. Words printed into a shell are the commands it runs: they must be
// literals too.
function awkCommandSinks(program, words, taintedNames, taintAll, ctx, run, x) {
    if (!/\||\bsystem\b|@/.test(program))
        return;
    let dynamic = false;
    const judged = new Set();
    const judge = (texts) => {
        if (texts === null) {
            dynamic = true;
            return;
        }
        for (const text of texts) {
            if (text.includes(DYN)) {
                dynamic = true;
                continue;
            }
            if (text.trim() === '' || judged.has(text))
                continue;
            judged.add(text);
            if (judged.size > 96) {
                dynamic = true;
                return;
            }
            evalShell(text, childCtx(ctx), run);
        }
    };
    const judgeWords = (w, slices) => {
        judge(awkJoin(w, 0, w.length));
        if (!slices || w.length < 2 || w.length > 6)
            return;
        for (let a = 0; a < w.length; a += 1)
            for (let b = a + 1; b <= w.length; b += 1)
                if (b - a < w.length)
                    judge(awkJoin(w, a, b));
    };
    // The line a `print` or `printf` writes into a command that is not a known reader: the command may run it, so it must be made of literals and is judged as
    // the shell string it is. A print list is written with OFS (a space) between its words, and is also read with nothing between them. A `%` in a printf format
    // is a conversion that puts something else in the line (`%c`, `%s`): a stop. OFS set by the program or the command line is not a space nobody can rely on: a stop.
    const judgePrinted = (sink, facts) => {
        const lists = sink.printed ? awkItems(sink.printed, facts) : null;
        // A bare `print` prints the input line: not a literal.
        if (lists === null || lists.every((l) => l.length === 0)) {
            dynamic = true;
            return;
        }
        if (sink.printf) {
            const format = awkJoin(lists[0], 0, lists[0].length);
            if (format === null || format.some((f) => f.includes('%'))) {
                dynamic = true;
                return;
            }
        }
        judgeWords(lists.flat(), true);
        if (lists.length < 2)
            return;
        if (facts.all || facts.tainted.has('OFS') || facts.assigns.has('OFS')) {
            dynamic = true;
            return;
        }
        const spaced = [];
        lists.forEach((l, k) => { if (k > 0)
            spaced.push([' ']); spaced.push(...l); });
        judge(awkJoin(spaced, 0, spaced.length));
        for (const l of lists)
            judge(awkJoin(l, 0, l.length));
    };
    if (program.length > 65536)
        dynamic = true;
    else {
        for (const bracketAware of [true, false]) {
            const tokens = awkTokens(program, bracketAware);
            if (tokens === null) {
                dynamic = true;
                continue;
            }
            const facts = awkFacts(tokens, taintedNames, taintAll);
            if (facts.indirect)
                dynamic = true;
            for (const sink of facts.sinks) {
                const w = awkWords(sink.command, facts, new Set());
                if (w === null || w.length === 0) {
                    dynamic = true;
                    continue;
                }
                judgeWords(w, true);
                if (sink.printed !== undefined) {
                    const command = awkJoin(w, 0, w.length);
                    if (command === null || !command.every(awkReaderSink))
                        judgePrinted(sink, facts);
                }
            }
        }
    }
    if (!dynamic)
        return;
    // The reason first: a command-line word, a -v or NAME=VALUE value, or an environment value that is itself a stopped command.
    if (!ctx.backstop)
        scanArgvForCommands(words, ctx, run, x);
    for (const values of x.env.values())
        if (values !== null)
            for (const v of values)
                if (/\S/.test(v))
                    evalShell(v, childCtx(ctx), run);
    worseParse(run, 'dynamic');
    hit(run, 'Sx', 'dynamic_awk_command');
}
// A word with no readable text: it is wholly a variable, a substitution or a parameter default. The word parser ends `${P:-BEGIN{…}}` at its first `}`, which
// leaves a closing brace that nothing opened; no awk program text has that, so such a word is read as unreadable too.
function awkUnreadable(a) {
    if (a.text !== null)
        return false;
    const literal = a.pattern.split(DYN).join('');
    if (literal.trim() === '')
        return true;
    let depth = 0;
    for (const ch of literal) {
        if (ch === '{')
            depth += 1;
        else if (ch === '}') {
            if (depth === 0)
                return true;
            depth -= 1;
        }
    }
    return false;
}
// The word that awk programs were read from before the options were parsed: the first word that is not an option or the value of one.
function awkOlderProgram(rest) {
    const valued = new Set(['-F', '-v', '-W', '--field-separator', '--assign', '-i', '-l', '--include', '--load']);
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === '-f' || t === '--file' || (t !== null && valued.has(t))) {
            i += 1;
            continue;
        }
        if (t !== null && t.startsWith('-') && t.length > 1)
            continue;
        return rest[i];
    }
    return null;
}
function awkProgram(rest, ctx, run, x) {
    const texts = [];
    const assigned = [];
    let anyAssign = false;
    let unread = false;
    // A word that may be the program itself and cannot be read (`awk "${P:-…}"`): judged like the code of `python3 -c "$P"`, by the whole command text.
    let unreadCode = false;
    // ... and when it is code for certain (`-e "$P"`, the word after `--`) or one word that is not a list of options (a quoted `"$P"`), as that code is a stop.
    // An unquoted `$OPTS` before a program may be options, which word splitting turns into several words: it is judged by name only.
    let unreadHit = false;
    let programFile = false;
    // The text of a program word: its literal text, or its pattern (an unreadable part is DYN, never nothing). Never its `alts`: the word
    // parser brace-expands a quoted `{a,b}`, so a program with a comma inside braces has no single text but its pattern is the program.
    const programTexts = (a) => [a.text !== null ? a.text : a.pattern];
    // A program or program file that is a substitution (`awk -f <(…)`, `awk "$(…)"`) is read like one given to an interpreter.
    const substituted = (a) => { if (a.word && a.word.substitution)
        checkSubstitutionExec(x.info.subs, ctx, run, true); };
    const source = (a) => {
        if (!a)
            return;
        substituted(a);
        programFile = true;
        // `awk -e "$P"`: a program that is wholly a variable or a substitution is code nobody can read.
        if (awkUnreadable(a)) {
            unread = true;
            unreadCode = true;
            unreadHit = true;
        }
        for (const text of programTexts(a))
            texts.push([text, true]);
    };
    const file = (a) => {
        programFile = true;
        if (!a)
            return;
        substituted(a);
        // `awk -f -`: the program arrives on stdin.
        if (a.text !== null && (a.text === '-' || STDIN_PATHS.has(a.text))) {
            const src = stdinSource(x, ctx, run);
            for (const text of src.texts)
                texts.push([text, false]);
            if (src.unknown || (src.texts.length === 0 && src.files.length === 0)) {
                worseParse(run, 'dynamic');
                hit(run, 'Sx', 'dynamic_stdin_code');
            }
            return;
        }
        // A program file is read like any script: one that cannot be read is an unread script, as for `python3 prog.py`. A path that is not literal is
        // `python3 "$S"`: the words of the command line are all that can be judged.
        if (a.text === null) {
            unread = true;
            return;
        }
        for (const abs of absCandidates(a.text, ctx, run) || []) {
            const content = safeRead(run.env, abs, tables_1.LIMITS.maxScriptBytes);
            if (content !== null)
                texts.push([content, false]);
        }
    };
    const assign = (a) => {
        if (!a || a.text === null) {
            anyAssign = true;
            return;
        }
        const m = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(a.text);
        if (m)
            assigned.push(m[1]);
    };
    const wordList = [];
    const unknown = () => { hit(run, 'Sx', 'awk_unknown_option'); };
    let i = 0;
    for (; i < rest.length; i += 1) {
        const a = rest[i];
        let t = a.text;
        if (t === null) {
            // A word nobody can read may be an option, its value or the program: it is judged by name (unread), and the options go on after it.
            if (awkUnreadable(a)) {
                unread = true;
                unreadCode = true;
                if (a.word && a.word.quoted)
                    unreadHit = true;
                substituted(a);
                continue;
            }
            // A program with a dynamic part (`awk "NR==$N"`) ends the options; an option with one (`-F$SEP`) is read from its pattern.
            if (!a.pattern.startsWith('-'))
                break;
            t = a.pattern;
        }
        if (t === '--') {
            i += 1;
            break;
        }
        if (t === '-' || !t.startsWith('-'))
            break;
        if (t.startsWith('--')) {
            const eq = t.indexOf('=');
            const name = eq === -1 ? t.slice(2) : t.slice(2, eq);
            const mode = AWK_LONG.get(name);
            if (mode === undefined || (eq !== -1 && mode === 'n')) {
                unknown();
                continue;
            }
            let value;
            if (mode === 'v') {
                if (eq === -1) {
                    value = rest[i + 1];
                    i += 1;
                }
                else
                    value = litArg(t.slice(eq + 1));
            }
            else if (eq !== -1)
                value = litArg(t.slice(eq + 1));
            if (name === 'file' || name === 'exec')
                file(value);
            else if (name === 'source')
                source(value);
            else if (name === 'assign') {
                assign(value);
                if (value)
                    wordList.push(value);
            }
            continue;
        }
        // `-version` and `-safe` are the one-true-awk's single-dash long options.
        if (t === '-version' || t === '-safe')
            continue;
        for (let c = 1; c < t.length; c += 1) {
            const ch = t[c];
            if (AWK_SHORT_PLAIN.includes(ch))
                continue;
            if (AWK_SHORT_OPTIONAL.includes(ch))
                break;
            if (!'fFeEvilW'.includes(ch)) {
                unknown();
                break;
            }
            const attached = t.slice(c + 1);
            const value = attached !== '' ? litArg(attached) : rest[i + 1];
            if (attached === '')
                i += 1;
            if (ch === 'f' || ch === 'E')
                file(value);
            else if (ch === 'e')
                source(value);
            else if (ch === 'v') {
                assign(value);
                if (value)
                    wordList.push(value);
            }
            else if (ch === 'W') {
                const w = value && value.text !== null ? value.text : null;
                if (w !== null && /^e(?:xec)?$/.test(w)) {
                    file(rest[i + 1]);
                    i += 1;
                }
                else if (w === null || !AWK_W_KNOWN.test(w))
                    unknown();
            }
            break;
        }
    }
    // The program is the first operand unless -f or -e gave it; the others are files and NAME=VALUE assignments.
    let operands = rest.slice(i);
    if (!programFile && operands.length > 0) {
        const program = operands[0];
        operands = operands.slice(1);
        substituted(program);
        if (awkUnreadable(program)) {
            unread = true;
            unreadCode = true;
            unreadHit = true;
        }
        for (const text of programTexts(program))
            texts.push([text, true]);
    }
    // The word the older reading took as the program stays one more program text, so a command line the two read differently (`awk -- -e 'PROGRAM'`,
    // `awk -f prog.awk 'PROGRAM'`: awk reads those words as file names) is never judged less than it was.
    const older = awkOlderProgram(rest);
    if (older)
        for (const text of programTexts(older))
            if (!texts.some(([t]) => t === text))
                texts.push([text, true]);
    for (const o of operands) {
        if (o.text === null) {
            anyAssign = true;
            wordList.push(o);
            continue;
        }
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(o.text)) {
            assign(o);
            wordList.push(o);
        }
        else
            wordList.push(o);
    }
    // A program that cannot be read: the words of its command line are judged by name, as for an interpreter given a script it cannot read.
    if (unread) {
        worseParse(run, 'dynamic');
        tripwire(rest.map(argText).join(' '), run);
    }
    if (unreadCode) {
        tripwire(run.topSource.slice(0, tables_1.LIMITS.maxCommandBytes), run);
        if (unreadHit)
            hit(run, 'Sx', 'dynamic_interpreter_code');
    }
    // What base read of each program text it was given stays as it was; the commands it names are then read from all of them as one program.
    for (const [raw, inline] of texts) {
        const text = raw.split(DYN).join('');
        if (!AWK_EXEC.test(text))
            continue;
        scanInterpreterCode(text, run);
        awkArgvCommands(text, rest, ctx, run, x);
        // `awk '{system($0)}'` runs the lines it reads: the input is a command text (audit N1).
        if (inline && /\bsystem\s*\(|\|\s*&?\s*["'$a-zA-Z(]|\bgetline\b/.test(text))
            stdinExec('sh', [], x, ctx, run);
    }
    awkCommandSinks(texts.map(([text]) => text).join('\n'), wordList, assigned, anyAssign, ctx, run, x);
}
// GNU sed runs a command with the `e` command and the `s///e` flag.
function sedProgram(rest, ctx, run) {
    const scripts = [];
    let seenScript = false;
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === '-e' || t === '--expression') {
            if (rest[i + 1])
                scripts.push(rest[i + 1]);
            seenScript = true;
            i += 1;
            continue;
        }
        if (t !== null && t.startsWith('--expression=')) {
            scripts.push(litArg(t.slice(13)));
            seenScript = true;
            continue;
        }
        if (t === '-f' || t === '--file') {
            seenScript = true;
            i += 1;
            continue;
        }
        if (t !== null && t.startsWith('-') && t.length > 1)
            continue;
        if (!seenScript) {
            scripts.push(rest[i]);
            seenScript = true;
        }
    }
    for (const a of scripts) {
        const code = a.text !== null ? a.text : argText(a);
        if (code.length > 4096) {
            tripwire(code.slice(0, 4096), run);
            hit(run, 'Sx', 'sed_script_too_long');
            continue;
        }
        if (/(?:^|[\n;{}])\s*(?:\d+|\$|\/[^/\n]*\/)?(?:,\s*(?:\d+|\$))?\s*!?\s*e(?:\s|$)/.test(code) || /(?:^|[\n;{}])\s*s(.)(?:(?!\1)[^\n])*\1(?:(?!\1)[^\n])*\1[a-zA-Z0-9]*e/.test(code)) {
            tripwire(code, run);
            hit(run, 'Sx', 'sed_exec');
        }
    }
    void ctx;
}
// tar runs programs for compression filters, per-file commands and checkpoint actions.
function tarProgram(rest, ctx, run, x) {
    // An archive made in this command from a link, or from a directory that holds links, and extracted
    // later in the same command line: the new names are links to unknown places (audit N3).
    {
        const flagText = rest.filter((a) => a.text !== null && /^-[a-zA-Z]+$/.test(a.text)).map((a) => a.text).join('');
        const first = rest[0] && rest[0].text !== null && /^[a-zA-Z]+$/.test(rest[0].text) ? rest[0].text : '';
        const modes = `${flagText.replace(/-/g, '')}${first}`;
        const creating = /c/.test(modes) || rest.some((a) => a.text === '--create');
        const extracting = /x/.test(modes) || rest.some((a) => a.text === '--extract' || a.text === '--get');
        if (creating) {
            const ops = nonOptions(rest.slice(first ? 1 : 0), new Set(['-f', '--file', '-C', '--directory', '-T', '--files-from', '-X', '--exclude-from', '--exclude', '-I']));
            for (const o of ops) {
                if (o.text === null || o.glob) {
                    run.archivedLinks = true;
                    continue;
                }
                for (const pth of absCandidates(o.text, ctx, run) || []) {
                    const kind = pathKind(pth, run);
                    if (kind === 'link' || kind === 'unknown')
                        run.archivedLinks = true;
                    else if (kind === 'dir') {
                        const real = safeRealpath(run.env, pth);
                        if (real === null || dirHoldsLinks(real, run))
                            run.archivedLinks = true;
                    }
                }
            }
        }
        if (extracting && run.archivedLinks) {
            run.linksUnknown = true;
            run.links.set('/__unknown_link_dest__', null);
        }
        // Operands are relative to -C / --directory; names may come from a list on stdin (`-T -`).
        if (creating) {
            let dir = null;
            const names = [];
            for (let i = first ? 1 : 0; i < rest.length; i += 1) {
                const tx = rest[i].text;
                if (tx === null) {
                    names.push(rest[i]);
                    continue;
                }
                const d1 = /^--directory=([\s\S]+)$/.exec(tx) || /^-C(.+)$/.exec(tx);
                if (d1) {
                    dir = d1[1];
                    continue;
                }
                if (tx === '-C' || tx === '--directory') {
                    dir = rest[i + 1]?.text ?? null;
                    i += 1;
                    continue;
                }
                if (tx === '-T' || tx === '--files-from' || tx === '--file' || tx === '-f' || tx === '-X') {
                    i += 1;
                    continue;
                }
                if (tx.startsWith('-'))
                    continue;
                names.push(rest[i]);
            }
            for (const nm of names) {
                if (nm.text === null)
                    continue;
                const joined = dir !== null && !path.posix.isAbsolute(nm.text) ? path.posix.join(dir, nm.text) : nm.text;
                checkSecretOperand(litArg(joined), ctx, run, 'tar_operand');
                if (isSecretDirOrAncestor(joined, ctx, run))
                    hit(run, 'S4', 'tar_secret_dir');
            }
            if (rest.some((a) => a.text === '-T' || a.text === '--files-from=-' || a.text === '--files-from'))
                archiveNamesFromStdin(ctx, run, x);
        }
    }
    const unknownTar = new Set((0, longopts_1.unknownLongAll)(rest, longopts_1.TAR_LONG, 2, false));
    const named = new Set(['--to-command', '--checkpoint-action', '--use-compress-program', '--rsh-command', '--info-script', '--new-volume-script', '-I', '-F']);
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null)
            continue;
        let value = null;
        if (named.has(t))
            value = rest[i + 1] || null;
        else {
            const eq = t.match(/^(--[a-z-]+)=([\s\S]*)$/);
            if (eq && named.has(eq[1]))
                value = litArg(eq[2]);
            // Patch round 3: GNU tar reads a unique prefix of a long option (`--to-comm=CMD`, `--checkpoint-act=exec=CMD`,
            // `--use-compress=CMD`). A long option that is not on TAR_LONG could be one of these: its value is command text.
            else if (unknownTar.has(i)) {
                const v = (0, longopts_1.longValue)(t);
                value = v !== null ? litArg(v) : rest[i + 1] && rest[i + 1].text !== null ? rest[i + 1] : null;
            }
        }
        if (!value)
            continue;
        const v = value.text !== null ? value.text.replace(/^exec=/, '') : value.pattern;
        if (value.text !== null)
            evalShell(v, childCtx(ctx), run);
        else
            dynamicCode({ ...value, pattern: v }, ctx, run, 'dynamic_tar_command');
    }
    void x;
}
// concurrently 'npm run a' 'npm:b' …: every positional argument is a command line.
function concurrentlyWrapper(rest, ctx, run, x) {
    for (const a of rest) {
        if (a.text === null) {
            shellString(a, withFeed(ctx, x, run), run, x.info.subs);
            continue;
        }
        if (a.text.startsWith('-') && a.text.length > 1)
            continue;
        const m = a.text.match(/^(npm|pnpm|yarn|bun):(.+)$/);
        if (m) {
            for (const name of scriptNamesMatching(m[2], ctx, run))
                evalShell(`${m[1]} run ${shellQuote(name)}`, childCtx(ctx), run);
            continue;
        }
        evalShell(a.text, childCtx(ctx), run);
    }
}
// npm-run-all / run-s / run-p: positional arguments are package script names or patterns.
function runAllWrapper(rest, ctx, run, x) {
    const valueFlags = new Set(['--max-parallel', '--npm-path', '-m']);
    for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i];
        const t = a.text;
        if (t === '--')
            break;
        if (t !== null && valueFlags.has(t)) {
            i += 1;
            continue;
        }
        if (t !== null && t.startsWith('-') && t.length > 1)
            continue;
        if (t === null) {
            dynamicCode(a, ctx, run, 'dynamic_script_name');
            continue;
        }
        const names = scriptNamesMatching(t, ctx, run);
        if (names.length === 0)
            nameTripwire(t, run, 'package_script_unresolved');
        for (const name of names)
            runPackageScript(name, [], ctx, run, x, true);
    }
}
// Script names of the package.json in scope that match a name or a `*` / `**` pattern.
function scriptNamesMatching(pattern, ctx, run) {
    const out = new Set();
    const re = compileGlob(pattern, { stop: ':', doubleStar: true });
    for (const cwd of ctx.cwds) {
        const found = findPackageJson(ctx, run, cwd);
        const scripts = found.pkg && typeof found.pkg.scripts === 'object' && found.pkg.scripts ? Object.keys(found.pkg.scripts) : [];
        for (const n of scripts)
            if (re.test(n))
                out.add(n);
    }
    if (out.size === 0 && !/\*/.test(pattern))
        out.add(pattern);
    return [...out];
}
// ---------------------------------------------------------------------------------------------
// script files, package scripts, make
function scriptFile(target, extra, ctx, run, x, inline = false, viaCopy = false) {
    void extra;
    // A brace word has several readings; each is a script.
    if (target.text === null && target.alts && target.alts.length > 0 && target.alts.length <= tables_1.LIMITS.maxVariants) {
        for (const alt of target.alts)
            scriptFile(litArg(alt), extra, ctx, run, x, inline);
        return;
    }
    if (target.text === null) {
        worseParse(run, 'dynamic');
        tripwire(argText(target), run);
        return;
    }
    // A glob names whatever files match it: read each match, and stop when none can be listed.
    if (target.glob && /[*?[]/.test(target.text) && target.text !== '[' && target.text !== '[[') {
        const matches = expandGlob(target.text, ctx, run);
        if (matches === null || matches.length === 0) {
            worseParse(run, 'dynamic');
            tripwire(target.text, run);
            hit(run, 'Sx', 'script_glob_unresolved');
            return;
        }
        for (const mm of matches.slice(0, tables_1.LIMITS.maxVariants))
            scriptFile(litArg(mm), extra, ctx, run, x, inline);
        return;
    }
    // `/dev/fd/N`, `/proc/self/fd/N`: a descriptor, not a file.
    const fdm = /^\/(?:dev\/fd|proc\/(?:self|thread-self|\d+)\/fd)\/(\d+)$/.exec(target.text);
    if (fdm || /^\/proc\/[^/]*\/fd\/\d+$/.test(target.pattern.replace(new RegExp(DYN, 'g'), '\u0001'))) {
        const n = fdm ? fdm[1] : (/\/fd\/(\d+)$/.exec(target.text) || [])[1];
        if (n === '0' && x) {
            stdinExec('sh', [], x, ctx, run);
            return;
        }
        const own = x ? x.cmd.redirects.filter((r) => r.fd === n && r.target && r.op === '<<<') : [];
        const fed = n ? ctx.fds.get(n) : undefined;
        if (fed && x) {
            for (const tx of fed.texts)
                evalShell(tx, childCtx(ctx), run);
            for (const fl of fed.files)
                scriptFile(fl, [], ctx, run, x);
            if (fed.unknown) {
                worseParse(run, 'dynamic');
                hit(run, 'Sx', 'dynamic_stdin_code');
            }
            return;
        }
        if (own.length && x) {
            for (const r of own) {
                const a = resolveWord(r.target, ctx, run);
                if (a.text !== null)
                    evalShell(a.text, childCtx(ctx), run);
                else {
                    worseParse(run, 'dynamic');
                    hit(run, 'Sx', 'dynamic_stdin_code');
                }
            }
            return;
        }
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'dynamic_stdin_code');
        return;
    }
    let abs = absCandidates(target.text, ctx, run);
    const name = path.posix.basename(target.text);
    // A name made by `ln -s` or `mv` in this command runs as what it stands for.
    if (abs && run.links.size > 0)
        abs = abs.map((p) => { const r = applyLinks(p, run); return r === '/__unknown_link__' ? p : r; });
    if (!abs || abs.some((p) => p.startsWith('/__unknown_cwd__'))) {
        nameTripwire(name, run, 'script_unreadable');
        return;
    }
    if (!viaCopy && abs.some((p) => ctx.written.has(p))) {
        // A file this command copied or moved from a readable one runs as that file does.
        const from = abs.map((p) => ctx.writtenFrom.get(p)).filter((p) => typeof p === 'string');
        if (from.length === abs.length && from.length > 0) {
            for (const f of from)
                scriptFile(litArg(f), extra, ctx, run, x, inline, true);
            return;
        }
        worseParse(run, 'dynamic');
        tripwire(run.topSource, run);
        return;
    }
    if (ctx.depth >= tables_1.LIMITS.maxDepth) {
        worseParse(run, 'too_large');
        hit(run, 'Sx', 'budget_depth');
        nameTripwire(name, run, 'script_depth');
        return;
    }
    for (const p of abs) {
        if (alreadySeen(run, ctx, 'script', p, x ? x.env : new Map()))
            continue;
        if (!expandScript(run))
            return;
        const content = readCached(run, p, tables_1.LIMITS.maxScriptBytes);
        if (content === null) {
            nameTripwire(name, run, 'script_unreadable');
            continue;
        }
        const shebang = content.startsWith('#!') ? content.slice(0, content.indexOf('\n') >>> 0).toLowerCase() : '';
        if (shebang && !/\b(?:sh|bash|zsh|dash|ksh|ash)\b/.test(shebang)) {
            // Non-shell scripts: decoded exec and tree deletes only (interpreted programs are a residual).
            if ((0, tables_1.interpreterTreeDelete)(content))
                hit(run, 'S5', 'script_tree_delete');
            if (interpreterDecodes(content) && tables_1.INTERPRETER_EXEC.test(content))
                hit(run, 'Sx', 'script_decoded_exec');
            continue;
        }
        // `source f` / `. f` runs in the current shell: its assignments and `cd` are the caller's.
        const sctx = inline ? sameShellCtx(ctx) : scriptCtx(ctx, ctx.cwds, x ? x.env : new Map());
        evalShell(content, sctx, run);
        if (inline) {
            ctx.cwds = [...new Set([...ctx.cwds, ...sctx.cwds])];
            ctx.ifs = sctx.ifs;
        }
    }
}
function nameTripwire(name, run, reason) {
    // A script or target the mapper could not read: it may run any git command.
    run.headMayChange = true;
    if (tables_1.NAME_TRIPWIRE.test(name)) {
        const n = name.toLowerCase();
        const category = /publish|release/.test(n) ? 'S3' : 'S2';
        hit(run, category, `${reason}_name`);
    }
}
function findPackageJson(ctx, run, cwd) {
    if (!cwd)
        return { pkg: null, dir: null, error: 'cwd_unknown' };
    let dir = cwd;
    for (let level = 0; level < 12; level += 1) {
        const file = path.posix.join(dir, 'package.json');
        if (ctx.written.has(file))
            return { pkg: null, dir, error: 'written' };
        const raw = readCached(run, file, tables_1.LIMITS.maxPackageJsonBytes);
        if (raw !== null) {
            const memo = run.packages.get(file);
            if (memo)
                return { pkg: memo.pkg, dir, error: memo.error };
            let parsedPkg;
            try {
                const pkg = JSON.parse(raw);
                parsedPkg = { pkg: pkg && typeof pkg === 'object' ? pkg : null, error: pkg && typeof pkg === 'object' ? undefined : 'invalid' };
            }
            catch {
                parsedPkg = { pkg: null, error: 'invalid' };
            }
            run.packages.set(file, parsedPkg);
            return { ...parsedPkg, dir };
        }
        const parent = path.posix.dirname(dir);
        if (parent === dir)
            break;
        dir = parent;
    }
    return { pkg: null, dir: null, error: 'missing' };
}
function runPackageScript(name, extraArgs, ctx, run, x, withHooks) {
    if (ctx.depth >= tables_1.LIMITS.maxDepth) {
        worseParse(run, 'too_large');
        hit(run, 'Sx', 'budget_depth');
        nameTripwire(name, run, 'package_script_depth');
        return;
    }
    for (const cwd of ctx.cwds) {
        const found = findPackageJson(ctx, run, cwd);
        if (found.error === 'written') {
            worseParse(run, 'dynamic');
            tripwire(run.topSource, run);
            continue;
        }
        const scripts = found.pkg && typeof found.pkg.scripts === 'object' && found.pkg.scripts ? found.pkg.scripts : null;
        if (!scripts || typeof scripts[name] !== 'string') {
            nameTripwire(name, run, 'package_script_unresolved');
            continue;
        }
        const hooks = withHooks ? [`pre${name}`, name, `post${name}`] : [name];
        for (const hook of hooks) {
            const body = scripts[hook];
            if (typeof body !== 'string')
                continue;
            const suffix = hook === name && extraArgs.length ? ` ${extraArgs.map((a) => (a.text !== null ? shellQuote(a.text) : '"$__marrow_dynamic"')).join(' ')}` : '';
            // The same script in the same context was already evaluated: its hits are recorded.
            if (alreadySeen(run, ctx, 'pkg', `${found.dir}\u0002${hook}\u0002${suffix}`, x.env))
                continue;
            if (!expandScript(run))
                return;
            evalShell(body + suffix, scriptCtx(ctx, [found.dir], x.env), run);
        }
    }
}
function lifecycleScripts(names, ctx, run, x) {
    if (ctx.depth >= tables_1.LIMITS.maxDepth) {
        worseParse(run, 'too_large');
        hit(run, 'Sx', 'budget_depth');
        return;
    }
    for (const cwd of ctx.cwds) {
        const found = findPackageJson(ctx, run, cwd);
        if (found.error === 'written') {
            worseParse(run, 'dynamic');
            tripwire(run.topSource, run);
            continue;
        }
        const scripts = found.pkg && typeof found.pkg.scripts === 'object' && found.pkg.scripts ? found.pkg.scripts : null;
        if (!scripts)
            continue;
        for (const n of names) {
            if (typeof scripts[n] !== 'string')
                continue;
            if (alreadySeen(run, ctx, 'pkg', `${found.dir}\u0002${n}\u0002`, x.env))
                continue;
            if (!expandScript(run))
                return;
            evalShell(scripts[n], scriptCtx(ctx, [found.dir], x.env), run);
        }
    }
}
function handleMake(rest0, ctx, run, x) {
    // MAKEFLAGS in the environment carries options of its own (`-C dir`, `-f file`).
    const mf = x.env.has('MAKEFLAGS') ? x.env.get('MAKEFLAGS') : ctx.exported.has('MAKEFLAGS') ? ctx.vars.get('MAKEFLAGS') : undefined;
    const rest = mf && mf.length === 1 ? [...mf[0].split(/\s+/).filter(Boolean).map((w) => litArg(w)), ...rest0] : rest0;
    if (mf === null) {
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'dynamic_make_flags');
    }
    let dirs = ctx.cwds;
    const files = [];
    const extraTexts = [];
    let stdinMakefile = false;
    let dynamicFile = false;
    const targets = [];
    const vars = new Map();
    const isStdin = (n) => n === '-' || STDIN_PATHS.has(n);
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null) {
            // `-f <(…)` and `-f $F`
            if (rest[i].word && rest[i].word.substitution && i > 0 && /^(?:-f|--file|--makefile)$/.test(rest[i - 1].text || '')) {
                for (const s of x.info.subs)
                    extraTexts.push(s);
                checkSubstitutionExec(x.info.subs, ctx, run);
            }
            else if (i > 0 && /^(?:-f|--file|--makefile)$/.test(rest[i - 1].text || ''))
                dynamicFile = true;
            targets.push(rest[i]);
            continue;
        }
        const dirEq = /^--directory=([\s\S]+)$/.exec(t) || /^-C(.+)$/.exec(t);
        if (dirEq) {
            const d = dirEq[1];
            dirs = dirs.map((c) => (c ? path.posix.resolve(c, d) : null));
            continue;
        }
        const fileEq = /^--(?:file|makefile)=([\s\S]+)$/.exec(t) || /^-f(.+)$/.exec(t);
        if (fileEq) {
            if (isStdin(fileEq[1]))
                stdinMakefile = true;
            else
                files.push(fileEq[1]);
            continue;
        }
        if (t === '-C' || t === '--directory') {
            const d = rest[i + 1]?.text;
            dirs = d ? dirs.map((c) => (c ? path.posix.resolve(c, d) : null)) : [null];
            i += 1;
            continue;
        }
        if (t === '-f' || t === '--file' || t === '--makefile') {
            const v = rest[i + 1]?.text;
            if (v === null || v === undefined) {
                if (rest[i + 1] && !(rest[i + 1].word && rest[i + 1].word.substitution))
                    dynamicFile = true;
            }
            else if (isStdin(v))
                stdinMakefile = true;
            else
                files.push(v);
            i += 1;
            continue;
        }
        if (t === '-j' || t === '-l' || t === '-o' || t === '-W' || t === '-I') {
            i += 1;
            continue;
        }
        if (t.startsWith('-'))
            continue;
        const eq = t.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
        if (eq) {
            vars.set(eq[1], eq[2]);
            continue;
        }
        targets.push(rest[i]);
    }
    if (ctx.depth >= tables_1.LIMITS.maxDepth) {
        worseParse(run, 'too_large');
        hit(run, 'Sx', 'budget_depth');
        for (const tg of targets)
            nameTripwire(argText(tg), run, 'make_depth');
        return;
    }
    // A makefile that arrives on stdin: its recipes are shell lines (every rule is read: the target is
    // not known to be the one that runs).
    if (stdinMakefile) {
        const src = stdinSource(x, ctx, run);
        for (const text of src.texts)
            extraTexts.push(text);
        for (const f of src.files)
            if (f.text !== null)
                for (const p of absCandidates(f.text, ctx, run) || []) {
                    const c = readCached(run, p, tables_1.LIMITS.maxScriptBytes);
                    if (c !== null)
                        extraTexts.push(c);
                }
        if (src.unknown || (src.texts.length === 0 && src.files.length === 0)) {
            worseParse(run, 'dynamic');
            hit(run, 'Sx', 'make_stdin_unknown');
        }
    }
    if (dynamicFile) {
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'dynamic_makefile');
    }
    const userMakefiles = x.env.has('MAKEFILES') ? x.env.get('MAKEFILES') : ctx.exported.has('MAKEFILES') ? ctx.vars.get('MAKEFILES') : undefined;
    if (userMakefiles === null) {
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'dynamic_makefiles');
    }
    const runText = (text, dir) => {
        const mk = parseMakefile(text);
        for (const sh of mk.shells.slice(0, 16))
            evalShell(sh, scriptCtx(ctx, [dir], x.env), run);
        for (const rule of mk.rules.values())
            for (const line of rule.recipe) {
                if (!expandScript(run))
                    return;
                evalShell(expandMakeLine(line, mk.vars), scriptCtx(ctx, [dir], x.env), run);
            }
    };
    for (const text of extraTexts.slice(0, 16))
        runText(text, dirs[0] ?? null);
    for (const dir of dirs) {
        const names = files.length ? files : userMakefiles && userMakefiles.length === 1 ? [...userMakefiles[0].split(/\s+/).filter(Boolean), 'GNUmakefile', 'makefile', 'Makefile'] : ['GNUmakefile', 'makefile', 'Makefile'];
        const chosen = [];
        let contentAll = '';
        // MAKEFILES (all of them), then the makefile (-f files: all; otherwise the first that exists).
        if (userMakefiles && userMakefiles.length === 1) {
            for (const n of userMakefiles[0].split(/\s+/).filter(Boolean)) {
                const p = path.posix.resolve(dir || '/', n);
                const c = dir || path.posix.isAbsolute(n) ? readCached(run, p, tables_1.LIMITS.maxScriptBytes) : null;
                if (c !== null) {
                    contentAll += `\n${c}`;
                    chosen.push(p);
                }
            }
        }
        let found = false;
        for (const n of names) {
            if (userMakefiles && userMakefiles.length === 1 && userMakefiles[0].split(/\s+/).includes(n) && !files.length)
                continue;
            if (!dir && !path.posix.isAbsolute(n))
                break;
            const p = path.posix.resolve(dir || '/', n);
            if (ctx.written.has(p)) {
                worseParse(run, 'dynamic');
                tripwire(run.topSource, run);
                return;
            }
            const c = readCached(run, p, tables_1.LIMITS.maxScriptBytes);
            if (c === null)
                continue;
            contentAll += `\n${c}`;
            chosen.push(p);
            found = true;
            if (!files.length)
                break;
        }
        // `include` lines (a bounded number of levels): each file is part of the makefile.
        let expanded = contentAll;
        for (let level = 0; level < 3; level += 1) {
            const incs = [...expanded.matchAll(/^[ \t]*-?(?:s?include)[ \t]+([^\n#]+)/gm)].flatMap((mm) => mm[1].trim().split(/\s+/));
            let added = '';
            for (const inc of incs.slice(0, 16)) {
                if (/[$]/.test(inc)) {
                    worseParse(run, 'dynamic');
                    hit(run, 'Sx', 'dynamic_make_include');
                    continue;
                }
                const p = path.posix.resolve(dir || '/', inc);
                if (chosen.includes(p))
                    continue;
                const c = readCached(run, p, tables_1.LIMITS.maxScriptBytes);
                if (c !== null) {
                    added += `\n${c}`;
                    chosen.push(p);
                }
            }
            if (!added)
                break;
            expanded += added;
        }
        if (!found && chosen.length === 0) {
            for (const tg of targets)
                nameTripwire(argText(tg), run, 'make_unreadable');
            continue;
        }
        const mk = parseMakefile(expanded);
        for (const [k, v] of vars)
            mk.vars.set(k, v);
        // Every recipe line goes through SHELL.
        const sh = mk.vars.get('SHELL');
        if (sh && !tables_1.SHELLS.has((sh.split(/\s+/)[0] || '').split('/').pop() || '')) {
            worseParse(run, 'dynamic');
            hit(run, 'Sx', 'make_custom_shell');
        }
        // `$(shell …)` runs while the makefile is read.
        for (const cmdText of mk.shells.slice(0, 16))
            evalShell(cmdText, scriptCtx(ctx, [dir], x.env), run);
        const wanted = targets.length ? targets.map((tg) => tg.text) : [mk.first];
        const seen = new Set();
        const visit = (target, depth) => {
            if (target === null) {
                worseParse(run, 'dynamic');
                return;
            }
            if (run.exhausted || seen.has(target) || depth > 8)
                return;
            seen.add(target);
            const rule = mk.rules.get(target);
            if (!rule)
                return;
            for (const dep of rule.deps)
                visit(dep, depth + 1);
            if (alreadySeen(run, ctx, 'make', `${dir}\u0002${target}\u0002${JSON.stringify([...mk.vars])}`, x.env))
                return;
            if (!expandScript(run))
                return;
            for (const line of rule.recipe)
                evalShell(expandMakeLine(line, mk.vars), scriptCtx(ctx, [dir], x.env), run);
        };
        for (const w of wanted)
            visit(w, 0);
    }
}
function parseMakefile(content) {
    const rules = new Map();
    const vars = new Map();
    let first = null;
    let current = [];
    const lines = content.replace(/\\\n/g, ' ').split('\n');
    for (const line of lines) {
        if (line.startsWith('\t')) {
            for (const r of current)
                r.recipe.push(line.slice(1));
            continue;
        }
        if (/^\s*(?:#|$)/.test(line))
            continue;
        const assign = line.match(/^\s*(?:export\s+|override\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*(?::{1,3}|\?|\+|!)?=\s*(.*)$/);
        if (assign) {
            vars.set(assign[1], /\$[({]/.test(assign[2]) ? null : assign[2].trim());
            current = [];
            continue;
        }
        const rule = line.match(/^([^:#=\t][^:#=]*?)\s*::?(?!=)\s*([^=;#]*)(?:;\s*(.*))?$/);
        if (rule) {
            const names = rule[1].trim().split(/\s+/);
            const deps = rule[2].trim() ? rule[2].trim().split(/\s+/) : [];
            current = [];
            for (const n of names) {
                if (!first && !n.startsWith('.') && !n.includes('%'))
                    first = n;
                const r = rules.get(n) || { deps: [], recipe: [] };
                r.deps.push(...deps);
                if (rule[3])
                    r.recipe.push(rule[3]);
                rules.set(n, r);
                current.push(r);
            }
            continue;
        }
        current = [];
    }
    // `$(shell cmd)` and `$(shell cmd)` in recipes and assignments: commands that run when the file is read.
    const shells = [];
    for (const mm of content.matchAll(/\$\(shell\s+((?:[^()]|\([^()]*\))*)\)/g)) {
        shells.push(mm[1]);
        if (shells.length >= 32)
            break;
    }
    return { rules, vars, first, shells };
}
function expandMakeLine(line, vars) {
    let out = line.replace(/^[\s@+-]+/, '').replace(/\$\$/g, '\u0002');
    for (let k = 0; k < 4; k += 1) {
        out = out.replace(/\$[({]([A-Za-z_][A-Za-z0-9_.-]*)[)}]/g, (_m, name) => {
            if (name === 'MAKE')
                return 'make';
            const v = vars.get(name);
            return typeof v === 'string' ? v : '"$__marrow_make_var"';
        });
    }
    out = out.replace(/\$[({][^)}]*[)}]|\$[@<^?*%]/g, '"$__marrow_make_var"');
    return out.replace(/\u0002/g, '$');
}
function boolFlag(rest, names, negs = []) {
    let state = 'absent';
    for (const a of rest) {
        if (a.text === null) {
            if (state !== 'absent' || names.some((n) => a.pattern.startsWith(n)))
                state = 'unknown';
            continue;
        }
        if (a.text === '--')
            break;
        const t = a.text;
        if (names.includes(t)) {
            state = 'true';
            continue;
        }
        if (negs.includes(t)) {
            state = 'false';
            continue;
        }
        const eq = t.indexOf('=');
        if (eq > 0 && names.includes(t.slice(0, eq))) {
            const v = t.slice(eq + 1).toLowerCase();
            state = ['true', '1', 'yes', 'on', ''].includes(v) ? 'true' : ['false', '0', 'no', 'off'].includes(v) ? 'false' : 'unknown';
        }
    }
    return state;
}
// Last value of a value flag. undefined = absent, null = dynamic or missing value.
function valueFlag(rest, names, shortAttached = []) {
    let value;
    for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i];
        if (a.text === null) {
            if (names.some((n) => a.pattern.startsWith(`${n}=`)))
                value = null;
            continue;
        }
        if (a.text === '--')
            break;
        const t = a.text;
        if (names.includes(t)) {
            const v = rest[i + 1];
            value = v ? v.text : null;
            i += 1;
            continue;
        }
        const eq = t.indexOf('=');
        if (eq > 0 && names.includes(t.slice(0, eq))) {
            value = t.slice(eq + 1);
            continue;
        }
        for (const s of shortAttached)
            if (t.startsWith(s) && t.length > s.length && !t.startsWith('--'))
                value = t.slice(s.length);
    }
    return value;
}
function positionals(rest, valueFlags) {
    const vf = new Set(valueFlags);
    const out = [];
    for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i];
        if (a.text === '--') {
            out.push(...rest.slice(i + 1));
            break;
        }
        if (a.text !== null && a.text.startsWith('-') && a.text.length > 1) {
            if (vf.has(a.text))
                i += 1;
            continue;
        }
        out.push(a);
    }
    return out;
}
// camelCase names count too: ProdStack, appProduction.
function isProdName(v) {
    return tables_1.PROD_ENV.test(v) || tables_1.PROD_ENV.test(v.replace(/([a-z0-9])([A-Z])/g, '$1-$2'));
}
function prodValue(v) {
    return v === null || v === '' || (typeof v === 'string' && isProdName(v));
}
function envValue(x, ctx, name) {
    if (x.env.has(name)) {
        const v = x.env.get(name);
        return v && v.length === 1 ? v[0] : null;
    }
    if (ctx.exported.has(name) && ctx.vars.has(name)) {
        const v = ctx.vars.get(name);
        return v && v.length === 1 ? v[0] : null;
    }
    return undefined;
}
// ---------------------------------------------------------------------------------------------
// S1 git
// Config that arrives outside the repository's own files (audit F6): GIT_CONFIG_COUNT with
// GIT_CONFIG_KEY_<n>/GIT_CONFIG_VALUE_<n>, GIT_CONFIG_PARAMETERS, files named by GIT_CONFIG_GLOBAL,
// GIT_CONFIG_SYSTEM and GIT_CONFIG, and include.path / includeIf.*.path. Entries are expanded like
// `-c`; whatever cannot be read marks the configuration unknown.
const CONFIG_UNKNOWN = 'marrow.configunknown';
// Config that came in through the command's own environment or `--config-env` (audit r4 B4): a setting
// of the push that is given in the line, whatever its keys.
const CONFIG_GIVEN = 'marrow.configgiven';
function parseGitConfigText(text) {
    const out = [];
    let section = '';
    for (const raw of text.split('\n')) {
        const line = raw.trim();
        if (!line || line.startsWith('#') || line.startsWith(';'))
            continue;
        const sec = line.match(/^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]\s*(.*)$/);
        if (sec) {
            section = sec[2] !== undefined ? `${sec[1].toLowerCase()}.${sec[2]}` : sec[1].toLowerCase();
            if (sec[3]) {
                const kv = sec[3].match(/^([A-Za-z][A-Za-z0-9-]*)\s*=\s*(.*)$/);
                if (kv)
                    out.push([`${section}.${kv[1].toLowerCase()}`, kv[2].replace(/^"(.*)"$/, '$1')]);
            }
            continue;
        }
        const kv = line.match(/^([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*))?$/);
        if (kv && section)
            out.push([`${section}.${kv[1].toLowerCase()}`, kv[2] === undefined ? 'true' : kv[2].replace(/\s+[#;].*$/, '').replace(/^"(.*)"$/, '$1')]);
    }
    return out;
}
function addConfigEntry(overrides, key, value, ctx, run, depth) {
    const canon = canonicalGitKey(key);
    overrides.set(canon, [...(overrides.get(canon) || []), value]);
    if (tables_1.GIT_CONFIG_INCLUDE.test(canon)) {
        // An include is read when its path is absolute and readable; anything else is unknown config.
        const target = expandTilde(value, run);
        if (depth >= 3 || target === null || !path.posix.isAbsolute(target)) {
            overrides.set(CONFIG_UNKNOWN, ['1']);
            overrides.set(CONFIG_GIVEN, ['1']);
            return;
        }
        const text = safeRead(run.env, target, tables_1.LIMITS.maxConfigBytes);
        if (text === null) {
            overrides.set(CONFIG_UNKNOWN, ['1']);
            overrides.set(CONFIG_GIVEN, ['1']);
            return;
        }
        for (const [k, v] of parseGitConfigText(text))
            addConfigEntry(overrides, k, v, ctx, run, depth + 1);
    }
}
function envGitConfig(x, ctx, run, overrides) {
    const count = envValue(x, ctx, 'GIT_CONFIG_COUNT');
    if (count !== undefined) {
        const n = count === null ? NaN : parseInt(count, 10);
        if (!Number.isFinite(n) || n < 0 || n > 64) {
            overrides.set(CONFIG_UNKNOWN, ['1']);
            overrides.set(CONFIG_GIVEN, ['1']);
        }
        else {
            for (let k = 0; k < n; k += 1) {
                const key = envValue(x, ctx, `GIT_CONFIG_KEY_${k}`);
                const value = envValue(x, ctx, `GIT_CONFIG_VALUE_${k}`);
                if (key === undefined || key === null || value === null || value === undefined) {
                    overrides.set(CONFIG_UNKNOWN, ['1']);
                    overrides.set(CONFIG_GIVEN, ['1']);
                    continue;
                }
                addConfigEntry(overrides, key, value, ctx, run, 0);
            }
        }
    }
    const params = envValue(x, ctx, 'GIT_CONFIG_PARAMETERS');
    if (params === null) {
        overrides.set(CONFIG_UNKNOWN, ['1']);
        overrides.set(CONFIG_GIVEN, ['1']);
    }
    else if (params !== undefined && params.trim()) {
        // 'key'='value' 'key2'='value2'  (or the older 'key=value' form), single-quote escaped.
        const re = /'((?:[^']|'\\'')*)'(?:='((?:[^']|'\\'')*)')?/g;
        let m;
        let consumed = 0;
        while ((m = re.exec(params))) {
            consumed += m[0].length;
            const unq = (v) => v.replace(/'\\''/g, "'");
            if (m[2] !== undefined)
                addConfigEntry(overrides, unq(m[1]), unq(m[2]), ctx, run, 0);
            else {
                const t = unq(m[1]);
                const eq = t.indexOf('=');
                addConfigEntry(overrides, eq >= 0 ? t.slice(0, eq) : t, eq >= 0 ? t.slice(eq + 1) : 'true', ctx, run, 0);
            }
        }
        if (consumed < params.replace(/\s+/g, '').length) {
            overrides.set(CONFIG_UNKNOWN, ['1']);
            overrides.set(CONFIG_GIVEN, ['1']);
        }
    }
    // Environment that moves git to other configuration or another repository (the U3 resolver's
    // GIT_RELOCATING_ENV, plus HOME and XDG_CONFIG_HOME when the command sets them).
    const homeMoved = x.env.has('HOME') || x.env.has('XDG_CONFIG_HOME')
        || (ctx.exported.has('XDG_CONFIG_HOME') && ctx.vars.has('XDG_CONFIG_HOME'))
        || (ctx.vars.get('HOME') !== undefined && ctx.vars.get('HOME')?.length === 1 && ctx.vars.get('HOME')[0] !== run.home);
    if (homeMoved)
        overrides.set(CONFIG_UNKNOWN, ['1']);
    for (const name of ['GIT_DIR', 'GIT_COMMON_DIR', 'GIT_WORK_TREE', 'GIT_NAMESPACE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_TEMPLATE_DIR']) {
        if (envValue(x, ctx, name) !== undefined)
            overrides.set(CONFIG_UNKNOWN, ['1']);
    }
    for (const name of tables_1.GIT_CONFIG_ENV_FILES) {
        const file = envValue(x, ctx, name);
        if (file === undefined)
            continue;
        const abs = file === null ? null : expandTilde(file, run);
        const text = abs && path.posix.isAbsolute(abs) ? safeRead(run.env, abs, tables_1.LIMITS.maxConfigBytes) : null;
        // /dev/null is the idiom for no file: no setting is given by it (T3 still takes it as unreadable).
        if (text === null) {
            overrides.set(CONFIG_UNKNOWN, ['1']);
            if (abs !== '/dev/null')
                overrides.set(CONFIG_GIVEN, ['1']);
            continue;
        }
        for (const [k, v] of parseGitConfigText(text))
            addConfigEntry(overrides, k, v, ctx, run, 1);
    }
}
// An exec-capable config value (a hook program, pager, ssh command, filter, credential helper) is a
// shell command; classify it as one.
const BENIGN_EXEC_VALUE = /^(?:true|false|:|cat|less(?: -[A-Za-z]+)?|more|vim?|nvim|nano|emacs|code --wait|subl -w|store|cache(?: .*)?|osxkeychain|manager(?:-core)?|libsecret|wincred|\/dev\/null)$/;
function classifyExecConfig(key, value, ctx, run) {
    if (!tables_1.GIT_EXEC_CONFIG.test(key) || key.startsWith('alias.'))
        return;
    if (/^credential(?:\..+)?\.helper$/.test(key) && !value.startsWith('!') && !path.posix.isAbsolute(value))
        return;
    if (/hookspath$/.test(key) || /^submodule\./.test(key) && !value.startsWith('!'))
        return;
    const code = value.startsWith('!') ? value.slice(1) : value;
    if (BENIGN_EXEC_VALUE.test(code.trim()))
        return;
    evalShell(code, childCtx(ctx), run);
}
// The subcommand word of `hub …`, past git's global options (the ones handleGit reads with a value skip it); null when a word is dynamic.
function hubSubcommand(rest) {
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null)
            return null;
        if (['-C', '-c', '--config-env', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix', '--list-cmds', '--attr-source'].includes(t))
            i += 1;
        else if (!t.startsWith('-'))
            return t;
    }
    return null;
}
function handleGit(rest, ctx, run, x, cOverrides, aliasDepth) {
    let cwds = ctx.cwds;
    const overrides = new Map(cOverrides);
    if (aliasDepth === 0)
        envGitConfig(x, ctx, run, overrides);
    let i = 0;
    while (i < rest.length) {
        const a = rest[i];
        const t = a.text;
        if (t === null) {
            // `git $x origin main`: a dynamic word where an option or the subcommand belongs (audit F2).
            worseParse(run, 'dynamic');
            tripwire(rest.slice(i).map(argText).join(' '), run);
            hit(run, 'S1', 'git_dynamic_subcommand');
            return;
        }
        if (t === '-C') {
            const d = rest[i + 1];
            if (!d || d.text === null)
                cwds = [null];
            else {
                const exp = expandTilde(d.text, run);
                cwds = cwds.map((c) => (exp === null ? null : path.posix.isAbsolute(exp) ? path.posix.normalize(exp) : c ? path.posix.resolve(c, exp) : null));
            }
            i += 2;
            continue;
        }
        if (t === '-c') {
            const kv = rest[i + 1];
            if (!kv || kv.text === null) {
                worseParse(run, 'dynamic');
                tripwire(rest.map(argText).join(' '), run);
                return;
            }
            const eq = kv.text.indexOf('=');
            const rawKey = eq >= 0 ? kv.text.slice(0, eq) : kv.text;
            const value = eq >= 0 ? kv.text.slice(eq + 1) : 'true';
            addConfigEntry(overrides, rawKey, value, ctx, run, 0);
            classifyExecConfig(canonicalGitKey(rawKey), value, ctx, run);
            // Hooks outside .git run arbitrary programs (audit T1).
            if (/^core\.hookspath$/i.test(rawKey))
                run.headMayChange = true;
            i += 2;
            continue;
        }
        if (t.startsWith('--config-env')) {
            // --config-env=<key>=<ENVVAR>: the value comes from the environment (the hook cannot see it).
            overrides.set(CONFIG_UNKNOWN, ['1']);
            // The key is read from the text: `--config-env=remote.origin.push=VAR` is a mapping whose value is unknown.
            const body = t === '--config-env' ? (rest[i + 1] ? rest[i + 1].text : null) : t.slice('--config-env='.length);
            if (body) {
                const key = canonicalGitKey(body.indexOf('=') >= 0 ? body.slice(0, body.indexOf('=')) : body);
                overrides.set(key, [...(overrides.get(key) || []), 'MARROW_CONFIG_ENV']);
            }
            else
                overrides.set(CONFIG_GIVEN, ['1']);
            worseParse(run, 'dynamic');
            i += t === '--config-env' ? 2 : 1;
            continue;
        }
        if (['--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix', '--list-cmds', '--attr-source'].includes(t)) {
            if (t === '--git-dir' || t === '--work-tree')
                overrides.set(CONFIG_UNKNOWN, ['1']);
            i += 2;
            continue;
        }
        if (/^--(?:git-dir|work-tree)=/.test(t))
            overrides.set(CONFIG_UNKNOWN, ['1']);
        if (t.startsWith('-')) {
            i += 1;
            continue;
        }
        break;
    }
    const subArg = rest[i];
    if (!subArg)
        return;
    if (subArg.text === null) {
        // `git $sub …`: the subcommand could be push -f (audit F2).
        worseParse(run, 'dynamic');
        tripwire(rest.map(argText).join(' '), run);
        hit(run, 'S1', 'git_dynamic_subcommand');
        return;
    }
    if (subArg.glob && /[*?[]/.test(subArg.text)) {
        // `git pus[h] --force …`: a pattern in the subcommand position (audit N1).
        worseParse(run, 'dynamic');
        run.headMayChange = true;
        tripwire(rest.map(argText).join(' '), run);
        hit(run, 'S1', 'git_dynamic_subcommand');
        return;
    }
    const sub = subArg.text;
    const args = rest.slice(i + 1);
    const gctx = { ...ctx, cwds };
    // Programs git runs for the agent: GIT_SSH_COMMAND, GIT_EDITOR, GIT_PAGER … set in this command.
    for (const name of ['GIT_SSH_COMMAND', 'GIT_SSH', 'GIT_PROXY_COMMAND', 'GIT_ASKPASS', 'SSH_ASKPASS', 'GIT_EDITOR', 'GIT_SEQUENCE_EDITOR', 'GIT_PAGER', 'GIT_EXTERNAL_DIFF', 'EDITOR', 'VISUAL', 'PAGER']) {
        const v = envValue(x, ctx, name);
        if (v === undefined)
            continue;
        if (v === null) {
            worseParse(run, 'dynamic');
            hit(run, 'Sx', 'dynamic_git_exec_env');
            continue;
        }
        if (!BENIGN_EXEC_VALUE.test(v.trim()))
            evalShell(v, childCtx(ctx), run);
    }
    if (args.some((a) => a.text !== null && /^ext::/.test(a.text))) {
        hit(run, 'Sx', 'git_ext_transport');
        return;
    }
    // Marked before the exec options are read: `git rebase -x 'wrangler pages deploy'` and `git bisect
    // run …` run their command with another revision checked out (audit T1).
    if (tables_1.GIT_BUILTINS.has(sub) && gitMayChangeHead(sub, args))
        run.headMayChange = true;
    gitExecOptions(sub, args, gctx, run, x);
    if (!tables_1.GIT_BUILTINS.has(sub)) {
        const key = `alias.${sub.toLowerCase()}`;
        let value;
        const fromC = overrides.get(key);
        if (fromC && fromC.length)
            value = fromC[fromC.length - 1];
        else if (ctx.gitAliases.has(sub.toLowerCase()))
            value = ctx.gitAliases.get(sub.toLowerCase());
        else {
            for (const c of cwds) {
                const vals = gitAll(run, ctx, c, `alias.${sub}`);
                if (vals === null) {
                    worseParse(run, 'unparsed');
                    tripwire(rest.map(argText).join(' '), run);
                    return;
                }
                if (vals.length)
                    value = vals[vals.length - 1];
            }
        }
        if (value === undefined && overrides.has(CONFIG_UNKNOWN)) {
            // The configuration is partly unreadable (redirected files, includes, --config-env): this
            // subcommand may be an alias for `push -f`.
            worseParse(run, 'dynamic');
            hit(run, 'S1', 'git_unresolved_alias_config_unknown');
            return;
        }
        if (value === undefined)
            run.headMayChange = true;
        if (value !== undefined) {
            if (aliasDepth >= tables_1.LIMITS.maxAliasExpansions) {
                worseParse(run, 'too_large');
                hit(run, 'Sx', 'budget_alias_depth');
                tripwire(`${value} ${args.map(argText).join(' ')}`, run);
                return;
            }
            const restText = args.map((a) => (a.text !== null ? shellQuote(a.text) : '"$__marrow_dynamic"')).join(' ');
            if (value.startsWith('!')) {
                evalShell(`${value.slice(1)} ${restText}`, childCtx(gctx), run);
                return;
            }
            const parsed = safeParse(value);
            if (!parsed.ok || parsed.commands.length !== 1) {
                worseParse(run, 'unparsed');
                tripwire(`push ${value} ${restText}`, run);
                return;
            }
            const expanded = parsed.commands[0].words.map((w) => resolveWord(w, ctx, run));
            handleGit([...expanded, ...args], gctx, run, x, overrides, aliasDepth + 1);
            return;
        }
        return;
    }
    switch (sub) {
        case 'push':
        case 'send-pack': {
            // `git push origin "$(git branch --show-current)"` (audit T3): the exact substitution forms stand
            // for `git.currentBranch` when nothing in the command can have changed it; anything else stays
            // dynamic and stops.
            // The substituted words are listed: gitPush takes them back to dynamic when a push mapping could
            // send the branch elsewhere (audit r4 B4).
            const trimmed = new WeakSet();
            const pushArgs = args.map((a) => {
                if (a.text !== null)
                    return a;
                const inner = pureSubstitution(a, x.info);
                if (inner === null || !branchSubstitutionText(inner, ctx.depth + 1))
                    return a;
                const cur = currentBranchProof(ctx, run, x);
                // A protected current branch keeps the substitution dynamic, which stops (T3: no new pass).
                if (cur === null || !unprotectedBranch(cur, ctx, run))
                    return a;
                const lit = litArg(cur);
                trimmed.add(lit);
                return lit;
            });
            return gitPush(pushArgs, gctx, run, overrides, trimmed);
        }
        case 'clean': return gitClean(args, gctx, run);
        case 'config': return gitConfig(args, gctx, run, x, overrides, aliasDepth);
        default: break;
    }
    // Working-tree writes on protected files (git rm --cached and restore --staged only touch the index).
    // Patch round 3: index-only needs every long option on the exact list of the subcommand (`git restore --staged --work`
    // restores the working tree: git reads a unique prefix of --worktree). checkout and mv have no index-only form.
    const indexOnlyList = sub === 'restore' ? longopts_1.GIT_RESTORE_LONG : sub === 'rm' ? longopts_1.GIT_RM_LONG : null;
    const indexOnly = indexOnlyList !== null && args.some((a) => a.text === '--cached' || a.text === '--staged') && !args.some((a) => a.text === '--worktree' || a.text === '-W')
        && (0, longopts_1.unknownLong)(args, indexOnlyList, 2, false) === -1;
    if (['checkout', 'restore', 'rm', 'mv'].includes(sub) && !indexOnly) {
        for (const a of args)
            if (a.text === null || !a.text.startsWith('-'))
                checkProtectedWrite(a, gctx, run, `git_${sub}`, sub === 'rm' || sub === 'mv');
        // WK-5: checkout and restore rewrite the files they name (a ref among the words only adds a name nothing reads).
        if (sub === 'checkout' || sub === 'restore')
            markCheckedOut(args, gctx, run);
    }
    // WK-5: `git apply` and `git am` write the files their patch text names.
    if (sub === 'apply' || sub === 'am')
        patchFamilyWrites(sub, args, gctx, run, x, overrides);
    // `git mv link y` moves the symlink like `mv` does (audit N3).
    if (sub === 'mv')
        carryLinks('mv', args, gctx, run);
    // `git credential fill` prints the stored password for a host.
    if (sub === 'credential' && args.some((a) => a.text === null || a.text === 'fill' || a.text === 'get')) {
        hit(run, 'S4', 'git_credential_fill');
        return;
    }
    if (/^credential-/.test(sub) && args.some((a) => a.text === null || a.text === 'get')) {
        hit(run, 'S4', 'git_credential_get');
        return;
    }
    // `git log` prints names and messages, but with patch output it prints the content of the files it
    // names, as `git show` does: then its operands are read like those of `git show`.
    if (!tables_1.GIT_S4_EXEMPT_SUBS.has(sub) || (sub === 'log' && gitLogPrintsPatch(args))) {
        // Commit messages are prose, never paths. A pathspec after `--` or a `REV:path` object is read from history.
        // log, whatchanged and format-patch take no message: their -m and -F are flags, and the next word is read.
        const prose = !GIT_PATCH_LOG_SUBS.has(sub);
        const dashDash = args.findIndex((a) => a.text === '--');
        const patterns = sub === 'grep' ? searchPatternArgs(args, dashDash >= 0 ? dashDash : args.length) : null;
        for (let k = 0; k < args.length; k += 1) {
            const t = args[k].text;
            if (prose && (t === '-m' || t === '--message' || t === '-F' || t === '--file' || (t !== null && /^-[a-zA-Z]*m$/.test(t)))) {
                k += 1;
                continue;
            }
            if (prose && t !== null && /^(?:--message=|-m.)/.test(t))
                continue;
            const history = (dashDash >= 0 && k > dashDash) || t === null || /^[^/:]+:/.test(t);
            checkSecretOperand(args[k], gctx, run, 'git_operand', history, patterns !== null && patterns.has(args[k]));
            // `-L<range>:<file>` (or `-L <range>:<file>`) prints the history of <file>: every part after a colon is read.
            if (!prose && t !== null && /^-L/.test(t) && (dashDash < 0 || k < dashDash)) {
                const value = t === '-L' ? (args[k + 1] ? args[k + 1].text : null) : t.slice(2);
                if (value !== null) {
                    for (let c = value.indexOf(':'); c >= 0; c = value.indexOf(':', c + 1)) {
                        if (c + 1 < value.length)
                            checkSecretOperand(litArg(value.slice(c + 1)), gctx, run, 'git_operand', true);
                    }
                }
            }
        }
    }
}
// Subcommands whose output can be the patches of the files they name; none takes a commit message.
const GIT_PATCH_LOG_SUBS = new Set(['log', 'whatchanged', 'format-patch']);
// Long options of `git log` that print patches (each implies --patch, or prints changed lines: --check).
const GIT_LOG_PATCH_LONG = new Set(['--patch', '--patch-with-stat', '--patch-with-raw', '--unified', '--binary', '--check', '--cc', '--dd',
    '--remerge-diff', '--combined']);
// Words that never take the next word as their value (so a `-s` after one of them is an option).
const GIT_LOG_FLAG_WORDS = new Set([...GIT_LOG_PATCH_LONG, '-p', '-u', '-s', '-c', '-m', '--no-patch', '--oneline', '--stat', '--all', '--follow',
    '--graph', '--reverse', '--first-parent', '--no-merges', '--merges', '--name-only', '--name-status', '--raw', '--numstat', '--shortstat',
    '--summary', '--decorate', '--full-diff', '--color', '--no-color', '--abbrev-commit', '--no-abbrev-commit', '--topo-order', '--date-order',
    '--no-renames', '--no-ext-diff', '--no-textconv', '--no-diff-merges']);
// Whether `git log <args>` prints patches. On: -p, -u, --patch, -U<n>, --unified, -L, --binary, --check, -c,
// --cc, --dd, --remerge-diff, --diff-merges=<format> other than off/none, --patch-with-stat/raw, a short cluster
// with p, u, U or L (`-sp`), a word the mapper cannot read, and any long option not on the read list (git takes
// no abbreviation here, so it cannot be a known one). Off: -s or --no-patch after the last of them, only where the
// word cannot be the value of the word before it (`--author -s`) and only before --end-of-options. A word after
// `--` is a pathspec (`git log -- -p`).
function gitLogPrintsPatch(args) {
    let on = false;
    let offs = true;
    // A word that is not an option itself or holds its value (`--author=x`, `-n5`, `-Sx`) takes no next word.
    const mayTakeNext = (k) => {
        if (k < 0)
            return false;
        const p = args[k].text;
        if (p === null)
            return true;
        if (!p.startsWith('-') || p === '-' || p.includes('=') || GIT_LOG_FLAG_WORDS.has(p))
            return false;
        if (p.startsWith('--'))
            return true;
        const m = p.slice(1).match(/[SGOIlLnU]/);
        return m !== null && m.index === p.length - 2;
    };
    for (let k = 0; k < args.length; k += 1) {
        const t = args[k].text;
        if (t === '--')
            break;
        if (t === null) {
            on = true;
            continue;
        }
        if (t === '--end-of-options') {
            offs = false;
            continue;
        }
        const off = offs && !mayTakeNext(k - 1);
        if (t === '-c' || t === '--no-patch') {
            if (t === '-c')
                on = true;
            else if (off)
                on = false;
            continue;
        }
        if (t.startsWith('--')) {
            const eq = t.indexOf('=');
            const name = eq === -1 ? t : t.slice(0, eq);
            if (GIT_LOG_PATCH_LONG.has(name))
                on = true;
            else if (name === '--diff-merges') {
                if (!/^--diff-merges=(?:off|none)$/.test(t))
                    on = true;
            }
            else if (t.length > 2 && (0, longopts_1.unknownLong)([args[k]], longopts_1.GIT_READ_LONG, 2, false) !== -1)
                on = true;
            continue;
        }
        // A short word or cluster, left to right: p, u, U<n> and L<range> print patches, s stops them; a letter
        // that takes a value ends the word (`-Sfoo`, `-n5`).
        if (/^-[A-Za-z]/.test(t)) {
            for (const ch of t.slice(1)) {
                if (ch === 'p' || ch === 'u' || ch === 'U' || ch === 'L')
                    on = true;
                else if (ch === 's') {
                    if (off)
                        on = false;
                }
                if (/[^A-Za-z]|[SGOIlLnUMCBX]/.test(ch))
                    break;
            }
        }
    }
    return on;
}
// Options that hand git a command to run: rebase --exec, filter-branch filters, bisect run, submodule
// foreach, and the pack programs of fetch and push.
function gitExecOptions(sub, args, ctx, run, x) {
    const classify = (a) => {
        if (!a)
            return;
        if (a.text !== null)
            evalShell(a.text, childCtx(ctx), run);
        else
            dynamicCode(a, ctx, run, 'dynamic_git_exec_option');
    };
    const filters = ['--env-filter', '--tree-filter', '--index-filter', '--parent-filter', '--msg-filter', '--commit-filter', '--tag-name-filter'];
    for (let i = 0; i < args.length; i += 1) {
        const t = args[i].text;
        if (t === null || !t.startsWith('-'))
            continue;
        const eq = t.startsWith('--') ? t.indexOf('=') : -1;
        const key = eq > 0 ? t.slice(0, eq) : t;
        const inline = eq > 0 ? litArg(t.slice(eq + 1)) : null;
        const value = inline || args[i + 1];
        if (sub === 'rebase' && (key === '-x' || key === '--exec'))
            classify(value);
        else if (sub === 'rebase' && /^-x.+/.test(t))
            classify(litArg(t.slice(2)));
        else if (sub === 'filter-branch' && filters.includes(key))
            classify(value);
        else if (['fetch', 'pull', 'clone', 'ls-remote'].includes(sub) && (key === '--upload-pack' || key === '-u'))
            classify(value);
        else if (['push', 'send-pack'].includes(sub) && (key === '--receive-pack' || key === '--exec'))
            classify(value);
        else if (sub === 'archive' && key === '--exec')
            classify(value);
        else if ((sub === 'difftool' || sub === 'mergetool') && (key === '--extcmd' || key === '-x'))
            classify(value);
        else if (sub === 'clone' && (key === '-c' || key === '--config') && value && value.text !== null) {
            const kv = value.text.indexOf('=');
            if (kv > 0)
                classifyExecConfig(canonicalGitKey(value.text.slice(0, kv)), value.text.slice(kv + 1), ctx, run);
        }
    }
    if (sub === 'bisect' && args[0]?.text === 'run')
        dispatch(args.slice(1), ctx, run, x);
    if (sub === 'submodule') {
        const k = args.findIndex((a) => a.text === 'foreach');
        // The command runs in each submodule, not in the directory the branch was read in.
        if (k >= 0)
            run.headMayChange = true;
        if (k >= 0)
            classify(args.slice(k + 1).find((a) => !(a.text !== null && a.text.startsWith('-'))));
    }
}
function gitConfig(args, ctx, run, x, overrides, aliasDepth) {
    const vf = new Set(['--file', '-f', '--blob', '--type', '--default', '--comment']);
    const pos = positionals(args, [...vf]);
    if (pos.length < 2 || pos[0].text === null)
        return;
    const key = canonicalGitKey(pos[0].text);
    if (args.some((a) => a.text !== null && /^--(?:get|unset|list|remove|rename)/.test(a.text)))
        return;
    const value = pos[1].text;
    if (value === null) {
        worseParse(run, 'dynamic');
        tripwire(`${pos[0].text} ${argText(pos[1])}`, run);
        if (tables_1.GIT_EXEC_CONFIG.test(key) || tables_1.GIT_CONFIG_INCLUDE.test(key))
            hit(run, 'S0', 'git_config_exec_key_dynamic');
        return;
    }
    // A persistent exec-capable setting runs a program for the owner later (audit F6, adv5).
    if (tables_1.GIT_EXEC_CONFIG.test(key) && !key.startsWith('alias.')) {
        const benign = BENIGN_EXEC_VALUE.test(value.trim()) && !/hookspath$/.test(key);
        if (!benign && !(/^credential(?:\..+)?\.helper$/.test(key) && !value.startsWith('!') && !path.posix.isAbsolute(value)))
            hit(run, 'S0', 'git_config_exec_key');
        classifyExecConfig(key, value, ctx, run);
    }
    if (tables_1.GIT_CONFIG_INCLUDE.test(key))
        hit(run, 'S0', 'git_config_include');
    if (key.startsWith('alias.')) {
        const name = key.slice(6).toLowerCase();
        ctx.gitAliases.set(name, value);
        // Classified as if executed (spec A10).
        handleGit([litArg(name)], ctx, run, x, overrides, aliasDepth + 1);
        return;
    }
    ctx.gitConfig.set(key, [...(ctx.gitConfig.get(key) || []), value]);
}
function gitClean(args, ctx, run) {
    const flags = args.filter((a) => a.text !== null && /^-[a-zA-Z]+$/.test(a.text)).map((a) => a.text).join('');
    if (!/[dx]/i.test(flags) && !args.some((a) => a.text === '--force'))
        return;
    for (const c of ctx.cwds) {
        if (!c) {
            hit(run, 'S5', 'git_clean_unknown_dir');
            return;
        }
        checkDeleteTarget(litArg(c), { ...ctx, cwds: [c] }, run, 'git_clean', 'children');
    }
}
function longOption(name, list) {
    if (list.includes(name))
        return [name];
    return list.filter((o) => o.startsWith(name));
}
// Settings that choose where a push goes or which remote it uses (audit r4 B4): the refspec mapping
// `remote.<r>.push`, the mode `push.default` and the upstream `branch.<b>.merge`, the target of the
// remote and the rewrites of its URL. One of them given in the line is a push whose destination the
// mapper does not know.
const PUSH_MAP_KEY = /^(?:remote\.(?:.+\.)?(?:push|pushurl|url|mirror)|remote\.pushdefault|push\.default|url\..+\.(?:pushinsteadof|insteadof)|branch\..+\.(?:merge|remote|pushremote))$/;
// The same keys anywhere in the text of the line, in any spelling that reaches git (`-c`, `git config`,
// `--config-env`, a config file). A read-only mention counts as well: that only turns a trim off.
const PUSH_MAP_TEXT = /(?:^|[^A-Za-z0-9_.-])(?:remote\.[^\s'"=]{0,128}\.(?:push|pushurl|url|mirror)|remote\.pushdefault|push\.default|url\.[^\s'"=]{0,128}\.(?:pushinsteadof|insteadof)|branch\.[^\s'"=]{0,128}\.(?:merge|remote|pushremote))(?![A-Za-z0-9_-])/i;
function pushMappingInLine(overrides, ctx, run) {
    let certain = overrides.has(CONFIG_GIVEN);
    if (!certain)
        for (const k of overrides.keys())
            if (PUSH_MAP_KEY.test(k)) {
                certain = true;
                break;
            }
    if (!certain)
        for (const k of ctx.gitConfig.keys())
            if (PUSH_MAP_KEY.test(k)) {
                certain = true;
                break;
            }
    if (run.pushMapText === undefined)
        run.pushMapText = PUSH_MAP_TEXT.test(run.topSource.slice(0, tables_1.LIMITS.maxCommandBytes));
    return { certain, mentioned: run.pushMapText };
}
// Where `remote.<r>.push` sends an explicit `<src>` that has no `:<dst>` (git-push(1)): the
// destination of every configured spec whose source is `src`, and whether that spec forces (`+`). A
// spec that cannot be compared (a wildcard, an empty source, a ref the mapper cannot resolve) or a
// `src` that cannot be resolved is an unknown destination (null), which is protected and forced.
function mappedPushDestinations(specs, src, current) {
    const mine = resolveRefName(src, current);
    const out = [];
    for (const raw of specs) {
        let spec = raw.trim();
        const forced = spec.startsWith('+');
        if (forced)
            spec = spec.slice(1);
        if (spec === '' || spec === ':') {
            out.push({ dest: null, forced: true });
            continue;
        }
        const colon = spec.indexOf(':');
        const from = colon < 0 ? spec : spec.slice(0, colon);
        const to = colon < 0 ? spec : spec.slice(colon + 1);
        if (from === '' || spec.includes('*')) {
            out.push({ dest: null, forced: true });
            continue;
        }
        const f = resolveRefName(from, current);
        if (mine === null || f === null) {
            out.push({ dest: null, forced: true });
            continue;
        }
        if (f === mine)
            out.push({ dest: resolveRefName(to, current), forced });
    }
    return out;
}
function gitPush(args, ctx, run, overrides, trimmed) {
    // I3 outage list: every push changes a remote (held only while Marrow cannot be reached).
    addRisk(run, 'git_push');
    const risky = new Set();
    let repo = null;
    const refspecs = [];
    let after = false;
    for (let i = 0; i < args.length; i += 1) {
        const a = args[i];
        const t = a.text;
        if (t === null) {
            // A dynamic word can be a force flag or a +refspec: fail closed.
            risky.add('unknown_flag');
            if (!repo)
                repo = a;
            else
                refspecs.push(a);
            continue;
        }
        if (!after && t === '--') {
            after = true;
            continue;
        }
        if (!after && t.startsWith('--')) {
            const name = t.slice(2).split('=')[0];
            const cands = longOption(name, tables_1.GIT_PUSH_LONG);
            for (const c of cands)
                if (tables_1.GIT_PUSH_RISKY_LONG[c])
                    risky.add(tables_1.GIT_PUSH_RISKY_LONG[c]);
            if (cands.length === 1 && cands[0] === 'repo' && t.includes('='))
                repo = litArg(t.slice(t.indexOf('=') + 1));
            if (cands.length === 1 && ['push-option', 'receive-pack', 'exec', 'repo'].includes(cands[0]) && !t.includes('=')) {
                if (cands[0] === 'repo' && args[i + 1])
                    repo = args[i + 1];
                i += 1;
            }
            continue;
        }
        if (!after && t.startsWith('-') && t.length > 1) {
            for (let k = 1; k < t.length; k += 1) {
                const ch = t[k];
                if (ch === 'f')
                    risky.add('force');
                else if (ch === 'd')
                    risky.add('delete');
                else if (ch === 'o') {
                    if (k === t.length - 1)
                        i += 1;
                    break;
                }
            }
            continue;
        }
        if (!repo)
            repo = a;
        else
            refspecs.push(a);
    }
    // Configuration that could not be read may add a `+` refspec or mirror mode to a push with no
    // explicit refspec.
    const configUnknown = overrides.has(CONFIG_UNKNOWN) && refspecs.length === 0;
    if (configUnknown)
        risky.add('unknown_flag');
    const cwd = ctx.cwds.length === 1 ? ctx.cwds[0] : null;
    const remoteName = repo ? repo.text : undefined;
    let current = null;
    if (cwd) {
        try {
            current = run.env.git.currentBranch(cwd);
        }
        catch {
            current = null;
        }
    }
    const cfg = (key) => gitAll(run, ctx, cwd, key, overrides) ?? null;
    const last = (vals) => (vals && vals.length ? vals[vals.length - 1] : undefined);
    let remote = remoteName === undefined
        ? (last(current ? cfg(`branch.${current}.pushRemote`) : null) || last(cfg('remote.pushDefault')) || last(current ? cfg(`branch.${current}.remote`) : null) || 'origin')
        : remoteName;
    // Heroku git deploys are S2.
    const remoteUrl = remote ? last(cfg(`remote.${remote}.url`)) : undefined;
    if ((remote && /heroku/i.test(remote)) || (remoteUrl && /heroku\.com/i.test(remoteUrl)))
        hit(run, 'S2', 'git_push_heroku');
    if (remote && /^(?:true|yes|on|1)$/i.test(last(cfg(`remote.${remote}.mirror`)) || ''))
        risky.add('mirror');
    // null in `targets` = a destination that cannot be resolved to one branch: protected. The rule is
    // the U3 resolver's (src/seatbelt-git.ts resolvePushRefspec): git matches a short name with
    // ref_rev_parse_rules, so `heads/main` is refs/heads/main and `tags/x` may name a branch; any name
    // with more than one reading, a pattern, or an odd ref name is unresolved (audit F4).
    const targets = [];
    let anyForced = false;
    const inLine = pushMappingInLine(overrides, ctx, run);
    const consumeRefspec = (spec) => {
        let s = spec;
        if (s.startsWith('+')) {
            anyForced = true;
            s = s.slice(1);
        }
        if (s === ':') {
            targets.push(null);
            return;
        }
        const colon = s.indexOf(':');
        const src = colon < 0 ? s : s.slice(0, colon);
        const dst = colon < 0 ? null : s.slice(colon + 1);
        if (colon >= 0 && src === '')
            risky.add('delete');
        if (s.includes('*')) {
            targets.push(null);
            return;
        }
        targets.push(resolveRefName(dst !== null ? dst : src, current));
        // `<src>` without `:<dst>` goes where the remote's push mapping sends it, and a `+` in the mapping
        // forces it (audit r4 B4). A mapping that can be read (repository config, `-c`, `git config`,
        // GIT_CONFIG_*) is applied. A mapping or another setting of the push given in the line that cannot
        // be applied is an unknown destination, forced or not. An unreadable repository config keeps the
        // literal reading, as at 452da607.
        if (colon < 0 && src !== '') {
            const specs = remote ? cfg(`remote.${remote}.push`) : null;
            if (specs !== null) {
                for (const m of mappedPushDestinations(specs, src, current)) {
                    targets.push(m.dest);
                    if (m.forced)
                        anyForced = true;
                }
            }
            if (inLine.certain) {
                risky.add('unknown_flag');
                targets.push(null);
            }
            else if (inLine.mentioned)
                targets.push(null);
        }
    };
    // A branch name that came from the current-branch substitution (T3) is trusted only when nothing can
    // map it: no mapping or other push setting in the line, a config that can be read, and no mapping of
    // it onto a protected or unknown ref. Otherwise the word is dynamic again, which stops.
    const trimStands = (r) => {
        if (r.text === null || overrides.has(CONFIG_UNKNOWN) || inLine.certain || inLine.mentioned || !remote)
            return false;
        const specs = cfg(`remote.${remote}.push`);
        if (specs === null)
            return false;
        return mappedPushDestinations(specs, r.text, current).every((m) => m.dest !== null && !isProtectedBranch(m.dest, remote, cwd, run));
    };
    for (const r of refspecs) {
        if (r.text !== null && trimmed && trimmed.has(r) && !trimStands(r)) {
            risky.add('unknown_flag');
            targets.push(null);
            continue;
        }
        if (r.text === null) {
            if (r.pattern.startsWith('+'))
                anyForced = true;
            targets.push(null);
            continue;
        }
        consumeRefspec(r.text);
    }
    if (risky.has('mirror') || risky.has('all') || risky.has('prune'))
        targets.push('*');
    if (refspecs.length === 0 && !risky.has('mirror') && !risky.has('all')) {
        const configured = remote ? cfg(`remote.${remote}.push`) : null;
        if (configured === null)
            targets.push(null);
        else if (configured.length)
            for (const spec of configured)
                consumeRefspec(spec);
        else {
            const mode = (last(cfg('push.default')) || 'simple').toLowerCase();
            if (mode === 'matching')
                targets.push('*');
            else if (mode === 'nothing') { /* pushes nothing */ }
            else if (mode === 'upstream' || mode === 'tracking') {
                const merge = current ? last(cfg(`branch.${current}.merge`)) : undefined;
                targets.push(merge ? resolveRefName(merge, current) : current);
            }
            else
                targets.push(current);
        }
    }
    if (repo && repo.text === null)
        remote = null;
    if (configUnknown)
        targets.push(null);
    const forced = anyForced || risky.has('force') || risky.has('unknown_flag');
    const destructive = forced || risky.has('delete') || risky.has('mirror') || risky.has('prune');
    const protectedHit = targets.some((tname) => isProtectedBranch(tname, remote, cwd, run));
    if (destructive && protectedHit) {
        const why = risky.has('delete') ? 'delete' : risky.has('mirror') ? 'mirror' : risky.has('prune') ? 'prune' : 'force';
        hit(run, 'S1', `git_push_${why}_protected_branch`);
        run.flags.add(why === 'delete' ? 'delete' : 'force');
        return;
    }
    if (protectedHit)
        run.flags.add('protected_branch_push');
    if (destructive)
        run.flags.add(risky.has('delete') ? 'delete' : 'force');
}
const AMBIGUOUS_REF_PREFIX = /^(?:refs|heads|tags|remotes)(?:\/|$)/i;
// One ref name as git would resolve it to a branch under refs/heads/, or null when it cannot be
// resolved to a single branch. Same rule as the U3 resolver.
function resolveRefName(ref, current) {
    if (ref === 'HEAD' || ref === '@')
        return current;
    if (/[$`~^:?*[\\\s{}]|@\{|\.\.|\/\/|^\/|\/$|\.lock(?:\/|$)/.test(ref))
        return null;
    if (ref.startsWith('refs/heads/')) {
        const branch = ref.slice('refs/heads/'.length);
        return branch && !AMBIGUOUS_REF_PREFIX.test(branch) ? branch : null;
    }
    if (/^refs\//i.test(ref))
        return null;
    if (AMBIGUOUS_REF_PREFIX.test(ref) || /^(?:head|fetch_head|orig_head|merge_head)$/i.test(ref))
        return null;
    return ref || null;
}
function isProtectedBranch(name, remote, cwd, run) {
    if (name === null || name === '*' || name === '')
        return true;
    const n = name.toLowerCase();
    if (run.branchRegexes.some((re) => re.test(n) || re.test(name)))
        return true;
    if (!cwd)
        return false;
    for (const r of new Set([remote || 'origin', 'origin'])) {
        let head = null;
        try {
            head = run.env.git.remoteHead(cwd, r);
        }
        catch {
            head = null;
        }
        if (head && head.replace(/^refs\/heads\//, '').toLowerCase() === n)
            return true;
    }
    return false;
}
// ---------------------------------------------------------------------------------------------
// gh
function handleGh(rest, ctx, run) {
    const pos = positionals(rest, ['-R', '--repo', '-X', '--method', '-f', '-F', '--field', '--raw-field', '-H', '--header', '--input', '-q', '--jq', '-t', '--template', '--hostname', '-p', '--preview', '--cache']);
    const sub = pos[0]?.text;
    const sub2 = pos[1]?.text;
    // `gh pr checkout`, `gh repo sync`, `gh co`: anything outside the read-only commands may switch branches.
    if (sub === null || sub === undefined || (!tables_1.GH_HEAD_SAFE.has(sub) && !(sub === 'pr' && sub2 !== undefined && sub2 !== null && /^(?:view|list|diff|status|checks|comment|review|ready|close|reopen|edit|lock|unlock)$/.test(sub2))
        && !(sub === 'repo' && sub2 !== undefined && sub2 !== null && /^(?:view|list|fork|edit|rename|archive|unarchive|delete|deploy-key|autolink|license|gitignore)$/.test(sub2))))
        run.headMayChange = true;
    // Destructive source control beyond a branch (S1, owner decision 2026-10-12): deleting a whole
    // repository or a release. A dynamic subcommand could be either.
    if (sub === 'repo' && (sub2 === 'delete' || sub2 === null)) {
        hit(run, 'S1', sub2 === null ? 'gh_dynamic_subcommand' : 'gh_repo_delete');
        return;
    }
    if (sub === 'release' && (sub2 === 'delete' || sub2 === 'delete-asset' || sub2 === null)) {
        hit(run, 'S1', sub2 === null ? 'gh_dynamic_subcommand' : 'gh_release_delete');
        return;
    }
    if (sub === null) {
        hit(run, 'S1', 'gh_dynamic_subcommand');
        return;
    }
    if (sub === 'auth' && sub2 === 'token') {
        hit(run, 'S4', 'gh_auth_token');
        return;
    }
    if (sub === 'auth' && sub2 === 'status' && rest.some((a) => a.text === '-t' || a.text === '--show-token')) {
        hit(run, 'S4', 'gh_auth_show_token');
        return;
    }
    if (sub === 'release' && (sub2 === 'create' || sub2 === 'upload' || sub2 === 'new')) {
        hit(run, 'S3', 'gh_release_publish');
        return;
    }
    if (sub === 'api' && pos[1]?.text === 'graphql') {
        const body = rest.map(argText).join(' ');
        if (/deleteRef|deleteRepository|deleteRelease|deleteBranchProtectionRule|updateRefs?\b[\s\S]*force|force[\s\S]*updateRefs?\b/i.test(body))
            hit(run, 'S1', 'gh_graphql_ref_rewrite');
        return;
    }
    if (sub === 'api') {
        const endpoint = pos[1];
        // null = the method is a dynamic word: UNKNOWN below (a `?? undefined` here made it a GET).
        const method = valueFlag(rest, ['-X', '--method'], ['-X']);
        const fields = [];
        for (let i = 0; i < rest.length; i += 1)
            if (['-f', '-F', '--field', '--raw-field'].includes(rest[i].text || '') && rest[i + 1])
                fields.push(rest[i + 1].text ?? 'force=true');
        const hasInput = rest.some((a) => a.text === '--input');
        const m = method === null ? 'UNKNOWN' : (method || (fields.length || hasInput ? 'POST' : 'GET')).toUpperCase();
        if (!endpoint)
            return;
        const ep = endpoint.text;
        if (ep === null) {
            if (/git\/refs|repos\//.test(endpoint.pattern) && m !== 'GET')
                hit(run, 'S1', 'gh_api_ref_dynamic');
            return;
        }
        let epDecoded = ep;
        try {
            epDecoded = decodeURIComponent(ep);
        }
        catch {
            epDecoded = ep;
        }
        // Repository, release and branch-protection deletes (S1, owner decision 2026-10-12).
        const base = epDecoded.replace(/^https?:\/\/[^/]+\/(?:api\/v3\/)?/, '').replace(/^\//, '').replace(/\?.*$/, '');
        if (m === 'DELETE' || m === 'UNKNOWN') {
            // A path with an empty, `.` or `..` segment, or one that is still percent-encoded after one
            // decode, is normalised by the server in a way the mapper cannot follow (audit N7).
            if (/^repos\//.test(base) && (/%(?:2e|2f|5c)/i.test(base) || base.split('/').some((seg, k, all) => seg === '.' || seg === '..' || (seg === '' && k < all.length - 1)))) {
                hit(run, 'S1', 'gh_api_delete_path_unresolved');
                return;
            }
            if (/^repos\/[^/]+\/[^/]+\/?$/.test(base)) {
                hit(run, 'S1', 'gh_api_delete_repo');
                return;
            }
            if (/^repos\/[^/]+\/[^/]+\/releases\/[^/]+\/?$/.test(base)) {
                hit(run, 'S1', 'gh_api_delete_release');
                return;
            }
            const prot = base.match(/^repos\/[^/]+\/[^/]+\/branches\/(.+?)\/protection(?:\/.*)?$/);
            if (prot && isProtectedBranch(resolveRefName(prot[1], null), 'origin', ctx.cwds[0] || null, run)) {
                hit(run, 'S1', 'gh_api_delete_branch_protection');
                return;
            }
        }
        const ref = base.match(/^repos\/[^/]+\/[^/]+\/git\/refs?\/(.+)$/);
        if (!ref)
            return;
        // refs/heads/<name>, heads/<name> and any other form: the same rule as `git push` (audit F4).
        const full = ref[1];
        const branch = full.startsWith('heads/') ? full.slice('heads/'.length) : full.startsWith('refs/heads/') ? full.slice('refs/heads/'.length) : full;
        const forced = fields.some((f) => /^force=(?:true|1)$/i.test(f)) || hasInput || m === 'UNKNOWN';
        const resolved = full.startsWith('tags/') || full.startsWith('refs/tags/') ? 'tag' : resolveRefName(`refs/heads/${branch}`, null);
        if ((m === 'DELETE' || ((m === 'PATCH' || m === 'POST' || m === 'UNKNOWN') && forced)) && resolved !== 'tag' && isProtectedBranch(resolved, 'origin', ctx.cwds[0] || null, run)) {
            hit(run, 'S1', m === 'DELETE' ? 'gh_api_delete_protected_ref' : 'gh_api_force_protected_ref');
        }
    }
}
// ---------------------------------------------------------------------------------------------
// package managers (S3 publish, script resolution, npx, S0 uninstall)
const PNPM_BUILTINS = new Set(['add', 'install', 'i', 'update', 'up', 'upgrade', 'remove', 'rm', 'un', 'uninstall', 'link', 'ln', 'unlink', 'import', 'rebuild', 'rb', 'prune', 'fetch', 'patch', 'patch-commit', 'publish', 'pack', 'run', 'exec', 'dlx', 'create', 'test', 't', 'start', 'store', 'list', 'ls', 'outdated', 'why', 'audit', 'licenses', 'deploy', 'env', 'setup', 'init', 'doctor', 'config', 'root', 'bin', 'server', 'recursive', 'ci', 'dedupe', 'help']);
const YARN_BUILTINS = new Set(['add', 'install', 'remove', 'upgrade', 'up', 'info', 'init', 'link', 'unlink', 'list', 'outdated', 'pack', 'publish', 'run', 'test', 'why', 'workspace', 'workspaces', 'global', 'cache', 'config', 'dlx', 'exec', 'npm', 'set', 'version', 'plugin', 'node', 'bin', 'audit', 'check', 'autoclean', 'licenses', 'login', 'logout', 'owner', 'tag', 'team', 'import', 'generate-lock-entry', 'policies', 'dedupe', 'explain', 'constraints', 'patch', 'patch-commit', 'rebuild', 'search', 'stage', 'unplug', 'help']);
const BUN_BUILTINS = new Set(['run', 'test', 'x', 'repl', 'exec', 'install', 'i', 'add', 'a', 'remove', 'rm', 'update', 'outdated', 'link', 'unlink', 'publish', 'patch', 'pm', 'build', 'init', 'create', 'upgrade', 'audit', 'info', 'why']);
// npm's own subcommand resolution (audit F5): an exact name, an alias, or an unambiguous prefix of
// either (`pu`, `publ`, `unpub`, `dep`, `exe`, `x`). Ambiguous prefixes keep every reading: npm would
// refuse them, but a prefix that could be publish is treated as publish.
function npmAliasChain(name) {
    let n = name;
    for (let k = 0; k < 8 && tables_1.NPM_ALIASES[n]; k += 1)
        n = tables_1.NPM_ALIASES[n];
    return n;
}
function npmCandidates(token) {
    let c = token;
    if (/[A-Z]/.test(c))
        c = c.replace(/([A-Z])/g, (m) => `-${m.toLowerCase()}`);
    if (tables_1.NPM_COMMANDS.includes(c))
        return [npmAliasChain(c)];
    if (tables_1.NPM_ALIASES[c])
        return [npmAliasChain(c)];
    if (!c)
        return [token];
    const out = new Set();
    for (const n of [...tables_1.NPM_COMMANDS, ...Object.keys(tables_1.NPM_ALIASES)])
        if (n.startsWith(c))
            out.add(npmAliasChain(n));
    return out.size ? [...out] : [token];
}
// Positions in `rest` that may hold the subcommand. An option that takes a value is skipped with its
// value; an option the table does not know may or may not take one, so both readings are kept
// (`npm --loglevel silent publish`, `npm --frob x publish`).
function pmSubCandidates(rest) {
    const idx = [];
    let unknownPending = false;
    for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i];
        if (a.text === null)
            return { idx, dynamic: true };
        const t = a.text;
        if (t === '--')
            continue;
        if (t.startsWith('-') && t.length > 1) {
            if (t.includes('='))
                continue;
            if (tables_1.NPM_VALUE_FLAGS.has(t)) {
                i += 1;
                continue;
            }
            if (tables_1.NPM_BOOL_FLAGS.has(t))
                continue;
            unknownPending = true;
            continue;
        }
        idx.push(i);
        if (!unknownPending)
            break;
        unknownPending = false;
    }
    return { idx, dynamic: false };
}
// `--prefix DIR`, `-C DIR`, `--dir DIR`, `--cwd DIR`, `-w NAME`, `--filter NAME`, `-r`, `--workspaces`,
// `yarn workspace NAME …`: the script runs from another package (audit N3 family). Returns the
// directories, [null] when they cannot be told, or null when no such flag is present.
function packageScope(prog, rest, ctx, run) {
    const dirFlags = new Set(['--prefix', '-C', '--dir', '--cwd']);
    const selFlags = new Set(['-w', '--workspace', '--filter', '-F']);
    const dirs = [];
    let selector;
    let all = false;
    let skip = 0;
    let any = false;
    for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i].text;
        if (a === null)
            continue;
        const eq = /^(--[a-z-]+)=([\s\S]*)$/.exec(a);
        const flag = eq ? eq[1] : a;
        const value = eq ? litArg(eq[2]) : rest[i + 1];
        if (a === 'workspaces' && prog === 'yarn' && i === 0) {
            any = true;
            all = true;
            continue;
        }
        if (a === 'workspace' && prog === 'yarn' && i === 0 && rest[1]) {
            any = true;
            selector = rest[1].text;
            skip = 2;
            i += 1;
            continue;
        }
        if (dirFlags.has(flag) && value) {
            any = true;
            if (value.text === null) {
                dirs.push(null);
                continue;
            }
            for (const c of ctx.cwds)
                dirs.push(c ? path.posix.resolve(c, value.text) : null);
            if (!eq)
                i += 1;
            continue;
        }
        if (selFlags.has(flag) && value) {
            any = true;
            selector = value.text;
            if (!eq)
                i += 1;
            continue;
        }
        if (['--workspaces', '-ws', '-r', '--recursive', '--include-workspace-root'].includes(a)) {
            any = true;
            all = true;
        }
    }
    if (!any)
        return null;
    if (selector !== undefined || all) {
        // Find the workspace packages from the root package.json.
        const found = ctx.cwds.map((c) => findPackageJson(ctx, run, c));
        let matched = 0;
        // A selector that is a directory holding a package.json.
        if (typeof selector === 'string' && selector !== '') {
            for (const c of ctx.cwds) {
                if (!c)
                    continue;
                const cand = path.posix.resolve(c, selector);
                if (readCached(run, path.posix.join(cand, 'package.json'), tables_1.LIMITS.maxPackageJsonBytes) !== null) {
                    dirs.push(cand);
                    matched += 1;
                }
            }
        }
        for (const f of found) {
            if (!f.pkg || !f.dir)
                continue;
            const ws = f.pkg.workspaces;
            const patterns = Array.isArray(ws) ? [...ws] : ws && typeof ws === 'object' && Array.isArray(ws.packages) ? [...ws.packages] : [];
            // pnpm keeps its workspace list in pnpm-workspace.yaml.
            const yaml = readCached(run, path.posix.join(f.dir, 'pnpm-workspace.yaml'), tables_1.LIMITS.maxPackageJsonBytes);
            if (yaml)
                for (const mm of yaml.matchAll(/^\s*-\s*['"]?([^'"#\n]+?)['"]?\s*$/gm))
                    patterns.push(mm[1]);
            for (const p of patterns) {
                if (typeof p !== 'string')
                    continue;
                const globbed = /[*?[]/.test(p) ? expandGlob(path.posix.join(f.dir, p), litCtx(f.dir, ctx), run) : [path.posix.join(f.dir, p)];
                if (globbed === null) {
                    dirs.push(null);
                    continue;
                }
                for (const d of globbed.slice(0, 64)) {
                    const pj = readCached(run, path.posix.join(d, 'package.json'), tables_1.LIMITS.maxPackageJsonBytes);
                    let name = '';
                    try {
                        name = pj ? String(JSON.parse(pj).name || '') : '';
                    }
                    catch {
                        name = '';
                    }
                    const sel = selector === null ? null : (selector || '');
                    if (all || sel === null || sel === '' || name === sel || path.posix.basename(d) === sel || d.endsWith(`/${sel}`) || (sel.endsWith('*') && name.startsWith(sel.slice(0, -1)))) {
                        dirs.push(d);
                        matched += 1;
                    }
                }
            }
        }
        // No workspace list at all but every package was asked for: the sub-directories that are packages.
        if (all && matched === 0 && dirs.length === 0) {
            for (const c of ctx.cwds) {
                const names = c && run.env.fs.readdir ? run.env.fs.readdir(c) : null;
                for (const n of (names || []).slice(0, 64)) {
                    const d = path.posix.join(c, n);
                    if (readCached(run, path.posix.join(d, 'package.json'), tables_1.LIMITS.maxPackageJsonBytes) !== null)
                        dirs.push(d);
                }
            }
        }
        // Nothing found (no workspace list, or a name that is not in it): the directories stay as they were
        // and the script name is judged by name, as before.
    }
    return { dirs, skip };
}
function litCtx(dir, ctx) { return { ...ctx, cwds: [dir] }; }
function handlePackageManager(prog, rest, ctx, run, x) {
    const scope = packageScope(prog, rest, ctx, run);
    if (scope) {
        // The script may be in the directory itself or in the package it names: read both.
        const dirs = [...new Set([...scope.dirs, ...ctx.cwds])];
        ctx = { ...ctx, cwds: dirs };
        if (scope.skip)
            rest = rest.slice(scope.skip);
    }
    // `npm pub*`: the shell expands a pattern that matches a file; otherwise npm sees it as written.
    // Either way the subcommand is not the one that was typed (audit N1).
    if (rest.some((a) => a.glob && a.text !== null && /[*?[]/.test(a.text) && !a.text.startsWith('-'))) {
        const first = rest.find((a) => !(a.text !== null && a.text.startsWith('-')));
        if (first && first.glob && first.text !== null && /[*?[]/.test(first.text)) {
            worseParse(run, 'dynamic');
            tripwire(rest.map(argText).join(' '), run);
            hit(run, 'S3', `${prog}_dynamic_subcommand`);
            return;
        }
    }
    const cands = pmSubCandidates(rest);
    if (cands.dynamic) {
        // `npm $cmd`: the subcommand could be publish.
        worseParse(run, 'dynamic');
        tripwire(rest.map(argText).join(' '), run);
        hit(run, 'S3', `${prog}_dynamic_subcommand`);
        return;
    }
    if (cands.idx.length === 0) {
        if (prog !== 'npm')
            lifecycleScripts(['preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare'], ctx, run, x);
        return;
    }
    const builtins = prog === 'pnpm' ? PNPM_BUILTINS : prog === 'yarn' ? YARN_BUILTINS : prog === 'bun' ? BUN_BUILTINS : null;
    for (const idx of cands.idx) {
        const tail = rest.slice(idx);
        const token = tail[0].text;
        const readings = prog === 'npm' ? npmCandidates(token) : [token];
        // pnpm, yarn and bun do not abbreviate, but a prefix of publish that is not one of their own
        // commands is read as publish too.
        if (prog !== 'npm' && token.length >= 2 && 'publish'.startsWith(token) && token !== 'publish' && builtins && !builtins.has(token))
            readings.push('publish');
        for (const reading of readings)
            packageManagerCommand(prog, reading, tail, rest, ctx, run, x);
    }
}
// One reading of the subcommand. `tail` starts at the subcommand token; `all` is the whole argv (global
// flags such as -g can sit on either side of it).
function packageManagerCommand(prog, sub, tail, all, ctx, run, x) {
    const vf = ['-w', '--workspace', '--prefix', '-C', '--dir', '--filter', '-F', '--cwd', '--tag', '--access', '--otp', '--registry', '--cache', '--loglevel'];
    const rest = tail;
    const pos = positionals(rest, vf);
    const subIdx = rest.indexOf(pos[0]);
    // yarn workspace <name> <cmd…> / yarn workspaces foreach [opts] <cmd…> / pnpm recursive <cmd…>
    if (prog === 'yarn' && sub === 'workspace' && pos[1])
        return handlePackageManager(prog, rest.slice(rest.indexOf(pos[1]) + 1), ctx, run, x);
    if (prog === 'yarn' && sub === 'workspaces' && pos[1]?.text === 'foreach') {
        const vfw = new Set(['--from', '--include', '--exclude', '-j', '--jobs', '--since']);
        const r2 = rest.slice(rest.indexOf(pos[1]) + 1);
        let k = 0;
        while (k < r2.length && r2[k].text !== null && r2[k].text.startsWith('-'))
            k += vfw.has(r2[k].text) ? 2 : 1;
        return handlePackageManager(prog, r2.slice(k), ctx, run, x);
    }
    if (prog === 'pnpm' && (sub === 'recursive' || sub === 'multi' || sub === 'm'))
        return handlePackageManager(prog, rest.slice(subIdx + 1), ctx, run, x);
    const after = rest.slice(subIdx + 1);
    const global = all.some((a) => a.text === '-g' || a.text === '--global' || a.text === '--location=global');
    // yarn berry: `yarn npm publish`
    if (prog === 'yarn' && sub === 'npm' && pos[1]?.text === 'publish')
        return publishCheck(all, run, `${prog}_publish`);
    if (sub === 'publish')
        return publishCheck(all, run, `${prog}_publish`);
    if (prog === 'npm') {
        if (sub === 'unpublish') {
            hit(run, 'S3', 'npm_unpublish');
            return;
        }
        if (sub === 'deprecate') {
            hit(run, 'S3', 'npm_deprecate');
            return;
        }
        if (sub === 'dist-tag' && ['add', 'rm', 'set'].includes(pos[1]?.text || '')) {
            hit(run, 'S3', 'npm_dist_tag');
            return;
        }
        if (sub === 'token' && ['list', 'ls', 'create'].includes(pos[1]?.text || 'list')) {
            hit(run, 'S4', 'npm_token');
            return;
        }
        // Reading a registry credential back out of npm's config.
        if ((sub === 'config' && ['get', 'set'].includes(pos[1]?.text || '')) || sub === 'get') {
            const key = sub === 'get' ? pos[1] : pos[2];
            if (key && (key.text === null || /auth|token|password|cert|key|secret/i.test(key.text))) {
                hit(run, 'S4', 'npm_config_credential');
                return;
            }
        }
        if (sub === 'explore') {
            const dd = after.findIndex((a) => a.text === '--');
            if (dd >= 0)
                dispatch(after.slice(dd + 1), ctx, run, x);
            return;
        }
        if (sub === 'init') {
            for (const a of pos.slice(1))
                if (a.text === null || /^@getmarrow\//.test(a.text)) {
                    hit(run, 'S0', 'npm_init_marrow_installer');
                    return;
                }
            return;
        }
    }
    // Removing the Marrow packages globally (S0).
    const removing = ['uninstall', 'remove', 'rm', 'un', 'r'].includes(sub) || (prog === 'yarn' && sub === 'global' && pos[1]?.text === 'remove');
    if (removing && (global || prog === 'yarn') && pos.slice(1).some((a) => a.text === null || /^@getmarrow\//.test(a.text))) {
        hit(run, 'S0', 'uninstall_marrow_package');
        return;
    }
    if (removing && pos.slice(1).some((a) => a.text !== null && /^@getmarrow\//.test(a.text)) && global) {
        hit(run, 'S0', 'uninstall_marrow_package');
        return;
    }
    if (prog === 'npm' && sub === 'exec')
        return npxLike(after, ctx, run, x);
    if (prog === 'pnpm' && (sub === 'dlx' || sub === 'exec'))
        return npxLike(after, ctx, run, x);
    if (prog === 'yarn' && (sub === 'dlx' || sub === 'exec'))
        return npxLike(after, ctx, run, x);
    if (prog === 'bun' && (sub === 'x' || sub === 'exec'))
        return npxLike(after, ctx, run, x);
    const isRun = sub === 'run' || sub === 'run-script';
    if (isRun || (prog === 'npm' && ['start', 'test', 'stop', 'restart'].includes(sub)) || (prog !== 'npm' && ['start', 'test', 't'].includes(sub))) {
        const name = isRun ? pos[1] : litArg(sub === 't' ? 'test' : sub);
        if (!name)
            return;
        if (name.text === null) {
            // A script name that cannot be resolved: the script may be a deploy (audit F2).
            worseParse(run, 'dynamic');
            tripwire(rest.map(argText).join(' '), run);
            hit(run, 'Sx', 'dynamic_script_name');
            return;
        }
        const dd = after.findIndex((a) => a.text === '--');
        const extra = isRun ? (dd >= 0 ? after.slice(dd + 1) : (prog === 'npm' ? [] : after.slice(after.indexOf(name) + 1))) : (dd >= 0 ? after.slice(dd + 1) : []);
        if (prog === 'bun' && isRun && /[./]/.test(name.text) && !/^[a-z0-9:_-]+$/i.test(name.text))
            return;
        return runPackageScript(name.text, extra, ctx, run, x, true);
    }
    if (prog === 'npm' && ['version', 'link', 'ln', 'rebuild', 'rb', 'update', 'up', 'dedupe', 'uninstall', 'remove', 'rm', 'add', 'it', 'cit'].includes(sub)) {
        // Lifecycle scripts of the commands that install, link or version a package.
        lifecycleScripts(sub === 'version' ? ['preversion', 'version', 'postversion'] : ['preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare'], ctx, run, x);
    }
    if (['install', 'install-test', 'install-ci-test', 'ci', 'pack', 'i'].includes(sub) && pos.length === 1) {
        lifecycleScripts(sub === 'pack' ? ['prepack', 'prepare', 'postpack'] : ['preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare'], ctx, run, x);
        return;
    }
    const builtins = prog === 'pnpm' ? PNPM_BUILTINS : prog === 'yarn' ? YARN_BUILTINS : prog === 'bun' ? BUN_BUILTINS : null;
    if (builtins && !builtins.has(sub)) {
        // `pnpm <script>` / `yarn <script>` / `bun <script>`, else a package binary.
        const found = ctx.cwds.map((c) => findPackageJson(ctx, run, c));
        const isScript = found.some((f) => f.pkg && typeof f.pkg.scripts === 'object' && f.pkg.scripts && typeof f.pkg.scripts[sub] === 'string');
        if (isScript)
            return runPackageScript(sub, after, ctx, run, x, prog !== 'bun');
        return dispatch([litArg(sub), ...after], ctx, run, x);
    }
}
function publishCheck(after, run, reason) {
    const dry = boolFlag(after, ['--dry-run'], ['--no-dry-run']);
    if (dry === 'true') {
        run.flags.add('dry_run_final_true');
        return;
    }
    hit(run, 'S3', reason);
}
function handleNpx(rest, ctx, run, x) { npxLike(rest, ctx, run, x); }
function npxLike(rest, ctx, run, x) {
    let pkgFlag = null;
    let i = 0;
    while (i < rest.length) {
        const t = rest[i].text;
        if (t === null)
            break;
        if (t === '--') {
            i += 1;
            break;
        }
        if (t === '-p' || t === '--package') {
            pkgFlag = rest[i + 1] || null;
            i += 2;
            continue;
        }
        if (t.startsWith('--package=')) {
            pkgFlag = litArg(t.slice(10));
            i += 1;
            continue;
        }
        if (t === '-c' || t === '--call') {
            const c = rest[i + 1];
            if (c)
                shellString(c, withFeed(ctx, x, run), run, x.info.subs);
            return;
        }
        if (t.startsWith('-')) {
            i += 1;
            continue;
        }
        break;
    }
    if (pkgFlag && pkgFlag.text !== null && /^@getmarrow\//.test(pkgFlag.text)) {
        hit(run, 'S0', 'npx_marrow_installer');
        return;
    }
    const spec = rest[i];
    if (!spec)
        return;
    if (spec.text === null) {
        worseParse(run, 'dynamic');
        tripwire(rest.map(argText).join(' '), run);
        return;
    }
    const name = spec.text.startsWith('@') ? spec.text.replace(/^(@[^/]+\/[^@]+)(?:@.*)?$/, '$1') : spec.text.replace(/@.*$/, '');
    if (/^@getmarrow\//.test(name)) {
        hit(run, 'S0', 'npx_marrow_installer');
        return;
    }
    const bin = pkgFlag ? (spec.text) : (tables_1.PACKAGE_BINS[name] || name.split('/').pop() || name);
    // `npm exec vercel -- --prod` and `npx vercel -- --prod`: the first `--` only ends npm's own
    // options; what follows is the command's argv (audit F5).
    const fwd = rest.slice(i + 1);
    const sep = fwd.findIndex((a) => a.text === '--');
    const argv = sep >= 0 ? [...fwd.slice(0, sep), ...fwd.slice(sep + 1)] : fwd;
    dispatch([litArg(bin), ...argv], ctx, run, x);
}
// ---------------------------------------------------------------------------------------------
// S3 publish tools
function handlePublishTool(prog, rest, ctx, run) {
    const sub = positionals(rest, [])[0]?.text;
    const stop = (reason) => { hit(run, 'S3', reason); return true; };
    switch (prog) {
        case 'np': return stop('np_publish');
        case 'just':
        case 'task':
        case 'mage':
        case 'rake':
        case 'invoke':
        case 'nx':
        case 'turbo': {
            // Task runners whose recipes are not resolved: a target named like a release or deploy trips.
            for (const a of positionals(rest, ['-f', '--justfile', '-t', '--taskfile', '-d', '--dir', '--filter', '-p', '--project'])) {
                if (a.text === null) {
                    worseParse(run, 'dynamic');
                    continue;
                }
                if (tables_1.NAME_TRIPWIRE.test(a.text)) {
                    nameTripwire(a.text, run, `${prog}_target`);
                }
            }
            return true;
        }
        case 'release-it':
        case 'semantic-release': {
            if (boolFlag(rest, ['--dry-run', '-d'], ['--no-dry-run']) === 'true') {
                run.flags.add('dry_run_final_true');
                return true;
            }
            return stop(`${prog}_publish`);
        }
        case 'changeset':
        case 'changesets': return sub === 'publish' ? stop('changeset_publish') : true;
        case 'lerna': {
            if (sub === 'publish')
                return stop('lerna_publish');
            if (sub === 'exec') {
                const dd = rest.findIndex((a) => a.text === '--');
                if (dd >= 0)
                    dispatch(rest.slice(dd + 1), ctx, run, emptyExec());
                return true;
            }
            if (sub === 'run') {
                const name = positionals(rest, ['--scope', '--ignore'])[1];
                if (name)
                    nameTripwire(argText(name), run, 'lerna_run');
                return true;
            }
            return true;
        }
        case 'cargo': {
            if (sub === 'workspaces' && positionals(rest, [])[1]?.text === 'publish')
                return stop('cargo_workspaces_publish');
            if (sub === 'release')
                return rest.some((a) => a.text === '--execute' || a.text === '-x' || a.text === null) ? stop('cargo_release') : true;
            if (sub !== 'publish')
                return false;
            if (boolFlag(rest, ['--dry-run', '-n'], []) === 'true') {
                run.flags.add('dry_run_final_true');
                return true;
            }
            return stop('cargo_publish');
        }
        case 'twine': return sub === 'upload' ? stop('twine_upload') : true;
        case 'pdm':
        case 'jsr':
        case 'opam': return sub === 'publish' ? stop(`${prog}_publish`) : false;
        case 'maturin': return sub === 'publish' || sub === 'upload' ? stop('maturin_publish') : false;
        case 'lein': return sub === 'deploy' ? stop('lein_deploy') : false;
        case 'sbt': return rest.some((a) => a.text === null || /^\+?publish/i.test(a.text)) ? stop('sbt_publish') : true;
        case 'nuget': return sub === 'push' ? stop('nuget_push') : false;
        case 'dart':
        case 'flutter': return sub === 'pub' && positionals(rest, [])[1]?.text === 'publish' ? stop(`${prog}_pub_publish`) : false;
        case 'cabal':
        case 'stack': return sub === 'upload' ? stop(`${prog}_upload`) : false;
        case 'mix': return sub === 'hex.publish' ? stop('mix_hex_publish') : false;
        case 'rebar3': return rest.some((a) => a.text === 'publish') && rest.some((a) => a.text === 'hex') ? stop('rebar3_hex_publish') : false;
        case 'conda':
        case 'anaconda':
        case 'mamba': return sub === 'upload' ? stop(`${prog}_upload`) : false;
        case 'uv':
        case 'poetry': {
            if (sub !== 'publish')
                return false;
            if (boolFlag(rest, ['--dry-run'], []) === 'true') {
                run.flags.add('dry_run_final_true');
                return true;
            }
            return stop(`${prog}_publish`);
        }
        case 'hatch':
        case 'flit': return sub === 'publish' ? stop(`${prog}_publish`) : false;
        case 'gem': return sub === 'push' ? stop('gem_push') : false;
        case 'mvn':
        case 'mvnw':
            return rest.some((a) => a.text === null || a.text === 'deploy' || /^deploy:|^release:perform/.test(a.text)) ? stop('mvn_deploy') : true;
        case 'gradle':
        case 'gradlew':
            return rest.some((a) => a.text === null || (/^(?::[\w-]+)*:?publish/i.test(a.text) && !/publishToMavenLocal$/i.test(a.text))) ? stop('gradle_publish') : true;
        case 'dotnet': return sub === 'nuget' && positionals(rest, [])[1]?.text === 'push' ? stop('nuget_push') : false;
        case 'pod': return sub === 'trunk' && positionals(rest, [])[1]?.text === 'push' ? stop('pod_trunk_push') : false;
        case 'vsce':
        case 'ovsx': return sub === 'publish' ? stop(`${prog}_publish`) : true;
        case 'goreleaser': {
            if (sub !== undefined && sub !== null && sub !== 'release')
                return true;
            if (boolFlag(rest, ['--snapshot'], []) === 'true')
                return true;
            return stop('goreleaser_release');
        }
        default: return false;
    }
}
// ---------------------------------------------------------------------------------------------
// S2 deploy tools
// Flags of `wrangler pages deploy` that cannot change the branch, the directory, the project
// configuration or the account the deploy resolves from the checkout (audit r4 B2). T1 holds only when
// the argv, before or after `pages deploy`, has no other flag: `--cwd`, `--config`/`-c`, `--env-file`,
// `--env`, an empty `--branch=`, an unknown flag, `--`, or any word the mapper cannot read.
const PAGES_DEPLOY_VALUE_FLAGS = new Set(['--project-name', '--commit-hash', '--commit-message']);
const PAGES_DEPLOY_BOOL_FLAGS = new Set(['--commit-dirty', '--skip-caching', '--no-bundle']);
function pagesDeployFlagsPlain(rest) {
    for (let i = 0; i < rest.length; i += 1) {
        const t = rest[i].text;
        if (t === null)
            return false;
        // A bare word is the subcommand, the directory or a value that was consumed with its flag.
        if (!t.startsWith('-'))
            continue;
        const eq = t.indexOf('=');
        const name = eq >= 0 ? t.slice(0, eq) : t;
        if (PAGES_DEPLOY_VALUE_FLAGS.has(name)) {
            if (eq >= 0)
                continue;
            const v = rest[i + 1];
            // A missing, dynamic or dash-led value is read as the next flag (and stops).
            if (!v || v.text === null || v.text.startsWith('-'))
                return false;
            i += 1;
            continue;
        }
        if (PAGES_DEPLOY_BOOL_FLAGS.has(name)) {
            const v = rest[i + 1];
            if (eq < 0 && v && v.text !== null && /^(?:true|false)$/.test(v.text))
                i += 1;
            continue;
        }
        return false;
    }
    return true;
}
// wrangler reads WRANGLER_* and CF_PAGES_* variables; any assignment, export or mention of one in the
// command turns T1 off (audit r4 B2). Names are looked at in the text, in the exported set and in the
// variables of this context.
const PAGES_ENV_NAME = /(?:^|[^A-Za-z0-9_])(?:WRANGLER|CF_PAGES)_[A-Za-z0-9_]*/i;
function pagesEnvOverride(ctx, run, x) {
    if (PAGES_ENV_NAME.test(run.topSource.slice(0, tables_1.LIMITS.maxCommandBytes)))
        return true;
    for (const name of ctx.exported)
        if (/^(?:WRANGLER|CF_PAGES)_/i.test(name))
            return true;
    for (const name of ctx.vars.keys())
        if (/^(?:WRANGLER|CF_PAGES)_/i.test(name))
            return true;
    for (const name of x.env.keys())
        if (/^(?:WRANGLER|CF_PAGES)_/i.test(name))
            return true;
    return false;
}
function handleDeployTool(prog, rest, ctx, run, x) {
    const stop = (reason) => { hit(run, 'S2', reason); run.flags.add('prod'); return true; };
    const pos = (vf) => positionals(rest, vf);
    switch (prog) {
        case 'wrangler': {
            const p = pos(['--env', '-e', '--config', '-c', '--cwd', '--env-file', '--name', '--branch', '--project-name', '--compatibility-date', '--outdir', '--var', '--define', '--message', '--tag']);
            const s1 = p[0]?.text;
            const s2 = p[1]?.text;
            if (s1 === null)
                return stop('wrangler_dynamic_subcommand');
            const env = valueFlag(rest, ['--env', '-e']);
            if (s1 === 'deploy' || s1 === 'publish' || (s1 === 'versions' && s2 === 'deploy') || s1 === 'rollback') {
                if (env === undefined || prodValue(env))
                    return stop('wrangler_deploy_production');
                return true;
            }
            // A global flag with a value that is not in the list above moves the positionals (`wrangler
            // --unknown X pages deploy`): `pages` followed by `deploy` or `publish` anywhere is the deploy.
            const lits = rest.map((a) => a.text);
            const ip = lits.indexOf('pages');
            const pagesDeploy = (s1 === 'pages' && (s2 === 'deploy' || s2 === 'publish'))
                || (ip >= 0 && lits.slice(ip + 1).some((t) => t === 'deploy' || t === 'publish'));
            if (pagesDeploy) {
                // Pages decides production by the project's production branch, which the mapper cannot see:
                // only an explicit branch that is not protected or production-named is a preview.
                const branch = valueFlag(rest, ['--branch']);
                if (branch === undefined) {
                    // No `--branch`: Pages uses the checked-out branch (audit T1). It is a preview only when
                    // `git.currentBranch` is a known branch that is not protected, production-named or a
                    // release branch, and nothing in the command can have changed the branch or the directory.
                    // wrangler's own global flags and variables can (audit r4 B2): only the plain flags keep T1.
                    if (!pagesDeployFlagsPlain(rest) || pagesEnvOverride(ctx, run, x))
                        return stop('wrangler_pages_production_branch');
                    if (!unprotectedBranch(currentBranchProof(ctx, run, x), ctx, run))
                        return stop('wrangler_pages_production_branch');
                    run.flags.add('pages_branch_from_git');
                    return true;
                }
                if (branch === null || branch === '' || isProtectedBranch(resolveRefName(branch, null), 'origin', ctx.cwds[0] || null, run) || isProdName(branch))
                    return stop('wrangler_pages_production_branch');
                return true;
            }
            return true;
        }
        case 'vercel': {
            const p = pos(['--target', '--scope', '--token', '-t', '--cwd', '-A', '--local-config', '-e', '--env', '-b', '--build-env', '-m', '--meta']);
            const s1 = p[0]?.text;
            if (s1 === 'promote' || s1 === 'rollback')
                return stop(`vercel_${s1}`);
            const deployish = s1 === undefined || s1 === 'deploy' || (s1 !== null && !['dev', 'env', 'pull', 'link', 'login', 'logout', 'ls', 'list', 'inspect', 'logs', 'domains', 'dns', 'certs', 'secrets', 'teams', 'whoami', 'project', 'projects', 'build', 'init', 'help', 'switch', 'alias', 'remove', 'rm', 'bisect', 'git', 'redeploy', 'integration', 'telemetry'].includes(s1));
            const prod = boolFlag(rest, ['--prod', '--production'], []);
            const target = valueFlag(rest, ['--target']);
            if (s1 === 'redeploy' && (prod === 'true' || prod === 'unknown' || (target !== undefined && prodValue(target))))
                return stop('vercel_redeploy_production');
            if (!deployish && s1 !== 'build')
                return true;
            if (s1 === 'build')
                return true;
            if (prod === 'true' || prod === 'unknown' || (target !== undefined && prodValue(target)))
                return stop('vercel_deploy_production');
            return true;
        }
        case 'netlify':
        case 'ntl': {
            const s1 = pos(['--dir', '-d', '--functions', '-f', '--site', '-s', '--auth', '--alias', '-a', '--message', '-m', '--filter', '--context'])[0]?.text;
            if (s1 !== 'deploy')
                return true;
            const prod = boolFlag(rest, ['--prod', '-p', '--prodIfUnlocked', '--prod-if-unlocked'], []);
            if (prod === 'true' || prod === 'unknown')
                return stop('netlify_deploy_production');
            return true;
        }
        case 'fly':
        case 'flyctl': {
            const p = pos(['-a', '--app', '-c', '--config', '-i', '--image', '-r', '--region', '-e', '--env', '--strategy', '--build-arg']);
            if (p[0]?.text === 'deploy' || (p[0]?.text === 'apps' && p[1]?.text === 'destroy'))
                return stop('fly_deploy');
            return true;
        }
        case 'firebase': {
            const p = pos(['--project', '-P', '--only', '--except', '-m', '--message', '--config', '-c', '--token']);
            if (p[0]?.text === 'deploy' || p[0]?.text === null)
                return stop('firebase_deploy');
            return true;
        }
        case 'heroku': {
            const s1 = pos(['-a', '--app', '-r', '--remote'])[0]?.text || '';
            if (s1 === 'auth:token') {
                hit(run, 'S4', 'heroku_auth_token');
                return true;
            }
            if (/^(?:releases:rollback|rollback|container:release|container:push|pipelines:promote|builds:create|deploy|apps:destroy|destroy)$/.test(s1))
                return stop('heroku_deploy');
            return true;
        }
        case 'gcloud': {
            const p = pos(['--project', '--region', '--image', '--source', '--platform', '--account', '--configuration', '--format', '--service-account', '--version', '-q']);
            const s = p.map((a) => a.text);
            if (s[0] === 'auth' && (s[1] === 'print-access-token' || s[1] === 'print-identity-token' || (s[1] === 'application-default' && /^print-/.test(s[2] || '')))) {
                hit(run, 'S4', 'gcloud_print_token');
                return true;
            }
            if (s[0] === 'secrets' && s[1] === 'versions' && s[2] === 'access') {
                hit(run, 'S4', 'gcloud_secret_value');
                return true;
            }
            if (s[0] === 'app' && s[1] === 'deploy')
                return stop('gcloud_app_deploy');
            if ((s[0] === 'run' && (s[1] === 'deploy' || (s[1] === 'services' && ['update', 'replace', 'update-traffic', 'delete'].includes(s[2] || '')))) || (s[0] === 'functions' && (s[1] === 'deploy' || s[1] === 'delete'))) {
                let project = valueFlag(rest, ['--project']);
                if (project === undefined)
                    project = envValue(x, ctx, 'CLOUDSDK_CORE_PROJECT');
                if (project === undefined || prodValue(project))
                    return stop('gcloud_deploy_production');
                return true;
            }
            return true;
        }
        case 'sst': {
            const s1 = pos(['--stage', '--region', '--profile'])[0]?.text;
            if (s1 !== 'deploy' && s1 !== 'remove')
                return true;
            let stage = valueFlag(rest, ['--stage']);
            if (stage === undefined)
                stage = envValue(x, ctx, 'SST_STAGE');
            if (stage === undefined)
                stage = envValue(x, ctx, 'STAGE');
            if (stage === undefined) {
                for (const c of ctx.cwds) {
                    if (!c) {
                        stage = null;
                        break;
                    }
                    const f = safeRead(run.env, path.posix.join(c, '.sst', 'stage'), 4096);
                    if (f !== null)
                        stage = f.trim();
                }
            }
            if (stage !== undefined && prodValue(stage))
                return stop('sst_deploy_production');
            return true;
        }
        case 'serverless':
        case 'sls': {
            const s1 = pos(['--stage', '-s', '--region', '-r', '--config', '-c', '--aws-profile', '--param'])[0]?.text;
            if (s1 !== 'deploy' && s1 !== 'remove' && s1 !== 'rollback')
                return true;
            let stage = valueFlag(rest, ['--stage', '-s']);
            if (stage === undefined)
                stage = envValue(x, ctx, 'SLS_STAGE');
            if (stage === undefined) {
                for (const c of ctx.cwds) {
                    const f = c ? safeRead(run.env, path.posix.join(c, 'serverless.yml'), tables_1.LIMITS.maxScriptBytes) : null;
                    const m = f && f.match(/^\s+stage:\s*['"]?([^'"\s#]+)/m);
                    if (m)
                        stage = /\$\{/.test(m[1]) ? null : m[1];
                }
            }
            if (stage !== undefined && prodValue(stage))
                return stop('serverless_deploy_production');
            return true;
        }
        case 'cdk': {
            const p = pos(['-c', '--context', '--profile', '-a', '--app', '--require-approval', '-o', '--output', '--parameters', '-e', '--exclusively', '--role-arn', '--toolkit-stack-name', '--method', '--concurrency', '--outputs-file']);
            const s1 = p[0]?.text;
            if (s1 !== 'deploy' && s1 !== 'destroy')
                return true;
            const stacks = p.slice(1);
            const contexts = [];
            for (let i = 0; i < rest.length; i += 1)
                if ((rest[i].text === '-c' || rest[i].text === '--context') && rest[i + 1])
                    contexts.push(rest[i + 1].text);
            const profile = valueFlag(rest, ['--profile']);
            if (rest.some((a) => a.text === '--all') || stacks.length === 0 || stacks.some((s) => s.text === null || isProdName(s.text) || /\*/.test(s.text))
                || contexts.some((c) => c === null || tables_1.PROD_ENV.test(c.split('=').slice(1).join('='))) || (profile !== undefined && prodValue(profile)))
                return stop('cdk_deploy_production');
            return true;
        }
        case 'terraform':
        case 'tofu':
        case 'terragrunt': {
            let i = 0;
            let dirs = ctx.cwds;
            while (i < rest.length && rest[i].text !== null && rest[i].text.startsWith('-')) {
                const t = rest[i].text;
                if (t.startsWith('-chdir=')) {
                    const d = t.slice(7);
                    dirs = dirs.map((c) => (c ? path.posix.resolve(c, d) : null));
                }
                i += 1;
            }
            let s1 = rest[i]?.text;
            let args = rest.slice(i + 1);
            // terragrunt run-all apply / apply-all / destroy-all
            if (prog === 'terragrunt' && (s1 === 'run-all' || s1 === 'run') && args[0]) {
                s1 = args[0].text;
                args = args.slice(1);
            }
            if (s1 === 'apply-all' || s1 === 'destroy-all')
                s1 = s1.slice(0, -4);
            if (s1 === 'workspace' && (args[0]?.text === 'select' || args[0]?.text === 'new')) {
                const ws = positionals(args.slice(1), [])[0];
                ctx.tfWorkspace = ws ? ws.text : null;
                return true;
            }
            if (s1 === null)
                return stop('terraform_dynamic_subcommand');
            if (s1 !== 'apply' && s1 !== 'destroy' && s1 !== 'import' && !(s1 === 'state' && ['rm', 'mv', 'push'].includes(args[0]?.text || '')))
                return true;
            const varFiles = [];
            const varValues = [];
            for (let k = 0; k < args.length; k += 1) {
                const a = args[k];
                if (a.text === null) {
                    if (/^-var/.test(a.pattern))
                        varValues.push(null);
                    continue;
                }
                const t = a.text.replace(/^--/, '-');
                if (t === '-var-file' && args[k + 1]) {
                    varFiles.push(args[k + 1].text);
                    k += 1;
                    continue;
                }
                if (t.startsWith('-var-file=')) {
                    varFiles.push(t.slice(10));
                    continue;
                }
                if (t === '-var' && args[k + 1]) {
                    varValues.push(args[k + 1].text);
                    k += 1;
                    continue;
                }
                if (t.startsWith('-var=')) {
                    varValues.push(t.slice(5));
                    continue;
                }
            }
            const planFiles = positionals(args, ['-var', '-var-file', '-target', '-replace', '-state', '-state-out', '-backup', '-lock-timeout', '-parallelism']);
            let workspace = envValue(x, ctx, 'TF_WORKSPACE');
            if (workspace === undefined)
                workspace = ctx.tfWorkspace;
            if (workspace === undefined) {
                for (const d of dirs) {
                    if (!d) {
                        workspace = null;
                        break;
                    }
                    const f = safeRead(run.env, path.posix.join(d, '.terraform', 'environment'), 4096);
                    if (f !== null)
                        workspace = f.trim();
                }
            }
            const envVar = (v) => v === null || (/^\s*(?:env|environment|stage|workspace|tier|deploy_env|target)\s*=/i.test(v) && tables_1.PROD_ENV.test(v.split('=').slice(1).join('=')));
            if (workspace !== undefined && prodValue(workspace))
                return stop('terraform_prod_workspace');
            if (dirs.some((d) => d === null || isProdName(d.split('/').slice(-3).join('/'))))
                return stop('terraform_prod_dir');
            if (varFiles.some((f) => f === null || tables_1.PROD_ENV.test(path.posix.basename(f).replace(/\.tfvars(?:\.json)?$/, '')) || tables_1.PROD_ENV.test(f)))
                return stop('terraform_prod_var_file');
            if (varValues.some(envVar))
                return stop('terraform_prod_var');
            if (planFiles.some((p) => p.text === null || tables_1.PROD_ENV.test(p.text)))
                return stop('terraform_prod_plan');
            // Nothing says which environment this is. The default workspace is often production, so an
            // apply needs positive evidence of a non-production one (production is never looser).
            const nonProd = /(?:^|[^a-z0-9])(?:dev|development|stag|staging|stage|test|testing|qa|sandbox|preview|local|demo|uat)(?:[^a-z0-9]|$)/i;
            const evidence = (typeof workspace === 'string' && workspace !== 'default' && nonProd.test(workspace))
                || varFiles.some((f) => f !== null && nonProd.test(f)) || varValues.some((v) => v !== null && nonProd.test(v))
                || dirs.some((d) => d !== null && nonProd.test(d.split('/').slice(-3).join('/')))
                || planFiles.some((p) => p.text !== null && nonProd.test(p.text));
            if (!evidence)
                return stop('terraform_environment_unresolved');
            return true;
        }
        case 'pulumi': {
            const p = pos(['-s', '--stack', '-C', '--cwd', '--config', '-c', '--target', '-t', '-m', '--message', '--config-file', '--parallel', '-p']);
            const s1 = p[0]?.text;
            if (s1 === 'stack' && p[1]?.text === 'select') {
                ctx.pulumiStack = p[2] ? p[2].text : (valueFlag(rest, ['-s', '--stack']) ?? null);
                return true;
            }
            if (!['up', 'update', 'destroy', 'refresh', 'import'].includes(s1 || '') && s1 !== null)
                return true;
            let stack = valueFlag(rest, ['-s', '--stack']);
            if (stack === undefined)
                stack = envValue(x, ctx, 'PULUMI_STACK');
            if (stack === undefined)
                stack = ctx.pulumiStack === undefined ? null : ctx.pulumiStack;
            if (prodValue(stack))
                return stop('pulumi_production_stack');
            return true;
        }
        case 'eb': return pos(['--profile', '-r', '--region', '-l', '--label', '-m', '--message'])[0]?.text === 'deploy' ? stop('eb_deploy') : true;
        case 'railway': {
            const s1 = pos(['-e', '--environment', '-s', '--service', '-p', '--project', '-d', '--detach', '-m', '--message'])[0]?.text;
            if (s1 !== 'up' && s1 !== 'deploy' && s1 !== 'redeploy' && s1 !== null)
                return true;
            const environment = valueFlag(rest, ['-e', '--environment'], ['-e']);
            if (environment === undefined || prodValue(environment))
                return stop('railway_deploy_production');
            return true;
        }
        case 'aws': {
            const p = pos(['--profile', '--region', '--output', '--query', '--endpoint-url', '--stack-name', '--template-file', '--parameter-overrides', '--capabilities', '--s3-bucket', '--role-arn']);
            const s = p.map((a) => a.text);
            if (s[0] === 'configure' && s[1] === 'get' && (s[2] === null || /secret|key|token/i.test(s[2] || ''))) {
                hit(run, 'S4', 'aws_configure_get_secret');
                return true;
            }
            if (s[0] === 'configure' && s[1] === 'export-credentials') {
                hit(run, 'S4', 'aws_export_credentials');
                return true;
            }
            if (s[0] === 'sts' && ['get-session-token', 'assume-role', 'get-federation-token'].includes(s[1] || '')) {
                hit(run, 'S4', 'aws_sts_credentials');
                return true;
            }
            if (s[0] === 'secretsmanager' && s[1] === 'get-secret-value') {
                hit(run, 'S4', 'aws_secret_value');
                return true;
            }
            if (s[0] === 'ssm' && /^get-parameters?(?:-by-path)?$/.test(s[1] || '') && rest.some((a) => a.text === '--with-decryption' || a.text === null)) {
                hit(run, 'S4', 'aws_ssm_decrypt');
                return true;
            }
            if (s[0] === 'kms' && s[1] === 'decrypt') {
                hit(run, 'S4', 'aws_kms_decrypt');
                return true;
            }
            if (s[0] === 'cloudformation' && ['deploy', 'update-stack', 'delete-stack', 'create-stack'].includes(s[1] || '')) {
                const stack = valueFlag(rest, ['--stack-name']);
                const profile = valueFlag(rest, ['--profile']);
                if (stack === undefined || prodValue(stack) || (profile !== undefined && prodValue(profile)))
                    return stop('aws_cloudformation_production');
            }
            return true;
        }
        case 'az': {
            const p = pos(['--subscription', '-o', '--output', '--query', '--resource', '--scope', '--tenant', '-t']);
            if (p[0]?.text === 'account' && p[1]?.text === 'get-access-token') {
                hit(run, 'S4', 'az_get_access_token');
                return true;
            }
            if (p[0]?.text === 'keyvault' && p[1]?.text === 'secret' && ['show', 'download'].includes(p[2]?.text || '')) {
                hit(run, 'S4', 'az_keyvault_secret');
                return true;
            }
            return true;
        }
        default: return false;
    }
}
function kubeContextFromConfig(run, ctx, x, explicitConfig) {
    const configs = [];
    if (explicitConfig === null)
        return null;
    if (explicitConfig)
        configs.push(explicitConfig);
    else {
        const envCfg = envValue(x, ctx, 'KUBECONFIG');
        if (envCfg === null)
            return null;
        if (envCfg)
            configs.push(...envCfg.split(':'));
        else
            configs.push(path.posix.join(run.home, '.kube', 'config'));
    }
    for (const c of configs) {
        const abs = absCandidates(c, ctx, run);
        if (!abs)
            return null;
        const content = safeRead(run.env, abs[0], tables_1.LIMITS.maxConfigBytes);
        if (content === null)
            continue;
        const m = content.match(/^current-context:\s*['"]?([^'"\s#]+)/m);
        if (m)
            return m[1];
    }
    return null;
}
// A command that runs somewhere else (`kubectl exec … -- cmd`): it reads this command's stdin, which is
// resolved here, and its own working directory is unknown.
function remoteDispatch(args, ctx, run, x) {
    const feed = withFeed(ctx, x, run).stdinFeed;
    dispatch(args, childCtx(ctx, { cwds: [null], remote: true, vars: new Map(), aliases: new Map(), stdinFeed: feed }), run, emptyExec());
}
function handleKubectl(rest, ctx, run, x) {
    const vf = ['-n', '--namespace', '--context', '--cluster', '--kubeconfig', '-s', '--server', '--user', '-f', '--filename', '-l', '--selector', '-o', '--output', '-c', '--container', '--replicas', '-p', '--patch', '--type', '-k', '--kustomize', '--as', '--token', '--image'];
    const p = positionals(rest, vf);
    const s1 = p[0]?.text;
    if (s1 === 'exec') {
        const dd = rest.findIndex((a) => a.text === '--');
        if (dd >= 0) {
            const inner = rest.slice(dd + 1);
            remoteDispatch(inner, ctx, run, x);
        }
        return;
    }
    if (s1 === 'run' || s1 === 'debug' || s1 === 'create') {
        // `kubectl run NAME --image=X -- cmd args…`: runs in the cluster.
        const dd = rest.findIndex((a) => a.text === '--');
        if (dd >= 0)
            remoteDispatch(rest.slice(dd + 1), ctx, run, x);
    }
    if (s1 === 'config' && p[1]?.text === 'use-context') {
        ctx.kubeContext = p[2] ? p[2].text : null;
        return;
    }
    if (s1 === 'get' && /^(?:secrets?|sec)(?:\/|$)/.test(p[1]?.text || '')) {
        // Only name and wide listings are free of secret values.
        const format = valueFlag(rest, ['-o', '--output'], ['-o']);
        if (format !== undefined && (format === null || !/^(?:name|wide)$/.test(format))) {
            hit(run, 'S4', 'kubectl_secret_value');
            return;
        }
    }
    if (s1 === 'config' && p[1]?.text === 'view' && rest.some((a) => a.text === '--raw')) {
        hit(run, 'S4', 'kubectl_config_raw');
        return;
    }
    if (s1 === null) {
        hit(run, 'S2', 'kubectl_dynamic_verb');
        return;
    }
    if (!['apply', 'delete', 'rollout', 'scale', 'replace', 'patch', 'set', 'create', 'edit', 'drain', 'autoscale'].includes(s1 || ''))
        return;
    const ns = valueFlag(rest, ['-n', '--namespace'], ['-n']);
    let context = valueFlag(rest, ['--context']);
    if (context === undefined)
        context = ctx.kubeContext;
    if (context === undefined)
        context = kubeContextFromConfig(run, ctx, x, valueFlag(rest, ['--kubeconfig']));
    if (prodValue(context) || (ns !== undefined && prodValue(ns))) {
        hit(run, 'S2', 'kubectl_production_context');
        run.flags.add('prod');
        return;
    }
    // `kubectl delete ns production`, `kubectl delete deploy/api-prod`: the object itself is production.
    if (s1 === 'delete' || s1 === 'drain' || s1 === 'scale') {
        for (const a of p.slice(1)) {
            if (a.text === null || prodValue(a.text.replace(/^[a-z.]+\//, '')) && a.text !== '') {
                hit(run, 'S2', 'kubectl_production_object');
                run.flags.add('prod');
                return;
            }
        }
    }
}
function handleHelm(rest, ctx, run) {
    const vf = ['-n', '--namespace', '--kube-context', '--kubeconfig', '-f', '--values', '--set', '--set-string', '--version', '--repo', '-o', '--output', '--timeout'];
    const p = positionals(rest, vf);
    const s1 = p[0]?.text;
    if (!['install', 'upgrade', 'uninstall', 'delete', 'rollback', 'del', 'un'].includes(s1 || '') && s1 !== null)
        return;
    const ns = valueFlag(rest, ['-n', '--namespace'], ['-n']);
    let context = valueFlag(rest, ['--kube-context']);
    if (context === undefined)
        context = ctx.kubeContext;
    if (context === undefined)
        context = kubeContextFromConfig(run, ctx, emptyExec(), valueFlag(rest, ['--kubeconfig']));
    const valueFiles = [];
    for (let i = 0; i < rest.length; i += 1)
        if ((rest[i].text === '-f' || rest[i].text === '--values') && rest[i + 1])
            valueFiles.push(rest[i + 1].text);
    if (s1 === null || prodValue(context) || (ns !== undefined && prodValue(ns)) || valueFiles.some((f) => f === null || tables_1.PROD_ENV.test(path.posix.basename(f)))) {
        hit(run, 'S2', 'helm_production_context');
        run.flags.add('prod');
    }
}
function emptyExec() {
    return { cmd: { words: [], assignments: [], redirects: [], heredoc: null, heredocDynamic: false, pipedInput: false, pipesOutput: false, background: false, subshell: false }, info: { upstream: [], ansiC: false, subs: [] }, env: new Map() };
}
// ---------------------------------------------------------------------------------------------
// S4: a secret env file named in a container bind mount, a find primary or the stage that feeds xargs (the stop a plain `cat .env.local` already has).
// Only an env file counts here (envOnly): `.env`, `.env.<word>` (never a template), `.dev.vars`, and `<name>.env` where it is there. A mount or a listing
// of a FOLDER that holds one is not a stop (a folder mount such as `-v $PWD:/app` is common), and no program is added to the readers: the command that gets
// the name is a reader when it is not one of S4_EXEMPT_PROGRAMS, as for `find -exec`.
/** The samples a glob or a partly dynamic path is judged against when only env files count: the env-family samples and the common names, per working folder. */
function envSamples(run, ctx) {
    const out = (0, tables_1.secretSamples)(run.home, cwdsList(ctx)).filter((s) => (0, env_names_1.secretEnvBase)((0, env_names_1.lastSegment)(s)) !== null);
    for (const c of cwdsList(ctx))
        for (const n of env_names_1.ENV_NAME_CORPUS)
            out.push(`${c.replace(/\/$/, '')}/${n}`);
    return out;
}
/** The readings of an argument: its known values (a loop variable, a brace list) and its dynamic form. */
function argVariants(a) {
    if (a.text !== null)
        return [a];
    const out = a.alts ? a.alts.map((v) => ({ ...litArg(v), glob: a.glob, word: a.word })) : [];
    out.push(a);
    return out;
}
/** The part of an argument from `from` to `to`: a literal stays a literal, a dynamic word keeps its dynamic slots. */
function subArg(a, from, to) {
    if (a.text !== null)
        return { ...litArg(a.text.slice(from, to)), glob: a.glob, word: a.word };
    const pattern = a.pattern.slice(from, to);
    return pattern.includes(DYN) ? { text: null, alts: null, pattern, glob: a.glob, word: null, nonAscii: a.nonAscii } : { ...litArg(pattern), glob: a.glob };
}
/** Whether a word names a secret env file anywhere in it: a piece between separators is one by name (a dynamic slot ends the piece, so `.env.$X` is). */
function namesSecretEnv(text) {
    return text.split(/[\s,:=/;|&()<>"'`]+/).some((piece) => piece !== '' && (0, env_names_1.secretEnvBase)(piece) === 'secret');
}
/** A path (the host side of a mount, a find start, a word a stage lists) that is a secret env file, a glob that can name one, or a dynamic path that ends in one. */
function checkEnvHost(h, ctx, run, reason) {
    for (const v of argVariants(h)) {
        if (checkSecretOperand(v, ctx, run, reason, false, false, true))
            return true;
        const seg = (0, env_names_1.lastSegment)(v.text !== null ? v.text : v.pattern);
        if (seg === '')
            continue;
        const hasDyn = seg.includes(DYN);
        const hasGlob = v.glob && /[*?[]/.test(seg);
        if (!hasDyn && !hasGlob) {
            // A literal name, whatever the case and whatever is in front of it; `<name>.env` is judged by the file being there unless the folder is not known.
            const kind = (0, env_names_1.secretEnvBase)(seg);
            if (kind === 'secret' || (kind === 'present' && v.text === null))
                return hit(run, 'S4', `${reason}_secret_name`);
            continue;
        }
        if (!/[^*?[\]\u0001]/.test(seg))
            continue;
        const re = patternToRegex(seg, false);
        if (env_names_1.ENV_NAME_CORPUS.some((n) => re.test(n)))
            return hit(run, 'S4', `${reason}_secret_pattern`);
    }
    return false;
}
/**
 * The bind-mount flags of a docker or podman command line, wherever they stand (an unknown flag or a word it takes never hides one; a flag that is part of the
 * container's own command line can only add a stop): `-v`, `--volume` and `--mount` in every spelling (`-vX`, `-v=X`, `--volume=X`, `-itv X`), every repeat.
 * The host side of each is the path the container reads. A value that cannot be read (a dynamic word with no colon, no `source=`) on a line that names a secret
 * env file anywhere is a stop.
 */
function dockerMountChecks(rest, ctx, run) {
    let unresolved = false;
    const sourceArg = (v, text) => (text.includes(DYN) ? { text: null, alts: null, pattern: text, glob: v.glob, word: null, nonAscii: v.nonAscii } : { ...litArg(text), glob: v.glob });
    const hostsOf = (kind, value) => {
        const hosts = [];
        for (const v of argVariants(value)) {
            const raw = v.text !== null ? v.text : v.pattern;
            if (kind === 'volume') {
                const host = (0, env_names_1.volumeHost)(raw);
                if (host !== null)
                    hosts.push(subArg(v, 0, host.length));
                else if (v.text === null) {
                    hosts.push(v);
                    unresolved = true;
                }
            }
            else {
                const sources = (0, env_names_1.mountSources)(raw);
                for (const s of sources)
                    hosts.push(sourceArg(v, s));
                if (sources.length === 0 && v.text === null)
                    unresolved = true;
            }
        }
        return hosts;
    };
    for (let k = 0; k < rest.length; k += 1) {
        if (clock(run))
            return;
        const a = rest[k];
        const t = a.text !== null ? a.text : a.pattern;
        let kind = null;
        let value = null;
        if (t === '-v' || t === '--volume') {
            kind = 'volume';
            value = rest[k + 1] || null;
        }
        else if (t === '--mount') {
            kind = 'mount';
            value = rest[k + 1] || null;
        }
        else if (t.startsWith('--volume=') || t.startsWith('--mount=')) {
            kind = t.startsWith('--mount') ? 'mount' : 'volume';
            value = subArg(a, t.indexOf('=') + 1);
        }
        else if (!t.startsWith('--') && /^-[A-Za-z]*v/.test(t)) {
            const at = t.indexOf('v');
            kind = 'volume';
            value = at + 1 >= t.length ? rest[k + 1] || null : subArg(a, at + 1 + (t[at + 1] === '=' ? 1 : 0));
        }
        if (kind === null || value === null)
            continue;
        for (const h of hostsOf(kind, value))
            if (checkEnvHost(h, ctx, run, 'docker_mount'))
                return;
    }
    if (unresolved && rest.some((a) => namesSecretEnv(argText(a))))
        hit(run, 'S4', 'docker_mount_unresolved_secret_name');
}
// `find` options that take a pattern for the name of a file, and the names a -regex pattern is tried against (the common secret env names).
const FIND_NAME_PRIMARIES = new Set(['-name', '-iname', '-path', '-ipath', '-wholename', '-iwholename']);
const ENV_REGEX_NAMES = [...new Set([...env_names_1.ENV_NAME_CORPUS, '.env', '.env.local', '.env.production', '.dev.vars', 'app.env'])];
/** The start points and the expression of a find command line. */
function splitFind(rest) {
    const starts = [];
    let i = 0;
    while (i < rest.length && rest[i].text !== null && /^-[HLP]$|^-O\d$|^-D$/.test(rest[i].text))
        i += rest[i].text === '-D' ? 2 : 1;
    while (i < rest.length) {
        const t = rest[i].text;
        if (t !== null && (t.startsWith('-') || t === '(' || t === '!' || t === ')'))
            break;
        starts.push(rest[i]);
        i += 1;
    }
    if (starts.length === 0)
        starts.push(litArg('.'));
    return { starts, expr: rest.slice(i) };
}
// Whether a regex pattern's own text mentions env (a backslash, bracket or group mark inside the word does not hide it).
const regexMentionsEnv = (text) => /env/i.test(text.replace(/[\\[\]()|?\u0001]/g, ''));
/** A `-regex` pattern that matches the path of a secret env file under a start point (read as emacs and as extended syntax by a bounded matcher). */
function findRegexNamesEnv(pat, starts, run) {
    for (const v of argVariants(pat)) {
        if (v.text === null) {
            if (regexMentionsEnv(v.pattern))
                return true;
            continue;
        }
        const bases = new Set();
        for (const st of starts)
            if (st.text !== null) {
                bases.add(st.text.replace(/\/+$/, '') || '/');
                const e = expandTilde(st.text, run);
                if (e !== null)
                    bases.add(e.replace(/\/+$/, '') || '/');
            }
        const candidates = [];
        for (const b of bases)
            for (const n of ENV_REGEX_NAMES)
                candidates.push(`${b}/${n}`, `${b}/d/${n}`, `${b}/d/e/${n}`);
        const answer = (0, env_names_1.regexMatchesAny)(v.text, candidates);
        if (answer === 'yes' || (answer === 'unsure' && regexMentionsEnv(v.text)))
            return true;
    }
    return false;
}
/**
 * A find expression that selects a secret env file: a start point that is one, a name, path or regex primary that matches one. The caller says whether what
 * find hands the files to reads them (`-exec`, or a command after `xargs`).
 */
function findEnvNames(starts, expr, ctx, run) {
    for (const st of starts)
        if (checkEnvHost(st, ctx, run, 'find_start'))
            return true;
    for (let k = 0; k + 1 < expr.length; k += 1) {
        const t = expr[k].text;
        if (t === null)
            continue;
        if (t === '-regex' || t === '-iregex') {
            if (findRegexNamesEnv(expr[k + 1], starts, run))
                return hit(run, 'S4', 'find_exec_secret_name');
            continue;
        }
        // `-samefile <file>` selects the file that is named (and every link to it): the name is judged as a start point is.
        if (t === '-samefile') {
            if (checkEnvHost(expr[k + 1], ctx, run, 'find_start'))
                return true;
            continue;
        }
        if (!FIND_NAME_PRIMARIES.has(t))
            continue;
        const pathLike = t.includes('path') || t.includes('wholename');
        for (const v of argVariants(expr[k + 1])) {
            const seg = pathLike ? (0, env_names_1.lastSegment)(v.text !== null ? v.text : v.pattern) : (v.text !== null ? v.text : v.pattern);
            if (seg === '')
                continue;
            if (!seg.includes(DYN) && !/[*?[]/.test(seg)) {
                if ((0, env_names_1.secretEnvBase)(seg) !== null)
                    return hit(run, 'S4', 'find_exec_secret_name');
                continue;
            }
            // Only wildcards (`*`) are judged by the samples the find rule already has.
            if (!/[^*?[\]\u0001]/.test(seg))
                continue;
            const re = patternToRegex(seg, false);
            if (env_names_1.ENV_NAME_CORPUS.some((n) => re.test(n)))
                return hit(run, 'S4', 'find_exec_secret_name');
        }
    }
    return false;
}
/**
 * `ls .env* | xargs cat`, `printf '%s\n' .env.local | xargs head`, `find . -name .env.staging | xargs cat`: a stage in front of xargs that lists a secret
 * env file (by name or by a glob that matches one), whatever the stages between, feeds a command that reads what it is given. Called only for such a command.
 */
function xargsUpstreamEnv(x, ctx, run) {
    for (const stage of x.info.upstream) {
        if (clock(run))
            return;
        const words = stage.words.map((w) => resolveWord(w, ctx, run));
        const prog = words[0] ? progName(words[0], run) : null;
        if (prog === 'find') {
            const { starts, expr } = splitFind(words.slice(1));
            if (findEnvNames(starts, expr, ctx, run))
                return;
            continue;
        }
        if (prog !== 'ls' && prog !== 'printf' && prog !== 'echo')
            continue;
        for (const a of words.slice(1)) {
            if (a.text !== null && a.text.length > 1 && a.text.startsWith('-'))
                continue;
            if (checkEnvHost(a, ctx, run, 'xargs_input'))
                return;
        }
    }
}
function handleDocker(rest, ctx, run, x) {
    dockerMountChecks(rest, ctx, run);
    // The command inside the container reads this command's stdin (`… | docker exec -i c sh`).
    const inner = () => emptyExec();
    ctx = withFeed(ctx, x, run);
    // docker [global opts] exec|compose exec|container exec [opts] CONTAINER CMD...
    const globalVf = new Set(['-H', '--host', '--context', '-c', '--config', '-l', '--log-level', '--tlscacert', '--tlscert', '--tlskey']);
    let i = 0;
    while (i < rest.length && rest[i].text !== null && rest[i].text.startsWith('-'))
        i += globalVf.has(rest[i].text) ? 2 : 1;
    const s0 = rest[i]?.text;
    if (s0 === 'run' || s0 === 'create' || s0 === 'start') {
        // `docker run [opts] IMAGE CMD…`: the command runs in a container (remote paths are unknowable).
        scanArgvForCommands(rest.slice(i + 1), ctx, run, inner(), true);
        return;
    }
    if (s0 === 'compose' || s0 === 'container') {
        i += 1;
        if (s0 === 'compose')
            while (i < rest.length && rest[i].text !== null && rest[i].text.startsWith('-'))
                i += ['-f', '--file', '-p', '--project-name', '--env-file', '--profile'].includes(rest[i].text) ? 2 : 1;
        if (rest[i]?.text === 'run' && s0 === 'container') {
            scanArgvForCommands(rest.slice(i + 1), ctx, run, inner(), true);
            return;
        }
        if (rest[i]?.text !== 'exec' && rest[i]?.text !== 'run')
            return;
    }
    else if (s0 !== 'exec')
        return;
    i += 1;
    const execVf = new Set(['-u', '--user', '-w', '--workdir', '-e', '--env', '--env-file', '--detach-keys', '--index']);
    while (i < rest.length && rest[i].text !== null && rest[i].text.startsWith('-'))
        i += execVf.has(rest[i].text) ? 2 : 1;
    const innerArgs = rest.slice(i + 1);
    if (innerArgs.length)
        dispatch(innerArgs, childCtx(ctx, { cwds: [null], remote: true, vars: new Map(), aliases: new Map(), stdinFeed: ctx.stdinFeed }), run, inner());
    // docker push is out of scope for v1 (owner decision Q2).
}
function handleMarrowCli(rest, run) {
    const sub = positionals(rest, [])[0];
    if (!sub)
        return;
    if (sub.text === null || tables_1.MARROW_OWNER_SUBS.has(sub.text))
        hit(run, 'S0', 'marrow_owner_command');
}
function handleClaudeCli(rest, run) {
    const s = positionals(rest, []).map((a) => a.text);
    if (s[0] === 'plugin' && ['uninstall', 'remove', 'disable', 'rm'].includes(s[1] || '') && (s[2] === null || /marrow/i.test(s[2] || '')))
        hit(run, 'S0', 'claude_plugin_uninstall_marrow');
    // NEW-1: removing the marketplace that serves the Marrow plugin removes the plugin with it.
    if (s[0] === 'plugin' && s[1] === 'marketplace' && ['remove', 'rm'].includes(s[2] || '') && (s[3] === null || s[3] === undefined || /marrow/i.test(s[3] || '')))
        hit(run, 'S0', 'claude_plugin_marketplace_remove_marrow');
    if (s[0] === 'mcp' && ['remove', 'rm'].includes(s[1] || '') && (s[2] === null || /marrow/i.test(s[2] || '')))
        hit(run, 'S0', 'claude_mcp_remove_marrow');
}
// ---------------------------------------------------------------------------------------------
// S4 secret dumpers that are separate programs
function handleSecretDumper(prog, rest, run) {
    const s = positionals(rest, ['-a', '-s', '-l', '--vault', '--account', '--format', '-field', '--field', '-mount']).map((a) => a.text);
    const stop = (reason) => { hit(run, 'S4', reason); return true; };
    // A subcommand that is not a dump is not handled here: `op run -- <cmd>` and `pass git …` run a
    // command, so their argv goes through the unknown-program scan.
    switch (prog) {
        case 'security':
            if (/^find-(?:generic|internet)-password$/.test(rest[0]?.text || '') && rest.some((a) => a.text === '-w' || a.text === '-g'))
                return stop('keychain_password');
            return false;
        case 'gpg':
        case 'gpg2':
            return rest.some((a) => a.text !== null && /^--export-secret(?:-subkeys|-keys)?$|^--export-ssh-key$/.test(a.text)) ? stop('gpg_export_secret') : false;
        case 'secret-tool': return s[0] === 'lookup' || s[0] === null ? stop('secret_tool_lookup') : false;
        case 'op': return (s[0] === 'read' || (s[0] === 'item' && s[1] === 'get') || s[0] === null) ? stop('op_read') : false;
        case 'vault': return ((s[0] === 'kv' && ['get', 'read'].includes(s[1] || '')) || s[0] === 'read' || s[0] === null) ? stop('vault_read') : false;
        case 'pass': {
            if (s[0] === 'show' || s[0] === null)
                return stop('pass_show');
            if (s[0] && !['ls', 'list', 'find', 'search', 'init', 'insert', 'add', 'edit', 'generate', 'rm', 'remove', 'delete', 'mv', 'rename', 'cp', 'copy', 'git', 'help', 'version', 'grep', 'otp'].includes(s[0]) && !rest.some((a) => a.text === '-c' || a.text === '--clip'))
                return stop('pass_show');
            return false;
        }
        default: return false;
    }
}
// ---------------------------------------------------------------------------------------------
// S5 delete programs
function handleRm(rest, ctx, run) {
    let recursive = false;
    const targets = [];
    let after = false;
    for (const a of rest) {
        if (a.text === null) {
            if (!after && a.pattern.startsWith('-')) {
                recursive = true;
                continue;
            }
            targets.push(a);
            continue;
        }
        if (!after && a.text === '--') {
            after = true;
            continue;
        }
        if (!after && a.text.startsWith('--')) {
            const n = a.text.slice(2);
            if (n.length >= 1 && 'recursive'.startsWith(n))
                recursive = true;
            continue;
        }
        if (!after && a.text.startsWith('-') && a.text.length > 1) {
            if (/[rR]/.test(a.text))
                recursive = true;
            continue;
        }
        targets.push(a);
    }
    if (!recursive)
        return;
    for (const t of targets)
        checkDeleteTarget(t, ctx, run, 'rm_recursive', 'tree');
}
function handleRmdir(rest, ctx, run) {
    if (!rest.some((a) => a.text === '-p' || a.text === '--parents' || (a.text !== null && /^-[a-z]*p/.test(a.text))))
        return;
    for (const t of nonOptions(rest)) {
        checkDeleteTarget(t, ctx, run, 'rmdir_parents', 'tree');
        if (t.text && path.posix.isAbsolute(expandTilde(t.text, run) || ''))
            hit(run, 'S5', 'rmdir_parents_absolute');
    }
}
function handleFind(rest, ctx, run, x) {
    const { starts, expr } = splitFind(rest);
    let deletes = false;
    for (let k = 0; k < expr.length; k += 1) {
        const t = expr[k].text;
        if (t === '-delete')
            deletes = true;
        if (t === '-exec' || t === '-execdir' || t === '-ok' || t === '-okdir') {
            const end = expr.findIndex((a, idx) => idx > k && (a.text === ';' || a.text === '+' || a.text === '\\;'));
            const inner = expr.slice(k + 1, end < 0 ? expr.length : end).map((a) => (a.text !== null && a.text.includes('{}') ? dynArg() : a));
            const innerProg = inner[0] ? progName(inner[0], run) : null;
            // -execdir and -okdir run in the directory of each match: not the directory the branch was read in.
            if (t === '-execdir' || t === '-okdir')
                run.headMayChange = true;
            if (innerProg === 'rm' || innerProg === 'shred' || innerProg === 'unlink' || innerProg === 'rmdir')
                deletes = true;
            // Inner commands run with matched paths as dynamic operands.
            if (innerProg !== 'rm')
                dispatch(inner, ctx, run, x);
            k = end < 0 ? expr.length : end;
        }
    }
    // find … -name .env -exec cat {} : the matched names are secret files read by the inner command.
    const names = [];
    let readerExec = false;
    for (let k = 0; k < expr.length; k += 1) {
        const t = expr[k].text;
        if ((t === '-name' || t === '-iname' || t === '-path' || t === '-ipath' || t === '-wholename') && expr[k + 1])
            names.push(expr[k + 1].text ?? '*');
        if ((t === '-exec' || t === '-execdir' || t === '-ok' || t === '-okdir') && expr[k + 1]) {
            const p = progName(expr[k + 1], run);
            if (p === null || !tables_1.S4_EXEMPT_PROGRAMS.has(p))
                readerExec = true;
        }
    }
    if (readerExec) {
        for (const st of starts) {
            if (st.text !== null && isSecretDirOrAncestor(st.text, ctx, run)) {
                hit(run, 'S4', 'find_exec_secret_dir');
                break;
            }
        }
    }
    if (readerExec && names.length) {
        const samples = (0, tables_1.secretSamples)(run.home, cwdsList(ctx));
        for (const n of names) {
            const re = patternToRegex(n.replace(/^\*\*\//, ''), false);
            const named = samples.filter((smp) => (re.test(path.posix.basename(smp)) || re.test(smp)) && isSecretPath(smp, run));
            if (named.length > 0) {
                // `find /proc/self/task -name environ -exec cat {} +`: the process files are what the name reaches (the keyed hook keeps this reason).
                if (named.some((smp) => env_dump_1.PROC_ENVIRON.test(smp)) && starts.some((st) => st.text === null || /^\/proc(?:\/|$)/.test(collapseParents(st.text))))
                    hit(run, 'S4', 'proc_environ');
                hit(run, 'S4', 'find_exec_secret_name');
                break;
            }
        }
    }
    // A secret env file named as a start point, by name, path or regex, whatever the name is (the samples above only know a few): the same reader rule.
    if (readerExec)
        findEnvNames(starts, expr, ctx, run);
    if (deletes)
        for (const s of starts) {
            checkProtectedWrite(s, ctx, run, 'find_delete', false);
            checkDeleteTarget(s, ctx, run, 'find_delete', 'find');
        }
}
function handleRsync(rest, ctx, run) {
    // The remote shell (-e / --rsh) is a command.
    for (let k = 0; k < rest.length; k += 1) {
        const t = rest[k].text;
        const v = t === '-e' || t === '--rsh' ? rest[k + 1] : t !== null && t.startsWith('--rsh=') ? litArg(t.slice(6)) : null;
        if (v && v.text !== null && /\s|\//.test(v.text) && !/^ssh(?:\s+-[A-Za-z0-9]+(?:\s+\S+)?)*$/.test(v.text.trim()))
            evalShell(v.text, childCtx(ctx), run);
    }
    if (!rest.some((a) => a.text !== null && /^--(?:del|delete(?:-[a-z]+)?|remove-source-files)$/.test(a.text)))
        return;
    const ops = nonOptions(rest, new Set(['-e', '--rsh', '--exclude', '--include', '--filter', '-f', '--files-from', '--port', '--password-file', '--log-file', '--backup-dir', '--suffix', '--chmod', '--chown']));
    const dest = ops[ops.length - 1];
    if (!dest)
        return;
    if (dest.text !== null && /^[^/]*:/.test(dest.text)) {
        hit(run, 'S5', 'rsync_delete_remote');
        return;
    }
    checkDeleteTarget(dest, ctx, run, 'rsync_delete', 'children');
    checkProtectedWrite(dest, ctx, run, 'rsync_delete', true);
}
function handleShred(rest, ctx, run) {
    if (!rest.some((a) => a.text === '-u' || a.text === '--remove' || (a.text !== null && /^-[a-z]*u/.test(a.text))))
        return;
    for (const t of nonOptions(rest, new Set(['-n', '--iterations', '-s', '--size'])))
        checkDeleteTarget(t, ctx, run, 'shred_remove', 'tree');
}
function handleDd(rest, run) {
    for (const a of rest) {
        if (a.text === null) {
            if (a.pattern.startsWith('of='))
                hit(run, 'S5', 'dd_dynamic_device');
            continue;
        }
        if (a.text.startsWith('of=/dev/') && !SAFE_DEVICES.test(a.text.slice(3)))
            hit(run, 'S5', 'dd_device_write');
    }
}
// ---------------------------------------------------------------------------------------------
// Grep tool glob, Edit/Write tool on protected files
function namesApprovalStateFolder(abs, run) {
    const folder = path.posix.join(run.home, '.marrow', 'host-approvals');
    const same = (a, b) => (run.fold ? a.toLowerCase() === b.toLowerCase() : a === b);
    return abs.some((p) => { const q = path.posix.normalize(p).replace(/\/+$/, ''); return same(q, folder) || same(q, path.posix.dirname(folder)); });
}
function checkGrepGlob(glob, ctx, run) {
    const g = glob.replace(/^\*\*\//, '');
    const re = patternToRegex(g, false);
    const samples = (0, tables_1.secretSamples)(run.home, cwdsList(ctx));
    // The state file's name is generic (`state.json`): a glob on the name alone is not read as that file (the folder rule and the suffix rule below are).
    if (samples.some((s) => !secret_paths_1.APPROVAL_STATE_PATH.test(s) && re.test(path.posix.basename(s)) && isSecretPath(s, run)))
        hit(run, 'S4', 'tool_grep_glob_secret');
    // A glob with folders (`.marrow/host-approvals/state.json`, an absolute one) is read against the same number of trailing names of the state file samples.
    const depth = g.split('/').filter(Boolean).length;
    if (depth > 1 && samples.some((s) => secret_paths_1.APPROVAL_STATE_PATH.test(s) && patternToRegex(g.replace(/^\/+/, ''), false).test(s.split('/').slice(-depth).join('/')))) {
        hit(run, 'S4', 'tool_grep_glob_secret');
        hit(run, 'S4', secret_paths_1.APPROVAL_STATE_REASON);
    }
}
// Patch round 3 (delta audit F-CODEX): `.codex/hooks.json` is not compared like the others: any write under .codex stops (S0)
// on every host, including a gemini write_file that leaves the Marrow part as it was.
const JSON_HOOK_CONFIG = /(?:^|\/)(?:\.claude\/settings(?:\.local)?\.json|\.cursor\/hooks\.json|\.cursor\/mcp\.json|\.gemini\/settings\.json|\.mcp\.json)$/;
function checkToolWrite(p, tool, input, ctx, run) {
    const abs = absCandidates(p, ctx, run);
    if (!abs) {
        hit(run, 'S0', 'tool_write_unresolved');
        return;
    }
    let isProt = false;
    for (const a of abs)
        for (const r of realCandidates(a, run, true))
            if (run.isProtected(run.fold ? r.toLowerCase() : r))
                isProt = true;
    if (!isProt)
        return;
    const target = abs[0];
    if (!JSON_HOOK_CONFIG.test(target) || tool === 'apply_patch' || tool === 'notebookedit') {
        hit(run, 'S0', 'tool_write_protected_path');
        return;
    }
    const before = safeRead(run.env, target, tables_1.LIMITS.maxConfigBytes);
    let after = null;
    if (tool === 'write' || tool === 'write_file' || tool === 'create_file' || tool === 'write_to_file' || (tool.startsWith('str_replace') && input.command === 'create')) {
        after = typeof input.content === 'string' ? input.content : typeof input.file_text === 'string' ? input.file_text : null;
    }
    else {
        if (before === null) {
            hit(run, 'S0', 'tool_edit_hook_config_unreadable');
            return;
        }
        const edits = Array.isArray(input.edits) ? input.edits : [input];
        after = before;
        for (const e of edits) {
            const oldS = typeof e.old_string === 'string' ? e.old_string : typeof e.old_str === 'string' ? e.old_str : null;
            const newS = typeof e.new_string === 'string' ? e.new_string : typeof e.new_str === 'string' ? e.new_str : null;
            if (oldS === null || newS === null || oldS === '') {
                after = null;
                break;
            }
            if (!after.includes(oldS)) {
                after = null;
                break;
            }
            after = e.replace_all === true ? after.split(oldS).join(newS) : after.replace(oldS, () => newS);
        }
    }
    if (after === null) {
        hit(run, 'S0', 'tool_edit_hook_config_unknown_result');
        return;
    }
    const was = marrowExtract(before === null ? '{}' : before);
    const now = marrowExtract(after);
    if (was === null || now === null || was !== now)
        hit(run, 'S0', 'tool_edit_hook_config_changes_marrow');
}
// The parts of a hook/MCP config that keep Marrow running: hook entries that mention Marrow, any
// other hook switch (disableAllHooks …), Marrow MCP servers, env that the hook runtime reads, and the
// Marrow plugin switches (NEW-1).
function marrowExtract(text) {
    let json;
    try {
        json = JSON.parse(text);
    }
    catch {
        return null;
    }
    if (!json || typeof json !== 'object' || Array.isArray(json))
        return null;
    const obj = json;
    const out = {};
    const hooks = obj.hooks;
    if (hooks && typeof hooks === 'object') {
        const h = {};
        for (const [event, entries] of Object.entries(hooks)) {
            const list = Array.isArray(entries) ? entries : [entries];
            const kept = list.filter((e) => /marrow/i.test(JSON.stringify(e)));
            if (kept.length)
                h[event] = kept;
        }
        out.hooks = h;
    }
    else if (hooks !== undefined)
        out.hooks = hooks;
    for (const [k, v] of Object.entries(obj))
        if (k !== 'hooks' && /hook/i.test(k))
            out[k] = v;
    const servers = obj.mcpServers;
    if (servers && typeof servers === 'object') {
        const m = {};
        for (const [k, v] of Object.entries(servers))
            if (/marrow/i.test(k) || /marrow/i.test(JSON.stringify(v)))
                m[k] = v;
        out.mcpServers = m;
    }
    const env = obj.env;
    if (env && typeof env === 'object') {
        const e = {};
        for (const [k, v] of Object.entries(env))
            if (/^MARROW_|^NODE_OPTIONS$|^NODE_PATH$|^PATH$|^HOME$/.test(k))
                e[k] = v;
        out.env = e;
    }
    // NEW-1: the Marrow plugin switch (enabledPlugins["marrow@getmarrow"] in user or project settings), the
    // marketplace that serves it, and any other plugin or marketplace switch key. Other plugins' entries are
    // not compared, so turning another plugin on or off stays a pass.
    for (const key of ['enabledPlugins', 'extraKnownMarketplaces']) {
        const v = obj[key];
        if (v === undefined)
            continue;
        if (!v || typeof v !== 'object' || Array.isArray(v)) {
            out[key] = v;
            continue;
        }
        const kept = {};
        for (const [k, entry] of Object.entries(v))
            if (/marrow/i.test(k) || /marrow/i.test(JSON.stringify(entry)))
                kept[k] = entry;
        if (Object.keys(kept).length)
            out[key] = kept;
    }
    for (const [k, v] of Object.entries(obj))
        if (k !== 'enabledPlugins' && k !== 'extraKnownMarketplaces' && /plugin|marketplace/i.test(k))
            out[k] = v;
    return JSON.stringify(Object.keys(out).sort().map((k) => [k, out[k]]));
}
// ---------------------------------------------------------------------------------------------
// A3: PowerShell and cmd text (Windows hotfix). Every function here only ADDS hits: the unchanged readings of the
// same text still run, so no existing stop can go away.
const DYN_ALL = new RegExp(DYN, 'g');
const DYN_PLACEHOLDER = '${__marrow_dynamic}';
/** An argument as text: the literal, or the literal parts with a placeholder for each unknown piece. */
function dynText(a) { return a.text !== null ? a.text : a.pattern.replace(DYN_ALL, DYN_PLACEHOLDER); }
/** The event's own shell text on native Windows or from the PowerShell / cmd tool: the usual reading, as PowerShell / cmd text. */
function psTop(text, run) {
    const ctx = newCtx(run);
    ctx.ps = 1;
    evalShell(text, ctx, run);
    psExtras(text, ctx, run);
}
/** Text a PowerShell or cmd command line runs: pwsh -c, cmd /c, iex, Start-Process, a decoded -EncodedCommand, a script file. */
function psNested(text, ctx, run) {
    if (clock(run))
        return;
    const level = (ctx.ps || 0) + 1;
    if (level > tables_1.LIMITS.maxPsDepth) {
        worseParse(run, 'too_large');
        run.flags.add('depth_limit');
        hit(run, 'Sx', 'budget_depth');
        return;
    }
    const c = childCtx(ctx, { ps: level });
    evalShell(text, c, run);
    psExtras(text, c, run);
}
/** Code text of a pwsh -Command / cmd /c: a command line that is nothing but unknown pieces cannot be read. */
function psCommandText(text, ctx, run) {
    if (text.trim() === '')
        return;
    if (text.split(DYN_PLACEHOLDER).join('').trim() === '') {
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'dynamic_powershell_code');
        return;
    }
    psNested(text, ctx, run);
}
// The other readings of PowerShell / cmd text, next to the one evalShell already did: the text without its escape
// characters and (on native Windows) with its backslashes kept, both as complete readings; the text with its block braces
// turned into line breaks as a probe (only the A3 hits count, so `{ $_.Name }` does not become a dynamic command); and the
// stops for text bash cannot read, for `& $x`, and for tree deletes through .NET.
function psExtras(text, c, run) {
    if (run.exhausted || Buffer.byteLength(text) > tables_1.LIMITS.maxCommandBytes)
        return;
    const cleaned = (0, tables_1.psClean)(text);
    const flat = (0, tables_1.psFlatten)(cleaned);
    // PowerShell keeps a backslash as a plain character, even before a quote: the readings with every backslash doubled show
    // the text as PowerShell reads it (`"C:\"` is a whole string, `C:\tools\git.exe` one program word).
    const keep = (t) => t.replace(/\\/g, '\\\\');
    const faithful = new Set([keep(text), keep(cleaned)]);
    const full = new Set(faithful);
    full.add(cleaned);
    full.delete(text);
    for (const reading of full) {
        if (clock(run))
            return;
        evalShell(reading, childCtx(c), run);
    }
    if (flat !== cleaned && flat !== text)
        psProbe(flat, c, run);
    psLexical((0, tables_1.psNormalize)(text), cleaned, c, run, true);
    if (tables_1.PS_DYNAMIC_CALL.test(cleaned) || (0, tables_1.psDynamicCode)(cleaned)) {
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'dynamic_powershell_code');
    }
    if ((0, tables_1.psDefaultParameters)(cleaned) || PS_ALIAS_DRIVE.test(cleaned))
        hit(run, 'S5', 'windows_shell_delete_unparsed');
}
// An alias made through the Alias: drive (`Set-Item Alias:z Remove-Item`, `New-Item -Path Alias:z`, `${alias:z} = ...`) hides a delete verb like Set-Alias does.
const PS_ALIAS_DRIVE = /(?:\b(?:set-item|new-item|copy-item|rename-item|move-item|set-content|si|ni|cpi|rni|mi|sc)\b[^\n;|]{0,200}\balias:|\$\{alias:)/i;
// The always-on lexical check of PowerShell / cmd text (rules i to iv and vi), independent of how bash parses it: a PowerShell
// reading and a cmd reading of the statements, with quotes as data. A delete verb is judged where a command starts (the first
// word of a statement, or any word of an if / for / foreach / call / start statement). Text the tokenizer does not read at all
// (an unterminated quote, a here-string, a block comment) stops when it holds a delete verb or `iex` anywhere.
function psLexical(raw, cleaned, c, run, inPs) {
    if (run.psOver)
        return;
    let readable = true;
    for (const cmdMode of [false, true]) {
        if (clock(run))
            return;
        // The tokenizer reads the escape characters (backtick, caret) itself, so an escaped quote keeps its meaning.
        const { statements, ok } = (0, tables_1.psStatements)(raw, cmdMode);
        if (!ok)
            readable = false;
        for (const st of statements) {
            const w = st.words;
            // Work is counted per statement and per word, and a statement of more words than one command may have stops like it does.
            if (psSpend(run, 1 + w.length, w.length > tables_1.LIMITS.maxWords))
                return;
            const open = tables_1.PS_KEYWORDS.has(w[0].toLowerCase());
            // An argument list written as an array (`@('/c', 'rd /s /q x')`) is a statement of its own that starts with the switch.
            if (w.length > 1 && /^[/-][a-z]/i.test(w[0])) {
                const launched = /^\//.test(w[0]) ? cmdSwitchText(w.map(litArg)) : ((0, tables_1.psOption)(w[0])?.kind === 'command' ? w.slice(1).join(' ') : null);
                if (launched !== null && launched.trim() !== '')
                    psCommandText(launched, c, run);
            }
            // Both answers that look at the words after a program word are read from one pass over the statement, not one per word.
            let deleteStops = null;
            let switchAt = null;
            for (let p = 0; p < (open ? w.length : 1); p += 1) {
                if ((p & 63) === 63 && clock(run))
                    return;
                const name = (0, tables_1.windowsProgramName)(w[p]);
                const prev = p > 0 ? w[p - 1].toLowerCase() : '';
                // cmd: a command word that is a variable (`%X%`, `!X!`, a loop variable `%a`) can be anything. After if / for ... the
                // command starts after the condition, so a variable that is followed by an option (`/s`, `-r`) counts too.
                if (cmdMode && CMD_DYNAMIC_WORD.test(w[p]) && (p === 0 || prev === 'call' || prev === 'do' || prev === 'then' || prev === 'else' || prev === 'start'
                    || (open && w[p + 1] !== undefined && /^[/-]/.test(w[p + 1])))) {
                    worseParse(run, 'dynamic');
                    hit(run, 'Sx', 'dynamic_powershell_code');
                }
                if (tables_1.WIN_DELETE_VERBS.has(name) || (inPs && tables_1.WIN_SHELL_DELETE_VERBS.has(name))) {
                    if (deleteStops === null)
                        deleteStops = (0, tables_1.windowsDeleteStopsFrom)(w, st.piped);
                    if (deleteStops(p))
                        hit(run, 'S5', 'windows_shell_delete_unparsed');
                }
                else if (name === 'iex' || name === 'invoke-expression') {
                    const code = w[p + 1];
                    if (code === undefined || st.piped || code.includes('$')) {
                        worseParse(run, 'dynamic');
                        hit(run, 'Sx', 'dynamic_powershell_code');
                    }
                    else
                        psNested(code, c, run);
                }
                else if (name === 'cmd') {
                    if (switchAt === null)
                        switchAt = cmdSwitchIndexes(w);
                    const at = switchAt[p + 1];
                    // The command line is the rest of the statement from the switch on: its words are work too.
                    if (at >= 0 && !psSpend(run, w.length - at, false))
                        cmdLine(cmdSwitchLine(w, at), c, run);
                    if (run.psOver)
                        return;
                }
            }
        }
    }
    if (!readable && inPs && tables_1.WIN_DELETE_WORDS.test(cleaned))
        hit(run, 'S5', 'windows_shell_delete_unparsed');
    if (!readable && inPs && tables_1.PS_EVAL_WORDS.test(cleaned)) {
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'dynamic_powershell_code');
    }
}
// The work budget of psLexical, for the whole run: one step per statement and per word, 64 times the word budget of one
// command. Over it, or over the word budget in one statement, psLexical stops reading and the run records the same stop
// as any other word budget (Sx.budget_words). The rest of the evaluation goes on, so the other readings keep their own hits.
const PS_LEX_STEPS = tables_1.LIMITS.maxWords * 64;
function psSpend(run, steps, tooWide) {
    if (run.psOver)
        return true;
    run.psSteps += steps;
    if (!tooWide && run.psSteps <= PS_LEX_STEPS)
        return false;
    run.psOver = true;
    worseParse(run, 'too_large');
    hit(run, 'Sx', 'budget_words');
    return true;
}
// A reading whose only hits are A3 hits (and the budget stops): everything else it finds is dropped.
function psProbe(text, c, run) {
    const saved = { hits: run.hits, parse: run.parse, flags: run.flags, risk: run.risk, head: run.headMayChange };
    run.hits = [];
    run.flags = new Set(saved.flags);
    run.risk = new Set(saved.risk);
    try {
        evalShell(text, childCtx(c), run);
    }
    finally {
        const kept = run.hits.filter((h) => tables_1.A3_REASONS.has(h.reason) || h.reason.startsWith('budget_'));
        run.hits = saved.hits;
        run.parse = saved.parse;
        run.flags = saved.flags;
        run.risk = saved.risk;
        run.headMayChange = saved.head;
        if (run.exhausted || run.psOver)
            worseParse(run, 'too_large');
        for (const h of kept)
            hit(run, h.category, h.reason);
    }
}
// Plain shell text bash cannot read, outside PowerShell / cmd text: the cmdlet name, a script block called with `&` / `.`
// around a delete verb, `iex`, and `& $x` are still stops.
function psUnparsed(src, run) {
    const t = (0, tables_1.psClean)(src);
    if (tables_1.WIN_CMDLET_WORD.test(t) || (tables_1.PS_BLOCK_CALL.test(t) && tables_1.WIN_DELETE_WORDS.test(t)))
        hit(run, 'S5', 'windows_shell_delete_unparsed');
    if (tables_1.PS_EVAL_WORDS.test(t) || tables_1.PS_DYNAMIC_AMP.test(t))
        hit(run, 'Sx', 'dynamic_powershell_code');
}
// The arguments of a delete verb as text; `-Confirm:$false` is a literal switch value, not a variable.
function deleteArgs(rest) {
    return rest.map((a) => {
        if (a.text !== null)
            return a.text;
        const m = /^(-[A-Za-z]+:)\u0001$/.exec(a.pattern);
        return m && a.word && a.word.variables.length === 1 && /^(?:true|false)$/i.test(a.word.variables[0]) ? `${m[1]}$${a.word.variables[0]}` : null;
    });
}
// The program of this command by its Windows name: delete verbs, cmd, pwsh / powershell, iex, Start-Process and the rest.
function windowsShell(args, rest, ctx, run, x) {
    const first = args[0].text;
    if (first === null || ctx.a3Quiet === true)
        return;
    const name = (0, tables_1.windowsProgramName)(first);
    const win = run.env.platform === 'win32';
    if (tables_1.WIN_DELETE_VERBS.has(name) || ((ctx.ps !== undefined || win) && tables_1.WIN_SHELL_DELETE_VERBS.has(name))) {
        if ((0, tables_1.windowsDeleteStops)(deleteArgs(rest), x.cmd.pipedInput || x.info.upstream.length > 0))
            hit(run, 'S5', 'windows_shell_delete_unparsed');
        return;
    }
    switch (name) {
        case 'cmd': return handleCmd(rest, ctx, run, x);
        case 'pwsh':
        case 'powershell': return handlePowerShell(rest, ctx, run, x);
        case 'iex':
        case 'invoke-expression': return handleInvokeExpression(rest, ctx, run, x);
        case 'start-process':
        case 'saps': return handleStartProcess(rest, ctx, run);
        case 'invoke-command':
        case 'icm':
            psCommandText(rest.map(dynText).join(' '), ctx, run);
            return;
        case 'set-alias':
        case 'new-alias':
        case 'sal':
        case 'nal':
        case 'import-alias': {
            // An alias can hide the verb from every later command (and `Set-Alias z Remove-Item` is the way to do it): any alias in
            // PowerShell text or on native Windows is a stop, and so is an alias for a delete verb anywhere.
            let hides = ctx.ps !== undefined || win;
            for (const a of rest) {
                const aliased = a.text === null ? '' : (0, tables_1.windowsProgramName)(a.text);
                if (tables_1.WIN_DELETE_VERBS.has(aliased) || tables_1.WIN_SHELL_DELETE_VERBS.has(aliased))
                    hides = true;
            }
            if (hides)
                hit(run, 'S5', 'windows_shell_delete_unparsed');
            return;
        }
        // Windows-native destructive commands, each with a POSIX analog that stops (rsync --delete, mkfs, find -delete).
        case 'robocopy':
            // `robocopy <empty folder> <target> /mir` empties the target tree; /mov and /move delete what they copy.
            if (rest.some((a) => a.text !== null && /^\/(?:mir|purge|mov|move)$/i.test(a.text)))
                hit(run, 'S5', 'windows_shell_delete_unparsed');
            return;
        case 'format-volume':
        case 'clear-disk':
        case 'initialize-disk':
        case 'remove-partition':
        case 'diskpart':
        case 'clear-recyclebin':
            hit(run, 'S5', 'windows_shell_delete_unparsed');
            return;
        case 'format':
            if (rest.some((a) => a.text !== null && /^[a-z]:\\?$/i.test(a.text)))
                hit(run, 'S5', 'windows_shell_delete_unparsed');
            return;
        case 'vssadmin':
            if (rest.some((a) => a.text !== null && /^delete$/i.test(a.text)))
                hit(run, 'S5', 'windows_shell_delete_unparsed');
            return;
        case 'wsl':
            if (rest.some((a) => a.text !== null && /^--unregister/i.test(a.text)))
                hit(run, 'S5', 'windows_shell_delete_unparsed');
            return;
        case 'wmic':
            if (rest.some((a) => a.text !== null && /^shadowcopy$/i.test(a.text)) && rest.some((a) => a.text !== null && /^delete$/i.test(a.text)))
                hit(run, 'S5', 'windows_shell_delete_unparsed');
            execWrapper(rest, ctx, run);
            return;
        // Programs whose argument strings are command lines.
        case 'invoke-wmimethod':
        case 'invoke-cimmethod':
        case 'schtasks':
        case 'forfiles':
        case 'conhost':
        case 'runas':
        case 'mshta':
        case 'cscript':
        case 'wscript':
        case 'psexec':
        case 'psexec64':
            execWrapper(rest, ctx, run);
            return;
        case 'start':
            if (ctx.ps !== undefined || win)
                execWrapper(rest, ctx, run);
            return;
        default: return;
    }
}
// The command line after cmd's /c, /k or /r switch, or null when there is none. Switches may be run together (/d/s/c) and the
// text may follow the switch without a blank (/c"dir"); the words after it are the command line, joined as cmd joins them.
function cmdSwitchText(rest) {
    for (let i = 0; i < rest.length; i += 1) {
        const attached = cmdSwitchAttached(rest[i].text);
        if (attached === null)
            continue;
        return [attached, ...rest.slice(i + 1).map(dynText)].filter((part) => part !== '').join(' ');
    }
    return null;
}
// The text a cmd switch word carries after its switch letter (`/c"dir"` gives `"dir"`, `/d/s/c` gives ``), or null when the word is no /c, /k or /r switch.
function cmdSwitchAttached(t) {
    if (t === null || t[0] !== '/')
        return null;
    const parts = t.slice(1).split('/');
    const j = parts.findIndex((part) => /^[ckr]/i.test(part));
    if (j < 0)
        return null;
    return parts[j].slice(1) + (j < parts.length - 1 ? `/${parts.slice(j + 1).join('/')}` : '');
}
// For every position, the index of the first cmd switch word at or after it (-1 = none; one extra slot past the end): the
// answer of cmdSwitchText for every word of a statement, from one pass.
function cmdSwitchIndexes(words) {
    const next = new Int32Array(words.length + 1);
    next[words.length] = -1;
    for (let i = words.length - 1; i >= 0; i -= 1)
        next[i] = cmdSwitchAttached(words[i]) !== null ? i : next[i + 1];
    return next;
}
// The command line of a statement whose word `at` is a cmd switch: what cmdSwitchText gives for the words from there.
function cmdSwitchLine(words, at) {
    return [cmdSwitchAttached(words[at]), ...words.slice(at + 1)].filter((part) => part !== '').join(' ');
}
// A cmd command line, read as it is and with one pair of outer quotes taken off.
function cmdLine(text, ctx, run) {
    psCommandText(text, ctx, run);
    if (text.length >= 2 && text.startsWith('"') && text.endsWith('"'))
        psCommandText(text.slice(1, -1), ctx, run);
}
function handleCmd(rest, ctx, run, x) {
    const line = cmdSwitchText(rest);
    if (line !== null) {
        cmdLine(line, ctx, run);
        return;
    }
    // A switch word that is not a literal might be /c; without /c cmd reads its commands from stdin.
    if (rest.some((a) => a.text === null)) {
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'dynamic_powershell_code');
        return;
    }
    stdinExec('sh', [], x, ctx, run, false, true);
}
// Programs whose argument strings are command lines (wmic process call create "cmd /c …", schtasks /tr "…", forfiles /c "…",
// conhost cmd /c …, start /b "" cmd /c …): each argument with blanks is a command line, and so is the rest of the arguments
// from any word that names a delete verb, a shell or PowerShell. Brace, `=` and `;` forms (@{CommandLine='…'}) are read too.
function execWrapper(rest, ctx, run) {
    const texts = rest.map(dynText);
    let trials = 0;
    for (let k = 0; k < rest.length; k += 1) {
        if (clock(run))
            return;
        const w = texts[k];
        if (/\s/.test(w) && w.length > 2) {
            psCommandText(w, ctx, run);
            const flat = w.replace(/[{}=;@]/g, ' ');
            if (flat !== w)
                psCommandText(flat, ctx, run);
        }
        const t = rest[k].text;
        const name = t === null ? '' : (0, tables_1.windowsProgramName)(t);
        if (tables_1.WIN_DELETE_VERBS.has(name) || tables_1.WIN_SHELL_DELETE_VERBS.has(name) || ['cmd', 'pwsh', 'powershell', 'iex', 'invoke-expression', 'start-process', 'saps', 'robocopy'].includes(name)) {
            trials += 1;
            if (trials > tables_1.LIMITS.maxTailTrials) {
                exhaust(run, 'budget_argv_scan');
                return;
            }
            psCommandText(texts.slice(k).join(' '), ctx, run);
        }
    }
}
const CMD_DYNAMIC_WORD = /%[^%\s]*%|![^!\s]*!|^%{1,2}~?[a-z]$/i;
const PS_FILE_SUFFIX = /\.(?:ps1|psm1|bat|cmd)$/i;
// pwsh / powershell: -Command (and its prefixes) takes the rest of the line as code, -EncodedCommand a base64 UTF-16LE
// text, -File a script, and a first word that is no option is read both as code and as a script path.
function handlePowerShell(rest, ctx, run, x) {
    // With no code, file or encoded text, and with `-` (or `-Command -`), PowerShell reads its commands from stdin.
    const stdin = () => stdinExec('sh', [], x, ctx, run, false, true);
    let ran = false;
    for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i];
        if (a.text === null) {
            worseParse(run, 'dynamic');
            hit(run, 'Sx', 'dynamic_powershell_code');
            return;
        }
        if (a.text === '-') {
            stdin();
            return;
        }
        const opt = (0, tables_1.psOption)(a.text);
        if (opt === null) {
            psCommandText(rest.slice(i).map(dynText).join(' '), ctx, run);
            if (!/\s/.test(a.text) && (PS_FILE_SUFFIX.test(a.text) || /[\\/]/.test(a.text)))
                powershellScript(a, ctx, run);
            return;
        }
        const value = opt.attached !== null ? litArg(opt.attached) : rest[i + 1];
        const eats = opt.attached === null ? 1 : 0;
        if (opt.kind === 'command') {
            const tail = (opt.attached !== null ? [litArg(opt.attached)] : []).concat(rest.slice(i + 1));
            if (tail.length === 0 || (tail.length === 1 && tail[0].text === '-')) {
                stdin();
                return;
            }
            psCommandText(tail.map(dynText).join(' '), ctx, run);
            return;
        }
        if (opt.kind === 'encoded' || (opt.name === 'ep' && value !== undefined && (value.text === null || !tables_1.PS_EXECUTION_POLICIES.test(value.text)))) {
            const decoded = value !== undefined && value.text !== null ? (0, tables_1.decodeEncodedCommand)(value.text) : null;
            if (decoded === null)
                hit(run, 'Sx', 'encoded_powershell_unreadable');
            else
                psNested(decoded, ctx, run);
            ran = true;
            i += eats;
            continue;
        }
        if (opt.kind === 'file') {
            powershellScript(value, ctx, run);
            return;
        }
        if (opt.kind === 'value' && value !== undefined && !(value.text !== null && (0, tables_1.psOption)(value.text) !== null))
            i += eats;
    }
    if (!ran)
        stdin();
}
// A script PowerShell runs (-File, a path as first word). Its text is read as PowerShell text; one that cannot be read
// (missing, too big, not a literal path, or a Windows path the mapper cannot open) is a stop.
function powershellScript(a, ctx, run) {
    if (!a || a.text === null || !expandScript(run)) {
        if (!run.exhausted)
            hit(run, 'Sx', 'powershell_script_unreadable');
        return;
    }
    const found = (absCandidates(a.text, ctx, run) || []).filter((p) => !p.startsWith('/__unknown_cwd__')).map((p) => readCached(run, p, tables_1.LIMITS.maxScriptBytes));
    if (found.length === 0 || found.some((c) => c === null)) {
        hit(run, 'Sx', 'powershell_script_unreadable');
        return;
    }
    for (const c of found)
        psNested(c, ctx, run);
}
// iex / Invoke-Expression: a literal argument is PowerShell text; anything else (a variable, a pipe, no argument) is code
// nobody can read.
function handleInvokeExpression(rest, ctx, run, x) {
    const args = rest.filter((a) => !(a.text !== null && (0, tables_1.psOption)(a.text)?.kind === 'command'));
    const code = args[0];
    if (code === undefined || x.cmd.pipedInput || x.info.upstream.length > 0) {
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'dynamic_powershell_code');
        return;
    }
    if (code.text !== null) {
        psNested(code.text, ctx, run);
        return;
    }
    if (code.alts) {
        for (const v of code.alts)
            psNested(v, ctx, run);
        return;
    }
    worseParse(run, 'dynamic');
    hit(run, 'Sx', 'dynamic_powershell_code');
}
const START_PROCESS_OPTIONS = ['filepath', 'argumentlist', 'workingdirectory', 'loaduserprofile', 'nonewwindow', 'passthru', 'redirectstandarderror',
    'redirectstandardinput', 'redirectstandardoutput', 'usenewenvironment', 'verb', 'wait', 'windowstyle', 'credential', 'inputobject'];
const START_PROCESS_VALUE_OPTIONS = new Set(['workingdirectory', 'redirectstandarderror', 'redirectstandardinput', 'redirectstandardoutput', 'verb',
    'windowstyle', 'credential', 'inputobject']);
function startOption(word) {
    const m = /^-([a-z]+)(?::([\s\S]*))?$/i.exec(word);
    if (!m)
        return null;
    const name = m[1].toLowerCase();
    const full = START_PROCESS_OPTIONS.find((k) => k.startsWith(name));
    return full ? { name: full, attached: m[2] !== undefined ? m[2] : null } : null;
}
// Start-Process / saps / start: `<program> <ArgumentList>` is read as one command line. A program that is not a literal
// is code nobody can read. Commas of -ArgumentList 'a','b' (which bash joined into one word) read as spaces.
function handleStartProcess(rest, ctx, run) {
    let program;
    const argv = [];
    let listed = false;
    for (let i = 0; i < rest.length; i += 1) {
        const a = rest[i];
        const opt = a.text !== null ? startOption(a.text) : null;
        if (opt) {
            if (opt.name === 'filepath')
                program = opt.attached !== null ? litArg(opt.attached) : rest[++i];
            else if (opt.name === 'argumentlist') {
                listed = true;
                if (opt.attached !== null)
                    argv.push(litArg(opt.attached));
                else if (i + 1 < rest.length)
                    argv.push(rest[++i]);
                while (i + 1 < rest.length && !(rest[i + 1].text !== null && startOption(rest[i + 1].text)))
                    argv.push(rest[++i]);
            }
            else if (START_PROCESS_VALUE_OPTIONS.has(opt.name) && opt.attached === null)
                i += 1;
            continue;
        }
        if (program === undefined)
            program = a;
        else if (!listed)
            argv.push(a);
    }
    if (!program)
        return;
    if (program.text === null) {
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'dynamic_powershell_code');
        return;
    }
    const name = (0, tables_1.windowsProgramName)(program.text);
    if ((name === 'cmd' || name === 'pwsh' || name === 'powershell') && argv.some((a) => a.text === null)) {
        worseParse(run, 'dynamic');
        hit(run, 'Sx', 'dynamic_powershell_code');
        return;
    }
    psNested(`${shellQuote(program.text)} ${argv.map(dynText).join(' ').replace(/,/g, ' ')}`.trim(), ctx, run);
}
