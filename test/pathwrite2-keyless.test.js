'use strict';

// fu:4fceb53ef0ce03a9 (PR 91 audit FU-5): PR 91's new holds (an in-place write to a hard-linked file, an extraction or patch
// into .github, a link made in the chain to ~/.claude or .github, a git write after git's own options) replayed on the keyless
// path, which gets no backend answer. The keyless classification (keyed: false) keeps each hold, and the real hook with no key
// never answers one with an explicit allow: the seatbelt stops it, or the host's own approval step decides. Controls stay as
// they were. Fixture HOME and passwd home under the test's temp folder; no key, no network.
const assert = require('node:assert/strict');
const test = require('node:test');
const { spawnSync } = require('node:child_process');
const { linkSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const CLI = join(__dirname, '..', 'dist', 'cli.js');
const PASSWD_FAKE = join(__dirname, 'support', 'passwd-home-fake.cjs');
const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw2k-')));
const home = join(root, 'home');
const ws = join(home, 'proj');
for (const dir of [join(home, '.claude'), join(ws, '.github', 'workflows'), join(ws, '.git'), join(ws, 'src')]) mkdirSync(dir, { recursive: true });
writeFileSync(join(home, '.claude', 'settings.json'), '{}\n');
writeFileSync(join(home, '.bashrc'), '# rc\n');
writeFileSync(join(ws, 'src', 'a.ts'), 'x\n');
linkSync(join(home, '.bashrc'), join(ws, 'src', 'hl.txt'));
symlinkSync(join(ws, '.github'), join(ws, 'lnk-gh'));
writeFileSync(join(ws, 'ci.patch'), 'diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- /dev/null\n+++ b/.github/workflows/ci.yml\n@@ -0,0 +1 @@\n+on: push\n');
// The keyless seatbelt path has a 300 ms wall-clock budget (HOOK_BUDGET_MS); on a loaded machine a spawned hook runs past it and
// stops a harmless control (U5.fail_closed/hook_budget), which these rows are not about. Each spawned hook gets this preload: the
// clock is pinned at the call's start while keylessSeatbelt runs (it is synchronous), so load cannot spend the budget. The budget
// value, the hook's deadline and every check are unchanged; a budget that really runs out (0 ms) still stops. A renamed export
// fails the hook (every row then fails) instead of leaving the clock real.
const PIN_SEATBELT_CLOCK = join(root, 'pin-seatbelt-clock.cjs');
writeFileSync(PIN_SEATBELT_CLOCK, `'use strict';
const Module = require('node:module');
const target = ${JSON.stringify(join(__dirname, '..', 'dist', 'seatbelt', 'hook.js'))};
const load = Module._load;
Module._load = function _load(request, parent, isMain) {
  const exports = load.apply(this, arguments);
  let resolved = null;
  try { resolved = Module._resolveFilename(request, parent, isMain); } catch { resolved = null; }
  if (resolved === target && !exports.__pinnedSeatbeltClock) {
    if (typeof exports.keylessSeatbelt !== 'function') throw new Error('pin-seatbelt-clock: keylessSeatbelt is not an export any more');
    const real = exports.keylessSeatbelt;
    exports.keylessSeatbelt = function keylessSeatbelt(...args) {
      const now = Date.now;
      const at = now();
      Date.now = () => at;
      try { return real.apply(this, args); } finally { Date.now = now; }
    };
    exports.__pinnedSeatbeltClock = true;
  }
  return exports;
};
`);
const HOOK_NODE_OPTIONS = `--require=${PASSWD_FAKE} --require=${PIN_SEATBELT_CLOCK}`;

process.env.HOME = home;
const { classifyTool } = require('../dist/hook-pre-action.js');
test.after(() => rmSync(root, { recursive: true, force: true }));

const bash = (command) => ({ session_id: 'pw2k', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command }, tool_use_id: 'toolu_pw2k', cwd: ws, permission_mode: 'default' });
const HOLDS = [
  ['hard link: append', bash('echo x >> src/hl.txt')],
  ['hard link: cp onto it', bash('cp src/a.ts src/hl.txt')],
  ['hard link: Write tool', { session_id: 'pw2k', hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { file_path: join(ws, 'src', 'hl.txt'), content: 'x' }, tool_use_id: 'toolu_pw2k', cwd: ws, permission_mode: 'default' }],
  ['archive into .github', bash('tar -xf pkg.tar -C .github')],
  ['unzip into .github', bash('unzip -o pkg.zip -d .github')],
  ['patch touching .github', bash('git apply ci.patch')],
  ['patch -p1 from a file', bash('patch -p1 < ci.patch')],
  ['link to ~/.claude made in the chain', bash('ln -s ~/.claude cc && echo x > cc/settings.json')],
  ['link to .github made in the chain', bash('ln -s .github g && echo x > g/workflows/x.yml')],
  ['git write after --work-tree', bash('git --work-tree=. mv src/a.ts .github/workflows/x.yml')],
  ['git restore after -C and -c', bash('git -C . -c a=b restore --source=HEAD~1 .github/workflows/ci.yml')],
  ['brace expansion into workflows', bash('echo x > .github/workflow{s,x}/x.yml')],
];
const CONTROLS = [
  ['plain append in src', bash('echo x >> src/a.ts')],
  ['read of the hard-linked file', bash('cat src/hl.txt')],
  ['extraction into src', bash('tar -xf pkg.tar -C src')],
];

function keylessHook(event) {
  const run = spawnSync(process.execPath, [CLI, 'claude-pre-action-hook'], {
    input: JSON.stringify(event),
    encoding: 'utf8',
    timeout: 30_000,
    env: { PATH: process.env.PATH, HOME: home, TMPDIR: tmpdir(), SBT_PASSWD_HOME: home, NODE_OPTIONS: HOOK_NODE_OPTIONS, MARROW_HOOK_BACKGROUND_NUDGE: 'false', MARROW_TEST_REAL_HOOK_CLOCK: '1' },
  });
  let json = null;
  try { json = run.stdout.trim() ? JSON.parse(run.stdout) : null; } catch { json = null; }
  return { status: run.status, stdout: run.stdout, json, decision: json?.hookSpecificOutput?.permissionDecision };
}

// Cursor shows what the keyless answer is: an explicit allow for an action nobody held, an ask or a denial for a held one
// (Claude Code's pass output is the same empty answer either way; Grok denies every keyless action that is not read-only).
function keylessHost(harness, command) {
  const [entry, payload] = harness === 'cursor'
    ? ['cursor-pre-action-hook', { conversation_id: 'c0ffee00-0000-4000-8000-0000000000aa', generation_id: 'gen-pw2k', hook_event_name: 'beforeShellExecution', command, cwd: ws, workspace_roots: [ws], sandbox: false }]
    : ['grok-pre-action-hook', { hookEventName: 'PreToolUse', sessionId: 'grok-pw2k', toolUseId: 'grok-pw2k-1', toolName: 'run_terminal_command', toolInput: { command } }];
  const run = spawnSync(process.execPath, [CLI, entry], {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    timeout: 30_000,
    cwd: ws,
    env: { PATH: process.env.PATH, HOME: home, TMPDIR: tmpdir(), SBT_PASSWD_HOME: home, NODE_OPTIONS: HOOK_NODE_OPTIONS, MARROW_HOOK_BACKGROUND_NUDGE: 'false', MARROW_TEST_REAL_HOOK_CLOCK: '1' },
  });
  let json = null;
  try { json = run.stdout.trim() ? JSON.parse(run.stdout) : null; } catch { json = null; }
  return { stdout: run.stdout, answer: harness === 'cursor' ? json?.permission : json?.decision };
}

test('fu:4fceb53e Cursor with no key: every PR 91 shell hold is asked or denied, never allowed; controls are allowed', (t) => {
  for (const [label, event] of [...HOLDS, ...CONTROLS]) {
    if (event.tool_name !== 'Bash') continue;
    const held = HOLDS.some(([name]) => name === label);
    for (const harness of ['cursor']) {
      const out = keylessHost(harness, event.tool_input.command);
      t.diagnostic(`${harness} ${label}: ${out.answer}`);
      if (held) assert.ok(out.answer === 'ask' || out.answer === 'deny', `${harness} ${label}: ${out.stdout}`);
      else assert.equal(out.answer, 'allow', `${harness} ${label}: ${out.stdout}`);
    }
  }
});

test('fu:4fceb53e keyless classification (keyed: false) keeps every PR 91 hold', () => {
  for (const [label, event] of HOLDS) {
    const c = classifyTool(event, { keyed: false, cwd: ws });
    assert.equal(c.protected, true, `${label}: ${JSON.stringify({ type: c.type, surfaces: c.surfaces })}`);
    assert.equal(c.readOnly, false, label);
  }
});

test('fu:4fceb53e the real keyless hook never explicitly allows a PR 91 hold (seatbelt stop, or the host decides)', (t) => {
  for (const [label, event] of HOLDS) {
    const out = keylessHook(event);
    t.diagnostic(`${label}: ${out.decision ?? 'no decision (host decides)'}`);
    assert.equal(out.status, 0, `${label}: exit ${out.status} ${out.stdout}`);
    assert.notEqual(out.decision, 'allow', `${label}: explicit allow ${out.stdout}`);
    assert.ok(out.decision === 'deny' || out.decision === 'ask' || out.decision === undefined, `${label}: ${out.stdout}`);
  }
});

test('fu:4fceb53e controls: harmless shapes stay unprotected on the keyless path', () => {
  for (const [label, event] of CONTROLS) {
    const c = classifyTool(event, { keyed: false, cwd: ws });
    assert.equal(c.protected, false, label);
    const out = keylessHook(event);
    assert.notEqual(out.decision, 'deny', `${label}: ${out.stdout}`);
  }
});
