'use strict';

// Preloaded by `npm test` (node --test --require) into the runner and every
// test-file process. Hook code reads ~/.marrow: the owner's local control
// switch, spools, loop-guard state and credentials. Tests must never depend on
// or change this machine's copy, or reach the Marrow API with the host's key,
// so each process gets a private temporary HOME and no inherited Marrow
// identity or host-session markers. Tests that need other values set them.
const { mkdtempSync, rmSync } = require('node:fs');
const childProcess = require('node:child_process');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

// TEST_HOOK_CLOCK_REAL=1: the whole run keeps the real hook clock (used to prove the preload matters; not a MARROW_ name, which this file removes).
const REAL_CLOCK_RUN = process.env.TEST_HOOK_CLOCK_REAL === '1';
const home = mkdtempSync(join(tmpdir(), 'marrow-mcp-test-home-'));
process.env.HOME = home;
process.env.USERPROFILE = home;
// Kept: the path of an installed Claude Code bundle, for the pinned-texts check (a file path, not an identity).
const keep = new Set(['MARROW_TEST_CLAUDE_CODE_BUNDLE']);
for (const key of Object.keys(process.env)) {
  if (keep.has(key)) continue;
  if (/^(?:MARROW_|CLAUDE_CODE_|ANTIGRAVITY_|AGY_)/.test(key) || key === 'CLAUDECODE' || key === 'CODEX_HOME') delete process.env[key];
  // `npm test` exports npm_config_* to its children; the own-tool identity check treats those as
  // a possible npx redirect, so a hook under test starts from a shell-like environment.
  if (/^npm_config_/i.test(key)) delete process.env[key];
}

// The passwd home (os.userInfo().homedir) is where the seatbelt reads account evidence and writes its
// receipts, and no environment variable can move it. Without this, a hook the tests spawn would read
// and write the machine's real ~/.marrow. Every child process the suite starts gets an empty scratch
// passwd home through test/support/passwd-home-fake.cjs; a test that sets SBT_PASSWD_HOME itself keeps its own.
const passwdHome = mkdtempSync(join(tmpdir(), 'marrow-mcp-test-passwd-'));
process.env.SBT_PASSWD_HOME = passwdHome;
const FAKE = join(__dirname, 'passwd-home-fake.cjs');
require(FAKE);
// The hook's time limits (the pre-tool deadline and the 750 ms / 150 ms normalization limits) are not what most hook tests are
// about: under load a run cut by them sends the placeholder action, or answers another hold, and the test fails on a race. So
// every hook the suite spawns (the CLI with a hook subcommand) runs under test/support/no-hook-clock.cjs, which lifts both limits
// and nothing else. A test about the clock keeps the real one: it sets MARROW_TEST_REAL_HOOK_CLOCK=1 in that child's env, or
// brings its own clock preload (no-hook-clock itself, cut-hook-clock). The cut has its own scripted-clock tests.
const CLOCK = join(__dirname, 'no-hook-clock.cjs');
const CLI_PATH = /dist[/\\]cli\.js(?=$|[\s'"])/;
const HOOK_NAME = /(?:^|[\s'"])(?:--)?(?:(?:claude|cline|codex|cursor|gemini|antigravity|grok|windsurf)-)?(?:pre-action-|context-|session-|permission-request-)?hook(?=$|[\s'"])/;
// The hook CLI followed by a hook subcommand, in an argument list (spawn forms) or in one command line (exec forms).
function spawnsHook(args) {
  const text = args.flatMap((arg) => (Array.isArray(arg) ? arg : [arg])).filter((arg) => typeof arg === 'string').join(' ');
  const cli = CLI_PATH.exec(text);
  return cli !== null && HOOK_NAME.test(text.slice(cli.index + cli[0].length));
}
function childEnv(env, hook) {
  const out = { ...(env && typeof env === 'object' ? env : process.env) };
  out.NODE_OPTIONS = `${out.NODE_OPTIONS ? `${out.NODE_OPTIONS} ` : ''}--require=${FAKE}`;
  if (hook && !REAL_CLOCK_RUN && out.MARROW_TEST_REAL_HOOK_CLOCK !== '1' && !/no-hook-clock|cut-hook-clock/.test(out.NODE_OPTIONS)) out.NODE_OPTIONS += ` --require=${CLOCK}`;
  if (!out.SBT_PASSWD_HOME) out.SBT_PASSWD_HOME = passwdHome;
  return out;
}
// spawn, spawnSync, execFile, execFileSync, fork, exec and execSync: the options object is the first plain object after the command.
function withChildEnv(args) {
  const list = [...args];
  const hook = spawnsHook(list) && !/no-hook-clock|cut-hook-clock/.test(list.flatMap((arg) => (Array.isArray(arg) ? arg : [arg])).filter((arg) => typeof arg === 'string').join(' '));
  const at = list.findIndex((arg, index) => index > 0 && arg && typeof arg === 'object' && !Array.isArray(arg));
  if (at > 0) {
    list[at] = { ...list[at], env: childEnv(list[at].env, hook) };
    return list;
  }
  const callback = list.findIndex((arg, index) => index > 0 && typeof arg === 'function');
  list.splice(callback > 0 ? callback : list.length, 0, { env: childEnv(null, hook) });
  return list;
}
for (const name of ['spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork', 'exec', 'execSync']) {
  const original = childProcess[name];
  childProcess[name] = function patched(...args) {
    return original.apply(this, withChildEnv(args));
  };
}
process.on('exit', () => {
  try { rmSync(home, { recursive: true, force: true }); } catch { /* best-effort temp cleanup */ }
  try { rmSync(passwdHome, { recursive: true, force: true }); } catch { /* best-effort temp cleanup */ }
});
module.exports = { spawnsHook };
