// Test preload: the hooks without their time limit, for tests that check what a hook
// sends, not how fast. Two halves: every host's deadline is far (process start + 600 s)
// and every normalization runs with no deadline; nothing else changes. One line per use,
// no input, to clock-off.jsonl in the mock dir, so a test can see each half applied:
// {"clock":"off","half":"deadline"} and {"clock":"off","half":"normalization"}.
// Two more halves (self-protect-resolve, seatbelt-budget) apply only when the child env asks for them; see the end of this file.
const { appendFileSync } = require('node:fs');
const { join } = require('node:path');
const approval = require(join(__dirname, '..', '..', 'dist', 'host-approval.js'));
const normalized = require(join(__dirname, '..', '..', 'dist', 'normalized-action.js'));
// A renamed or removed export would leave its line below inert (the hook keeps its real limit and the test races again): stop here.
for (const [owner, name] of [[approval, 'preToolDeadline'], [normalized, 'normalizedHookAction']]) {
  if (typeof owner[name] !== 'function') throw new Error(`no-hook-clock: ${name} is not an export any more`);
}
const note = (half) => {
  const dir = process.env.MARROW_TEST_MOCK_DIR;
  if (dir) {
    try { appendFileSync(join(dir, 'clock-off.jsonl'), `${JSON.stringify({ clock: 'off', half })}\n`); } catch { /* no line: the test fails closed */ }
  }
};
const FAR_DEADLINE = Date.now() - Math.round(process.uptime() * 1000) + 600_000;
approval.preToolDeadline = () => {
  note('deadline');
  return FAR_DEADLINE;
};
const original = normalized.normalizedHookAction;
normalized.normalizedHookAction = (event, options = {}) => {
  const action = original(event, { ...options, deadlineAt: Number.POSITIVE_INFINITY });
  note('normalization');
  return action;
};

// Two more halves, only in a child whose env has MARROW_TEST_HOOK_BOUNDS=off (the ACC-1 rows of client-misses-miss3 set it in
// the env they build; isolated-environment removes every MARROW_ name from the runner, so no other spawn inherits it). Every other
// hook spawn keeps both bounds exactly as they are. While one of the calls below runs, Date.now() reads the time that call started,
// so its own per-call bound cannot be passed by real time (a loaded runner, a slow file system); outside them the real clock runs:
//   {"clock":"off","half":"self-protect-resolve"}  selfProtectKind: the path-resolution bound (MAX_RESOLVE_MS, src/self-protect.ts)
//   {"clock":"off","half":"seatbelt-budget"}       keylessSeatbelt, accountFloor, outageRisk: the hook budget (HOOK_BUDGET_MS);
//                                                  mapper evaluateSeatbeltShell: its default budget in the env-dump check
// The call-count bounds are untouched. The hook reaches each name through the module's exports at call time, which is what makes
// the wrap reach it; the ACC-1 rows check the lines per spawn, so a wrap the hook no longer goes through fails them.
if (process.env.MARROW_TEST_HOOK_BOUNDS === 'off') {
  const selfProtect = require(join(__dirname, '..', '..', 'dist', 'self-protect.js'));
  const seatbelt = require(join(__dirname, '..', '..', 'dist', 'seatbelt', 'hook.js'));
  const mapper = require(join(__dirname, '..', '..', 'dist', 'seatbelt', 'mapper.js'));
  // evaluateSeatbeltShell: the env-dump check of the hook asks the mapper with its default budget (LIMITS.timeBudgetMs, 300 ms);
  // an exhausted budget on a text with an env word reads as an env dump (AB-ENV rows: `env -u K ... npx ...`).
  const held = [[selfProtect, 'selfProtectKind', 'self-protect-resolve'], [seatbelt, 'keylessSeatbelt', 'seatbelt-budget'],
    [seatbelt, 'accountFloor', 'seatbelt-budget'], [seatbelt, 'outageRisk', 'seatbelt-budget'], [mapper, 'evaluateSeatbeltShell', 'seatbelt-budget']];
  // Same rule as above, for these names: a missing one would leave its bound on real time and the rows racing again. Stop here.
  for (const [owner, name] of held) {
    if (typeof owner[name] !== 'function') throw new Error(`no-hook-clock: ${name} is not an export any more`);
  }
  const realNow = Date.now;
  let depth = 0;
  for (const [owner, name, half] of held) {
    const real = owner[name];
    const wrapped = function heldClock(...args) {
      if (depth === 0) {
        const at = realNow.call(Date);
        Date.now = () => at;
      }
      depth += 1;
      let result;
      try {
        result = real.apply(this, args);
      } finally {
        depth -= 1;
        if (depth === 0) Date.now = realNow;
      }
      // An async version would run past the held clock: refuse instead of holding nothing.
      if (result && typeof result.then === 'function') throw new Error(`no-hook-clock: ${name} returns a promise now; the held clock would not cover it`);
      note(half);
      return result;
    };
    owner[name] = wrapped;
    if (owner[name] !== wrapped) throw new Error(`no-hook-clock: ${name} cannot be replaced any more`);
  }
}
