// Test preload: the hooks without their time limit, for tests that check what a hook
// sends, not how fast. Two halves: every host's deadline is far (process start + 600 s)
// and every normalization runs with no deadline; nothing else changes. One line per use,
// no input, to clock-off.jsonl in the mock dir, so a test can see each half applied:
// {"clock":"off","half":"deadline"} and {"clock":"off","half":"normalization"}.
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
