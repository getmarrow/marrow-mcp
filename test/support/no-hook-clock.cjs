// Test preload: the hooks without their time limit, for tests that check what a hook
// sends, not how fast. Every host's deadline is far (process start + 600 s) and every
// normalization runs with no deadline; nothing else changes. One line per
// normalization, no input, to clock-off.jsonl in the mock dir, so a test can see it applied.
const { appendFileSync } = require('node:fs');
const { join } = require('node:path');
const approval = require(join(__dirname, '..', '..', 'dist', 'host-approval.js'));
const normalized = require(join(__dirname, '..', '..', 'dist', 'normalized-action.js'));
const FAR_DEADLINE = Date.now() - Math.round(process.uptime() * 1000) + 600_000;
approval.preToolDeadline = () => FAR_DEADLINE;
const original = normalized.normalizedHookAction;
normalized.normalizedHookAction = (event, options = {}) => {
  const action = original(event, { ...options, deadlineAt: Number.POSITIVE_INFINITY });
  const dir = process.env.MARROW_TEST_MOCK_DIR;
  if (dir) {
    try { appendFileSync(join(dir, 'clock-off.jsonl'), `${JSON.stringify({ clock: 'off' })}\n`); } catch { /* no line: the test fails closed */ }
  }
  return action;
};
