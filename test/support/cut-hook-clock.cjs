// Test preload: the hook's normalization cut by the clock, with no real time involved. A scripted Date.now() passes the
// deadline at a chosen read, only while one normalization runs. MARROW_TEST_CLOCK_CUT:
//   first: the clock is past the deadline at the first read (the truncated placeholder);
//   last: the clock passes it at the last read the normalization makes (a credential was replaced, the first pass finished,
//         the exact pass is cut: its hash is sent, exact_hmac keys the raw input).
// One line per normalization, no input, to clock-cut.jsonl in the mock dir, so a test can see the cut applied.
const { appendFileSync } = require('node:fs');
const { join } = require('node:path');
const normalized = require(join(__dirname, '..', '..', 'dist', 'normalized-action.js'));
const original = normalized.normalizedHookAction;
if (typeof original !== 'function') throw new Error('cut-hook-clock: normalizedHookAction is not an export any more');
const DEADLINE = 1_000_000;
const mode = process.env.MARROW_TEST_CLOCK_CUT === 'last' ? 'last' : 'first';
const withClock = (reads, run) => {
  const realNow = Date.now;
  let seen = 0;
  Date.now = () => (seen++ < reads ? DEADLINE - 1 : DEADLINE + 1);
  try { return { value: run(), reads: seen }; } finally { Date.now = realNow; }
};
normalized.normalizedHookAction = (event, options = {}) => {
  const run = () => original(event, { ...options, deadlineAt: DEADLINE });
  const reads = mode === 'first' ? 0 : Math.max(0, withClock(Number.POSITIVE_INFINITY, run).reads - 1);
  const { value } = withClock(reads, run);
  const dir = process.env.MARROW_TEST_MOCK_DIR;
  if (dir) {
    try { appendFileSync(join(dir, 'clock-cut.jsonl'), `${JSON.stringify({ cut: mode })}\n`); } catch { /* no line: the test fails closed */ }
  }
  return value;
};
