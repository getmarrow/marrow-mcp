'use strict';

// 3.9.106 hotfix, Phase A: the loop guard on a (fake) win32 (SPEC-WINDOWS-HOOKS A2, A4, section 5/6).
// Rows: U-LG, U-CS, U-K, U-CWD, U-COL1, U-COL5, G3/G7, AB1, AB38. The win32 branch runs against real
// Linux files with a fake private-state proof injected through withLoopGuardPlatform(); the proof
// itself is covered in win-private-state.test.js.
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const guard = require('../dist/session-loop-guard.js');
const { UnsafeLoopGuardStateError } = guard;
const { runPreActionHookCommand } = require('../dist/hook-pre-action.js');
const { runHookCommand } = require('../dist/hook.js');
const { mapperEnv } = require('../dist/seatbelt/hook.js');
const { readLocalControlState } = require('../dist/control-state.js');
const { resolveMarrowEnv } = require('../dist/env.js');

const UNSAFE_TEXT = 'Marrow local loop guard state is unsafe. Repair the private owner-only state before retrying.';
const scratch = () => fs.mkdtempSync(path.join(os.tmpdir(), 'marrow-win32-guard-'));
const cleanup = (...dirs) => dirs.forEach((dir) => fs.rmSync(dir, { recursive: true, force: true }));

// A fake proof over real files: it creates the two directories like the real one and reports the paths.
// It records every call that happens while the state lock file exists (there must be none: RC-3).
function fakeWindows(options = {}) {
  const calls = [];
  const verifies = [];
  const lockHeld = [];
  const platform = {
    platform: options.platform || 'win32',
    calls,
    verifies,
    lockHeld,
    ensure(home) {
      calls.push(home);
      const directory = path.join(home, '.marrow', 'session-loop-guard');
      if (fs.existsSync(path.join(directory, '.state.lock'))) lockHeld.push(home);
      if (options.throws) throw new Error('boom');
      if (options.fail) return { ok: false, reason: options.fail };
      fs.mkdirSync(directory, { recursive: true });
      const target = path.join(directory, 'state.json');
      return { ok: true, marrow: path.join(home, '.marrow'), directory, target, stateProven: fs.existsSync(target), identity: 'fake-identity' };
    },
    verify(home, proof) {
      verifies.push(home);
      if (options.onVerify) options.onVerify(home, proof);
      return !options.verifyFalse && proof.identity === 'fake-identity';
    },
  };
  return platform;
}
const onWindows = (platform, run) => guard.withLoopGuardPlatform(platform, run);

function operation(overrides = {}) {
  return { sessionId: 's-win', agentId: 'a-win', harness: 'codex', toolName: 'functions.exec', toolInput: { cmd: 'npm test' }, readOnly: true, ...overrides };
}

test('U-LG1 and LG5, LG6: consult, record, a repeat denial, advance and clear all work on win32, one proof per call', () => {
  const home = scratch();
  const win = fakeWindows();
  try {
    onWindows(win, () => {
      assert.equal(guard.consultSessionLoopGuard(operation(), { home }).allow, true);
      assert.equal(win.calls.length, 1, 'one proof for the whole lock hold, not one per step');
      assert.equal(fs.existsSync(guard.sessionLoopGuardPath(home)), true);
      assert.equal(guard.consultSessionLoopGuard(operation(), { home }).allow, true);
      assert.equal(win.calls.length, 2);
      guard.recordSessionLoopOutcome(operation(), true, { ok: 1 }, { home });
      const denied = guard.consultSessionLoopGuard(operation(), { home });
      assert.equal(denied.allow, false);
      assert.match(denied.reason, /already ran this exact.*Use the earlier result.*Receipt: lgr_/i); // 3.9.107 wording (FH-2)
      guard.advanceSessionInstructionEpoch(operation(), { home });
      assert.equal(guard.consultSessionLoopGuard(operation(), { home }).allow, true);
      guard.clearSessionLoopGuard(operation(), { home });
      assert.equal(guard.consultSessionLoopGuard(operation(), { home }).allow, true);
    });
    assert.equal(fs.readdirSync(path.join(home, '.marrow', 'session-loop-guard')).sort().join(), 'state.json', 'no lock or temp file is left behind');
  } finally { cleanup(home); }
});

test('U-LG2: the self-test sequence passes on the win32 path', () => {
  const win = fakeWindows();
  const result = onWindows(win, () => guard.runSessionLoopGuardSelfTest());
  assert.deepEqual(result, { pass: true, isolated: true, live_hook_observed: false, repeat_denied: true, mutation_reset: true, owner_disabled_bypass: true });
  assert.ok(win.calls.length >= 5);
  assert.ok(win.calls.every((home) => path.basename(home).startsWith('marrow-loop-guard-self-test-')));
});

test('U-LG3: a failed or throwing proof is UnsafeLoopGuardStateError for every entry point, and leaves no state behind', () => {
  for (const options of [{ fail: 'acl' }, { fail: 'chain' }, { fail: 'owner' }, { fail: 'spawn' }, { fail: 'path' }, { throws: true }]) {
    const home = scratch();
    try {
      onWindows(fakeWindows(options), () => {
        assert.throws(() => guard.consultSessionLoopGuard(operation(), { home }), UnsafeLoopGuardStateError);
        assert.throws(() => guard.recordSessionLoopOutcome(operation(), true, {}, { home }), UnsafeLoopGuardStateError);
        assert.throws(() => guard.advanceSessionInstructionEpoch(operation(), { home }), UnsafeLoopGuardStateError);
        assert.throws(() => guard.clearSessionLoopGuard(operation(), { home }), UnsafeLoopGuardStateError);
      });
      assert.equal(fs.existsSync(path.join(home, '.marrow')), false, JSON.stringify(options));
    } finally { cleanup(home); }
  }
});

test('U-LG3: a lock-time check that fails (folder identity changed) is unsafe, leaves no lock behind and does not touch state', () => {
  const home = scratch();
  try {
    onWindows(fakeWindows(), () => guard.consultSessionLoopGuard(operation(), { home }));
    const before = fs.readFileSync(guard.sessionLoopGuardPath(home), 'utf8');
    const win = fakeWindows({ verifyFalse: true });
    onWindows(win, () => {
      assert.throws(() => guard.consultSessionLoopGuard(operation({ toolInput: { cmd: 'other' } }), { home }), UnsafeLoopGuardStateError);
      assert.throws(() => guard.advanceSessionInstructionEpoch(operation(), { home }), UnsafeLoopGuardStateError);
    });
    assert.equal(win.verifies.length, 2);
    assert.equal(fs.readFileSync(guard.sessionLoopGuardPath(home), 'utf8'), before);
    assert.equal(fs.existsSync(path.join(home, '.marrow', 'session-loop-guard', '.state.lock')), false);
  } finally { cleanup(home); }
});

test('U-LG3: the hook gives the exact unsafe deny text when the proof fails, and the normal answer when it passes', async () => {
  const home = scratch();
  const originalWrite = process.stdout.write;
  const previous = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE, MARROW_API_KEY: process.env.MARROW_API_KEY, MARROW_KEY: process.env.MARROW_KEY };
  let output = '';
  process.stdout.write = (chunk) => { output += String(chunk); return true; };
  process.env.HOME = home;
  process.env.USERPROFILE = home; // os.homedir() reads USERPROFILE on a real Windows host
  delete process.env.MARROW_API_KEY;
  delete process.env.MARROW_KEY;
  try {
    const event = { session_id: 'sw', tool_name: 'functions.exec', tool_input: { cmd: 'git status' } };
    await onWindows(fakeWindows({ fail: 'acl' }), () => runPreActionHookCommand({ ...event, tool_use_id: 't1' }));
    assert.ok(output.includes(UNSAFE_TEXT), output);
    output = '';
    await onWindows(fakeWindows(), () => runPreActionHookCommand({ ...event, tool_use_id: 't2' }));
    assert.equal(output.includes(UNSAFE_TEXT), false, output);
  } finally {
    process.stdout.write = originalWrite;
    for (const [key, value] of Object.entries(previous)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; }
    cleanup(home);
  }
});

test('U-LG4: the stale lock path, a planted lock and a planted state file on win32 follow the file rule', () => {
  const home = scratch();
  const win = fakeWindows();
  try {
    onWindows(win, () => {
      guard.consultSessionLoopGuard(operation(), { home });
      const directory = path.join(home, '.marrow', 'session-loop-guard');
      const lock = path.join(directory, '.state.lock');
      fs.writeFileSync(lock, '');
      const old = new Date(Date.now() - 60_000);
      fs.utimesSync(lock, old, old);
      assert.equal(guard.consultSessionLoopGuard(operation({ toolInput: { cmd: 'x' } }), { home }).allow, true, 'a stale lock is removed');
      // a lock that is a hard link, then a symlink: refused
      fs.writeFileSync(path.join(home, 'other'), '');
      fs.linkSync(path.join(home, 'other'), lock);
      assert.throws(() => guard.consultSessionLoopGuard(operation(), { home }), UnsafeLoopGuardStateError);
      fs.unlinkSync(lock);
      fs.symlinkSync(path.join(home, 'other'), lock);
      assert.throws(() => guard.consultSessionLoopGuard(operation(), { home }), UnsafeLoopGuardStateError);
      fs.unlinkSync(lock);
      // a state file that is a hard link (nlink 2), a symlink, a directory, too small
      const state = path.join(directory, 'state.json');
      const saved = fs.readFileSync(state);
      fs.linkSync(state, path.join(home, 'state-copy'));
      assert.throws(() => guard.consultSessionLoopGuard(operation(), { home }), UnsafeLoopGuardStateError, 'nlink 2');
      fs.unlinkSync(path.join(home, 'state-copy'));
      fs.renameSync(state, path.join(home, 'moved'));
      fs.symlinkSync(path.join(home, 'moved'), state);
      assert.throws(() => guard.consultSessionLoopGuard(operation(), { home }), UnsafeLoopGuardStateError, 'symlink');
      fs.unlinkSync(state);
      fs.mkdirSync(state);
      assert.throws(() => guard.consultSessionLoopGuard(operation(), { home }), UnsafeLoopGuardStateError, 'directory');
      fs.rmdirSync(state);
      fs.writeFileSync(state, '{');
      assert.throws(() => guard.consultSessionLoopGuard(operation(), { home }), UnsafeLoopGuardStateError, 'invalid json');
      fs.writeFileSync(state, saved);
      assert.equal(guard.consultSessionLoopGuard(operation(), { home }).allow, true, 'the same bytes in a plain file are fine again');
    });
  } finally { cleanup(home); }
});

test('U-C7: a state file whose bigint identity differs between lstat and fstat is refused', () => {
  const home = scratch();
  try {
    onWindows(fakeWindows(), () => {
      guard.consultSessionLoopGuard(operation(), { home });
      const original = fs.fstatSync;
      fs.fstatSync = function patched(fd, options) {
        const stat = original.call(fs, fd, options);
        if (options && options.bigint && stat.isFile() && stat.size > 0n) return Object.create(stat, { ino: { value: stat.ino + 1n } });
        return stat;
      };
      try {
        assert.throws(() => guard.consultSessionLoopGuard(operation(), { home }), UnsafeLoopGuardStateError);
      } finally { fs.fstatSync = original; }
      assert.equal(guard.consultSessionLoopGuard(operation(), { home }).allow, true);
    });
  } finally { cleanup(home); }
});

test('RC-3d: a state file that appears between the proof and the lock is accepted when it is a plain single-link file, refused when it is not', () => {
  const secret = randomBytes(32).toString('base64url');
  const plant = (home, body, mode = 0o600) => {
    const file = path.join(home, '.marrow', 'session-loop-guard', 'state.json');
    fs.writeFileSync(file, body, { mode });
  };
  const good = scratch();
  const bad = scratch();
  try {
    const accepted = fakeWindows({ onVerify: (home) => plant(home, `${JSON.stringify({ version: 1, secret, sessions: {} })}\n`) });
    assert.equal(onWindows(accepted, () => guard.consultSessionLoopGuard(operation(), { home: good })).allow, true);
    assert.equal(accepted.calls.length, 1, 'no second proof for the late file');
    const rejected = fakeWindows({ onVerify: (home) => plant(home, '{"version":2}\n') });
    onWindows(rejected, () => assert.throws(() => guard.consultSessionLoopGuard(operation(), { home: bad }), UnsafeLoopGuardStateError));
  } finally { cleanup(good, bad); }
});

test('U-LG9 and RC-3: the ACL proof never runs while the lock is held, one proof per call, verify once per lock hold', () => {
  const home = scratch();
  const other = scratch();
  const win = fakeWindows();
  try {
    onWindows(win, () => {
      const op = operation();
      guard.consultSessionLoopGuard(op, { home });
      guard.recordSessionLoopOutcome(op, true, { ok: 1 }, { home });
      assert.equal(guard.consultSessionLoopGuard(op, { home }).allow, false);
      guard.advanceSessionInstructionEpoch(op, { home });
      guard.clearSessionLoopGuard(op, { home });
      guard.consultSessionLoopGuard(op, { home: other });
    });
    assert.equal(win.calls.length, 6);
    assert.equal(win.verifies.length, 6);
    assert.deepEqual(win.lockHeld, [], 'the proof (the PowerShell spawn) was never called with the lock file present');
    // a throwing callback releases the lock for the next caller
    fs.writeFileSync(path.join(home, '.marrow', 'session-loop-guard', 'state.json'), '{"version":2}\n');
    onWindows(win, () => {
      assert.throws(() => guard.consultSessionLoopGuard(operation(), { home }), UnsafeLoopGuardStateError);
      assert.equal(fs.existsSync(path.join(home, '.marrow', 'session-loop-guard', '.state.lock')), false, 'the lock is released');
      assert.equal(guard.consultSessionLoopGuard(operation(), { home: other }).allow, true);
    });
    assert.deepEqual(win.lockHeld, []);
  } finally { cleanup(home, other); }
});

// ML (loopguard-race, MF-D): the holder's unlink seen half-way. Linux answers an lstat of a file in the middle of its unlink with
// 0 links; the win32 lock code read that as a hard-linked lock and refused a hook whose neighbour had only released the lock.
// Only a plain file with 0 links is that release; every other shape at the lock path stays unsafe, inside the same 40 attempts.
const LOCK_ATTEMPTS = 80;
const LINUX_FILES = { skip: process.platform === 'win32' && 'Linux-only row: the 0-link answer, links, FIFOs and mode bits are Linux file behaviour; the win32 branch runs here over real Linux files' };
const realLstat = fs.lstatSync;
const realOpen = fs.openSync;
function plantLock(home) {
  const directory = path.join(home, '.marrow', 'session-loop-guard');
  fs.mkdirSync(directory, { recursive: true });
  const lock = path.join(directory, '.state.lock');
  fs.writeFileSync(lock, '', { mode: 0o600 });
  return lock;
}
/** The bigint lstat answer with some fields changed (nlink, uid, mode); the rest is what the disk says. */
const forged = (stat, fields) => Object.assign(Object.create(Object.getPrototypeOf(stat)), stat, fields);

/**
 * Spies node:fs (the compiled guard calls fs.* at call time) for one win32 call. `handlers.open(n)` runs before the n-th open of
 * the lock; `handlers.lstat(n, stat)` may return another answer for the n-th lstat of the lock (stat is the real answer).
 * Every open or rename of any other path in the state folder is logged with whether this call held the lock at that moment.
 */
function spyWin32(lock, handlers = {}) {
  const real = { open: fs.openSync, lstat: fs.lstatSync, unlink: fs.unlinkSync, rename: fs.renameSync, wait: Atomics.wait };
  const directory = path.dirname(lock);
  const calls = { open: 0, lstat: 0, waits: 0, state: [] };
  let held = false;
  const inState = (target) => typeof target === 'string' && path.dirname(target) === directory && target !== lock;
  fs.openSync = function open(target, ...rest) {
    if (target === lock) {
      calls.open += 1;
      if (calls.open > 250) throw new Error('runaway open of the lock');
      if (handlers.open) handlers.open(calls.open);
      const fd = real.open.call(this, target, ...rest);
      held = true;
      return fd;
    }
    if (inState(target)) calls.state.push({ op: 'open', held });
    return real.open.call(this, target, ...rest);
  };
  fs.lstatSync = function lstat(target, ...rest) {
    const stat = real.lstat.call(this, target, ...rest);
    if (target !== lock) {
      if (inState(target)) calls.state.push({ op: 'lstat', held });
      return stat;
    }
    calls.lstat += 1;
    const answer = handlers.lstat && handlers.lstat(calls.lstat, stat);
    return answer || stat;
  };
  fs.unlinkSync = function unlink(target, ...rest) {
    if (target === lock) held = false;
    return real.unlink.call(this, target, ...rest);
  };
  fs.renameSync = function rename(from, to) {
    if (inState(from) || inState(to)) calls.state.push({ op: 'rename', held });
    return real.rename.call(this, from, to);
  };
  Atomics.wait = () => { calls.waits += 1; return 'timed-out'; };
  return {
    calls,
    restore() {
      fs.openSync = real.open;
      fs.lstatSync = real.lstat;
      fs.unlinkSync = real.unlink;
      fs.renameSync = real.rename;
      Atomics.wait = real.wait;
    },
  };
}
function consultSpied(home, lock, handlers, win = fakeWindows()) {
  const spy = spyWin32(lock, handlers);
  let value; let error = null;
  try { value = onWindows(win, () => guard.consultSessionLoopGuard(operation(), { home })); } catch (thrown) { error = thrown; } finally { spy.restore(); }
  return { value, error, calls: spy.calls, win };
}
const unsafeNoState = (result, message) => {
  assert.ok(result.error instanceof UnsafeLoopGuardStateError, `${message}: unsafe (${result.error && result.error.name})`);
  assert.deepEqual(result.calls.state, [], `${message}: no state read or write`);
  assert.equal(result.win.verifies.length, 0, `${message}: the lock-time check never ran`);
};

test('ML-1: a plain lock the holder is unlinking (0 links seen) is a release: the next attempt takes the lock and allows', LINUX_FILES, () => {
  const home = scratch();
  try {
    const lock = plantLock(home);
    const result = consultSpied(home, lock, { lstat: (n, stat) => {
      if (n !== 1) return null;
      fs.unlinkSync(lock);
      return forged(stat, { nlink: 0n });
    } });
    assert.equal(result.error, null);
    assert.equal(result.value.allow, true);
    assert.equal(result.calls.open, 2, 'one retry, inside the same loop');
    assert.equal(result.calls.waits, 0, 'no wait added: the 0-link answer is the ENOENT case');
    assert.equal(result.win.verifies.length, 1, 'the lock finally taken is checked under the lock');
    assert.ok(result.calls.state.length > 0 && result.calls.state.every((entry) => entry.held), 'state is touched only while the lock is held');
    assert.equal(fs.existsSync(lock), false, 'the lock is released after the call');
    onWindows(fakeWindows(), () => {
      guard.recordSessionLoopOutcome(operation(), true, { ok: 1 }, { home });
      assert.equal(guard.consultSessionLoopGuard(operation(), { home }).allow, false, 'the loop guard still stops the repeat');
    });
  } finally { cleanup(home); }
});

test('ML-1b: after a 0-link retry the lock taken passes every check: a hard-linked new lock or a failed folder check is unsafe', LINUX_FILES, () => {
  const home = scratch();
  const other = scratch();
  try {
    const lock = plantLock(home);
    const linked = consultSpied(home, lock, { lstat: (n, stat) => {
      if (n === 1) { fs.unlinkSync(lock); return forged(stat, { nlink: 0n }); }
      fs.linkSync(lock, `${lock}.twin`);
      return realLstat(lock, { bigint: true });
    } });
    unsafeNoState(linked, 'hard link made to the new lock');
    assert.equal(linked.calls.open, 2);
    const otherLock = plantLock(other);
    const refused = consultSpied(other, otherLock, { lstat: (n, stat) => {
      if (n !== 1) return null;
      fs.unlinkSync(otherLock);
      return forged(stat, { nlink: 0n });
    } }, fakeWindows({ verifyFalse: true }));
    assert.ok(refused.error instanceof UnsafeLoopGuardStateError, 'a failed lock-time folder check is unsafe after a retry too');
    assert.deepEqual(refused.calls.state, []);
    assert.equal(refused.win.verifies.length, 1);
    assert.equal(fs.existsSync(otherLock), false, 'the refused call releases its own lock');
  } finally { cleanup(home, other); }
});

test('ML-2: a real hard link to the lock (2 links) is unsafe on the first attempt, and the lock is left alone', LINUX_FILES, () => {
  const home = scratch();
  try {
    const lock = plantLock(home);
    fs.linkSync(lock, `${lock}.twin`);
    const result = consultSpied(home, lock);
    unsafeNoState(result, 'hard link');
    assert.equal(result.calls.open, 1);
    assert.equal(fs.existsSync(lock), true, 'a lock that was not ours is not removed');
  } finally { cleanup(home); }
});

test('ML-3 and ML-4: a link (to a file, a folder or nothing), a folder or a FIFO at the lock path is unsafe on the first attempt, also when it answers 0 links', LINUX_FILES, () => {
  const shapes = [
    ['symlink to a file', (lock, home) => { fs.writeFileSync(path.join(home, 'file'), ''); fs.symlinkSync(path.join(home, 'file'), lock); }],
    ['symlink to a folder', (lock, home) => { fs.mkdirSync(path.join(home, 'folder')); fs.symlinkSync(path.join(home, 'folder'), lock); }],
    ['dangling symlink', (lock, home) => fs.symlinkSync(path.join(home, 'elsewhere'), lock)],
    ['folder', (lock) => fs.mkdirSync(lock)],
  ];
  if (spawnSync('mkfifo', ['--help'], { stdio: 'ignore' }).status === 0) shapes.push(['fifo', (lock) => assert.equal(spawnSync('mkfifo', [lock]).status, 0)]);
  for (const [name, make] of shapes) {
    for (const zero of [false, true]) {
      const home = scratch();
      try {
        const lock = plantLock(home);
        fs.unlinkSync(lock);
        make(lock, home);
        const result = consultSpied(home, lock, { lstat: (n, stat) => (zero ? forged(stat, { nlink: 0n }) : null) });
        unsafeNoState(result, `${name}${zero ? ' answering 0 links' : ''}`);
        assert.equal(result.calls.open, 1, `${name}: refused on the first attempt, never retried`);
        assert.ok(realLstat(lock), `${name}: left in place`);
      } finally { cleanup(home); }
    }
  }
});

test('ML-5: endless 0-link churn (the holder re-creates and unlinks forever) is unsafe after the same 40 attempts, with no state read or write', LINUX_FILES, () => {
  const home = scratch();
  try {
    const lock = plantLock(home);
    const churn = consultSpied(home, lock, {
      open: () => { if (!fs.existsSync(lock)) fs.closeSync(realOpen(lock, 'wx', 0o600)); },
      lstat: (n, stat) => { fs.unlinkSync(lock); return forged(stat, { nlink: 0n }); },
    });
    unsafeNoState(churn, 'endless churn');
    assert.equal(churn.calls.open, LOCK_ATTEMPTS, 'the existing bound, no new budget');
    assert.equal(churn.calls.lstat, LOCK_ATTEMPTS);
    assert.equal(churn.calls.waits, 0, 'no sleep added');
    const phantom = consultSpied(home, plantLock(home), { lstat: (n, stat) => forged(stat, { nlink: 0n }) });
    unsafeNoState(phantom, 'a lock that stays but answers 0 links forever');
    assert.equal(phantom.calls.open, LOCK_ATTEMPTS);
    assert.equal(fs.existsSync(lock), true, 'the 0-link path never removes the lock');
  } finally { cleanup(home); }
});

test('ML-6: a lock with another mode or another owner gets the same answer as before: a held lock, unsafe after 40 attempts and 40 waits', LINUX_FILES, () => {
  const cases = [
    ['mode 0644', (lock) => fs.chmodSync(lock, 0o644), null],
    ['mode 0000', (lock) => fs.chmodSync(lock, 0o000), null],
    ['another owner', () => {}, (n, stat) => forged(stat, { uid: stat.uid + 1n })],
  ];
  for (const [name, make, lstat] of cases) {
    const home = scratch();
    try {
      const lock = plantLock(home);
      make(lock);
      const result = consultSpied(home, lock, { lstat });
      unsafeNoState(result, name);
      assert.equal(result.calls.open, LOCK_ATTEMPTS, name);
      assert.equal(result.calls.waits, LOCK_ATTEMPTS, name);
      assert.equal(fs.existsSync(lock), true, `${name}: left in place`);
    } finally { cleanup(home); }
  }
});

test('RC-3 and AB59: four hook processes at once all allow; none says unsafe', async () => {
  const home = scratch();
  const script = `
    const guard = require(${JSON.stringify(path.join(__dirname, '..', 'dist', 'session-loop-guard.js'))});
    const win = {
      platform: 'win32',
      ensure(home) {
        const fs = require('node:fs'); const path = require('node:path');
        const directory = path.join(home, '.marrow', 'session-loop-guard');
        fs.mkdirSync(directory, { recursive: true });
        const hold = Date.now() + 150; while (Date.now() < hold) { /* the PowerShell spawn would take this long, and it must not hold the lock */ }
        return { ok: true, marrow: path.join(home, '.marrow'), directory, target: path.join(directory, 'state.json'), stateProven: false, identity: 'x' };
      },
      verify: () => true,
    };
    const results = guard.withLoopGuardPlatform(win, () => Array.from({ length: 6 }, (_, index) => {
      try { return guard.consultSessionLoopGuard({ sessionId: 's' + process.argv[1], harness: 'codex', toolName: 'Bash', toolInput: { n: index }, readOnly: true }, { home: process.argv[2] }).allow; }
      catch (error) { return error.name; }
    }));
    process.stdout.write(JSON.stringify(results));
  `;
  try {
    const children = [1, 2, 3, 4].map((id) => new Promise((resolve) => {
      const child = require('node:child_process').spawn(process.execPath, ['-e', script, String(id), home], { stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '';
      child.stdout.on('data', (chunk) => { out += chunk; });
      child.on('close', () => resolve(out));
    }));
    const outputs = (await Promise.all(children)).map((text) => JSON.parse(text));
    for (const results of outputs) assert.deepEqual(results, [true, true, true, true, true, true]);
  } finally { cleanup(home); }
});

test('G7 and G3: without getuid a POSIX host refuses, and the win32 branch never calls owned()', { skip: process.platform === 'win32' && 'POSIX-only row: a real Windows host has no getuid or POSIX mode bits; the win32 branch has its own rows' }, () => {
  const home = scratch();
  const descriptor = Object.getOwnPropertyDescriptor(process, 'getuid');
  try {
    Object.defineProperty(process, 'getuid', { value: undefined, configurable: true, writable: true });
    assert.throws(() => guard.consultSessionLoopGuard(operation(), { home }), UnsafeLoopGuardStateError);
    onWindows(fakeWindows(), () => assert.equal(guard.consultSessionLoopGuard(operation(), { home }).allow, true));
  } finally {
    Object.defineProperty(process, 'getuid', descriptor);
    cleanup(home);
  }
});

test('U-G6 and AB1: only the real process.platform picks the branch; env and event fields do nothing', { skip: process.platform === 'win32' && 'POSIX-only row: a real Windows host has no getuid or POSIX mode bits; the win32 branch has its own rows' }, () => {
  const home = scratch();
  const previous = process.env.OS;
  process.env.OS = 'Windows_NT';
  try {
    assert.equal(guard.consultSessionLoopGuard(operation(), { home }).allow, true);
    assert.equal(fs.lstatSync(path.join(home, '.marrow', 'session-loop-guard')).mode & 0o777, 0o700);
    assert.equal(fs.lstatSync(guard.sessionLoopGuardPath(home)).mode & 0o777, 0o600);
  } finally {
    if (previous === undefined) delete process.env.OS; else process.env.OS = previous;
    cleanup(home);
  }
  const run = (extra) => {
    const dir = scratch();
    try {
      const result = spawnSync(process.execPath, [path.join(__dirname, '..', 'dist', 'cli.js'), 'cursor-pre-action-hook'], {
        cwd: dir, encoding: 'utf8', timeout: 20_000,
        env: { ...process.env, HOME: dir, USERPROFILE: dir, OS: 'Windows_NT', MARROW_API_KEY: '', MARROW_KEY: '' },
        input: JSON.stringify({ conversation_id: 'ab1', hook_event_name: 'beforeShellExecution', command: 'git status', cwd: dir, workspace_roots: [dir], ...extra }),
      });
      return { status: result.status, stdout: result.stdout, mode: fs.lstatSync(path.join(dir, '.marrow', 'session-loop-guard')).mode & 0o777 };
    } finally { cleanup(dir); }
  };
  const base = run({});
  assert.deepEqual(run({ platform: 'win32' }), base);
  assert.deepEqual(run({ os: 'Windows_NT', process: { platform: 'win32' } }), base);
  assert.equal(base.mode, 0o700, 'the POSIX branch ran');
});

test('AB38 and U-LG7: POSIX still denies a group- or world-writable ~/.marrow, a loose state dir and a loose state file', { skip: process.platform === 'win32' && 'POSIX-only row: a real Windows host has no getuid or POSIX mode bits; the win32 branch has its own rows' }, () => {
  const cases = [
    ['marrow 0777', (home) => fs.chmodSync(path.join(home, '.marrow'), 0o777)],
    ['marrow 0757', (home) => fs.chmodSync(path.join(home, '.marrow'), 0o757)],
    ['marrow 0775', (home) => fs.chmodSync(path.join(home, '.marrow'), 0o775)],
    ['guard 0750', (home) => fs.chmodSync(path.join(home, '.marrow', 'session-loop-guard'), 0o750)],
    ['guard 0777', (home) => fs.chmodSync(path.join(home, '.marrow', 'session-loop-guard'), 0o777)],
    ['state 0644', (home) => fs.chmodSync(guard.sessionLoopGuardPath(home), 0o644)],
    ['marrow symlink', (home) => { const real = path.join(home, 'real'); fs.renameSync(path.join(home, '.marrow'), real); fs.symlinkSync(real, path.join(home, '.marrow')); }],
  ];
  for (const [label, mutate] of cases) {
    const home = scratch();
    try {
      guard.consultSessionLoopGuard(operation(), { home });
      mutate(home);
      assert.throws(() => guard.consultSessionLoopGuard(operation(), { home }), UnsafeLoopGuardStateError, label);
    } finally { cleanup(home); }
  }
});

// ---- U-COL1, U-COL5 ----------------------------------------------------------------------------

test('U-COL1: the same operation and the same secret give the same fingerprint and receipt on the win32 path and the POSIX path', () => {
  const secret = randomBytes(32).toString('base64url');
  const seed = (home) => {
    const directory = path.join(home, '.marrow', 'session-loop-guard');
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    fs.chmodSync(path.join(home, '.marrow'), 0o700);
    fs.chmodSync(directory, 0o700);
    fs.writeFileSync(path.join(directory, 'state.json'), `${JSON.stringify({ version: 1, secret, sessions: {} })}\n`, { mode: 0o600 });
  };
  const posix = scratch();
  const windows = scratch();
  try {
    seed(posix);
    seed(windows);
    const a = guard.consultSessionLoopGuard(operation(), { home: posix });
    const b = onWindows(fakeWindows(), () => guard.consultSessionLoopGuard(operation(), { home: windows }));
    assert.equal(a.fingerprint, b.fingerprint);
    assert.equal(a.receipt, b.receipt);
    assert.match(b.receipt, /^lgr_[a-f0-9]{24}$/);
    const c = onWindows(fakeWindows(), () => guard.consultSessionLoopGuard(operation({ toolInput: { cmd: 'npm test ' } }), { home: windows }));
    assert.notEqual(c.fingerprint, a.fingerprint, 'a trailing space is a different operation (no folding added)');
    const distinct = new Set([a.fingerprint]);
    for (const toolInput of [{ cmd: 'type C:\\Users\\A\\x' }, { cmd: 'type C:\\Users\\a\\x' }, { cmd: 'curl https://x.example/?k=REDACTED&a=1' }, { cmd: 'curl https://x.example/?k=REDACTED&a=2' },
      { cmd: 'X=1 npm test' }, { cmd: 'X=2 npm test' }, { cmd: 'npm test', field: 1 }, { cmd: 'npm test', field: 2 }]) {
      distinct.add(onWindows(fakeWindows(), () => guard.consultSessionLoopGuard(operation({ toolInput }), { home: windows })).fingerprint);
    }
    assert.equal(distinct.size, 9, 'U-COL2 for the loop fingerprint: any difference outside the secret is a different key');
    for (const home of [posix, windows]) assert.equal(fs.readFileSync(guard.sessionLoopGuardPath(home), 'utf8').includes('npm test'), false);
  } finally { cleanup(posix, windows); }
});

test('U-COL5: a runtime dummy key is in no output, state file, deny text or fake-spawn argv and env (allow, loop deny, unsafe deny)', async () => {
  const canary = `synthetic-${randomBytes(18).toString('hex')}`;
  const home = scratch();
  const originalWrite = process.stdout.write;
  const originalFetch = globalThis.fetch;
  const previous = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE, MARROW_API_KEY: process.env.MARROW_API_KEY, MARROW_KEY: process.env.MARROW_KEY };
  let output = '';
  process.stdout.write = (chunk) => { output += String(chunk); return true; };
  globalThis.fetch = async () => { throw new Error('network must stay unused'); };
  process.env.HOME = home;
  process.env.USERPROFILE = home; // os.homedir() reads USERPROFILE on a real Windows host
  process.env.MARROW_API_KEY = canary;
  try {
    const event = (id, command) => ({ session_id: 'col5', tool_use_id: id, tool_name: 'functions.exec', tool_input: { cmd: command } });
    await onWindows(fakeWindows(), () => runPreActionHookCommand(event('t1', 'git status')));
    await onWindows(fakeWindows(), () => runHookCommand({ ...event('t1', 'git status'), hook_event_name: 'PostToolUse', success: true, tool_result: { canary_in_result: canary } }));
    const firstState = fs.readFileSync(guard.sessionLoopGuardPath(home), 'utf8');
    await onWindows(fakeWindows(), () => runPreActionHookCommand(event('t2', 'git status')));
    const denied = onWindows(fakeWindows(), () => {
      const op = { sessionId: 'col5', agentId: 'a', harness: 'codex', toolName: 'functions.exec', toolInput: { cmd: 'npm test' }, readOnly: true };
      guard.consultSessionLoopGuard(op, { home });
      guard.recordSessionLoopOutcome(op, true, { canary_in_result: canary }, { home });
      return guard.consultSessionLoopGuard(op, { home });
    });
    assert.equal(denied.allow, false, 'the loop deny row ran');
    assert.equal(JSON.stringify(denied).includes(canary), false);
    await onWindows(fakeWindows({ fail: 'acl' }), () => runPreActionHookCommand(event('t3', 'ls')));
    assert.ok(output.includes(UNSAFE_TEXT), 'the unsafe deny row ran');
    assert.equal(output.includes(canary), false, 'no output contains the key');
    assert.equal(firstState.includes(canary), false);
    assert.equal(fs.readFileSync(guard.sessionLoopGuardPath(home), 'utf8').includes(canary), false);
    const state = JSON.parse(fs.readFileSync(guard.sessionLoopGuardPath(home), 'utf8'));
    assert.equal(output.includes(state.secret), false, 'the loop-state secret is never printed');
  } finally {
    process.stdout.write = originalWrite;
    globalThis.fetch = originalFetch;
    for (const [key, value] of Object.entries(previous)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; }
    cleanup(home);
  }
});

// ---- U-CWD -------------------------------------------------------------------------------------

test('U-CWD1 to CWD3: on win32 no event cwd is a workspace; on POSIX the rule is unchanged', () => {
  assert.equal(mapperEnv('C:\\Users\\x', 'C:\\x', 100, 'win32').cwd, null);
  assert.equal(mapperEnv('C:\\Users\\x', '/tmp/ws', 100, 'win32').cwd, null);
  assert.equal(mapperEnv('C:\\Users\\x', '/', 100, 'win32').cwd, null);
  assert.equal(mapperEnv('/home/x', '/tmp/ws', 100, 'linux').cwd, '/tmp/ws');
  assert.equal(mapperEnv('/home/x', '/tmp/ws', 100).cwd, process.platform === 'win32' ? null : '/tmp/ws', 'the default is the real platform');
  assert.equal(mapperEnv('/home/x', 'relative/dir', 100, 'linux').cwd, null);
  assert.equal(mapperEnv('/home/x', 42, 100, 'darwin').cwd, null);
  assert.equal(mapperEnv('C:\\Users\\x', '/tmp/ws', 100, 'win32').platform, 'win32');
  assert.equal(mapperEnv('/Users/x', '/tmp/ws', 100, 'darwin').platform, 'darwin');
});

test('AB2: a forged /tmp/ws cwd on win32 makes a recursive delete an unknown-workspace stop', () => {
  const { evaluateSeatbelt } = require('../dist/seatbelt/mapper.js');
  const decide = (platform, cwd) => evaluateSeatbelt({ tool_name: 'Bash', tool_input: { command: 'rm -rf ./x' } }, mapperEnv('/home/x', cwd, 250, platform));
  const forged = decide('win32', '/tmp/ws');
  assert.equal(forged.decision, 'stop');
  assert.match(forged.rule, /^S5\./);
  assert.ok(forged.reasons.includes('rm_recursive_unknown_cwd') || forged.hits.some((hit) => /unknown_cwd/.test(hit.reason)), JSON.stringify(forged.reasons));
});

// ---- U-CS, U-K ---------------------------------------------------------------------------------

function asWindowsModes(run) {
  const original = fs.lstatSync;
  fs.lstatSync = function patched(file, ...rest) {
    const stat = original.call(fs, file, ...rest);
    if (rest[0] && rest[0].bigint) return stat;
    return Object.create(stat, { mode: { value: (stat.isDirectory() ? 0o040000 : 0o100000) | 0o666 } });
  };
  try { return run(); } finally { fs.lstatSync = original; }
}

test('U-CS1 and CS2: control.json on Windows-like modes is unsafe, an absent one is default_enabled (unchanged)', () => {
  const home = scratch();
  try {
    asWindowsModes(() => assert.deepEqual(readLocalControlState({ home }), { enabled: true, state: 'default_enabled', changed_at: null }));
    const directory = path.join(home, '.marrow');
    fs.mkdirSync(directory, { mode: 0o700 });
    asWindowsModes(() => assert.equal(readLocalControlState({ home }).state, 'default_enabled'));
    const file = path.join(directory, 'control.json');
    fs.writeFileSync(file, `${JSON.stringify({ version: 1, enabled: false, changed_at: new Date().toISOString(), changed_by: 'owner', change_id: `ctl_${'a'.repeat(32)}` })}\n`, { mode: 0o600 });
    asWindowsModes(() => assert.throws(() => readLocalControlState({ home }), (error) => error.name === 'UnsafeControlStateError'));
  } finally { cleanup(home); }
});

test('U-K1: the env.ts owner-file refusal on win32 is unchanged (a 0644 file supplies no key and names the environment fix)', () => {
  const root = scratch();
  const home = path.join(root, 'home');
  const key = `synthetic-${randomBytes(12).toString('hex')}`;
  fs.mkdirSync(path.join(home, '.marrow'), { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(home, '.marrow', 'env'), `MARROW_API_KEY=${key}\n`, { mode: 0o644 });
  fs.chmodSync(path.join(home, '.marrow', 'env'), 0o644);
  const original = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { value: 'win32' });
  try {
    const resolved = resolveMarrowEnv({ cwd: root, home, env: {} });
    assert.equal(resolved.missing, true);
    assert.equal(resolved.apiKey, '');
    assert.match(resolved.exactFix, /owner-only file permissions cannot be confirmed on Windows\. Fix: set MARROW_API_KEY in your environment/);
    assert.equal(JSON.stringify(resolved).includes(key), false);
  } finally {
    Object.defineProperty(process, 'platform', original);
    cleanup(root);
  }
});
