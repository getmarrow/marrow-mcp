'use strict';

// fu:403132e463465833 (F10): under a symlinked HOME the lifecycle spool refuses its path ("cannot contain symlinked components").
// That refusal must never cost a tools/call its reply: every call is answered (an error or a result), and the spool still writes
// nothing. The real dist/cli.js runs over stdio against a loopback stand-in for the Marrow API. The key is made at run time.
const assert = require('node:assert/strict');
const test = require('node:test');
const http = require('node:http');
const { spawn } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const CLI = join(__dirname, '..', 'dist', 'cli.js');
const REWRITE_SOURCE = `'use strict';
const port = process.env.MARROW_TEST_LOOPBACK_PORT;
const realFetch = globalThis.fetch;
globalThis.fetch = (url, init) => {
  const text = typeof url === 'string' ? url : url instanceof URL ? url.href : url && url.url;
  if (typeof text === 'string' && text.startsWith('https://api.example.test')) return realFetch('http://127.0.0.1:' + port + text.slice('https://api.example.test'.length), init);
  return realFetch(url, init);
};
`;

// mode 'fail': every route answers 500 (a tool failure); 'ok': marrow_auto's routes answer a low-risk commit.
async function startDouble(mode) {
  const paths = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      paths.push(req.url.split('?')[0]);
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'stand-in failure', details: { code: 'MARROW_TEST_FAILURE', retryable: false } }));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { port: server.address().port, paths, mode, close: () => new Promise((resolve) => server.close(resolve)) };
}

async function runMcp(home, double, calls, timeoutMs = 12_000) {
  const dir = mkdtempSync(join(tmpdir(), 'marrow-spool-link-pre-'));
  const preload = join(dir, 'loopback-rewrite.cjs');
  writeFileSync(preload, REWRITE_SOURCE);
  const child = spawn(process.execPath, [CLI], {
    env: {
      PATH: process.env.PATH, HOME: home, MARROW_API_KEY: `mrw_test_${randomBytes(16).toString('hex')}`, MARROW_BASE_URL: 'https://api.example.test',
      MARROW_AGENT_ID: 'agent-one', MARROW_TOOL_PROFILE: 'core', MARROW_SESSION_ID: 'mcp-session-1', MARROW_REQUEST_TIMEOUT_MS: '2000',
      MARROW_HOOK_BACKGROUND_NUDGE: 'false', MARROW_PASSIVE_TOKEN_USAGE: 'false', MARROW_AUTO_ENROLL: 'false',
      MARROW_TEST_LOOPBACK_PORT: String(double.port), NODE_OPTIONS: `--require=${preload}`, NODE_DISABLE_COMPILE_CACHE: '1', TMPDIR: tmpdir(),
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const replies = new Map();
  let buffer = '';
  let stderr = '';
  const ids = calls.map((_, i) => 3 + i);
  const started = Date.now();
  const done = new Promise((resolve) => {
    const timer = setTimeout(resolve, timeoutMs);
    child.stdout.on('data', (chunk) => {
      buffer += chunk;
      let at;
      while ((at = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, at).trim();
        buffer = buffer.slice(at + 1);
        if (!line) continue;
        try { const row = JSON.parse(line); if (row && row.id != null) replies.set(row.id, row); } catch { /* not a reply */ }
        if (ids.every((id) => replies.has(id))) { clearTimeout(timer); resolve(); }
      }
    });
    child.on('close', () => { clearTimeout(timer); resolve(); });
  });
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const input = [{ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }, ...calls.map((params, i) => ({ jsonrpc: '2.0', id: 3 + i, method: 'tools/call', params }))];
  child.stdin.write(`${input.map((row) => JSON.stringify(row)).join('\n')}\n`);
  await done;
  const ms = Date.now() - started;
  child.stdin.end();
  // Wait for the server to exit before its fixture home is removed: a writable spool may still be written as it stops.
  const exited = () => child.exitCode !== null || child.signalCode !== null;
  const closed = exited() ? Promise.resolve() : new Promise((resolve) => child.once('close', resolve));
  child.kill();
  await Promise.race([closed, new Promise((resolve) => setTimeout(resolve, 5_000))]);
  if (!exited()) child.kill('SIGKILL');
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  return { replies, stderr, ms, ids };
}

const CALLS = [
  { name: 'marrow_auto', arguments: { action: 'Rename a local helper', outcome: 'The rename failed: tests broke', success: false } },
  { name: 'marrow_auto', arguments: { action: 'Rename a local helper', outcome: 'Renamed', success: true } },
  { name: 'marrow_agent_status', arguments: {} },
  { name: 'marrow_orient', arguments: { task: 'rename a helper' } },
];

test('fu:403132e4 under a symlinked HOME every tools/call is answered, and the spool writes nothing', async () => {
  const root = mkdtempSync(join(tmpdir(), 'marrow-spool-link-'));
  const real = join(root, 'real-home');
  mkdirSync(real, { mode: 0o700 });
  const home = join(root, 'home-link');
  symlinkSync(real, home);
  const double = await startDouble('fail');
  try {
    const run = await runMcp(home, double, CALLS);
    for (const [index, id] of run.ids.entries()) {
      const reply = run.replies.get(id);
      assert.ok(reply, `${CALLS[index].name} #${index}: no reply within the wait (${run.ms} ms)`);
      assert.ok(reply.result || reply.error, `${CALLS[index].name} #${index}: a reply carries a result or an error`);
      assert.equal(JSON.stringify(reply).includes(real), false, `${CALLS[index].name} #${index}: no path in the reply`);
      assert.equal(JSON.stringify(reply).includes('symlinked components'), false, `${CALLS[index].name} #${index}: the spool's own refusal text is not the reply`);
    }
    for (const id of [3, 4]) {
      const reply = run.replies.get(id);
      assert.equal(reply.error, undefined, `marrow_auto ${id}: its own result, not a protocol error`);
      const body = JSON.parse(reply.result.content[0].text);
      assert.deepEqual(body.receipt, { accepted: false, queued: false, state: 'unavailable', reason: 'spool_refused' }, `marrow_auto ${id}`);
      assert.notEqual(body.logging, 'durably_queued', `marrow_auto ${id}: never "durably_queued" when nothing was queued`);
    }
    assert.equal(existsSync(join(real, '.marrow', 'spool')) && readdirSync(join(real, '.marrow', 'spool')).length > 0, false, 'the spool still writes nothing');
  } finally {
    await double.close();
    rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('fu:403132e4 control: under a real HOME the same calls are answered as before', async () => {
  const root = mkdtempSync(join(tmpdir(), 'marrow-spool-real-'));
  const home = join(root, 'home');
  mkdirSync(home, { mode: 0o700 });
  const double = await startDouble('fail');
  try {
    const run = await runMcp(home, double, CALLS);
    for (const [index, id] of run.ids.entries()) assert.ok(run.replies.get(id), `${CALLS[index].name} #${index}: no reply`);
    const body = JSON.parse(run.replies.get(3).result.content[0].text);
    assert.equal(body.receipt.queued, true, 'a writable spool queues as before');
  } finally {
    await double.close();
    rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
