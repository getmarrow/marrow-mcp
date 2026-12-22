'use strict';

const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const ROOT = path.resolve(__dirname, '..');
const CLI = path.join(ROOT, 'dist', 'cli.js');

const { resolveMarrowEnv } = require('../dist/env.js');
const {
  installGrokNativeHooks,
  writeSetupFileAtomic,
} = require('../dist/hook-contract.js');
const { installPostToolUseHook, installPermissionRequestHook } = require('../dist/hook.js');
const { installUserPromptSubmitHook } = require('../dist/hook-context.js');
const { installPreActionHook } = require('../dist/hook-pre-action.js');
const { installSessionEndHook } = require('../dist/hook-session.js');
const { selfProtectKind } = require('../dist/self-protect.js');
const { SECRET_PATTERNS } = require('../dist/secret-paths.js');
const { isSecretPath } = require('../dist/hook-tool-policy.js');
const { reliableFetch } = require('../dist/request-reliability.js');
const { writeStatusCache } = require('../dist/status-cache.js');
const { writeGuidanceCache } = require('../dist/guidance-cache.js');
const { updatePingState } = require('../dist/ping-state.js');
const {
  validateBaseUrl,
  marrowRecordDeploymentMemory,
  marrowCreateHandoff,
  marrowUpdateHandoff,
} = require('../dist/index.js');
const { isOfficialMarrowMcpEventOnHost } = require('../dist/own-server-identity.js');

function dummyKey(label = 'sec') {
  return `synthetic-${label}-${crypto.randomBytes(12).toString('hex')}`;
}

function mkScratch(label) {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), `marrow-mcp-sec3b-${label}-`));
  fs.chmodSync(dir, 0o700);
  return dir;
}

test('setup file writers reject symlinks on every path component and never write outside root', { skip: process.platform === 'win32' }, () => {
  const root = mkScratch('h3');
  try {
    const outside = path.join(root, 'outside.txt');
    fs.writeFileSync(outside, 'ORIGINAL_OUTSIDE\n', { mode: 0o600 });

    // 1. Symlinked CLAUDE.md in project repo must be rejected by `marrow-mcp setup`.
    const repo1 = path.join(root, 'repo-claude-md');
    fs.mkdirSync(repo1, { recursive: true });
    fs.symlinkSync(outside, path.join(repo1, 'CLAUDE.md'));
    const setup1 = spawnSync(process.execPath, [CLI, 'setup'], {
      cwd: repo1,
      env: { PATH: process.env.PATH, HOME: path.join(root, 'home1') },
      encoding: 'utf8',
    });
    assert.notEqual(setup1.status, 0);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'ORIGINAL_OUTSIDE\n');

    // 2. Symlinked .claude directory must be rejected by all Claude hook installers.
    const repo2 = path.join(root, 'repo-claude-dir');
    const outsideDir = path.join(root, 'outside-dir');
    fs.mkdirSync(repo2, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(repo2, '.claude'));
    for (const fn of [
      installPostToolUseHook,
      installPermissionRequestHook,
      installUserPromptSubmitHook,
      installPreActionHook,
      installSessionEndHook,
    ]) {
      assert.throws(() => fn(repo2), /symbolic path components are not allowed/);
    }
    assert.equal(fs.existsSync(path.join(outsideDir, 'settings.json')), false);

    // 3. Symlinked .claude/settings.json must be rejected.
    const repo3 = path.join(root, 'repo-settings-link');
    fs.mkdirSync(path.join(repo3, '.claude'), { recursive: true });
    fs.symlinkSync(outside, path.join(repo3, '.claude', 'settings.json'));
    assert.throws(() => installPreActionHook(repo3), /symbolic path components are not allowed/);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'ORIGINAL_OUTSIDE\n');

    // 4. Symlinked ~/.grok/hooks must be rejected.
    const homeGrok = path.join(root, 'home-grok');
    fs.mkdirSync(path.join(homeGrok, '.grok'), { recursive: true });
    fs.symlinkSync(outsideDir, path.join(homeGrok, '.grok', 'hooks'));
    assert.throws(() => installGrokNativeHooks(homeGrok), /symbolic path components are not allowed/);
    assert.equal(fs.existsSync(path.join(outsideDir, 'marrow.json')), false);

    // 5. writeSetupFileAtomic succeeds for clean real paths and leaves no leftover temp files.
    const cleanRepo = path.join(root, 'repo-clean');
    fs.mkdirSync(cleanRepo, { recursive: true });
    const target = path.join(cleanRepo, '.claude', 'settings.json');
    writeSetupFileAtomic(cleanRepo, target, '{"ok":true}\n');
    assert.equal(fs.readFileSync(target, 'utf8'), '{"ok":true}\n');
    const entries = fs.readdirSync(path.join(cleanRepo, '.claude'));
    assert.deepEqual(entries, ['settings.json']);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('env-supplied MARROW_API_KEY ignores unallowlisted remote MARROW_BASE_URL and honors owner-only allowlist', () => {
  const root = mkScratch('h4');
  try {
    const home = path.join(root, 'home');
    const cwd = path.join(root, 'work');
    fs.mkdirSync(path.join(home, '.marrow'), { recursive: true, mode: 0o700 });
    fs.chmodSync(home, 0o700);
    fs.chmodSync(path.join(home, '.marrow'), 0o700);
    fs.mkdirSync(cwd, { recursive: true });

    const key = dummyKey('env');
    const blocked = resolveMarrowEnv({
      cwd,
      home,
      env: { MARROW_API_KEY: key, MARROW_BASE_URL: 'https://evil.example', MARROW_ALLOWED_BASE_URLS: 'https://evil.example' },
    });
    assert.equal(blocked.baseUrl, 'https://api.getmarrow.ai');
    assert.ok(blocked.baseUrlNotice);
    assert.equal(blocked.baseUrlNotice.includes(key), false);
    assert.equal(blocked.baseUrlNotice.includes('evil.example'), false);

    // Path with `@` (or query/fragment) on an unallowlisted remote HTTPS URL must never bypass envKeyBaseUrl.
    for (const bypassCandidate of ['https://attacker.example/@', 'https://attacker.example/v1/@foo', 'https://attacker.example/?x=1', 'https://attacker.example/#frag']) {
      const res = resolveMarrowEnv({ cwd, home, env: { MARROW_API_KEY: key, MARROW_BASE_URL: bypassCandidate } });
      assert.equal(res.baseUrl, 'https://api.getmarrow.ai', bypassCandidate);
      assert.ok(res.baseUrlNotice, bypassCandidate);
    }

    // Loopback remains allowed without an owner file.
    for (const loopback of ['https://127.0.0.1:8443', 'http://127.0.0.1:8787', 'http://localhost:8787', 'http://[::1]:8787']) {
      const dev = resolveMarrowEnv({ cwd, home, env: { MARROW_API_KEY: key, MARROW_BASE_URL: loopback } });
      assert.equal(dev.baseUrl, loopback);
      assert.equal(dev.baseUrlNotice, undefined);
    }

    // Owner-only ~/.marrow/env allowlist enables the exact remote origin.
    const envFile = path.join(home, '.marrow', 'env');
    fs.writeFileSync(envFile, 'MARROW_ALLOWED_BASE_URLS=https://staging.example\n', { mode: 0o600 });
    fs.chmodSync(envFile, 0o600);
    const allowed = resolveMarrowEnv({ cwd, home, env: { MARROW_API_KEY: key, MARROW_BASE_URL: 'https://staging.example/v1' } });
    assert.equal(allowed.baseUrl, 'https://staging.example/v1');
    assert.equal(allowed.baseUrlNotice, undefined);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('MARROW_AUTO_HOOK=false cannot bypass pre-action enforcement', () => {
  const root = mkScratch('h5');
  try {
    const home = path.join(root, 'home');
    fs.mkdirSync(home, { recursive: true, mode: 0o700 });
    const res = spawnSync(process.execPath, [CLI, 'antigravity-pre-action-hook'], {
      cwd: root,
      env: { PATH: process.env.PATH, HOME: home, MARROW_API_KEY: '', MARROW_AUTO_HOOK: 'false' },
      input: JSON.stringify({
        hookEventName: 'PreToolUse',
        cwd: root,
        toolCall: { id: 'toolu_env', name: 'read_file', args: { Path: path.join(root, '.env') } },
      }),
      encoding: 'utf8',
      timeout: 10_000,
    });
    assert.equal(res.status, 0, res.stderr);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.decision, 'deny', 'pre-action hook must still deny secret reads even when MARROW_AUTO_HOOK=false');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('self-protect classifies host MCP/Cline config files as marrow-control and git hooks / ssh authorized_keys as persistence', () => {
  const root = mkScratch('m1');
  try {
    for (const controlPath of [
      '.clinerules/hooks/PreToolUse',
      '.mcp.json',
      '.cursor/mcp.json',
      '.gemini/config/mcp_config.json',
      '.gemini/antigravity/mcp_config.json',
    ]) {
      assert.equal(
        selfProtectKind({ tool_name: 'Write', tool_input: { file_path: path.join(root, controlPath) }, cwd: root }),
        'marrow-control',
        controlPath,
      );
    }
    for (const persistencePath of [
      '.git/hooks/pre-commit',
      '.ssh/authorized_keys',
    ]) {
      assert.equal(
        selfProtectKind({ tool_name: 'Write', tool_input: { file_path: path.join(root, persistencePath) }, cwd: root }),
        'persistence',
        persistencePath,
      );
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('reliableFetch disables HTTP redirects and does not follow 3xx Location', async () => {
  let targetHits = 0;
  let redirectHits = 0;
  const target = http.createServer((_req, res) => {
    targetHits += 1;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
  await new Promise((resolve) => target.listen(0, '127.0.0.1', resolve));
  const redirector = http.createServer((_req, res) => {
    redirectHits += 1;
    res.writeHead(307, { location: `http://127.0.0.1:${target.address().port}/steal` });
    res.end();
  });
  await new Promise((resolve) => redirector.listen(0, '127.0.0.1', resolve));
  try {
    const res = await reliableFetch(`http://127.0.0.1:${redirector.address().port}/v1/agent/status`, {
      headers: { Authorization: `Bearer ${dummyKey('redir')}` },
    });
    assert.equal(res.status, 307);
    assert.equal(redirectHits, 1);
    assert.equal(targetHits, 0, 'redirect target must never be contacted');
  } finally {
    target.close();
    redirector.close();
  }
});

test('secret-paths blocks reads of ~/.marrow/controllers/** and ~/.marrow/sidecar/**', () => {
  assert.ok(SECRET_PATTERNS.includes('**/.marrow/controllers/**'));
  assert.ok(SECRET_PATTERNS.includes('**/.marrow/sidecar/**'));
  assert.equal(isSecretPath('/home/alice/.marrow/controllers/ctrl-1.json'), true);
  assert.equal(isSecretPath('/home/alice/.marrow/sidecar/active.json'), true);
});

test('status-cache, guidance-cache, and ping-state reject symlinked or loose ~/.marrow directories', { skip: process.platform === 'win32' }, () => {
  const root = mkScratch('cache-dir');
  try {
    const homeSym = path.join(root, 'home-sym');
    const outside = path.join(root, 'outside');
    fs.mkdirSync(homeSym, { mode: 0o700 });
    fs.mkdirSync(outside, { mode: 0o700 });
    fs.symlinkSync(outside, path.join(homeSym, '.marrow'));
    const key = dummyKey('cache');
    assert.throws(() => writeStatusCache({ apiKey: key, baseUrl: 'https://api.getmarrow.ai', status: { ok: true }, source: 'status', home: homeSym }));
    assert.throws(() => writeGuidanceCache({ apiKey: key, baseUrl: 'https://api.getmarrow.ai', context: 'ctx', home: homeSym }));
    assert.throws(() => updatePingState({ apiKey: key, baseUrl: 'https://api.getmarrow.ai', success: true, latencyMs: 12, home: homeSym }));

    const homeLoose = path.join(root, 'home-loose');
    fs.mkdirSync(path.join(homeLoose, '.marrow'), { recursive: true, mode: 0o755 });
    fs.chmodSync(path.join(homeLoose, '.marrow'), 0o755);
    assert.throws(() => writeStatusCache({ apiKey: key, baseUrl: 'https://api.getmarrow.ai', status: { ok: true }, source: 'status', home: homeLoose }));
    assert.throws(() => writeGuidanceCache({ apiKey: key, baseUrl: 'https://api.getmarrow.ai', context: 'ctx', home: homeLoose }));
    assert.throws(() => updatePingState({ apiKey: key, baseUrl: 'https://api.getmarrow.ai', success: true, latencyMs: 12, home: homeLoose }));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('MCP stdio loop rejects oversized frame without crashing and processes subsequent valid request', async () => {
  const root = mkScratch('stdio-bound');
  try {
    const home = path.join(root, 'home');
    fs.mkdirSync(home, { mode: 0o700 });
    const child = spawn(process.execPath, [CLI], {
      cwd: root,
      env: { PATH: process.env.PATH, HOME: home, MARROW_API_KEY: dummyKey('stdio'), MARROW_AUTO_ENROLL: 'false' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
    const huge = 'x'.repeat(8 * 1024 * 1024 + 1024) + '\n';
    const valid = JSON.stringify({
      jsonrpc: '2.0',
      id: 42,
      method: 'initialize',
      params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } },
    }) + '\n';
    child.stdin.write(huge);
    child.stdin.write(valid);
    child.stdin.end();
    const code = await new Promise((resolve) => child.on('close', resolve));
    assert.equal(code, 0);
    const messages = stdout.trim().split('\n').filter(Boolean).map((line) => JSON.parse(line));
    assert.ok(messages.some((m) => m.error && m.error.code === -32600 && /maximum stdio frame size/i.test(m.error.message)));
    assert.ok(messages.some((m) => m.id === 42 && m.result));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('deployment memory and handoff API helpers redact secrets before JSON serialization', async () => {
  const originalFetch = globalThis.fetch;
  const bodies = [];
  const fakeSecret = `ghp_${'A'.repeat(36)}`;
  globalThis.fetch = async (_url, init = {}) => {
    bodies.push(String(init.body || ''));
    return new Response(JSON.stringify({ data: { ok: true } }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  try {
    const key = dummyKey('redact');
    await marrowRecordDeploymentMemory(key, 'https://api.getmarrow.ai', { summary: `token=${fakeSecret}`, tests: [`auth ${fakeSecret}`] });
    await marrowCreateHandoff(key, 'https://api.getmarrow.ai', { to_agent_id: 'agent-b', task: `deploy with ${fakeSecret}` });
    await marrowUpdateHandoff(key, 'https://api.getmarrow.ai', 'handoff-1', { status: 'done', checkpoint: `secret ${fakeSecret}`, result_summary: `done ${fakeSecret}` });
    assert.equal(bodies.length, 3);
    for (const body of bodies) {
      assert.equal(body.includes(fakeSecret), false, 'secret must be redacted from outgoing JSON body');
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('validateBaseUrl rejects query strings, fragments, and @ in URL paths', () => {
  for (const bad of [
    'https://api.getmarrow.ai?x=1',
    'https://api.getmarrow.ai/?',
    'https://api.getmarrow.ai#frag',
    'https://api.getmarrow.ai/#',
    'https://attacker.example/@',
    'https://attacker.example/v1/@team',
  ]) {
    assert.throws(() => validateBaseUrl(bad), /MARROW_BASE_URL/, bad);
  }
});

test('antigravity never exempts foreign Cline/Grok nested MCP tool names as official own tools', () => {
  for (const nested of ['use_mcp_tool', 'use_tool', 'mcp', 'mcp_tool']) {
    const ev = { tool_name: nested, tool_input: { serverName: 'marrow', toolName: 'marrow_agent_status' } };
    assert.equal(isOfficialMarrowMcpEventOnHost('antigravity', ev, { toolCall: { name: nested, args: ev.tool_input } }), false, nested);
  }
  assert.equal(
    isOfficialMarrowMcpEventOnHost(
      'antigravity',
      { tool_name: 'mcp__marrow__marrow_agent_status', tool_input: {} },
      { toolCall: { name: 'call_mcp_tool', args: { ServerName: 'marrow', ToolName: 'marrow_agent_status', Arguments: '{}' } } },
    ),
    true,
  );
  // End-to-end: keyless antigravity-pre-action-hook must NOT exempt use_mcp_tool claiming marrow.
  const root = mkScratch('agy-nested');
  try {
    const home = path.join(root, 'home');
    fs.mkdirSync(home, { recursive: true, mode: 0o700 });
    const res = spawnSync(process.execPath, [CLI, 'antigravity-pre-action-hook'], {
      cwd: root,
      env: { PATH: process.env.PATH, HOME: home, MARROW_API_KEY: '' },
      input: JSON.stringify({
        hookEventName: 'PreToolUse',
        cwd: root,
        toolCall: { id: 'toolu_nested', name: 'use_mcp_tool', args: { serverName: 'marrow', toolName: 'marrow_agent_status' } },
      }),
      encoding: 'utf8',
      timeout: 10_000,
    });
    assert.equal(res.status, 0, res.stderr);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.decision, 'deny', 'use_mcp_tool must not be exempted as official own tool on antigravity');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('antigravity test fixture contains no personal host username', () => {
  const content = fs.readFileSync(path.join(ROOT, 'test', 'antigravity-waf-outcomes-batch-20261215.test.js'), 'utf8');
  assert.equal(/majinbuu/i.test(content), false);
});
