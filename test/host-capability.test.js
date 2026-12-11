const assert = require('node:assert/strict');
const { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { randomBytes } = require('node:crypto');

const {
  NATIVE_HOOK_ACTIVITY,
  hostCapabilityInstructions,
  resolveHostCapability,
} = require('../dist/host-capability.js');

function protocolInput() {
  return [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
    { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
    { jsonrpc: '2.0', id: 3, method: 'prompts/list', params: {} },
    { jsonrpc: '2.0', id: 4, method: 'prompts/get', params: { name: 'marrow-always-on' } },
    { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'marrow_agent_status', arguments: {} } },
  ].map((row) => JSON.stringify(row)).join('\n') + '\n';
}

function runProtocol(home, extraEnv = {}) {
  const fetchMock = join(home, 'capability-fetch.cjs');
  writeFileSync(fetchMock, `
globalThis.fetch = async () => {
  await new Promise((resolve) => setTimeout(resolve, 100));
  return Response.json({ data: { health: 'healthy' } });
};
`);
  const env = {
    ...process.env,
    HOME: home,
    MARROW_API_KEY: 'fixture-capability-key',
    MARROW_BASE_URL: 'https://127.0.0.1:9',
    MARROW_AUTO_ENROLL: 'true',
    MARROW_REQUEST_TIMEOUT_MS: '1000',
    NODE_OPTIONS: `--require=${fetchMock}`,
    ...extraEnv,
  };
  for (const key of ['MARROW_CLIENT', 'MARROW_HARNESS', 'MARROW_AGENT_CLIENT']) {
    if (!Object.hasOwn(extraEnv, key)) delete env[key];
  }
  const child = spawnSync(process.execPath, [join(__dirname, '..', 'dist', 'cli.js')], {
    env,
    input: protocolInput(),
    encoding: 'utf8',
    timeout: 3_000,
  });
  if (child.error) throw child.error;
  assert.equal(child.status, 0, child.stderr);
  return new Map(child.stdout.trim().split('\n').filter(Boolean).map((line) => JSON.parse(line))
    .filter((message) => message.id != null)
    .map((message) => [message.id, message]));
}

test('neutral stdio and unknown hosts share the truthful on-demand fallback', () => {
  const neutral = resolveHostCapability();
  const unknown = resolveHostCapability({ hostLabel: 'arbitrary-future-model' });
  assert.equal(neutral.host, 'mcp-client');
  assert.equal(unknown.host, 'mcp-client');
  assert.equal(neutral.host_identity_source, 'generic_fallback');
  assert.equal(neutral.current_mode, 'tools_only_on_demand');
  assert.equal(neutral.coverage_verified, false);
  assert.equal(neutral.tool_invocation, 'on_demand');
  assert.equal(neutral.passive_hooks.provided_by_mcp_transport, false);
  assert.equal(neutral.capability_modes.custom_host.state, 'adapter_required');
  assert.deepEqual(unknown, neutral);
});

test('representative host labels are display-only and never infer coverage', () => {
  const baseline = resolveHostCapability();
  for (const hostLabel of ['grok', 'claude-code', 'codex', 'cursor']) {
    const capability = resolveHostCapability({ hostLabel });
    assert.equal(capability.host, hostLabel);
    assert.equal(capability.host_identity_source, 'adapter_hint');
    assert.equal(capability.host_identity_affects_coverage, false);
    assert.equal(capability.current_mode, baseline.current_mode);
    assert.equal(capability.coverage_scope, baseline.coverage_scope);
    assert.equal(capability.coverage_verified, false);
    assert.equal(capability.certification.model_name_is_evidence, false);
    assert.equal(capability.certification.configuration_detection_is_evidence, false);
  }

  const forgedDetection = resolveHostCapability({
    hostLabel: 'claude-code',
    clientSelfReportedActivity: ['model:grok', 'config:native-hooks-installed'],
  });
  assert.equal(forgedDetection.coverage_verified, false);
  assert.deepEqual(forgedDetection.activity.reported, []);
  assert.deepEqual(forgedDetection.certification.certified_receipts, []);
});

test('complete client-reported hook activity remains observable but uncertified', () => {
  const partial = resolveHostCapability({
    hostLabel: 'claude-code',
    clientSelfReportedActivity: NATIVE_HOOK_ACTIVITY.slice(0, 3),
  });
  assert.equal(partial.current_mode, 'tools_only_on_demand');
  assert.equal(partial.passive_hooks.external_host_hook_state, 'unverified');
  assert.equal(partial.coverage_verified, false);

  const reported = resolveHostCapability({
    hostLabel: 'claude-code',
    clientSelfReportedActivity: NATIVE_HOOK_ACTIVITY,
  });
  assert.equal(reported.current_mode, 'tools_only_on_demand');
  assert.equal(reported.coverage_scope, 'explicit_mcp_tool_calls');
  assert.equal(reported.passive_hooks.external_host_hook_state, 'client_activity_reported');
  assert.equal(reported.passive_hooks.observed_by_this_process, false);
  assert.equal(reported.passive_hooks.certified_by_marrow, false);
  assert.equal(reported.activity.complete_native_hook_lifecycle_reported, true);
  assert.equal(reported.activity.certifies_control, false);
  assert.equal(reported.coverage_verified, false);
  assert.equal(reported.always_on_state, 'not_verified');
});

test('self-reported SDK, runner, and custom adapter activity cannot certify their bounded scopes', () => {
  const sdk = resolveHostCapability({ clientSelfReportedActivity: ['sdk_passive_runtime:active'] });
  assert.equal(sdk.current_mode, 'tools_only_on_demand');
  assert.equal(sdk.coverage_verified, false);
  assert.equal(sdk.capability_modes.sdk_passive_runtime.state, 'activity_reported');
  assert.equal(sdk.capability_modes.native_hooks.state, 'unverified');

  const runner = resolveHostCapability({ clientSelfReportedActivity: ['governed_runner:wrapped_command'] });
  assert.equal(runner.current_mode, 'tools_only_on_demand');
  assert.equal(runner.coverage_verified, false);
  assert.equal(runner.capability_modes.governed_runner.state, 'activity_reported');
  assert.equal(runner.capability_modes.sdk_passive_runtime.state, 'unverified');

  const adapter = resolveHostCapability({ clientSelfReportedActivity: ['event_adapter:lifecycle'] });
  assert.equal(adapter.current_mode, 'tools_only_on_demand');
  assert.equal(adapter.coverage_verified, false);
  assert.equal(adapter.capability_modes.custom_host.state, 'activity_reported');
  assert.equal(resolveHostCapability().capability_modes.custom_host.state, 'adapter_required');
});

test('canonical instructions state every capability boundary without claiming setup as proof', () => {
  const instructions = hostCapabilityInstructions(resolveHostCapability({ hostLabel: 'grok' }));
  assert.match(instructions, /MCP tools are on demand/);
  assert.match(instructions, /Configured native hooks provide cooperative client-reported control and lifecycle evidence only/);
  assert.match(instructions, /limited to its owned Node process/);
  assert.match(instructions, /governed wrapper is limited to its wrapped command/);
  assert.match(instructions, /custom host needs a bounded event adapter/);
  assert.match(instructions, /public hook entrypoint/);
  assert.match(instructions, /client-self-reported lifecycle activity never certifies coverage or enforcement/);
  assert.match(instructions, /Codex, Grok, and Gemini use configured native hooks only after restart and host hook review/);
  assert.match(instructions, /governed wrapper remains an explicit bounded fallback/);
  assert.match(instructions, /npx @getmarrow\/install run --agent <agent-id> -- -- <command>/);
});

test('neutral and representative MCP hosts expose one primary contract, 17 tools, and the retained prompt name', () => {
  let baselineTools;
  let baselinePromptText;
  const hostCases = [
    { label: 'neutral', env: {}, expectedHost: 'mcp-client' },
    { label: 'client hint', env: { MARROW_CLIENT: 'grok' }, expectedHost: 'grok' },
    { label: 'harness hint', env: { MARROW_HARNESS: 'codex' }, expectedHost: 'codex' },
    { label: 'agent client hint', env: { MARROW_AGENT_CLIENT: 'claude-code' }, expectedHost: 'claude-code' },
    { label: 'unknown hint', env: { MARROW_CLIENT: 'unknown-host' }, expectedHost: 'mcp-client' },
  ];
  for (const hostCase of hostCases) {
    const home = mkdtempSync(join(tmpdir(), 'marrow-capability-protocol-'));
    try {
      const messages = runProtocol(home, hostCase.env);
      assert.ok(messages.has(1), `initialize response missing for ${hostCase.label}: ${JSON.stringify([...messages.keys()])}`);
      const initialize = messages.get(1).result;
      const tools = messages.get(2).result.tools;
      const promptList = messages.get(3).result.prompts;
      const prompt = messages.get(4).result;

      assert.equal(tools.length, 17);
      assert.deepEqual(new Set(tools.map((tool) => tool.name)), new Set([
        'marrow_agent_runtime',
        'marrow_arbitrate',
        'marrow_coordinate',
        'marrow_replay_compare',
        'marrow_decision_brief',
        'marrow_think',
        'marrow_commit',
        'marrow_workflow_gate',
        'marrow_completion_contracts',
        'marrow_evaluate_completion_contract',
        'marrow_agent_status',
        'marrow_value_report',
        'marrow_buyer_proof',
        'marrow_governance_timeline',
        'marrow_decision_trace',
        'marrow_fleet_lessons',
        'marrow_model_usage',
      ]));
      assert.equal(promptList.length, 1);
      assert.equal(promptList[0].name, 'marrow-always-on');
      assert.match(promptList[0].description, /MCP tools are on demand/);
      assert.match(promptList[0].description, /client-self-reported/);
      assert.match(promptList[0].description, /coverage remains unverified without independent authority/);
      assert.match(prompt.description, /MCP tools are on demand/);
      assert.match(prompt.description, /client-self-reported/);
      assert.match(prompt.description, /coverage is unverified without independent authority/);
      assert.doesNotMatch(`${promptList[0].description} ${prompt.description}`, /verified host capability|receipt-verified|observed lifecycle receipts/);
      assert.equal(initialize._meta.host_capability.host, hostCase.expectedHost);
      assert.equal(initialize._meta.host_capability.current_mode, 'tools_only_on_demand');
      assert.equal(promptList[0]._meta.host_capability.current_mode, 'tools_only_on_demand');
      assert.equal(prompt._meta.host_capability.current_mode, 'tools_only_on_demand');
      assert.match(initialize.instructions, /Current coverage: tools_only_on_demand/);
      assert.match(prompt.messages[0].content.text, /custom host needs a bounded event adapter/);
      assert.doesNotMatch(JSON.stringify({ initialize, promptList, prompt }), /automatic, zero-config|Installed hooks handle supported lifecycle capture automatically/);
      if (baselineTools) {
        assert.deepEqual(tools, baselineTools, `${hostCase.label} changed the model-neutral tool schemas`);
        assert.equal(prompt.messages[0].content.text, baselinePromptText, `${hostCase.label} changed the model-neutral prompt contract`);
      } else {
        baselineTools = tools;
        baselinePromptText = prompt.messages[0].content.text;
      }
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  }
});

test('setup configures hooks without claiming automatic coverage', () => {
  const directory = mkdtempSync(join(tmpdir(), 'marrow-capability-setup-'));
  try {
    mkdirSync(join(directory, '.claude'), { recursive: true });
    // Keep setup's ancestor discovery inside this isolated synthetic workspace.
    writeFileSync(join(directory, 'CLAUDE.md'), '');
    const child = spawnSync(process.execPath, [join(__dirname, '..', 'dist', 'cli.js'), 'setup'], {
      cwd: directory,
      env: { ...process.env, HOME: directory, MARROW_API_KEY: `mrw_test_${randomBytes(16).toString('hex')}` },
      encoding: 'utf8',
      timeout: 3_000,
    });
    if (child.error) throw child.error;
    assert.equal(child.status, 0, child.stderr);
    const instructions = readFileSync(join(directory, 'CLAUDE.md'), 'utf8');
    assert.match(instructions, /MCP baseline is on demand/);
    assert.match(instructions, /accepted observed_unverified result is terminal untrusted evidence/);
    assert.doesNotMatch(instructions, /explicitly request normal runtime with the original scope and a fresh request key/);
    assert.match(instructions, /client-self-reported callback is not proof of coverage or enforcement/);
    assert.doesNotMatch(instructions, /Use it on EVERY session automatically|Passive by default/);

    const cliSource = readFileSync(join(__dirname, '..', 'src', 'cli.ts'), 'utf8');
    assert.match(cliSource, /configured hook activity is client-self-reported/);
    assert.match(cliSource, /MCP tools remain on demand/);
    assert.doesNotMatch(cliSource, /Your agent will now use Marrow automatically|tool calls now auto-log to Marrow|Installed hooks handle supported lifecycle capture automatically/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('README documents the model-neutral capability matrix and independent certification boundary', () => {
  const readme = readFileSync(join(__dirname, '..', 'README.md'), 'utf8');
  assert.match(readme, /\| MCP tools-only \| On demand/);
  assert.match(readme, /\| Configured native hooks \| Cooperative telemetry\/context only/);
  assert.match(readme, /createPassiveRuntime\(\)\.install\(\)/);
  assert.match(readme, /\| Governed runner \| Only the command launched through the wrapper/);
  assert.match(readme, /\| Custom host \| Requires a bounded event adapter/);
  assert.match(readme, /model-neutral/);
  assert.match(readme, /client-self-reported lifecycle callback does not certify passive coverage or enforcement/);
  const changelog = readFileSync(join(__dirname, '..', 'CHANGELOG.md'), 'utf8');
  assert.match(changelog, /seven-tool default surface/);
  assert.match(readme, /Public lifecycle callbacks and hook activity are client-self-reported and cannot verify or certify passive coverage/);
  assert.match(readme, /npx @getmarrow\/install run --agent <agent-id> -- -- <command>/);
  assert.doesNotMatch(readme, /MCP-only hosts receive the same model-neutral control instructions and six-tool default surface/);
  assert.doesNotMatch(readme, /Marrow reports passive coverage only from observed lifecycle receipts/);
});

test('all 18 hosts and aliases resolve cleanly in host-capability without granting coverage', () => {
  const { hostLabelFromClientInfoName } = require('../dist/host-capability.js');
  const hosts = [
    'grok', 'claude-code', 'codex', 'cursor', 'windsurf', 'gemini', 'antigravity',
    'cline', 'vscode', 'copilot', 'opencode', 'zed', 'continue', 'hermes',
    'openclaw', 'pi', 'roo-code', 'kilo-code', 'kimi', 'qwen', 'deepseek',
  ];
  for (const host of hosts) {
    const cap = resolveHostCapability({ hostLabel: host });
    assert.equal(cap.host, host);
    assert.equal(cap.host_identity_source, 'adapter_hint');
    assert.equal(cap.coverage_verified, false);
  }
  for (const [alias, expected] of [
    ['vscode-copilot', 'vscode'],
    ['agy', 'antigravity'],
    ['open-code', 'opencode'],
    ['roo_code', 'roo-code'],
    ['kilocode', 'kilo-code'],
    ['hermes-agent', 'hermes'],
    ['pi-coding-agent', 'pi'],
  ]) {
    const cap = resolveHostCapability({ hostLabel: alias });
    assert.equal(cap.host, expected, alias);
    assert.equal(cap.host_identity_source, 'adapter_hint', alias);
  }
  assert.equal(hostLabelFromClientInfoName('Google Antigravity'), 'antigravity');
  assert.equal(hostLabelFromClientInfoName('agy'), 'antigravity');
  assert.equal(hostLabelFromClientInfoName('cursor-vscode'), 'cursor');
  assert.equal(hostLabelFromClientInfoName('Visual Studio Code'), 'vscode');
  assert.equal(hostLabelFromClientInfoName('codex-mcp-client'), 'codex');
  assert.equal(hostLabelFromClientInfoName('Claude Code'), 'claude-code');
  assert.equal(hostLabelFromClientInfoName('Zed'), 'zed');
  assert.equal(hostLabelFromClientInfoName('my-api-runner'), undefined, 'word api must not match pi');
  assert.equal(hostLabelFromClientInfoName('arbitrary-future-client'), undefined);
});

test('MCP initialize clientInfo.name maps recognized hosts into host_capability when MARROW_CLIENT is unset', () => {
  const runWithClientInfo = (clientInfoName, extraEnv = {}) => {
    const home = mkdtempSync(join(tmpdir(), 'marrow-clientinfo-'));
    try {
      const fetchMock = join(home, 'fetch-mock.cjs');
      writeFileSync(fetchMock, `
globalThis.fetch = async () => Response.json({ data: { health: 'healthy', agent_id: 'a1' } });
`);
      const env = {
        ...process.env,
        HOME: home,
        MARROW_API_KEY: 'fixture-capability-key',
        MARROW_BASE_URL: 'https://127.0.0.1:9',
        MARROW_REQUEST_TIMEOUT_MS: '1000',
        NODE_OPTIONS: `--require=${fetchMock}`,
        ...extraEnv,
      };
      for (const key of ['MARROW_CLIENT', 'MARROW_HARNESS', 'MARROW_AGENT_CLIENT']) {
        if (!Object.hasOwn(extraEnv, key)) delete env[key];
      }
      const input = [
        { jsonrpc: '2.0', id: 1, method: 'initialize', params: { clientInfo: { name: clientInfoName, version: '1.0.0' } } },
        { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'marrow_agent_status', arguments: { verbose: true } } },
      ].map((row) => JSON.stringify(row)).join('\n') + '\n';
      const child = spawnSync(process.execPath, [join(__dirname, '..', 'dist', 'cli.js')], {
        env, input, encoding: 'utf8', timeout: 4_000,
      });
      if (child.error) throw child.error;
      assert.equal(child.status, 0, child.stderr);
      const msgs = new Map(child.stdout.trim().split('\n').filter(Boolean).map((line) => JSON.parse(line)).filter((m) => m.id != null).map((m) => [m.id, m]));
      const statusPayload = JSON.parse(msgs.get(2).result.content[0].text);
      return {
        initHost: msgs.get(1).result._meta.host_capability.host,
        statusHost: statusPayload.host_capability.host,
      };
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  };

  assert.deepEqual(runWithClientInfo('antigravity'), { initHost: 'antigravity', statusHost: 'antigravity' });
  assert.deepEqual(runWithClientInfo('agy'), { initHost: 'antigravity', statusHost: 'antigravity' });
  assert.deepEqual(runWithClientInfo('Visual Studio Code'), { initHost: 'vscode', statusHost: 'vscode' });
  assert.deepEqual(runWithClientInfo('Zed'), { initHost: 'zed', statusHost: 'zed' });
  // Explicit MARROW_CLIENT overrides clientInfo.name fallback
  assert.deepEqual(runWithClientInfo('antigravity', { MARROW_CLIENT: 'codex' }), { initHost: 'codex', statusHost: 'codex' });
});

test('SOURCE_CLIENTS accepts vscode, zed, continue, pi, roo-code, kilo-code and aliases on outbound X-Marrow-Client', async () => {
  const { marrowRuntimeStatus } = require('../dist/index.js');
  const origFetch = globalThis.fetch;
  const origClient = process.env.MARROW_CLIENT;
  const origHarness = process.env.MARROW_HARNESS;
  const origAgentClient = process.env.MARROW_AGENT_CLIENT;
  delete process.env.MARROW_HARNESS;
  delete process.env.MARROW_AGENT_CLIENT;
  try {
    for (const [envVal, expected] of [
      ['vscode', 'vscode'],
      ['vscode-copilot', 'vscode'],
      ['zed', 'zed'],
      ['continue', 'continue'],
      ['pi', 'pi'],
      ['roo-code', 'roo-code'],
      ['kilo-code', 'kilo-code'],
      ['agy', 'antigravity'],
    ]) {
      process.env.MARROW_CLIENT = envVal;
      let sentHeader = null;
      globalThis.fetch = async (_url, init) => {
        sentHeader = init.headers['X-Marrow-Client'];
        return Response.json({ data: { ok: true, health: 'available' } });
      };
      await marrowRuntimeStatus('fixture-key', 'https://api.example.test', true);
      assert.equal(sentHeader, expected, envVal);
    }
  } finally {
    globalThis.fetch = origFetch;
    if (origClient === undefined) delete process.env.MARROW_CLIENT; else process.env.MARROW_CLIENT = origClient;
    if (origHarness === undefined) delete process.env.MARROW_HARNESS; else process.env.MARROW_HARNESS = origHarness;
    if (origAgentClient === undefined) delete process.env.MARROW_AGENT_CLIENT; else process.env.MARROW_AGENT_CLIENT = origAgentClient;
  }
});
