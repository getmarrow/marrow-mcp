'use strict';

// Follow-ups to the workflow secret lint (scripts/workflow-secret-lint.cjs). Each plant is a copy of the registry workflow (the
// one workflow that binds a secret) with one change; the named rule must turn red, and each control must stay clean.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { lintWorkflow, lintDir } = require('../scripts/workflow-secret-lint.cjs');

const WF_DIR = path.join(__dirname, '..', '.github', 'workflows');
const REG_TEXT = fs.readFileSync(path.join(WF_DIR, 'publish-mcp-registry.yml'), 'utf8');
const codes = (text) => [...new Set(lintWorkflow(text).map((v) => v.rule.split(' ')[0]))].sort();
function swap(text, from, to) {
  const at = text.indexOf(from);
  assert.ok(at >= 0 && text.indexOf(from, at + 1) < 0, `plant anchor found exactly once: ${JSON.stringify(from.slice(0, 50))}`);
  return text.slice(0, at) + to + text.slice(at + from.length);
}
const RUN = '        run: |\n          set +x\n          node scripts/mcp-registry-dns-login.cjs --domain getmarrow.ai\n';
const withRun = (...lines) => swap(REG_TEXT, RUN, `        run: |\n${lines.map((l) => `          ${l}\n`).join('')}`);

test('lint follow-ups: the real workflows still read cleanly with no finding', () => {
  for (const [file, list] of Object.entries(lintDir(WF_DIR))) assert.deepEqual(list, [], file);
});

// fu:0911b131: environment dumps and traces the R3 denylist missed, in a step that holds the signing key.
const DUMP_FORMS = [
  ['env piped with no space', 'env|sort'],
  ['env redirected with no space', 'env>dump.txt'],
  ['env in a subshell', '(env)'],
  ['env in a command substitution', 'echo "$(env)"'],
  ['env in backquotes', 'echo `env`'],
  ['env by its path', '/usr/bin/env'],
  ['env as a quoted -c text', 'sh -c "env"'],
  ['bare set piped', 'set | sort'],
  ['bare export', 'export'],
  ['declare -x', 'declare -x'],
  ['typeset -p', 'typeset -p'],
  ['ksh -x', 'ksh -x scripts/x.sh'],
  ['bash -o xtrace', 'bash -o xtrace scripts/x.sh'],
  ['bash --verbose', 'bash --verbose scripts/x.sh'],
  ['SHELLOPTS=xtrace', 'SHELLOPTS=xtrace bash scripts/x.sh'],
  ['gawk', "gawk 'BEGIN { print 1 }'"],
  ['perl -E', "perl -E 'say 1'"],
  ['node options before -e', "node --input-type=module -e 'console.log(1)'"],
  ['deno eval', "deno eval 'console.log(1)'"],
  ['python from a here-doc', "python3 - <<'PY'", 'print(1)', 'PY'],
  ['jq env builtin', 'jq -n env'],
  ['ps with each environment', 'ps eww'],
  ['strace of the step', 'strace -f -v -e trace=execve node scripts/mcp-registry-dns-login.cjs'],
  ['PowerShell env: drive', 'pwsh -c "Get-ChildItem env:"'],
  ['systemctl show-environment', 'systemctl show-environment'],
];

test('fu:0911b131: at least 20 dump and trace forms are listed', () => assert.ok(DUMP_FORMS.length >= 20));

for (const [id, ...lines] of DUMP_FORMS) {
  test(`fu:0911b131 plant ${id} turns R3 red`, () => {
    const got = codes(withRun(...lines));
    assert.ok(got.includes('R3'), `${id}: want R3, got ${got.join(',') || 'none'}`);
  });
}

test('fu:0911b131 controls: ordinary lines in the key step stay clean', () => {
  for (const lines of [
    ['set +x', 'node scripts/mcp-registry-dns-login.cjs --domain getmarrow.ai'],
    ['set -euo pipefail', 'node scripts/mcp-registry-dns-login.cjs --domain getmarrow.ai'],
    ['export TZ=UTC', 'node scripts/mcp-registry-dns-login.cjs --domain getmarrow.ai'],
    ['echo "environment ready"', 'node scripts/mcp-registry-dns-login.cjs --domain getmarrow.ai'],
    ['ps aux | grep -c node || true', 'jq -r .version package.json', 'node scripts/mcp-registry-dns-login.cjs --domain getmarrow.ai -p 3'],
  ]) {
    assert.deepEqual(lintWorkflow(withRun(...lines)), [], lines.join(' / '));
  }
});

// fu:0d6dc581: `secrets: inherit` (or a secrets: map) hands every secret to a called workflow; R5 runs on such a workflow even
// when no step of its own binds a secret.
const PR_WORKFLOW = [
  'name: Reusable on pull requests',
  'on:',
  '  pull_request:',
  'permissions:',
  '  contents: read',
  'jobs:',
  '  call:',
  '    uses: ./.github/workflows/release-test.yml',
  '    secrets: inherit',
  '',
].join('\n');

test('fu:0d6dc581 `secrets: inherit` on a pull_request trigger turns R5 red (trigger and hand-off)', () => {
  const rules = lintWorkflow(PR_WORKFLOW).map((v) => v.rule);
  assert.ok(rules.includes('R5 trigger pull_request may reach a secret'), rules.join(' | '));
  assert.ok(rules.includes('R5 secrets passed to a called workflow'), rules.join(' | '));
});

test('fu:0d6dc581 `secrets: inherit` is red on every trigger, a tag push included; the same workflow without it is clean of R5', () => {
  for (const trigger of ['  push:\n    tags:\n      - \'v*\'', '  workflow_dispatch:', '  pull_request_target:', '  schedule:\n    - cron: \'0 0 * * *\'']) {
    const text = PR_WORKFLOW.replace('  pull_request:', trigger);
    assert.ok(lintWorkflow(text).some((v) => v.rule === 'R5 secrets passed to a called workflow'), trigger);
  }
  const plain = PR_WORKFLOW.replace('    secrets: inherit\n', '');
  assert.deepEqual(lintWorkflow(plain).filter((v) => v.rule.startsWith('R5')), [], 'no secret, no R5');
});

// fu:5981fccd: the job guard must be the master dispatch (optionally with the mcp-registry-v* tag push) exactly, not a text that
// merely contains github.ref == 'refs/heads/master'.
const JOBIF = /    if: >-\n(?:      .*\n)+/;
const withIf = (lines) => { assert.match(REG_TEXT, JOBIF); return REG_TEXT.replace(JOBIF, `    if: >-\n${lines.map((l) => `      ${l}\n`).join('')}`); };
const DISPATCH = "(github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/master') ||";
const TAG = "(github.event_name == 'push' && github.ref_type == 'tag' && startsWith(github.ref, 'refs/tags/mcp-registry-v'))";
const guardRed = (text) => lintWorkflow(text).some((v) => v.rule === 'R5 job publish has no master-only if');

test('fu:5981fccd a guard that only contains the master test is red: || true, negation, any tag, another event, another tag prefix', () => {
  for (const [id, lines] of [
    ['|| true', [DISPATCH, `${TAG} || true`]],
    ['negation', [`!(${DISPATCH}`, `${TAG})`]],
    ['|| any tag', [DISPATCH, `${TAG} || startsWith(github.ref, 'refs/tags/')`]],
    ['|| pull_request', [DISPATCH, `${TAG} || github.event_name == 'pull_request'`]],
    ['another tag prefix', [DISPATCH, TAG.replace('refs/tags/mcp-registry-v', 'refs/tags/v')]],
    ['master test alone || true', ["github.ref == 'refs/heads/master' || true"]],
    ['always()', ["always() || github.ref == 'refs/heads/master'"]],
  ]) {
    assert.equal(guardRed(withIf(lines)), true, id);
  }
});

test('fu:5981fccd controls: the real guard, a single-line master test and a ${{ }} wrapper stay clean', () => {
  assert.equal(guardRed(REG_TEXT), false, 'the real workflow');
  assert.equal(guardRed(withIf([DISPATCH, TAG])), false, 'the same guard rebuilt');
  assert.equal(guardRed(REG_TEXT.replace(JOBIF, "    if: github.ref == 'refs/heads/master'\n")), false);
  assert.equal(guardRed(REG_TEXT.replace(JOBIF, "    if: ${{ github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/master' }}\n")), false);
});

// fu:d89d22a4: a `uses:` inside a flow-map step or a flow list is pinned like any other.
const PIN = (/uses: (actions\/checkout@[0-9a-f]{40})/.exec(REG_TEXT) || [])[1];
const STEP_AT = '      - name: Remove the registry token file\n';
const withStep = (yaml) => swap(REG_TEXT, STEP_AT, `${yaml}\n${STEP_AT}`);
const r4 = (text) => lintWorkflow(text).some((v) => v.rule === 'R4 uses is not a full commit SHA');

test('fu:d89d22a4 an unpinned uses in a flow-map step or a flow list is red (R4)', () => {
  for (const [id, yaml] of [
    ['flow-map step, tag', '      - { name: Setup, uses: actions/setup-node@v4 }'],
    ['flow-map step, quoted branch', "      - { name: Setup, uses: 'actions/setup-node@main' }"],
    ['flow-map step, double-quoted short sha', '      - { uses: "actions/setup-node@3d3c42e", name: Setup }'],
    ['flow-map step, quoted key', "      - { name: Setup, 'uses': actions/setup-node@v4 }"],
    ['flow-map step, unreadable value', '      - { name: Setup, uses: }'],
    ['flow-map step, two uses one bad', `      - { uses: ${PIN}, with: { uses: actions/cache@v4 } }`],
  ]) {
    const text = withStep(yaml);
    assert.equal(r4(text), true, id);
  }
  const listed = swap(REG_TEXT, '    timeout-minutes: 10\n', '    timeout-minutes: 10\n    services: [{ uses: actions/setup-node@v4 }]\n');
  assert.equal(r4(listed), true, 'a flow list holding an unpinned uses');
});

test('fu:d89d22a4 controls: a pinned uses in a flow-map step and flow text without a uses key stay clean of R4', () => {
  assert.equal(r4(REG_TEXT), false);
  assert.equal(r4(withStep(`      - { name: Setup, uses: ${PIN} }`)), false, 'pinned');
  assert.equal(r4(withStep(`      - { name: Setup, uses: '${PIN}' }`)), false, 'pinned, quoted');
  assert.equal(r4(withStep('      - { name: Echo, run: echo reuses }')), false, 'no uses key');
});
