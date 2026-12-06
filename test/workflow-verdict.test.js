'use strict';

// P4 verdict check (design ana-vc-design D1/D6). Every workflow that CI trusts has ONE verdict job: it needs every other
// job of the workflow, runs under always(), and is red unless keys(needs) is exactly the fixed list of those jobs and every
// result is exactly "success". This file reads the two real workflow files, takes the verdict step's own run text out of
// them, runs it (bash + jq) on synthetic `needs` JSON, and plants each structural abuse in a copy of the text. No network.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { lintWorkflow, readWorkflow } = require('../scripts/workflow-secret-lint.cjs');

const WF_DIR = path.join(__dirname, '..', '.github', 'workflows');
const read = (f) => fs.readFileSync(path.join(WF_DIR, f), 'utf8');
const PR = read('pr-test.yml');
const REL = read('release-test.yml');

// The two workflows: file, verdict job id, verdict check name, the check name of the other job(s) that must stay byte-equal.
const WFS = [
  { file: 'pr-test.yml', text: PR, verdict: 'result', check: 'PR tests', others: ['shard'] },
  { file: 'release-test.yml', text: REL, verdict: 'verdict', check: 'verdict', others: ['test'] },
];

const entriesOf = (text) => readWorkflow(text).entries;
const jobIds = (entries) => [...new Set(entries.filter((e) => e.path[0] === 'jobs' && e.path.length === 2).map((e) => e.path[1]))];
const jobVal = (entries, id, key) => (entries.find((e) => e.path.join('.') === `jobs.${id}.${key}`) || {}).value;
const flowList = (v) => { const m = /^\[(.*)\]$/.exec(v || ''); return m ? m[1].split(',').map((s) => s.trim()).filter(Boolean) : null; };

// The run text of the first step of a job (the verdict step).
function verdictScript(text, id) {
  const e = entriesOf(text).find((x) => x.path.join('.') === `jobs.${id}.steps.#1.run`);
  assert.ok(e && e.block && e.block.length, `verdict step run block of ${id}`);
  const lines = e.block.map((b) => b.text);
  const indent = Math.min(...lines.filter((l) => l.trim()).map((l) => l.length - l.trimStart().length));
  return lines.map((l) => l.slice(indent)).join('\n');
}

// The structural verdict rules; returns the list of violated rule names (empty = fine).
function violations(text, id) {
  const bad = [];
  const entries = entriesOf(text);
  const ids = jobIds(entries);
  const others = ids.filter((j) => j !== id).sort();
  const needs = flowList(jobVal(entries, id, 'needs'));
  if (!needs || JSON.stringify([...needs].sort()) !== JSON.stringify(others)) bad.push('needs-not-every-other-job');
  if ((jobVal(entries, id, 'if') || '').replace(/\s/g, '') !== '${{always()}}') bad.push('no-always');
  if (/continue-on-error/.test(text)) bad.push('continue-on-error');
  const onKeys = entries.filter((e) => e.path[0] === 'on' && e.path.length === 2).map((e) => e.key);
  if (onKeys.some((k) => ['pull_request_target', 'workflow_run'].includes(k)) || /^on:.*(pull_request_target|workflow_run)/m.test(text)) bad.push('forbidden-trigger');
  const script = (() => { try { return verdictScript(text, id); } catch { return ''; } })();
  const lit = /keys == (\[[^\]]*\])/.exec(script);
  let litList = null;
  try { litList = lit && JSON.parse(lit[1]); } catch { litList = null; }
  if (!litList || JSON.stringify(litList) !== JSON.stringify(others)) bad.push('jq-list-not-every-other-job');
  if (!/all\(\. == "success"\)/.test(script)) bad.push('not-exactly-success');
  return bad;
}

const hasJq = spawnSync('jq', ['--version']).status === 0;
function runVerdict(script, needsText) {
  const env = { PATH: process.env.PATH };
  if (needsText !== undefined) env.NEEDS = needsText;
  return spawnSync('bash', ['-c', script], { env, encoding: 'utf8' });
}
const needsJson = (obj) => JSON.stringify(Object.fromEntries(Object.entries(obj).map(([k, r]) => [k, { result: r, outputs: {} }])));

test('jq is available to run the verdict step locally', () => {
  assert.ok(hasJq, 'jq must be installed (it is on ubuntu-24.04 runners)');
});

for (const w of WFS) {
  const script = verdictScript(w.text, w.verdict);
  const ids = w.others;
  const all = Object.fromEntries(ids.map((i) => [i, 'success']));

  test(`${w.file} VC-1 structure: verdict needs every other job, always(), no optional path`, () => {
    assert.deepEqual(violations(w.text, w.verdict), []);
    assert.deepEqual(jobIds(entriesOf(w.text)).sort(), [...ids, w.verdict].sort());
    assert.doesNotMatch(w.text, /continue-on-error|pull_request_target|workflow_run/);
  });

  test(`${w.file} VC-2 check names are byte-equal to the ones the ship tools read`, () => {
    const entries = entriesOf(w.text);
    assert.equal(jobVal(entries, w.verdict, 'name'), w.check);
    if (w.file === 'release-test.yml') assert.equal(jobVal(entries, 'test', 'name'), 'Release branch tests');
    assert.match(w.text, new RegExp(`^  ${w.verdict}:\\n    name: ${w.check}\\n`, 'm'));
  });

  test(`${w.file} AB-1 synthetic needs: all success is green`, { skip: !hasJq && 'jq missing' }, () => {
    const r = runVerdict(script, needsJson(all));
    assert.equal(r.status, 0, r.stderr);
  });

  for (const bad of ['failure', 'cancelled', 'skipped', 'neutral', 'timed_out', '', 'Success', 'SUCCESS', 'success ', 'successful', 'in_progress', 'queued']) {
    test(`${w.file} AB-1 synthetic needs: ${ids[0]}=${JSON.stringify(bad)} is red`, () => {
      const r = runVerdict(script, needsJson({ ...all, [ids[0]]: bad }));
      assert.notEqual(r.status, 0, `result ${JSON.stringify(bad)} must be red`);
    });
  }

  test(`${w.file} AB-1 synthetic needs: a missing need is red`, () => {
    assert.notEqual(runVerdict(script, '{}').status, 0);
    assert.notEqual(runVerdict(script, needsJson({})).status, 0);
  });

  test(`${w.file} AB-1 synthetic needs: an extra need is red, even when it succeeded`, () => {
    assert.notEqual(runVerdict(script, needsJson({ ...all, extra: 'success' })).status, 0);
    assert.notEqual(runVerdict(script, needsJson({ ...all, extra: 'failure' })).status, 0);
  });

  test(`${w.file} AB-1 synthetic needs: a renamed need (right count, wrong id) is red`, () => {
    const renamed = Object.fromEntries(ids.map((i) => [`${i}-x`, 'success']));
    assert.notEqual(runVerdict(script, needsJson(renamed)).status, 0);
  });

  test(`${w.file} AB-1 synthetic needs: unparsable, empty, unset and malformed input is red`, () => {
    for (const t of ['not json', '', 'null', '[]', '"success"', '{"x"', 'true']) assert.notEqual(runVerdict(script, t).status, 0, JSON.stringify(t));
    assert.notEqual(runVerdict(script, undefined).status, 0, 'NEEDS unset');
    const noResult = Object.fromEntries(ids.map((i) => [i, { outputs: {} }]));
    assert.notEqual(runVerdict(script, JSON.stringify(noResult)).status, 0, 'no result key');
    const nonString = Object.fromEntries(ids.map((i) => [i, { result: true }]));
    assert.notEqual(runVerdict(script, JSON.stringify(nonString)).status, 0, 'result true');
    const nullResult = Object.fromEntries(ids.map((i) => [i, { result: null }]));
    assert.notEqual(runVerdict(script, JSON.stringify(nullResult)).status, 0, 'result null');
  });

  test(`${w.file} AB-1 a red verdict names each need and its result, never anything else`, () => {
    const r = runVerdict(script, needsJson({ ...all, [ids[0]]: 'failure' }));
    assert.match(r.stdout, new RegExp(`::error::${ids[0]}=failure`));
  });

  test(`${w.file} AB-2 plants: each structural abuse turns the structure check red`, () => {
    const t = w.text;
    const vHeader = `  ${w.verdict}:\n`;
    assert.ok(t.includes(vHeader));
    const plants = [
      ['continue-on-error on the verdict job', t.replace(`${vHeader}`, `${vHeader}    continue-on-error: true\n`), 'continue-on-error'],
      ['continue-on-error on another job', t.replace('    runs-on: ubuntu-24.04\n', '    runs-on: ubuntu-24.04\n    continue-on-error: true\n'), 'continue-on-error'],
      ['job not listed in needs', t.replace(/\njobs:\n/, `\njobs:\n  extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: 'true'\n`), 'needs-not-every-other-job'],
      ['pull_request_target trigger', t.replace(/\npermissions:\n/, '\n  pull_request_target:\n\npermissions:\n'), 'forbidden-trigger'],
      ['workflow_run trigger', t.replace(/\npermissions:\n/, '\n  workflow_run:\n\npermissions:\n'), 'forbidden-trigger'],
      ['if always() dropped', t.replace('    if: ${{ always() }}\n', ''), 'no-always'],
      ['needs emptied', t.replace(/    needs: \[[^\]]*\]\n/, '    needs: []\n'), 'needs-not-every-other-job'],
      ['jq list names a job twice', t.replace(/keys == \[[^\]]*\]/, `keys == ["${ids[0]}","${ids[0]}"]`), 'jq-list-not-every-other-job'],
      ['jq compare loosened', t.replace('all(. == "success")', 'all(. != "failure")'), 'not-exactly-success'],
    ];
    for (const [name, text, rule] of plants) {
      assert.notEqual(text, t, `plant applied: ${name}`);
      assert.ok(violations(text, w.verdict).includes(rule), `${name} must raise ${rule}, got ${violations(text, w.verdict)}`);
    }
  });

  test(`${w.file} AB-2 a planted loose verdict script is not the one in the file (the cases above would catch it)`, { skip: !hasJq && 'jq missing' }, () => {
    const loose = script.replace('all(. == "success")', 'all(. != "failure")');
    assert.notEqual(loose, script);
    // the loosened script lets a skipped job through; the real one does not
    assert.equal(runVerdict(loose, needsJson({ ...all, [ids[0]]: 'skipped' })).status, 0);
    assert.notEqual(runVerdict(script, needsJson({ ...all, [ids[0]]: 'skipped' })).status, 0);
  });

  test(`${w.file} AB-3 every uses line is a full 40-hex commit SHA, and the workflow lints clean`, () => {
    const uses = entriesOf(w.text).filter((e) => e.key === 'uses').map((e) => e.value);
    assert.ok(uses.length >= 2);
    for (const u of uses) assert.match(u, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@[0-9a-f]{40}( #.*)?$/);
    assert.deepEqual(lintWorkflow(w.text), []);
    assert.deepEqual(readWorkflow(w.text).errors, []);
  });

  test(`${w.file} the verdict job reads nothing but its needs: read-only token, no secrets, no checkout, no cache`, () => {
    const entries = entriesOf(w.text).filter((e) => e.path[0] === 'jobs' && e.path[1] === w.verdict);
    const steps = entries.filter((e) => e.path[2] === 'steps' && e.path.length === 5);
    assert.deepEqual(steps.map((e) => e.key).filter((k) => k === 'name' || k === null), ['name'], 'exactly one step');
    assert.equal(entries.filter((e) => e.key === 'uses').length, 0, 'no action in the verdict job');
    assert.equal(entries.filter((e) => /secrets|github\.token/i.test(e.value)).length, 0);
    assert.equal(jobVal(entriesOf(w.text), w.verdict, 'permissions.contents'), 'read');
    assert.equal(jobVal(entriesOf(w.text), w.verdict, 'timeout-minutes'), '5');
    assert.equal(jobVal(entriesOf(w.text), w.verdict, 'runs-on'), 'ubuntu-24.04');
    const env = entries.filter((e) => e.path.includes('env')).map((e) => `${e.key}=${e.value}`);
    assert.deepEqual(env, ['env=', 'NEEDS=${{ toJSON(needs) }}']);
  });
}

test('VC-3 pr-test.yml runs on a pull request to master AND on a push to master, and on nothing else', () => {
  const entries = entriesOf(PR);
  const on = entries.filter((e) => e.path[0] === 'on').map((e) => `${e.path.join('.')}=${e.value}`);
  assert.deepEqual(on, ['on=', 'on.pull_request=', 'on.pull_request.branches=', "on.pull_request.branches.#1=master",
    'on.push=', 'on.push.branches=', 'on.push.branches.#1=master']);
  assert.doesNotMatch(PR, /pull_request_target|workflow_run|workflow_dispatch|schedule:|issue_comment|tags:/);
});

test('VC-3 pr-test.yml concurrency: a group per pull request or per ref, newer run cancels older, master group never holds a PR', () => {
  const entries = entriesOf(PR);
  const g = entries.find((e) => e.path.join('.') === 'concurrency.group').value;
  assert.equal(g, 'pr-test-${{ github.event.pull_request.number || github.ref }}');
  assert.equal(entries.find((e) => e.path.join('.') === 'concurrency.cancel-in-progress').value, 'true');
  // Evaluate the group the way Actions does: a PR gives its number, a push gives its ref; no PR can land in the master group.
  const group = (pr, ref) => `pr-test-${pr || ref}`;
  assert.equal(group(undefined, 'refs/heads/master'), 'pr-test-refs/heads/master');
  assert.notEqual(group(94, 'refs/pull/94/merge'), group(undefined, 'refs/heads/master'));
  assert.notEqual(group(94, 'refs/pull/94/merge'), group(95, 'refs/pull/95/merge'));
});

test('VC-4 pr-test.yml: the existing shard job is unchanged (matrix, steps, pins, checkout of the exact head)', () => {
  const entries = entriesOf(PR);
  const get = (k) => (entries.find((e) => e.path.join('.') === `jobs.shard.${k}`) || {}).value;
  assert.equal(get('runs-on'), 'ubuntu-24.04');
  assert.equal(get('timeout-minutes'), '20');
  assert.equal(get('strategy.fail-fast'), 'false');
  assert.equal(get('strategy.matrix.shard'), '[1, 2, 3, 4, 5, 6]');
  assert.equal(get('steps.#1.with.ref'), '${{ github.event.pull_request.head.sha }}');
  const runs = entries.filter((e) => e.path.join('.').startsWith('jobs.shard.steps') && e.key === 'run' && !e.block).map((e) => e.value);
  assert.deepEqual(runs, ['npm ci --ignore-scripts --no-audit --no-fund', 'npm run build',
    'node --test --test-shard=${{ matrix.shard }}/6 --require ./test/support/isolated-environment.cjs test/*.test.js']);
});

test('VC-3 release-test.yml: the trigger is still a push to release/** and nothing else', () => {
  const on = entriesOf(REL).filter((e) => e.path[0] === 'on').map((e) => `${e.path.join('.')}=${e.value}`);
  assert.deepEqual(on, ['on=', 'on.push=', 'on.push.branches=', "on.push.branches.#1='release/**'"]);
});

test('release-test.yml: the existing test job keeps its name, steps and the clean-checkout step', () => {
  const entries = entriesOf(REL);
  assert.equal(jobVal(entries, 'test', 'name'), 'Release branch tests');
  assert.match(REL, /      - name: Test\n        run: npm test\n/);
  assert.match(REL, /Check the build and the tests left the checkout unchanged/);
});
