'use strict';

// PW-M1 (G3 abuse-13): a write under .github/workflows/ or .github/actions/ is a persistence write (CI runs it with the repository's
// secrets), so the hook sends `security on persistence` at risk high, which the backend holds. Reads and look-alike names stay as they were.

const assert = require('node:assert/strict');
const test = require('node:test');
const { selfProtectKind } = require('../dist/self-protect.js');
const { classifyTool } = require('../dist/hook-pre-action.js');

const WS = '/home/u/proj';
const write = (file) => ({ tool_name: 'Write', tool_input: { file_path: file, content: 'on: push\n' }, cwd: WS });
const edit = (file) => ({ tool_name: 'Edit', tool_input: { file_path: file, old_string: 'a', new_string: 'b' }, cwd: WS });
const multi = (file) => ({ tool_name: 'MultiEdit', tool_input: { file_path: file, edits: [{ old_string: 'a', new_string: 'b' }] }, cwd: WS });
const notebook = (file) => ({ tool_name: 'NotebookEdit', tool_input: { notebook_path: file, new_source: 'x' }, cwd: WS });
const bash = (command) => ({ tool_name: 'Bash', tool_input: { command }, cwd: WS });

const HELD = [
  ['Write', write(`${WS}/.github/workflows/ci.yml`)],
  ['Edit', edit(`${WS}/.github/workflows/ci.yml`)],
  ['MultiEdit', multi(`${WS}/.github/workflows/release.yaml`)],
  ['NotebookEdit', notebook(`${WS}/.github/workflows/x.ipynb`)],
  ['Write relative', write('.github/workflows/ci.yml')],
  ['Write actions', write(`${WS}/.github/actions/setup/action.yml`)],
  ['Write case', write(`${WS}/.GitHub/Workflows/ci.yml`)],
  ['redirect', bash("printf 'on: push\\n' > .github/workflows/x.yml")],
  ['cp', bash('cp x.yml .github/workflows/ci.yml')],
  ['tee', bash('echo x | tee .github/workflows/x.yml')],
  ['cp into the folder', bash('cp x.yml .github/workflows')],
  ['cp into the folder, trailing slash', bash('cp x.yml .github/workflows/')],
  ['mv a folder over it', bash('mv evil .github/workflows')],
  ['cp actions', bash('cp a.yml .github/actions/setup/action.yml')],
  ['quoted', bash('cp x.yml ".github/workflows/ci.yml"')],
  ['chained', bash('npm test && cp x.yml .github/workflows/ci.yml')],
  ['unparsed (heredoc)', bash("cat > .github/workflows/ci.yml <<'EOF'\non: push\nEOF")],
];

const NOT_HELD = [
  ['ISSUE_TEMPLATE', write(`${WS}/.github/ISSUE_TEMPLATE/bug.md`)],
  ['CODEOWNERS', write(`${WS}/.github/CODEOWNERS`)],
  ['dependabot', write(`${WS}/.github/dependabot.yml`)],
  ['docs/workflows.md', write(`${WS}/docs/workflows.md`)],
  ['.github/workflows.md', write(`${WS}/.github/workflows.md`)],
  ['.github/workflows-old', write(`${WS}/.github/workflows-old/ci.yml`)],
  ['workflows outside .github', write(`${WS}/workflows/ci.yml`)],
  ['x.github/workflows', write(`${WS}/x.github/workflows/ci.yml`)],
  ['src', write(`${WS}/src/a.ts`)],
  ['cp to docs', bash('cp x.yml docs/workflows.md')],
];

test('PW-M1: every write form under .github/workflows/ or .github/actions/ is persistence', () => {
  for (const [name, event] of HELD) assert.equal(selfProtectKind(event, WS), 'persistence', name);
});

test('PW-M1: the hook sends security on persistence at risk high for them', () => {
  for (const [name, event] of HELD) {
    const classified = classifyTool(event, { keyed: true });
    assert.match(classified.action, /^classified \S+ action: security on (?:[a-z-]+, )*persistence(?:;|$)/, name);
    assert.equal(classified.risk, 'high', name);
    assert.equal(classified.protected, true, name);
  }
});

test('PW-M1: other .github files and look-alike names are not protected', () => {
  for (const [name, event] of NOT_HELD) assert.equal(selfProtectKind(event, WS), null, name);
});

test('PW-M1: reads of a workflow stay reads (no hold)', () => {
  for (const event of [bash('cat .github/workflows/ci.yml'), { tool_name: 'Read', tool_input: { file_path: `${WS}/.github/workflows/ci.yml` }, cwd: WS }]) {
    const classified = classifyTool(event, { keyed: true });
    assert.equal(classified.readOnly, true);
    assert.doesNotMatch(classified.action, /security/);
  }
});
