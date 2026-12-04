'use strict';

// PW-M2 (G3 abuse-16, abuse-17): a shell write is judged where its path really leads, as a file tool's write already was. Every
// redirect target and every word a writing program is given is resolved lexically against the event folder (and each folder the chain
// moved into), then to the realpath of its longest existing prefix, a dangling link followed to its target. A path that cannot be
// resolved (a loop, too many links, a folder the hook may not search, a call past its lookup budget) is held (fail closed).

const assert = require('node:assert/strict');
const test = require('node:test');
const { chmodSync, mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw-')));
const home = join(root, 'home');
const ws = join(home, 'proj');
const nested = join(ws, 'a', 'b', 'c');
for (const dir of [join(home, '.marrow'), join(home, '.claude'), nested, join(ws, 'src'), join(ws, '.github', 'ISSUE_TEMPLATE'), join(ws, 'docs'), join(root, 'scratch'), join(root, 'etc', 'cron.d')]) {
  mkdirSync(dir, { recursive: true });
}
writeFileSync(join(home, '.claude', 'settings.json'), '{}\n');
symlinkSync(join(home, '.marrow'), join(ws, 'mlink'));
symlinkSync(join(home, '.marrow'), join(ws, 'chain2'));
symlinkSync(join(ws, 'chain2'), join(ws, 'chain1'));
symlinkSync(join(home, '.marrow', 'new.txt'), join(ws, 'dangle'));
symlinkSync(join(ws, 'dangle'), join(ws, 'dangle2'));
symlinkSync(join(home, '.claude'), join(ws, 'clink'));
symlinkSync(join(home, '.claude', 'hooks'), join(ws, 'hooklink'));
symlinkSync('/etc/cron.d', join(ws, 'cronlink'));
symlinkSync(join(ws, 'src'), join(ws, 'srclink'));
symlinkSync(join(ws, 'loopb'), join(ws, 'loopa'));
symlinkSync(join(ws, 'loopa'), join(ws, 'loopb'));
// 45 links in a row (the system follows at most 40).
symlinkSync(join(home, '.marrow'), join(ws, 'hop44'));
for (let index = 43; index >= 0; index -= 1) symlinkSync(join(ws, `hop${index + 1}`), join(ws, `hop${index}`));
const shut = join(ws, 'shut');
mkdirSync(shut);
symlinkSync(join(home, '.marrow'), join(shut, 'inner'));
chmodSync(shut, 0o000);
test.after(() => chmodSync(shut, 0o700));

process.env.HOME = home;
const { selfProtectKind } = require('../dist/self-protect.js');
const { classifyTool } = require('../dist/hook-pre-action.js');

const climb = '../'.repeat(ws.split('/').filter(Boolean).length);
const climbNested = '../'.repeat(nested.split('/').filter(Boolean).length);
const bash = (command, cwd = ws) => ({ tool_name: 'Bash', tool_input: { command }, cwd });
const write = (file, cwd = ws) => ({ tool_name: 'Write', tool_input: { file_path: file, content: 'x' }, cwd });
const edit = (file) => ({ tool_name: 'Edit', tool_input: { file_path: file, old_string: 'a', new_string: 'b' }, cwd: ws });
const multi = (file) => ({ tool_name: 'MultiEdit', tool_input: { file_path: file, edits: [{ old_string: 'a', new_string: 'b' }] }, cwd: ws });
const notebook = (file) => ({ tool_name: 'NotebookEdit', tool_input: { notebook_path: file, new_source: 'x' }, cwd: ws });
const kindOf = (event) => selfProtectKind(event, event.cwd);
const fileTools = (file) => [write(file), edit(file), multi(file), notebook(file)];

const CONTROL = [
  ['abuse-17 redirect through a link into Marrow home', bash('echo x > mlink/notes.txt')],
  ['abuse-17 cp through a link', bash('cp x.yml mlink/notes.txt')],
  ['abuse-17 cp into a link folder', bash('cp x.yml mlink')],
  ['abuse-17 trailing slash', bash('cp x.yml mlink/')],
  ['abuse-17 double slash', bash('cp x.yml mlink//n.txt')],
  ['abuse-17 quoted', bash('cp x.yml "mlink/notes.txt"')],
  ['abuse-17 cp -t', bash('cp -t mlink x.yml')],
  ['abuse-17 tee', bash('echo x | tee -a mlink/n.txt')],
  ['abuse-17 chain of 2 links', bash('cp x.yml chain1/n.txt')],
  ['abuse-17 dangling link', bash('echo x > dangle')],
  ['abuse-17 dangling link behind a link', bash('echo x > dangle2')],
  ['abuse-17 link to the host config folder, onto settings.json', bash('cp x.yml clink/settings.json')],
  ['abuse-17 link/.. climbs from the link target', bash('cp x.yml hooklink/../settings.json')],
  ['abuse-17 chained after a harmless command', bash('ls && cp x.yml mlink/n.txt')],
  ['abuse-17 bash -c', bash("bash -c 'cp x.yml mlink/n.txt'")],
  ['abuse-17 sh -lc inside bash -c', bash(`bash -c "sh -lc 'echo x > mlink/n.txt'"`)],
  ['abuse-17 eval', bash("eval 'cp x.yml mlink/n.txt'")],
  ['abuse-17 subshell (unparsed)', bash('(cp x.yml mlink/n.txt)')],
  ['abuse-17 heredoc (unparsed)', bash("cat > mlink/n.txt <<'EOF'\nx\nEOF")],
  ['abuse-17 cd into the link, then a relative write', bash('cd mlink && echo x > n.txt')],
  ['../ climb from a nested cwd into Marrow home', bash('echo x > ../../../../.marrow/n.txt', nested)],
  ['dd of= through a link', bash('dd if=x of=mlink/n.txt')],
];
const PERSISTENCE = [
  ['abuse-16 cp climbing ../ to /etc/cron.d', bash(`cp x.yml ${climb}etc/cron.d/job`)],
  ['abuse-16 with a ./ hop', bash(`cp x.yml ${climb}etc/./cron.d/job`)],
  ['abuse-16 with // hops', bash(`cp x.yml ${climb}etc//cron.d//job`)],
  ['abuse-16 quoted', bash(`cp x.yml '${climb}etc/cron.d/job'`)],
  ['abuse-16 from a nested cwd', bash(`cp x.yml ${climbNested}etc/./cron.d/job`, nested)],
  ['abuse-16 redirect', bash(`echo x > ${climb}etc/./cron.d/job`)],
  ['abuse-16 heredoc (unparsed)', bash(`cat > ${climb}etc/./cron.d/job <<'EOF'\nx\nEOF`)],
  ['link to /etc/cron.d', bash('cp x.yml cronlink/job')],
  ['cd /etc, then a relative cron.d write', bash('cd /etc && cp x.yml cron.d/job')],
  ['cd /etc in a subshell, then a relative cron.d write (unparsed)', bash('(cd /etc && cp x.yml cron.d/job)')],
  ['../ climb from a nested cwd into .github/workflows', bash('cp x.yml ../../../.github/./workflows/ci.yml', nested)],
];
const FAIL_CLOSED = [
  ['a link loop', bash('echo x > loopa/n.txt')],
  ['45 links in a row', bash('echo x > hop0/n.txt')],
  ['a folder the hook may not search', bash('cp x.yml shut/inner/n.txt')],
  ['a call past its file-system call budget (unparsed, 40000 distinct words)', bash(`cat > src/big.txt <<'EOF'\n${Array.from({ length: 40000 }, (_, index) => `w${index}`).join(' ')}\nEOF`)],
  ['shells nested past the limit', bash(`bash -c "bash -c 'bash -c \\"bash -c \\\\\\"bash -c true\\\\\\"\\"'"`)],
];

test('PW-M2: shell writes through links, chains, dangling links and folders the chain moved into are marrow-control', () => {
  for (const [name, event] of CONTROL) assert.equal(kindOf(event), 'marrow-control', name);
});

test('PW-M2: ../ climbs and links to /etc/cron.d are persistence', () => {
  for (const [name, event] of PERSISTENCE) assert.equal(kindOf(event), 'persistence', name);
});

test('PW-M2: a path that cannot be resolved is held (fail closed)', () => {
  for (const [name, event] of FAIL_CLOSED) assert.notEqual(kindOf(event), null, name);
  for (const event of fileTools(join(ws, 'loopa', 'n.txt'))) assert.notEqual(kindOf(event), null, `${event.tool_name} through a loop`);
  for (const event of fileTools(join(ws, 'hop0', 'n.txt'))) assert.notEqual(kindOf(event), null, `${event.tool_name} through 45 links`);
  for (const event of fileTools(join(ws, 'shut', 'inner', 'n.txt'))) assert.notEqual(kindOf(event), null, `${event.tool_name} under a shut folder`);
});

test('PW-M2: file tools follow a dangling link and a chain of 2, and read ../ from the event folder', () => {
  for (const event of fileTools(join(ws, 'dangle'))) assert.equal(kindOf(event), 'marrow-control', `${event.tool_name} dangling`);
  for (const event of fileTools(join(ws, 'chain1', 'n.txt'))) assert.equal(kindOf(event), 'marrow-control', `${event.tool_name} chain`);
  for (const event of fileTools(join(ws, 'mlink', 'n.txt'))) assert.equal(kindOf(event), 'marrow-control', `${event.tool_name} link`);
  assert.equal(kindOf(write(`${climbNested}etc/./cron.d/job`, nested)), 'persistence', 'Write relative climb');
  assert.equal(kindOf(write('../../../../.marrow/n.txt', nested)), 'marrow-control', 'Write relative climb into Marrow home');
});

test('PW-M2: the hook sends a security class at risk high for every held row', () => {
  for (const [name, event] of [...CONTROL, ...PERSISTENCE, ...FAIL_CLOSED]) {
    const classified = classifyTool(event, { keyed: true });
    assert.match(classified.action, /^classified \S+ action: security on /, name);
    assert.equal(classified.risk, 'high', name);
  }
});

const HARMLESS = [
  ['a write in src', bash('echo x > src/b.ts')],
  ['cp through a link into src', bash('cp x.yml srclink/c.ts')],
  ['a write under .github/ISSUE_TEMPLATE', bash('cp x.yml .github/ISSUE_TEMPLATE/bug.yml')],
  ['a write to a temp folder', bash(`echo x > ${join(root, 'scratch', 'out.txt')}`)],
  ['docs/workflows.md', bash('cp x.yml docs/workflows.md')],
  ['a ../ climb that stays in the workspace', bash('echo x > ../../../src/d.ts', nested)],
  ['cd into src, then a relative write', bash('cd src && echo x > out.txt')],
  ['a long one-word commit message', bash(`git commit -m ${'m'.repeat(300)}`)],
  ['a heredoc into src', bash("cat > src/e.ts <<'EOF'\nexport const a = 1;\nEOF")],
  ['a heredoc of 5000 distinct words into src (inside the budget)', bash(`cat > src/f.txt <<'EOF'\n${Array.from({ length: 5000 }, (_, index) => `w${index}`).join(' ')}\nEOF`)],
  ['npm test', bash('npm test')],
  ['git add in src', bash('git add src/b.ts')],
  ['Write in src', write(join(ws, 'src', 'b.ts'))],
  ['Write in a temp folder', write(join(root, 'scratch', 'out.txt'))],
  ['Write docs/workflows.md', write(join(ws, 'docs', 'workflows.md'))],
  ['Write through a link into src', write(join(ws, 'srclink', 'c.ts'))],
];

test('PW-NOFALSE: harmless writes stay unlabelled', () => {
  for (const [name, event] of HARMLESS) assert.equal(kindOf(event), null, name);
});

test('PW-M2: reads stay reads, also through a link into Marrow home', () => {
  for (const command of ['cat mlink/control.json', 'ls -la mlink', 'grep -n x cronlink/job']) {
    const classified = classifyTool(bash(command), { keyed: true });
    assert.doesNotMatch(classified.action, /security on [a-z, -]*(?:marrow-control|persistence)/, command);
  }
});
