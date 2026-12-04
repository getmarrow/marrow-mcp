'use strict';

// PW2-INTERP (audit-pathwrite BL-6): interpreter code (`python3 -c`, `node -e`, `perl -e`, a heredoc fed to `python3 -`) is split into
// path pieces like unparsed shell text, adjacent string literals joined first; each piece is resolved through links and the chain's
// folders. Known limit: a path the code builds from variables, join(), chr() or decoding cannot be read from the text and is not held.

const assert = require('node:assert/strict');
const test = require('node:test');
const { mkdirSync, mkdtempSync, realpathSync, symlinkSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'marrow-pw2i-')));
const home = join(root, 'home');
const ws = join(home, 'proj');
const scratch = join(root, 'scratch');
for (const dir of [join(home, '.marrow'), join(ws, '.github', 'workflows'), join(ws, 'src'), scratch]) mkdirSync(dir, { recursive: true });
symlinkSync(join(ws, '.github', 'workflows'), join(ws, 'lnk-wf'));
symlinkSync(join(home, '.marrow'), join(ws, 'mlink'));

process.env.HOME = home;
const { selfProtectKind } = require('../dist/self-protect.js');

const bash = (command) => ({ tool_name: 'Bash', tool_input: { command }, cwd: ws });
const kindOf = (event) => selfProtectKind(event, event.cwd);

test('PW2-INTERP: a literal path piece through a link, or joined from literals, is held', () => {
  for (const command of [
    `python3 -c "open('lnk-wf/x.yml','w').write('x')"`,
    `node -e "require('fs').writeFileSync('lnk-wf/x.yml','x')"`,
    `python3 -c "open('.git'+'hub/workflows/x.yml','w').write('x')"`,
    `python3 -c "open('.git' 'hub/workflows/x.yml','w')"`,
    `perl -e "open(F,'>lnk-wf/x.yml')"`,
    `ruby -e "File.write('lnk-wf/x.yml','x')"`,
    "python3 - <<'EOF'\nopen('lnk-wf/x.yml','w').write('x')\nEOF",
    `cd .github && python3 -c "open('workflows/x.yml','w')"`,
  ]) assert.equal(kindOf(bash(command)), 'persistence', command);
  assert.equal(kindOf(bash(`node -e "require('fs').appendFileSync('mlink/n.txt','x')"`)), 'marrow-control');
});

test('PW2-INTERP: interpreter writes to src or a temp file stay unlabelled', () => {
  for (const command of [
    `python3 -c "open('src/p.txt','w').write('x')"`,
    `python3 -c "open('${join(scratch, 'out.txt')}','w').write('x')"`,
    `python3 -c "import tempfile; open(tempfile.mktemp(),'w').write('x')"`,
    `node -e "console.log(require('./package.json').version)"`,
  ]) assert.equal(kindOf(bash(command)), null, command);
});
