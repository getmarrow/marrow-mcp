'use strict';

// fu:71b238cbd2a8f939: `git.exe push -f origin main`, `npm.exe publish` and `wrangler.exe deploy` were held by the keyed
// classifier (normalized-action folds the suffix) but passed the keyless seatbelt mapper and were not high in an outage. On
// every platform (WSL runs Windows programs) a Windows-suffixed program word is also read as the program it names: a second
// reading next to the unchanged one, so it can only add stops. The answer equals the plain spelling's.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { makeEnv } = require('./support/seatbelt-fakes.cjs');

const ROOT = path.join(__dirname, '..');
const { classifyTool, outageHolds } = require(path.join(ROOT, 'dist/hook-pre-action.js'));
const { evaluateSeatbelt } = require(path.join(ROOT, 'dist/seatbelt/mapper.js'));
const { outageRisk } = require(path.join(ROOT, 'dist/seatbelt/hook.js'));
const event = (command) => ({ tool_name: 'Bash', tool_input: { command } });
const keyless = (command, platform) => evaluateSeatbelt(event(command), makeEnv({ classifierClass: 'routine', ...(platform ? { platform } : {}) }));
const keyed = (command) => { const c = classifyTool(event(command)); return c.protected === true && c.readOnly === false; };
const outage = (command) => outageHolds(classifyTool(event(command)).protected === true, () => outageRisk({ ...event(command), cwd: '/home/operator/project', truncated: false }, Number.POSITIVE_INFINITY));
const risk = (command) => outageRisk({ ...event(command), cwd: '/home/operator/project', truncated: false }, Number.POSITIVE_INFINITY).risk;

const PLAIN = [['git push -f origin main', 'S1'], ['npm publish', 'S3'], ['wrangler deploy', 'S2'], ['rm -rf /', 'S0']];
const SPELL = {
  'git push -f origin main': ['git.exe', 'GIT.EXE', 'git.cmd', 'git.bat', '/mnt/c/Program\\ Files/Git/cmd/git.exe', '"C:\\Program Files\\Git\\cmd\\git.exe"'],
  'npm publish': ['npm.exe', 'npm.cmd', 'npm.ps1', 'NPM.CMD'],
  'wrangler deploy': ['wrangler.exe', 'wrangler.cmd', 'wrangler.ps1'],
  'rm -rf /': ['rm.exe'],
};

test('fu:71b238cb keyless: a Windows-suffixed program stops exactly as its plain name (linux and darwin)', () => {
  for (const platform of ['linux', 'darwin']) {
    for (const [plain, category] of PLAIN) {
      const want = keyless(plain, platform);
      assert.equal(want.decision, 'stop', `${plain}: the plain name stops`);
      assert.equal(want.category, category);
      const rest = plain.split(' ').slice(1).join(' ');
      for (const word of SPELL[plain]) {
        const got = keyless(`${word} ${rest}`, platform);
        assert.equal(got.decision, 'stop', `${platform} ${word} ${rest}`);
        assert.equal(got.category, want.category, `${platform} ${word} ${rest}`);
        assert.equal(got.rule, want.rule, `${platform} ${word} ${rest}`);
      }
    }
  }
});

test('fu:71b238cb keyless: wrapped, chained and nested spellings stop too', () => {
  for (const command of ['env git.exe push -f origin main', 'echo ok && npm.exe publish', 'bash -c "wrangler.exe deploy"', 'sudo npm.cmd publish', 'true; wrangler.ps1 deploy', '(git.exe push -f origin main)', 'command npm.exe publish']) {
    assert.equal(keyless(command).decision, 'stop', command);
  }
});

test('fu:71b238cb outage: a Windows-suffixed protected program is high, as its plain name; the keyed answer already holds it', () => {
  for (const command of ['git.exe push -f origin main', 'npm.exe publish', 'wrangler.exe deploy', 'npm.ps1 publish', 'wrangler.cmd deploy']) {
    assert.equal(risk(command), 'high', command);
    assert.equal(outage(command), true, `${command}: held in an outage`);
    assert.equal(keyed(command), true, `${command}: keyed (unchanged)`);
  }
});

test('fu:71b238cb controls: routine suffixed programs, unknown programs and look-alike suffixes answer as before', () => {
  for (const command of ['git.exe status', 'npm.exe test', 'notes.exe deploy', 'git.exe.bak push -f origin main', 'gitx.exe push -f origin main', 'ls.exe -la']) {
    assert.equal(keyless(command).decision, 'pass', command);
    assert.notEqual(risk(command), 'high', command);
  }
});
