'use strict';

// A hook the host starts is a fresh process, so its pre-tool deadline counts from that process's start (host-approval.ts
// preToolDeadline), and a hook that starts after its deadline runs no control step (fu:4fa39891). A test that calls the hook
// in its own process has run other tests first: wrapped here, each call counts its deadline from the call, as a fresh hook
// process would, with the same budget and the same launcher head start.
const { join } = require('node:path');

const approval = require(join(__dirname, '..', '..', 'dist', 'host-approval.js'));

function freshHookDeadline(run) {
  return async (...args) => {
    const real = approval.preToolDeadline;
    const callStart = Date.now();
    approval.preToolDeadline = (...deadlineArgs) => callStart + (real(...deadlineArgs) - (Date.now() - Math.round(process.uptime() * 1000)));
    try {
      return await run(...args);
    } finally {
      approval.preToolDeadline = real;
    }
  };
}

module.exports = { freshHookDeadline };
