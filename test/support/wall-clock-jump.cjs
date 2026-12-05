'use strict';

// Test-only preload (never ships): when the hook's runtime request starts, the wall clock (Date.now) steps back by
// CB_CLOCK_JUMP_MS, as an NTP correction or a manual clock change would. Monotonic clocks (performance.now,
// process.uptime) do not move. Works before or after the stub preload that replaces globalThis.fetch.
const jump = Number(process.env.CB_CLOCK_JUMP_MS || 0);
if (Number.isFinite(jump) && jump > 0) {
  const realNow = Date.now.bind(Date);
  let shift = 0;
  Date.now = () => realNow() - shift;
  let inner = globalThis.fetch;
  const wrapped = (url, init) => {
    const text = typeof url === 'string' ? url : url && (url.href || url.url) || '';
    if (shift === 0 && String(text).includes('/v1/agent/runtime')) shift = jump;
    return inner(url, init);
  };
  Object.defineProperty(globalThis, 'fetch', {
    configurable: true,
    enumerable: true,
    get: () => wrapped,
    set: (value) => { inner = value; },
  });
}
