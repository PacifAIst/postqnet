// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

// Every attempt resolves to true if it got out. The targets exist, so nothing
// but the browser's rules can stop them.
const site = location.hostname.replace(/\.[a-z2-7]{26}\.localhost$/, '');
const OUTSIDE = `https://${site}`;
document.getElementById('address').textContent = `pqn://${site}`;
document.getElementById('home').href = `${OUTSIDE}/`;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

const tries = {
  fetch: () => fetch(`${OUTSIDE}/logo.svg`, { mode: 'no-cors' }).then(() => true, () => false),
  image: () =>
    new Promise((done) => {
      Object.assign(new Image(), { onload: () => done(true), onerror: () => done(false), src: `${OUTSIDE}/logo.svg` });
    }),
  // Any answer would do, even a refusal: only the browser's own rules fail at once.
  local: () => fetch(`http://127.0.0.1:${location.port}/.pqn/reach`, { mode: 'no-cors' }).then(() => true, () => false),
  socket: () =>
    new Promise((done) => {
      addEventListener('securitypolicyviolation', (e) => e.blockedURI.startsWith('wss:') && done(false));
      try {
        new WebSocket(OUTSIDE.replace('https', 'wss')).onopen = () => done(true);
      } catch {
        done(false);
      }
    }),
  webrtc: async () => {
    let found = false;
    let pc;
    try {
      // The extension has replaced this, and the replacement only throws.
      pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }] });
      pc.onicecandidate = (e) => (found ||= !!e.candidate);
      pc.createDataChannel('x');
      await pc.setLocalDescription();
      await wait(2500);
    } catch {}
    pc?.close();
    return found;
  },
  worker: async () => navigator.serviceWorker?.register('demo.js').then(() => true, () => false) ?? false,
};

// Blocked is the good end here, so it is the green one.
const results = Object.entries(tries).map(async ([name, run]) => {
  const li = document.querySelector(`[data-try="${name}"]`);
  const out = li.querySelector('span');
  out.textContent = 'Trying…';
  const got = await Promise.race([run().catch(() => null), wait(8000).then(() => null)]);
  li.className = `lane ${got === null ? 'wait' : got ? 'shut' : 'safe'}`;
  out.textContent = got === null ? 'No answer' : got ? 'Got out' : 'Blocked';
  return got;
});
Promise.all(results).then((all) => {
  document.getElementById('sum').textContent = all.every((got) => got === false)
    ? 'Nothing got out. That is how it should be.'
    : 'Something got out, or did not answer. Please tell the project which browser you use.';
});

const button = document.getElementById('speed');
const result = document.getElementById('result');
button.addEventListener('click', async () => {
  button.disabled = true;
  result.textContent = 'Downloading…';
  const start = performance.now();
  try {
    const r = await fetch('10mb.bin', { cache: 'no-store' });
    const size = r.ok ? (await r.arrayBuffer()).byteLength : 0;
    const s = (performance.now() - start) / 1000;
    result.textContent = size ? `${(size / 1e6).toFixed(0)} MB in ${s.toFixed(1)} s, which is ${((size * 8) / 1e6 / s).toFixed(0)} Mbit/s.` : 'The server does not offer the test file.';
  } catch {
    result.textContent = 'The download broke off. Try again.';
  }
  button.disabled = false;
});
