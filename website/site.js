// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

// The page works without this script. It adds the server's fingerprint to the
// address and says whether the extension is there.
const signal = document.getElementById('signal');
const text = document.getElementById('signal-text');

if (document.documentElement.dataset.pqn) {
  signal.className = 'lane open';
  text.textContent = 'PostQNet is installed. Click the sign.';
}

/** The server's public keys, or null. */
const keyFile = (path) =>
  fetch(path, { cache: 'no-store' })
    .then((r) => (r.ok ? r.json() : null))
    .catch(() => null);

const d = await keyFile('/.well-known/pqn.json');
if (/^[a-z2-7]{52}$/.test(d?.fingerprint) && d.origin === location.host) {
  const demo = document.getElementById('demo');
  demo.href = `pqn://${d.fingerprint}@${d.origin}/`;
  demo.textContent = `pqn://${d.origin}`;
} else {
  signal.className = 'lane shut';
  // These two are for whoever set up the page.
  text.textContent = d
    ? `The key file on this page belongs to ${d.origin}. Run deploy.bat again with the name of this page.`
    : (await keyFile('/pqn.json'))
      ? 'The upload left out the key file’s folder. START-HERE.md says what to do.'
      : 'The demo server is not set up yet.';
}
