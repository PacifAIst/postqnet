// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

const $ = (id) => document.getElementById(id);
const named = Number(new URLSearchParams(location.search).get('tab'));
const tab = named ? await chrome.tabs.get(named) : (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
const send = (m) => chrome.runtime.sendMessage({ ...m, tabId: tab.id });

const minutes = (s) => (s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min` : s >= 60 ? `${Math.floor(s / 60)} min` : `${s} s`);
const size = (n) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${(n / 1e3).toFixed(0)} kB`);

/** Whether the open site knows this browser by a lasting key. */
let known = false;

async function refresh() {
  const s = await send({ t: 'status' });
  known = !!s.suite?.you;
  const on = !s.none && !s.error && !s.gone;
  $('on').hidden = !on;
  $('changed').hidden = !s.changed;
  $('off').hidden = on || !!s.changed;
  $('changed-site').textContent = s.changed ?? '';
  if (!on) return;
  $('site').textContent = s.site;
  const [lane, text] = !s.now.connected
    ? ['wait', 'Resting. It reconnects when the page needs it.']
    : s.state === 'stalled'
      ? ['wait', 'Waiting for new keys. Nothing is sent until they arrive.']
      : ['open', 'Open. Everything on this page comes through the tunnel.'];
  $('state').className = `lane ${lane}`;
  $('state').firstElementChild.textContent = text;
  $('keys').textContent = s.now.connected ? `Set ${s.now.epoch + 1}, ${s.now.age_s} s old` : 'Erased';
  $('suite').textContent = s.now.suite.replaceAll('-', '\u2011') + (s.suite.experimental ? ', experimental' : '');
  $('suite').className = s.suite.experimental ? 'lamp' : '';
  $('data').textContent = `${size(s.now.bytes_in)} in, ${size(s.now.bytes_out)} out`;
  $('rtt').textContent = s.now.connected ? `${s.now.rtt_ms} ms` : '';
  $('ends').textContent = minutes(s.now.expires_in_s);
  if (!$('fingerprint').childElementCount) {
    $('fingerprint').append(...s.fingerprint.match(/.{4}/g).map((g) => Object.assign(document.createElement('li'), { textContent: g })));
  }
}

$('end').addEventListener('click', async () => {
  await send({ t: 'end' });
  window.close();
});
for (const id of ['forget', 'drop']) {
  $(id).addEventListener('click', async (e) => {
    if (e.target.dataset.sure) {
      await send({ t: 'forget' });
      window.close();
      return;
    }
    e.target.dataset.sure = '1';
    e.target.textContent = known ? 'Click again. The site will not know you any more' : 'Click again to forget it';
  });
}
$('go').addEventListener('submit', async (e) => {
  e.preventDefault();
  const a = $('address').value.trim();
  await send({ t: 'go', url: /^pqn:/i.test(a) ? a : `pqn://${a}` });
  window.close();
});

// Switching pqn:// links on for one more site.
const site = await chrome.scripting
  .executeScript({ target: { tabId: tab.id }, func: () => location.origin })
  .then((r) => r[0].result)
  .catch(() => null);
if (site?.startsWith('https://')) {
  const id = `links ${site}`;
  const paint = async () => {
    const [on] = await chrome.scripting.getRegisteredContentScripts({ ids: [id] });
    $('links').textContent = on ? 'Stop opening pqn:// links on this site' : 'Open pqn:// links on this site';
    $('links').dataset.on = on ? '1' : '';
    $('links-row').hidden = false;
  };
  $('links').addEventListener('click', async () => {
    if ($('links').dataset.on) {
      await chrome.scripting.unregisterContentScripts({ ids: [id] });
      await chrome.permissions.remove({ origins: [`${site}/*`] });
    } else if (await chrome.permissions.request({ origins: [`${site}/*`] })) {
      await chrome.scripting.registerContentScripts([{ id, matches: [`${site}/*`], js: ['links.js'], runAt: 'document_start' }]);
      await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['links.js'] });
    }
    await paint();
  });
  await paint();
}

const { strict } = await chrome.storage.local.get('strict');
$('strict').checked = !!strict;
$('strict').addEventListener('change', () => chrome.storage.local.set({ strict: $('strict').checked }));

await refresh();
setInterval(refresh, 1000);
