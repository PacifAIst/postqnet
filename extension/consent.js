// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

const $ = (id) => document.getElementById(id);
const token = location.hash.slice(1);
const send = (m) => chrome.runtime.sendMessage({ ...m, token });

const TRUST = {
  pinned: 'The same identity as on your last visit.',
  link: 'The link you clicked names this identity. That is worth as much as the place where you found the link.',
  first_contact: "Your first visit, and only the site's web certificate vouches for this identity. If the owner gave you a fingerprint, compare it now.",
};

// What the user can do, for the codes where there is something to do.
const HELP = {
  101: 'Try another network. Company networks and some antivirus programs replace certificates.',
  102: 'Try another network. Something on this one may be stripping post-quantum encryption.',
  103: 'Do not go on from this network, and do not type anything you would not want a stranger to read into other sites from it. Send the report to the site\'s owner by a way you already know.',
  104: 'Try another network, such as a phone hotspot. PostQNet does not fall back to weaker connections.',
  107: 'The server may be switched off. Try again later.',
  201: 'Do not go on, unless the site has announced a new identity somewhere you trust. In that case open the PostQNet button in the toolbar, forget the old identity, and try again.',
  205: 'This site opens only for people on its list. Choose "Try again", copy your key there and send it to the owner of the site.',
  206: 'The site may not support PostQNet.',
  210: 'Ask the site for a pqn:// link that carries its fingerprint (pqn://fingerprint@host), or switch off "Fingerprint links only" in the PostQNet button.',
  502: 'Install the extension and the local program from the same download.',
  503: 'Close other programs that use local ports, or restart the computer.',
  506: 'Run the installer from the PostQNet download, then try again.',
};

function show(id) {
  for (const s of ['loading', 'ask', 'problem']) $(s).hidden = s !== id;
}

// What an E103 means, from the two certificates (docs/PROTOCOL.md, 6.2).
const CAUSE = {
  'key-file-altered':
    "You were given another certificate than the site's own server has. The site's key file was changed on its way to you, or at its web host. Whoever changed it now sits between you and the site.",
  'edge-key-compromised':
    "You were given the site's real certificate, yet your connection ended somewhere else. Someone else holds the private key of the site's server.",
  unknown: 'Something between you and the site ended your connection and opened its own. It could not be told how.',
};

const short = (hex) => (hex ? `${hex.slice(0, 16)}…` : 'unknown');

/** E103: what both ends saw, and a report the visitor can pass on. */
function caught(e) {
  let d = {};
  try {
    d = JSON.parse(e.detail || '{}');
  } catch {
    d = {};
  }
  const at = new Date().toISOString();
  const where = site ? `pqn://${site.origin}` : 'this site';
  $('caught-what').textContent = CAUSE[d.diagnosis] ?? CAUSE.unknown;
  const facts = [
    ['Site', where],
    ['You were told to connect to', d.dialed ?? 'unknown'],
    ['with the certificate', short(d.dialed_certificate)],
    ["The site's server has the certificate", short(d.edge_certificate)],
    ['It saw your connection come from', d.edge_saw ?? 'unknown'],
  ];
  $('caught-facts').replaceChildren(
    ...facts.flatMap(([k, v]) => [Object.assign(document.createElement('dt'), { textContent: k }), Object.assign(document.createElement('dd'), { textContent: v })]),
  );
  $('caught-told').textContent = d.edge_told
    ? "The site's server has been told what you were told, sealed so that nobody in between could read or change it."
    : "Your answer could not be sent to the site's server.";
  const report = [
    'PostQNet interception report (PQN-E103)',
    `Time: ${at}`,
    `Site: ${where}`,
    `Diagnosis: ${d.diagnosis ?? 'unknown'}`,
    `Dialled: ${d.dialed ?? 'unknown'}`,
    `Certificate accepted: ${d.dialed_certificate ?? 'unknown'}`,
    `Certificate of the site's server: ${d.edge_certificate ?? 'unknown'}`,
    `The server saw the connection from: ${d.edge_saw ?? 'unknown'}`,
    `The server was told: ${d.edge_told ? 'yes' : 'no'}`,
    'Nothing of the page was sent. Both values of the server came sealed under its pinned key.',
  ].join('\n');
  $('caught-copy').onclick = () => navigator.clipboard.writeText(report).then(() => ($('caught-copy').textContent = 'Copied'));
}

function problem(e) {
  const intercepted = e.code === 103;
  $('caught').hidden = !intercepted;
  if (intercepted) caught(e);
  $('p-title').textContent = intercepted ? 'Stopped: your connection is being intercepted' : 'This site did not open';
  $('p-text').textContent = e.text;
  $('p-help').textContent = HELP[e.code] ?? '';
  $('p-code').textContent = `PQN-E${e.code} ${e.name}${e.detail && !intercepted ? `: ${e.detail}` : ''}`;
  $('again').hidden = intercepted;
  document.title = intercepted ? 'Interception detected' : 'Did not open';
  show('problem');
}

function suite(s, checked) {
  const l = document.createElement('label');
  const text = Object.assign(document.createElement('span'), { textContent: s.label });
  if (s.experimental) {
    text.append(Object.assign(document.createElement('small'), { className: 'lamp', textContent: "Experimental. This project's own variant: not part of the X-Wing draft, and not reviewed." }));
  }
  l.append(Object.assign(document.createElement('input'), { type: 'radio', name: 'suite', value: s.id, checked }), text);
  return l;
}

const groups = (text) => text.match(/.{4}/g).map((g) => Object.assign(document.createElement('li'), { textContent: g }));

let site = null;

/** Private sites know their visitors by a key, which depends on the algorithms. */
function you() {
  const id = Number(new FormData($('ask')).get('suite'));
  const key = site.suites.find((s) => s.id === id)?.you;
  $('you').hidden = !key;
  $('your-key').replaceChildren(...(key ? groups(key) : []));
  $('copy').onclick = () => navigator.clipboard.writeText(key).then(() => ($('copy').textContent = 'Copied'));
}

async function start() {
  show('loading');
  const r = await send({ t: 'look' });
  if (r.gone) return problem({ code: 401, name: 'CAPABILITY_INVALID', text: 'This page belongs to an earlier request.', detail: '' });
  if (r.error) return problem(r.error);
  site = r.site;
  $('origin').textContent = site.origin;
  $('path').textContent = site.path;
  $('path').hidden = site.path === '/';
  $('trust').className = '';
  $('fingerprint').replaceChildren(...groups(site.fingerprint));
  $('trust').textContent = TRUST[site.trust];
  $('trust').className = site.trust;
  // First contact is a weaker mode, and the user has to choose it.
  const tofu = site.trust === 'first_contact';
  $('tofu').hidden = !tofu;
  $('tofu-ok').checked = false;
  $('suites').replaceChildren(...site.suites.map((s, i) => suite(s, i === 0)));
  you();
  document.title = `Open ${site.origin}?`;
  show('ask');
  // A click that was meant for the page before must not approve this one.
  $('yes').disabled = true;
  setTimeout(() => ($('yes').disabled = tofu && !$('tofu-ok').checked), 500);
}

$('tofu-ok').addEventListener('change', () => ($('yes').disabled = !$('tofu-ok').checked));

$('ask').addEventListener('change', () => {
  const l = document.querySelector('input[name=ttl]:checked').nextElementSibling.textContent;
  $('yes').textContent = `Open for ${l}`;
  you();
});

$('ask').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.isTrusted) return;
  const f = new FormData($('ask'));
  $('yes').disabled = $('no').disabled = true;
  $('progress').textContent = 'Connecting and agreeing on keys…';
  const first_contact = site.trust === 'first_contact' && $('tofu-ok').checked;
  const r = await send({ t: 'approve', choice: { ttl_s: Number(f.get('ttl')), suite: Number(f.get('suite')), padding: f.get('padding'), first_contact } });
  $('yes').disabled = $('no').disabled = false;
  $('progress').textContent = '';
  if (r.error) problem(r.error);
});

async function leave() {
  const r = await send({ t: 'decline', history: history.length });
  if (r.back) history.back();
}
$('no').addEventListener('click', leave);
$('back').addEventListener('click', leave);
$('again').addEventListener('click', start);

start();
