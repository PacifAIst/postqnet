// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

// The extension's background part. It asks, remembers which tab may open what,
// and talks to the local program. It never sees a key: the only secret here is
// a grant's capability, which works for one site, in one tab, until it ends.

const HOST = 'com.postqnet.host';
const VERSION = chrome.runtime.getManifest().version;
const CONSENT = chrome.runtime.getURL('consent.html');

/** Why the local program refused, in the shape of its error message. */
class Refused extends Error {
  constructor(body) {
    super(body.name);
    this.body = body;
  }
}

const STRICT = {
  code: 210,
  name: 'IDENTITY_UNVERIFIED',
  text: "Nothing vouches for this site's identity but its own web server. Open it with a link that carries its fingerprint, or confirm first contact yourself.",
  detail: 'Fingerprint links only is on',
};

const MISSING = { code: 506, name: 'HOST_MISSING', text: 'The local PostQNet program is not installed, or the browser cannot start it.', detail: '' };

// --- the local program -----------------------------------------------------

let port = null;
let greeting = null;
let nextId = 1;
let quiet = 0;
const waiting = new Map();

function request(type, body) {
  if (!port) return Promise.reject(new Refused(MISSING));
  const id = nextId++;
  return new Promise((resolve, reject) => {
    waiting.set(id, { resolve, reject });
    port.postMessage({ v: 1, id, type, body });
  });
}

function receive(m) {
  if (m.type === 'event') return onEvent(m.body);
  const w = waiting.get(m.id);
  waiting.delete(m.id);
  if (m.type === 'error') {
    if (w) w.reject(new Refused(m.body));
    else for (const x of waiting.values()) x.reject(new Refused(m.body));
  } else {
    w?.resolve(m);
  }
}

function lost() {
  const detail = chrome.runtime.lastError?.message ?? '';
  port = null;
  greeting = null;
  for (const w of waiting.values()) w.reject(new Refused({ ...MISSING, detail }));
  waiting.clear();
  // The program took all keys with it, so no grant can still be valid.
  for (const g of [...grants.values()]) void end(g, false);
}

/** Starts the local program if it is not running. */
function connect() {
  greeting ??= (async () => {
    let { profile } = await chrome.storage.local.get('profile');
    if (!profile) {
      profile = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
      await chrome.storage.local.set({ profile });
    }
    nextId = 1;
    port = chrome.runtime.connectNative(HOST);
    port.onMessage.addListener(receive);
    port.onDisconnect.addListener(lost);
    return (await request('hello', { ext_version: VERSION, profile_id: profile })).body;
  })();
  greeting.catch(() => {
    greeting = null;
  });
  return greeting;
}

/** Stops the program when nothing needs it. Its keys go with it. */
function restLater() {
  clearTimeout(quiet);
  quiet = setTimeout(() => {
    if (port && grants.size === 0 && asks.size === 0 && waiting.size === 0) {
      port.disconnect();
      port = null;
      greeting = null;
    }
  }, 25_000);
}

// --- grants ----------------------------------------------------------------

/** Open grants by tab. */
const grants = new Map();

/** `pqn://host` by local address. A site on another port than 443 is only known here. */
const sites = {
  known: new Map(),
  get(origin) {
    return this.known.get(origin) ?? `pqn://${new URL(origin).hostname.split('.').slice(0, -2).join('.')}`;
  },
};

// What a page can load besides itself.
const LOADS = ['sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'csp_report', 'media', 'websocket', 'webtransport', 'webbundle', 'other'];

/** Six rule IDs per grant. */
const ids = (g) => [0, 1, 2, 3, 4, 5].map((i) => g.id * 8 + i);

/**
 * The tab's own confinement, independent of the browser's Connection-Allowlist:
 * in the granted tab, nothing loads from anywhere but the site's loopback
 * origin, and the site cannot send the tab elsewhere. Block rules come first
 * (priority 1), the site itself and the bridge's self-test are let through
 * (2), and only then is the capability added (3). Clicked links leave through
 * the extension, which ends the grant first.
 */
function rules(g) {
  const header = [{ header: 'X-PQN-Cap', operation: 'set', value: g.capability }];
  const port = new URL(g.origin).port;
  const urlFilter = `||${g.domain}:${port}/`;
  const action = { type: 'modifyHeaders', requestHeaders: header };
  const [page, loads, block, away, self, probe] = ids(g);
  return [
    // Pages: only in the tab that asked.
    { id: page, priority: 3, action, condition: { urlFilter, tabIds: [g.tabId], resourceTypes: ['main_frame'] } },
    // Everything a page loads: also only if the page is from the same site.
    { id: loads, priority: 3, action, condition: { urlFilter, tabIds: [g.tabId], initiatorDomains: [g.domain], resourceTypes: LOADS } },
    // Second layer: nothing else loads in this tab, whatever the page says.
    { id: block, priority: 1, action: { type: 'block' }, condition: { tabIds: [g.tabId], resourceTypes: LOADS } },
    // The site cannot navigate its tab to another place; the user's clicks go
    // through the extension.
    { id: away, priority: 1, action: { type: 'block' }, condition: { tabIds: [g.tabId], initiatorDomains: [g.domain], resourceTypes: ['main_frame'] } },
    // A rule without types would leave out pages, so they are named.
    { id: self, priority: 2, action: { type: 'allow' }, condition: { urlFilter, tabIds: [g.tabId], resourceTypes: ['main_frame', ...LOADS] } },
    // The entry page's test of the browser's own confinement must reach the
    // bridge, or this layer would hide a browser that does not confine.
    { id: probe, priority: 2, action: { type: 'allow' }, condition: { urlFilter: `|http://127.0.0.1:${port}/.pqn/reach`, tabIds: [g.tabId], resourceTypes: ['xmlhttprequest', 'image', 'other'] } },
  ];
}

async function end(g, tell = true) {
  if (grants.get(g.tabId) === g) grants.delete(g.tabId);
  await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: ids(g) }).catch(() => {});
  void show(g.tabId);
  if (tell && port) await request('revoke', { grant_id: g.id }).catch(() => {});
  restLater();
}

function onEvent(e) {
  const g = [...grants.values()].find((x) => x.id === e.grant_id);
  if (!g) return;
  if (e.kind === 'expired') return void end(g, false);
  if (e.kind === 'epoch') g.epoch = e.epoch;
  g.state = e.kind;
  g.code = e.code;
  void show(g.tabId);
}

/** The toolbar button tells the truth about the tab; the address bar cannot. */
async function show(tabId) {
  const g = grants.get(tabId);
  const set = async () => {
    await chrome.action.setBadgeText({ tabId, text: g ? (g.state === 'stalled' ? '…' : 'PQ') : '' });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: g?.suite.experimental ? '#8a5a00' : '#1d4ed8' });
    await chrome.action.setTitle({ tabId, title: g ? `pqn://${g.site}, through the tunnel` : 'PostQNet' });
  };
  await set().catch(() => {}); // the tab may be gone
}

chrome.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (change.status !== 'loading') return;
  const g = grants.get(tabId);
  // Without a permission for a page, Chrome leaves its address out.
  const url = tab.url ? new URL(tab.url) : null;
  if (g && url?.origin === g.origin) {
    g.live = true;
    void show(tabId);
    return;
  }
  if (g?.live) void end(g);
  if (!g || g.live) void again(tabId, url);
});

/**
 * A page of ours in a tab without a grant: access has ended, or the user
 * opened a link in a new tab. The program has already refused it, so ask.
 */
async function again(tabId, url) {
  const m = url?.hostname.match(/^(.+)\.[a-z2-7]{26}\.localhost$/);
  if (!m) return;
  const { port: ours } = await chrome.storage.local.get('port');
  if (!ours || url.port !== String(ours) || url.pathname.startsWith('/.pqn/')) return;
  await open(sites.get(url.origin) + url.pathname + url.search + url.hash, { tabId, leave: 'blank' });
}

chrome.tabs.onRemoved.addListener((tabId) => {
  const g = grants.get(tabId);
  if (g) void end(g);
  for (const [token, a] of asks) if (a.tabId === tabId) asks.delete(token);
  restLater();
});

// --- asking ----------------------------------------------------------------

/** Addresses waiting for the user's answer, by one-time token. */
const asks = new Map();

async function open(url, target) {
  const token = crypto.randomUUID();
  const page = `${CONSENT}#${token}`;
  let tabId = target.tabId;
  if (target.newTab) tabId = (await chrome.tabs.create({ url: 'about:blank', openerTabId: tabId, active: target.active ?? true })).id;
  for (const [t, a] of asks) if (a.tabId === tabId) asks.delete(t);
  asks.set(token, { url, tabId, leave: target.leave ?? (target.newTab ? 'close' : 'back') });
  await chrome.tabs.update(tabId, { url: page });
}

async function look(a) {
  const { port: local } = await connect();
  await chrome.storage.local.set({ port: local });
  a.changed = null;
  try {
    a.found = (await request('resolve', { url: a.url })).body;
  } catch (e) {
    if (e.body?.code === 201) a.changed = a.url.replace(/^pqn:\/\/(?:[a-z2-7]{52}@)?/i, '').split(/[/?#]/)[0];
    throw e;
  }
  // "Fingerprint links only": no first contact at all.
  const { strict } = await chrome.storage.local.get('strict');
  if (strict && a.found.trust === 'first_contact') throw new Refused(STRICT);
  return { site: a.found };
}

async function approve(token, a, choice) {
  const f = a.found;
  const suite = f.suites.find((s) => s.id === choice.suite);
  const { body } = await request('grant', {
    origin: f.origin,
    fingerprint: f.fingerprint,
    suite: suite.id,
    tab_id: a.tabId,
    ttl_s: choice.ttl_s,
    padding: choice.padding,
    first_contact: f.trust === 'first_contact' && choice.first_contact === true,
  });
  const g = {
    id: body.grant_id,
    tabId: a.tabId,
    origin: body.loopback_origin,
    domain: body.domain,
    capability: body.capability,
    site: f.origin,
    fingerprint: f.fingerprint,
    suite,
    epoch: 0,
    state: 'epoch',
    live: false,
  };
  // The tab was closed, or went elsewhere, while the keys were agreed on.
  if (!asks.delete(token)) return void end(g);
  grants.set(g.tabId, g);
  sites.known.set(g.origin, `pqn://${g.site}`);
  await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: ids(g), addRules: rules(g) });
  const target = f.path + (f.fragment ? `#${f.fragment}` : '');
  await chrome.tabs.update(g.tabId, { url: `${g.origin}/.pqn/enter#${target}` });
}

// --- messages from our own pages and content scripts -------------------------

const own = (sender, page) => sender.id === chrome.runtime.id && sender.url?.split(/[?#]/)[0] === chrome.runtime.getURL(page);

async function handle(m, sender) {
  if (m.t === 'open' && sender.tab && typeof m.url === 'string') {
    await open(m.url, { tabId: sender.tab.id, newTab: m.newTab === true });
    return {};
  }
  if (m.t === 'leave' && sender.tab && grants.get(sender.tab.id)?.origin === sender.origin) {
    const url = URL.parse(m.url);
    if (!/^https?:$/.test(url?.protocol)) return { gone: true };
    if (m.newTab) await chrome.tabs.create({ url: url.href, openerTabId: sender.tab.id });
    else {
      // The grant ends before the tab leaves, so that no rule of it is ever
      // in force on an outside page.
      await end(grants.get(sender.tab.id));
      await chrome.tabs.update(sender.tab.id, { url: url.href });
    }
    return {};
  }
  if (own(sender, 'consent.html') && sender.tab) {
    const a = asks.get(m.token);
    if (!a || a.tabId !== sender.tab.id) return { gone: true };
    if (m.t === 'look') return look(a);
    if (m.t === 'approve') return approve(m.token, a, m.choice).then(() => ({}));
    if (m.t === 'decline') {
      asks.delete(m.token);
      restLater();
      if (a.leave === 'back' && m.history > 1) return { back: true };
      if (a.leave === 'close') await chrome.tabs.remove(a.tabId);
      else await chrome.tabs.update(a.tabId, { url: 'chrome://newtab/' });
      return {};
    }
  }
  if (own(sender, 'popup.html')) {
    const g = grants.get(m.tabId);
    const changed = [...asks.values()].find((a) => a.tabId === m.tabId)?.changed;
    if (m.t === 'go') return open(m.url, { tabId: m.tabId, newTab: false }).then(() => ({}));
    if (m.t === 'forget' && (g || changed)) {
      await request('forget', { origin: g?.site ?? changed });
      return {};
    }
    if (!g) return { none: true, changed };
    if (m.t === 'status') return { site: g.site, fingerprint: g.fingerprint, suite: g.suite, state: g.state, code: g.code, now: (await request('status', { grant_id: g.id })).body };
    if (m.t === 'end') {
      await end(g);
      await chrome.tabs.reload(m.tabId).catch(() => {});
      return {};
    }
  }
  return { gone: true };
}

chrome.runtime.onMessage.addListener((m, sender, answer) => {
  handle(m, sender).then(answer, (e) => answer({ error: e instanceof Refused ? e.body : { ...MISSING, detail: String(e) } }));
  return true;
});

// --- typed addresses ---------------------------------------------------------

chrome.omnibox.setDefaultSuggestion({ description: 'Open <match>pqn://%s</match> with PostQNet' });
chrome.omnibox.onInputEntered.addListener(async (text, where) => {
  const url = /^pqn:/i.test(text.trim()) ? text.trim() : `pqn://${text.trim()}`;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  await open(url, { tabId: tab.id, newTab: where !== 'currentTab', active: where !== 'newBackgroundTab' });
});

// Rules outlive this script, but the local program does not. Whatever is left
// from an earlier run belongs to grants that no longer exist.
chrome.declarativeNetRequest.getSessionRules().then((old) => chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: old.map((r) => r.id) }));

// For the end-to-end tests and the round-trip benchmark. `confine` puts the
// extension's own rules on a tab without a grant, to test them alone.
const confine = (tabId, domain, port) =>
  chrome.declarativeNetRequest.updateSessionRules({ addRules: rules({ id: 4000 + (tabId % 100000), tabId, domain, origin: `http://${domain}:${port}`, capability: 'test' }) });
self.pqn = { open, connect, request, grants, confine };
