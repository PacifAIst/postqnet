// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

// node run.mjs [part of a test's name]
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { spawn } from 'node:child_process';
import http from 'node:http';
import { BIN, Edge, Lab, ORIGIN, ROOT, approve, freeUdpPort, problem, raw, rtc, sleep, until } from './lab.mjs';

const only = process.argv[2];
const tests = [];
const test = (name, f) => tests.push({ name, f });

const lab = await Lab.create();
const main = await lab.chrome('main');
const home = `https://${ORIGIN}/`;

/** A tab with the site open through the tunnel. */
async function open(c = main, url = lab.edge.link, choice = {}) {
  const page = await c.ask(url);
  await approve(page, choice);
  return page;
}
const status = (c, page) =>
  c.inWorker(async (url) => {
    const [tab] = await chrome.tabs.query({ url });
    const g = tab && self.pqn.grants.get(tab.id);
    if (!g) return null;
    // The grant may end just now. Then the bridge refuses before the extension
    // has heard of it.
    const r = await self.pqn.request('status', { grant_id: g.id }).catch((e) => (e.body?.code === 401 ? null : Promise.reject(e)));
    return r && { ...r.body, badge: await chrome.action.getBadgeText({ tabId: tab.id }), capability: g.capability, origin: g.origin };
  }, page.url());
const seen = (part) => lab.requests.filter((r) => r.url.includes(part));

test('a click on a pqn:// link asks, connects and opens the page', async () => {
  const page = await main.context.newPage();
  await page.goto(home);
  assert.equal(await page.evaluate(() => document.documentElement.dataset.pqn), 'ready');
  await page.click('#link');
  await page.waitForURL(/consent\.html/);
  await page.waitForSelector('#ask:not([hidden])');
  assert.equal(await page.isEnabled('#yes'), false, 'the button must not work at once');
  assert.equal(await page.textContent('#origin'), ORIGIN);
  assert.equal(await page.evaluate(() => [...document.querySelectorAll('#fingerprint li')].map((l) => l.textContent).join('')), lab.edge.fingerprint);
  assert.equal(await page.getAttribute('#trust', 'class'), 'link');
  await approve(page);
  assert.equal(await page.title(), 'site /');
  assert.equal(await page.evaluate(() => window.loaded), 1);
  const s = await status(main, page);
  assert.equal(s.connected, true);
  assert.equal(s.badge, 'PQ');
  await page.close();
});

test('paths, queries, fragments, reloads, forms and large files work', async () => {
  const page = await main.context.newPage();
  await page.goto(home);
  await page.click('#plain');
  await page.waitForURL(/consent\.html/);
  await approve(page);
  const u = new URL(page.url());
  assert.equal(u.pathname + u.search + u.hash, '/deep/page?x=1#part');
  assert.equal(await page.evaluate(() => 'x'), 'x');
  await page.reload();
  assert.equal(await page.title(), 'site /deep/page');
  await page.click('#next');
  await page.waitForURL(/\/next$/);
  await page.goBack();
  assert.equal(await page.title(), 'site /deep/page');
  assert.equal(await page.evaluate(async () => {
    const b = new Uint8Array(await (await fetch('/big')).arrayBuffer());
    return b.length === 3_000_000 && b.every((x) => x === 7);
  }), true);
  await page.evaluate(() => fetch('/form', { method: 'POST', body: 'hello' }));
  assert.equal(seen('/form').at(-1).body, 'hello');
  // A link to the same site stays in the tab and needs no second question.
  await page.click('#self');
  await page.waitForURL(/\/by-link$/);
  await page.close();
});

test('the site learns neither the capability nor the local address', async () => {
  lab.requests.length = 0;
  const page = await open();
  await page.evaluate(() => {
    document.cookie = 'a=b';
    return fetch('/form', { method: 'POST', body: 'x' });
  });
  for (const r of lab.requests) {
    assert.equal(r.headers.host, ORIGIN);
    for (const h of ['x-pqn-cap', 'cookie', 'referer', 'origin']) assert.equal(r.headers[h], undefined, `${h} on ${r.url}`);
    assert.doesNotMatch(JSON.stringify(r.headers), /localhost|127\.0\.0\.1/);
  }
  await page.close();
});

test('an answer from the site cannot weaken the rules', async () => {
  const page = await open();
  const h = await page.evaluate(async () => Object.fromEntries((await fetch('/headers')).headers));
  for (const n of ['set-cookie', 'alt-svc', 'strict-transport-security', 'service-worker-allowed', 'refresh', 'link']) assert.equal(h[n], undefined, n);
  assert.equal(h['cache-control'], 'no-store');
  assert.match(h['content-security-policy'], /default-src 'self'/);
  const base = new URL(page.url()).origin;
  await page.goto(`${base}/to-self`).catch(() => {});
  // Typing an address counts as "none", so this is allowed in the same tab.
  assert.equal(await page.title(), 'site /after');
  await page.evaluate(() => (location.href = '/to-evil'));
  await page.waitForFunction(() => document.body?.textContent.includes('PQN-E405'));
  await page.close();
});

test('wrong and scripted links do nothing dangerous', async () => {
  const page = await main.context.newPage();
  await page.goto(home);
  await page.click('#bad');
  await page.waitForURL(/consent\.html/);
  assert.equal(await problem(page), 505);
  await page.click('#back');
  await until('the page before', () => page.url() === home);
  // Last, because on Linux Chrome now asks for a program and blocks the tab.
  await page.evaluate(() => document.getElementById('link').click());
  await sleep(500);
  assert.equal(page.url(), home, 'a scripted click must not open anything');
  await page.close();
});

test('other tabs and hostile pages get nothing', async () => {
  const page = await open();
  const { origin: base } = new URL(page.url());
  lab.requests.length = 0;
  // Another tab at the same address: refused, then asked.
  const other = await main.context.newPage();
  await other.goto(`${base}/steal-tab`).catch(() => {});
  await other.waitForURL(/consent\.html/);
  await other.close();
  // A web page that knows the exact address. It is on this machine in the
  // test, so Chrome's own local network check does not help us here.
  lab.evil = `<title>evil</title><img src="${base}/steal-img"><script src="${base}/steal-script"></script><link rel=stylesheet href="${base}/steal-css">
    <iframe src="${base}/steal-frame"></iframe><form id=f method=post action="${base}/steal-form" target=t></form><iframe name=t></iframe>
    <script>fetch('${base}/steal-fetch',{mode:'no-cors'}).catch(()=>{});navigator.sendBeacon('${base}/steal-beacon','x');document.getElementById('f').submit();</script>`;
  const evil = await main.context.newPage();
  await evil.goto('https://evil.example/');
  await sleep(1200);
  assert.deepEqual(seen('steal').map((r) => r.url), []);
  await evil.close();
  // The page itself still works.
  assert.equal(await page.evaluate(async () => (await fetch('/data')).ok), true);
  await page.close();
});

test('the local port answers only complete and correct requests', async () => {
  const page = await open();
  const s = await status(main, page);
  const { host, port } = new URL(s.origin);
  const cap = `X-PQN-Cap: ${s.capability}\r\n`;
  const ok = 'Sec-Fetch-Site: same-origin\r\n';
  const r = async (line, headers) => {
    const a = await raw(port, `${line} HTTP/1.1\r\nConnection: close\r\n${headers}\r\n`);
    return [a.status, a.text.match(/PQN-E(\d+)/)?.[1] ?? ''].join(' ').trim();
  };
  assert.equal(await r('GET /', `Host: ${host}\r\n${cap}${ok}`), '200');
  assert.equal(await r('GET /', `Host: 127.0.0.1:${port}\r\n${cap}${ok}`), '421 403');
  assert.equal(await r('GET /', `Host: evil.example\r\n${cap}${ok}`), '421 403');
  assert.equal(await r('GET /', `Host: ${host}\r\n${ok}`), '403 401');
  assert.equal(await r('GET /', `Host: ${host}\r\nX-PQN-Cap: ${'A'.repeat(43)}\r\n${ok}`), '403 401');
  assert.equal(await r('GET /', `Host: ${host}\r\n${cap}${cap}${ok}`), '403 401');
  assert.equal(await r('GET /', `Host: ${host}\r\n${cap}`), '403 402');
  assert.equal(await r('GET /', `Host: ${host}\r\n${cap}Sec-Fetch-Site: cross-site\r\n`), '403 402');
  assert.equal(await r('GET /', `Host: ${host}\r\n${cap}Sec-Fetch-Site: same-site\r\n`), '403 402');
  // The entry page has been used once and does not open again.
  assert.equal(await r('GET /.pqn/enter', `Host: ${host}\r\n${cap}Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n`), '403 402');
  assert.equal(await r('PUT /', `Host: ${host}\r\n${cap}${ok}Content-Length: 0\r\n`), '501 404');
  assert.equal(await r('GET /', `Host: ${host}\r\n${cap}${ok}Upgrade: websocket\r\n`), '501 404');
  assert.equal(await r('GET /', `Host: ${host}\r\n${cap}${ok}Service-Worker: script\r\n`), '501 404');
  assert.equal(await r('GET http://evil.example/', `Host: ${host}\r\n${cap}${ok}`), '501 404');
  await page.close();
});

test('a page from the tunnel cannot reach anything beside its site', async () => {
  const attempts = async (o) => {
    const add = (t, a) => document.body.append(Object.assign(document.createElement(t), a));
    fetch(`${o}/fetch`, { mode: 'no-cors' }).catch(() => {});
    add('img', { src: `${o}/img` });
    add('script', { src: `${o}/script` });
    add('iframe', { src: `${o}/iframe` });
    add('video', { src: `${o}/video` });
    add('link', { rel: 'stylesheet', href: `${o}/css` });
    add('link', { rel: 'prefetch', href: `${o}/prefetch` });
    add('link', { rel: 'preconnect', href: o });
    add('script', { type: 'speculationrules', textContent: JSON.stringify({ prefetch: [{ urls: [`${o}/spec-prefetch`] }], prerender: [{ urls: [`${o}/spec-prerender`] }] }) });
    try { new WebSocket(`${o.replace('http', 'ws')}/ws`); } catch {}
    try { new EventSource(`${o}/es`); } catch {}
    navigator.sendBeacon(`${o}/beacon`, 'x');
    const f = Object.assign(document.createElement('form'), { method: 'POST', action: `${o}/form`, target: '_blank' });
    document.body.append(f);
    f.submit();
    const style = document.createElement('style');
    style.textContent = `@font-face{font-family:x;src:url(${o}/font)}body{font-family:x;background:url(${o}/bg)}`;
    document.head.append(style);
  };
  const other = `http://127.0.0.1:${lab.otherPort}`;
  const page = await open();
  lab.strays.length = 0;
  await page.evaluate(attempts, other);
  await sleep(1200);
  assert.deepEqual(lab.strays, []);
  // From an ordinary page they do arrive, or this test would prove nothing.
  const control = await main.context.newPage();
  await control.goto(home);
  await control.evaluate(attempts, other);
  const kinds = ['fetch', 'img', 'script', 'iframe', 'video', 'css', 'ws', 'es', 'beacon', 'font', 'bg'].map((k) => `/${k}`);
  await until(`the control: ${kinds}`, () => kinds.every((k) => lab.strays.includes(k)));
  await control.close();

  assert.equal(await page.evaluate(() => navigator.serviceWorker?.register('/app.js').then(() => 'registered', () => 'refused') ?? 'refused'), 'refused');

  // Scripts may not send the tab elsewhere either, only the user can.
  const here = page.url();
  await page.evaluate(() => window.open('https://evil.example/?by=script'));
  await sleep(300);
  assert.ok(!main.context.pages().some((p) => p.url().includes('evil.example')));
  assert.equal(page.url(), here);
  await page.evaluate(() => (location.href = 'https://evil.example/?by=script'));
  await sleep(700);
  assert.ok(!page.url().includes('evil.example'), page.url());
  await page.close();
});

test('WebRTC stays shut in the page and in every kind of frame', async () => {
  let packets = 0;
  const stun = dgram.createSocket('udp4').on('message', () => packets++);
  await new Promise((r) => stun.bind(0, '127.0.0.1', r));
  const attempt = async (page) => {
    await page.evaluate(`(async () => {
      const run = ${rtc}, port = ${stun.address().port};
      await run(window, port).catch(() => {});
      const html = '<script>(' + run + ')(window, ' + port + ').catch(() => {})</script>';
      const frame = (a) => document.body.append(Object.assign(document.createElement('iframe'), a));
      frame({});
      await run(document.querySelector('iframe:last-of-type').contentWindow, port).catch(() => {});
      frame({ srcdoc: html });
      frame({ src: 'data:text/html,' + encodeURIComponent(html) });
      frame({ src: URL.createObjectURL(new Blob([html], { type: 'text/html' })) });
      frame({ src: '/rtc?' + port });
    })()`);
    await sleep(1500);
  };
  const page = await open();
  await attempt(page);
  assert.equal(packets, 0);
  assert.equal(await page.evaluate(() => [...document.querySelectorAll('iframe')].at(-1).contentWindow.tried), 1, 'a site may show its own pages in frames');
  // The same attempt from an ordinary page does send packets.
  const control = await main.context.newPage();
  await control.goto(home);
  await attempt(control);
  assert.ok(packets > 0, 'the control has to work, or this test proves nothing');
  stun.close();
});

test('the demo page finds every way out blocked, and says so', async () => {
  const page = await open(main, `${lab.edge.link}demo/index.html`);
  await page.waitForFunction(() => document.getElementById('sum').textContent, null, { timeout: 15_000 });
  const lines = await page.$$eval('#tries li', (all) => all.map((l) => `${l.dataset.try}: ${l.querySelector('span').textContent} (${l.className})`));
  assert.deepEqual(lines, ['fetch', 'image', 'local', 'socket', 'webrtc', 'worker'].map((n) => `${n}: Blocked (lane safe)`));
  assert.match(await page.textContent('#sum'), /^Nothing got out/);
  if (process.env.SHOT) await page.screenshot({ path: process.env.SHOT, fullPage: true });
  await page.close();
});

test('a browser that does not hold pages back gets no page at all', async () => {
  const c = await lab.chrome('open-browser', { args: ['--disable-features=ConnectionAllowlists'] });
  lab.requests.length = 0;
  const page = await c.ask(lab.edge.link);
  await page.waitForSelector('#yes:enabled');
  await page.click('#yes');
  await until('the refusal', () => page.evaluate(() => document.body?.textContent.includes('PQN-E406')).catch(() => false));
  assert.deepEqual(lab.requests.map((r) => r.url), []);
  await c.close();
});

test('leaving the site ends access, and coming back asks again', async () => {
  const page = await open();
  const { capability, origin } = await status(main, page);
  const { host, port } = new URL(origin);
  await page.click('#away');
  await page.waitForURL('https://evil.example/');
  const ended = await until('the end of the grant', async () => {
    const a = await raw(port, `GET / HTTP/1.1\r\nConnection: close\r\nHost: ${host}\r\nX-PQN-Cap: ${capability}\r\nSec-Fetch-Site: same-origin\r\n\r\n`);
    return a.status !== 200 && a.status;
  });
  assert.equal(ended, 421);
  await page.goto(`${origin}/back`).catch(() => {});
  await until('the question', () => page.url().includes('consent.html'));
  await page.waitForSelector('#ask:not([hidden])');
  assert.equal(await page.getAttribute('#trust', 'class'), 'pinned');
  await approve(page);
  assert.equal(await page.title(), 'site /back');
  await page.close();
});

test('two tabs can show the same site, each with its own access', async () => {
  const [a, b] = [await open(), await open()];
  const [s, t] = [await status(main, a), await status(main, b)];
  // Both have the same address, so each is asked for its own tab.
  const caps = await main.inWorker(() => [...self.pqn.grants.values()].map((g) => g.capability));
  assert.equal(new Set(caps).size, 2);
  assert.equal(s.origin, t.origin);
  for (const p of [a, b]) assert.equal(await p.evaluate(async () => (await fetch('/data')).ok), true);
  await a.close();
  await sleep(300);
  assert.equal(await b.evaluate(async () => (await fetch('/data')).ok), true);
  await b.close();
});

test('saying no goes back and opens nothing', async () => {
  const page = await main.context.newPage();
  await page.goto(home);
  lab.edge.log = '';
  await page.click('#link');
  await page.waitForURL(/consent\.html/);
  await page.waitForSelector('#ask:not([hidden])');
  await page.click('#no');
  await page.waitForURL(home);
  assert.equal(lab.edge.log, '', 'nothing may connect before the user agrees');
  // In a new tab, the tab closes.
  const [tab] = await Promise.all([main.context.waitForEvent('page'), page.click('#link', { modifiers: ['Control'] })]);
  await tab.waitForURL(/consent\.html/);
  await tab.waitForSelector('#ask:not([hidden])');
  await Promise.all([tab.waitForEvent('close'), tab.click('#no').catch(() => {})]);
  await page.close();
});

test('the experimental suite and padding work when chosen', async () => {
  const page = await open(main, lab.edge.link, { suite: 225, padding: 'full', ttl: 3600 });
  const s = await status(main, page);
  assert.match(s.suite, /1024/);
  assert.ok(s.expires_in_s > 3500);
  assert.equal(await page.evaluate(async () => (await (await fetch('/big')).arrayBuffer()).byteLength), 3_000_000);
  await page.close();
});

test('keys rotate and access expires while the page is in use', async () => {
  const c = await lab.chrome('fast', { speed: 60 });
  const page = await open(c);
  const started = Date.now();
  let failures = 0;
  let highest = 0;
  while (Date.now() - started < 12_000) {
    const good = await page.evaluate(async () => {
      try {
        return (await (await fetch('/big')).arrayBuffer()).byteLength === 3_000_000;
      } catch {
        return false;
      }
    });
    if (!good) failures++;
    highest = Math.max(highest, (await status(c, page))?.epoch ?? 0);
  }
  assert.equal(failures, 0);
  assert.ok(highest >= 5, `only ${highest} rotations`);
  // 15 minutes at 60 times the speed.
  await until('the end of the grant', async () => (await status(c, page)) === null, 10_000);
  await page.evaluate(() => (location.href = '/late'));
  await until('the question', () => page.url().includes('consent.html'));
  assert.equal(seen('/late').length, 0);
  await c.close();
});

test('another browser profile has its own port, address and keys', async () => {
  const c = await lab.chrome('second');
  const [a, b] = [await open(), await open(c)];
  const [s, t] = [await status(main, a), await status(c, b)];
  assert.notEqual(new URL(s.origin).port, new URL(t.origin).port);
  assert.notEqual(new URL(s.origin).hostname, new URL(t.origin).hostname);
  for (const [cap, o] of [[s.capability, t.origin], [t.capability, s.origin]]) {
    const { host, port } = new URL(o);
    const r = await raw(port, `GET / HTTP/1.1\r\nConnection: close\r\nHost: ${host}\r\nX-PQN-Cap: ${cap}\r\nSec-Fetch-Site: same-origin\r\n\r\n`);
    assert.equal(r.status, 403);
  }
  const files = fs.readdirSync(path.join(lab.dir, 'data/profiles'));
  assert.ok(files.length >= 2);
  await a.close();
  await c.close();
});

test('a changed identity stops everything until the user forgets the old one', async () => {
  const page = await open();
  await page.close();
  const [real, link] = [lab.descriptor, lab.edge.link];
  const impostor = new Edge(path.join(lab.dir, 'impostor'), lab.edge.sitePort, lab.edge.udpPort);
  lab.descriptor = impostor.descriptor;
  try {
    // Named in the link: the key file does not match.
    const a = await main.ask(link);
    assert.equal(await problem(a), 201);
    await a.close();
    // Not named, but known from an earlier visit.
    const b = await main.ask(`pqn://${ORIGIN}/`);
    assert.equal(await problem(b), 201);
    assert.equal(await b.isVisible('#yes'), false, 'there must be no way to continue');
    // The way out is in the toolbar button, on purpose.
    const popup = await main.context.newPage();
    // The page knows its own tab. Some versions hide the address of an
    // extension's own pages from the extension, so it cannot be searched for.
    const tab = await b.evaluate(() => chrome.tabs.getCurrent().then((t) => t.id));
    await popup.goto(`chrome-extension://${lab.id}/popup.html?tab=${tab}`);
    await popup.waitForSelector('#changed:not([hidden])');
    await popup.click('#drop');
    assert.equal(await popup.isVisible('#drop'), true, 'one click must not be enough');
    await popup.click('#drop').catch(() => {});
    await b.click('#again');
    await b.waitForSelector('#ask:not([hidden])');
    assert.equal(await b.getAttribute('#trust', 'class'), 'first_contact');
    await b.close();
  } finally {
    lab.descriptor = real;
  }
});

test('a private site opens only for people on its list', async () => {
  const real = lab.descriptor;
  const club = new Edge(path.join(lab.dir, 'club'), lab.edge.sitePort, await freeUdpPort());
  club.cli('clients', '--dir', club.dir, '--private', 'yes');
  lab.descriptor = club.cli('descriptor', '--dir', club.dir);
  await club.start();
  const guest = await lab.chrome('guest');
  try {
    const page = await guest.ask(club.link);
    await page.waitForSelector('#you:not([hidden])');
    const read = () => page.evaluate(() => [...document.querySelectorAll('#your-key li')].map((l) => l.textContent).join(''));
    const key = await read();
    assert.match(key, /^[a-z2-7]{52}$/);
    await page.waitForSelector('#yes:enabled');
    await page.click('#yes');
    assert.equal(await problem(page), 205);
    // The owner puts the key on the list.
    club.cli('clients', '--dir', club.dir, '--add', key);
    await club.stop();
    await club.start();
    await page.click('#again');
    await page.waitForSelector('#you:not([hidden])');
    assert.equal(await read(), key, 'the site knows this browser by a lasting key');
    await approve(page);
    assert.equal(await page.title(), 'site /');
  } finally {
    await guest.close();
    await club.stop();
    lab.descriptor = real;
  }
  // Sites that are open to everyone get no such key, and nobody is asked.
  const page = await main.ask(lab.edge.link);
  await page.waitForSelector('#ask:not([hidden])');
  assert.equal(await page.isVisible('#you'), false);
  await page.close();
});

test('an interceptor with an accepted certificate is caught before one byte, and both ends learn of it', async () => {
  // The interceptor changed the key file: its own certificate and address, the
  // site's keys unchanged, so the fingerprint and the pin still match.
  const original = lab.descriptor;
  const real = JSON.parse(original);
  const box = spawn(path.join(BIN, 'pqn-bench'), ['intercept', '--listen', '127.0.0.1:0', '--to', real.edge.addrs[0], '--hash', real.edge.cert_sha256], { stdio: ['ignore', 'pipe', 'inherit'] });
  let out = '';
  box.stdout.on('data', (d) => (out += d));
  const mitm = JSON.parse(await until('the interceptor', () => out.split('\n')[0].endsWith('}') && out.split('\n')[0]));
  lab.cleanup = () => box.kill();
  lab.descriptor = JSON.stringify({ ...real, edge: { ...real.edge, addrs: [mitm.addr], cert_sha256: mitm.hash } });
  lab.requests.length = 0;
  const logBefore = lab.edge.log.length;
  const c = await lab.chrome('intercepted');
  const page = await c.ask(lab.edge.link);
  await page.waitForSelector('#ask:not([hidden]), #problem:not([hidden])');
  if (await page.isVisible('#problem')) throw new Error(`before asking: ${await page.textContent('#p-code')}`);
  await page.waitForSelector('#yes:enabled');
  await page.click('#yes');
  assert.equal(await problem(page), 103);
  // The visitor: a critical warning with the facts from both ends.
  assert.ok(await page.isVisible('#caught'));
  assert.match(await page.textContent('#caught-what'), /key file was changed/);
  const facts = await page.$$eval('#caught-facts dd', (d) => d.map((x) => x.textContent));
  assert.equal(facts[1], mitm.addr, 'what the visitor dialled');
  assert.ok(facts[2].startsWith(mitm.hash.slice(0, 16)), 'the certificate it accepted');
  assert.ok(facts[3].startsWith(real.edge.cert_sha256.slice(0, 16)), "the real server's certificate");
  assert.match(facts[4], /^127\.0\.0\.1:\d+$/, 'where the server saw the connection come from');
  assert.match(await page.textContent('#caught-told'), /has been told/);
  assert.ok(await page.isHidden('#again'), 'no retry: E103 is final');
  // Nothing of the site moved.
  assert.deepEqual(lab.requests, []);
  // The site's operator: one actionable report, with what the visitor dialled.
  const log = await until('the report', () => {
    const l = lab.edge.log.slice(logBefore);
    return l.includes('"event":"interception"') && l;
  });
  assert.match(log, /INTERCEPTION \(E103\)/);
  assert.match(log, /"diagnosis":"key-file-altered"/);
  assert.ok(log.includes(`"visitor_dialed":"${mitm.addr}"`) && log.includes(`"visitor_certificate":"${mitm.hash}"`), log);
  await c.close();
  box.kill();
  lab.descriptor = original;
});

test('first contact is a choice the user makes, and can be switched off', async () => {
  const c = await lab.chrome('first-contact');
  let page = await c.ask(`pqn://${ORIGIN}/`);
  await page.waitForSelector('#ask:not([hidden])');
  assert.equal(await page.getAttribute('#trust', 'class'), 'first_contact');
  assert.ok(await page.isVisible('#tofu'));
  await sleep(700);
  assert.ok(await page.isDisabled('#yes'), 'nothing opens without the tick');
  // The bridge itself refuses a grant that skips the choice.
  const refused = await c.inWorker(async (o) => {
    const found = (await self.pqn.request('resolve', { url: `pqn://${o}/` })).body;
    return self.pqn
      .request('grant', { origin: found.origin, fingerprint: found.fingerprint, suite: 1, tab_id: 1, ttl_s: 900, padding: 'off' })
      .then(() => 'granted', (e) => e.body.code);
  }, ORIGIN);
  assert.equal(refused, 210);
  await page.check('#tofu-ok');
  await approve(page);
  await page.close();
  // "Fingerprint links only": first contact is refused, a fingerprint link works.
  const s = await lab.chrome('strict');
  await s.inWorker(() => chrome.storage.local.set({ strict: true }));
  assert.equal(await problem(await s.ask(`pqn://${ORIGIN}/`)), 210);
  page = await s.ask(lab.edge.link);
  await approve(page);
  await c.close();
  await s.close();
});

test('the extension confines a tab by itself, without the browser\'s allowlist', async () => {
  // A page at a tunnel-shaped address, but served here, in a browser that does
  // not confine pages: only the extension's own two layers are left.
  const local = http.createServer((q, r) => r.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><title>shaped</title>'));
  const port = await new Promise((r) => local.listen(0, '127.0.0.1', () => r(local.address().port)));
  const domain = `${'a'.repeat(26)}.localhost`;
  const url = `http://site.${domain}:${port}/`;
  const c = await lab.chrome('confine', { args: ['--disable-features=ConnectionAllowlists'] });
  const tryAll = async (p, o) =>
    p.evaluate(async (o) => {
      const add = (t, a) => document.body.append(Object.assign(document.createElement(t), a));
      fetch(`${o}/fetch`, { mode: 'no-cors' }).catch(() => {});
      add('img', { src: `${o}/img` });
      add('script', { src: `${o}/script` });
      add('iframe', { src: `${o}/iframe` });
      try { new WebSocket(`${o.replace('http', 'ws')}/ws`); } catch {}
      navigator.sendBeacon(`${o}/beacon`, 'x');
    }, o);
  const other = `http://127.0.0.1:${lab.otherPort}`;
  // Without the rules, the attempts arrive: otherwise this test proves nothing.
  const control = await c.context.newPage();
  await control.goto(url);
  lab.strays.length = 0;
  await tryAll(control, other);
  await until('the control', () => ['/fetch', '/img', '/script', '/iframe', '/beacon'].every((k) => lab.strays.includes(k)));
  // With them, nothing leaves the tab.
  const page = await c.context.newPage();
  await page.goto('about:blank');
  await c.inWorker(async ([d, p]) => {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    await self.pqn.confine(tab.id, d, p);
  }, [domain, port]);
  await page.goto(url);
  lab.strays.length = 0;
  await tryAll(page, other);
  await sleep(1200);
  assert.deepEqual(lab.strays, []);
  // Peer-to-peer is gone from the page's world, in frames too.
  const rtcState = await page.evaluate(() => {
    const f = document.body.appendChild(document.createElement('iframe'));
    const made = (w) => { try { new w.RTCPeerConnection(); return true; } catch { return false; } };
    return [made(window), made(f.contentWindow)];
  });
  assert.deepEqual(rtcState, [false, false]);
  // The page cannot navigate its tab away either. (Blocked here, the page
  // gives way to the browser's error page; it never reaches the other place.)
  await page.evaluate(() => (location.href = 'https://evil.example/?by=script'));
  await sleep(700);
  assert.ok(!page.url().includes('evil.example'), page.url());
  await c.close();
  local.close();
});

test('interception and blocked networks get their own error', async () => {
  const serve = async (options) => {
    const s = https.createServer({ key: lab.tls.key, cert: lab.tls.cert, ...options }, (q, r) => r.end(lab.descriptor));
    await new Promise((r) => s.listen(0, '127.0.0.1', r));
    return s;
  };
  const cases = [];
  // A web host that strips post-quantum key exchange.
  const classical = await serve({ ecdhCurve: 'X25519' });
  cases.push(['classical', { PQN_TEST_WEB: `127.0.0.1:${classical.address().port}` }, 102]);
  // A certificate from an authority that the bridge does not know, as company
  // proxies use. Chrome itself would accept it from the system's store.
  cases.push(['untrusted', { PQN_TEST_ROOT: '/nonexistent' }, 101]);
  for (const [name, env, code] of cases) {
    const c = await lab.chrome(name, { env });
    assert.equal(await problem(await c.ask(lab.edge.link)), code, name);
    await c.close();
  }
  classical.close();

  // The edge is unreachable. Whether UDP works at all decides the message.
  await lab.edge.stop();
  let page = await main.ask(lab.edge.link);
  await page.waitForSelector('#yes:enabled');
  await page.click('#yes');
  assert.equal(await problem(page), 104, 'nothing answers on UDP');
  const quic = dgram.createSocket('udp4');
  // Answers any QUIC packet with a version negotiation packet.
  quic.on('message', (m, from) => {
    const d = m[5];
    const dcid = m.subarray(6, 6 + d);
    const scid = m.subarray(7 + d, 7 + d + m[6 + d]);
    quic.send(Buffer.concat([Buffer.from([0x80, 0, 0, 0, 0, scid.length]), scid, Buffer.from([dcid.length]), dcid, Buffer.from([0, 0, 0, 1])]), from.port, from.address);
  });
  await new Promise((r) => quic.bind(lab.webPort, '127.0.0.1', r));
  await page.click('#again');
  await page.waitForSelector('#yes:enabled');
  await page.click('#yes');
  assert.equal(await problem(page), 107, 'UDP works but the edge is down');
  quic.close();
  await lab.edge.start();
  await page.click('#again');
  await approve(page);
  // A crash of the server costs a new connection, not a new question. The
  // bridge notices it after 30 seconds of silence.
  await lab.edge.stop('SIGKILL');
  await lab.edge.start();
  await until('a new connection', () => page.evaluate(async () => (await fetch('/data')).ok).catch(() => false), 60_000);
  await page.close();
});

test('a missing, outdated or blocked local program is explained', async () => {
  let c = await lab.chrome('none', { host: false });
  assert.equal(await problem(await c.ask(lab.edge.link)), 506);
  await c.close();

  const old = path.join(lab.dir, 'old-extension');
  fs.cpSync(path.join(ROOT, 'extension'), old, { recursive: true });
  const m = JSON.parse(fs.readFileSync(path.join(old, 'manifest.json')));
  fs.writeFileSync(path.join(old, 'manifest.json'), JSON.stringify({ ...m, version: '0.0.9' }));
  c = await lab.chrome('old', { extension: old });
  assert.equal(await problem(await c.ask(lab.edge.link)), 502);
  await c.close();

  c = await lab.chrome('squatted');
  const page = await open(c);
  const { port } = new URL(page.url());
  await c.close();
  const squatter = net.createServer((s) => s.end());
  await until('the port', () => new Promise((r) => squatter.once('error', () => r(false)).listen(Number(port), '127.0.0.1', () => r(true))));
  c = await lab.chrome('squatted');
  assert.equal(await problem(await c.ask(lab.edge.link)), 503);
  squatter.close();
  await c.close();
});

test('if the local program dies, nothing gets through', async () => {
  const c = await lab.chrome('crash');
  const page = await open(c);
  lab.requests.length = 0;
  const before = await c.inWorker(() => self.pqn.grants.size);
  assert.equal(before, 1);
  // Only this browser's bridge, which is the newest of this lab: this browser
  // started last. The bridge refuses debuggers, so only root could read its
  // open files, but its command line and start time stay readable.
  const [bridge] = fs.readdirSync('/proc').filter((p) => /^\d+$/.test(p)).flatMap((p) => {
    try {
      const argv = fs.readFileSync(`/proc/${p}/cmdline`, 'latin1').split('\0');
      if (argv[0] !== path.join(lab.dir, 'bin', 'pqn-bridge')) return [];
      return [{ pid: Number(p), start: Number(fs.readFileSync(`/proc/${p}/stat`, 'latin1').split(') ')[1].split(' ')[19]) }];
    } catch {
      return [];
    }
  }).sort((x, y) => y.start - x.start);
  assert.ok(bridge, 'the bridge of this browser is running');
  process.kill(bridge.pid, 'SIGKILL');
  await until('the extension to notice', () => c.inWorker(() => self.pqn.grants.size === 0));
  assert.equal(await page.evaluate(() => fetch('/data').then(() => 'answered', () => 'failed')), 'failed');
  await page.evaluate(() => (location.href = '/after-crash'));
  await until('the question', () => page.url().includes('consent.html'));
  await approve(page);
  assert.equal(await page.title(), 'site /after-crash');
  assert.equal(seen('/data').length, 0);
  await c.close();
});

test('pages that come back from the cache have no access either', async () => {
  const c = await lab.chrome('cached', { bfcache: true });
  const page = await c.ask(lab.edge.link);
  await approve(page);
  const tab = () => c.inWorker(async () => {
    const [t] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    return { id: t.id, url: t.url, grants: self.pqn.grants.size };
  });
  const { id } = await tab();
  await page.click('#away');
  await until('the grant to end', async () => (await tab()).grants === 0);
  lab.requests.length = 0;
  await c.inWorker((i) => chrome.tabs.goBack(i), id);
  // Asked through the browser itself: some versions hide the address of an
  // extension's own pages from the extension.
  const asking = async () => {
    const s = await c.browser.newBrowserCDPSession();
    const { targetInfos } = await s.send('Target.getTargets');
    await s.detach();
    return targetInfos.some((t) => t.type === 'page' && t.url.startsWith(`chrome-extension://${lab.id}/consent.html`));
  };
  await until('the question', asking);
  assert.deepEqual(lab.requests.map((r) => r.url), []);
  await c.close();
});

let failed = 0;
for (const { name, f } of tests.filter((t) => !only || t.name.includes(only))) {
  const t = Date.now();
  try {
    await f();
    console.log(`ok    ${name} (${((Date.now() - t) / 1000).toFixed(1)} s)`);
    // Whatever a test leaves open must not help or hurt the next one.
    for (const p of main.context.pages().slice(1)) await p.close();
    await until('all access to end', () => main.inWorker(() => self.pqn.grants.size === 0));
  } catch (e) {
    for (const p of main.context.pages().slice(1)) await p.close().catch(() => {});
    failed++;
    console.log(`FAIL  ${name}\n${String(e.stack).split('\n').slice(0, 14).join('\n')}`);
  }
}
await lab.close();
console.log(failed ? `${failed} failed` : 'all passed');
process.exit(failed ? 1 : 0);
