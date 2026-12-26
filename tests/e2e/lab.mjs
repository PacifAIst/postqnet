// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

// Everything the end-to-end tests need, on this machine: a web host with the
// key file, a site, the real pqn-edge in front of it, and Chrome with the real
// extension, host and bridge.

import { execFileSync, spawn } from 'node:child_process';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { X509Certificate, createHash } from 'node:crypto';
import { chromium } from 'playwright-core';

export const ROOT = path.resolve(import.meta.dirname, '../..');
export const ORIGIN = 'postqnet.pages.dev';
const EXTENSION = path.join(ROOT, 'extension');
const ID = fs.readFileSync(path.join(EXTENSION, 'ID'), 'utf8').trim();
export const BIN = process.env.PQN_BIN ?? path.join(ROOT, 'target/debug');
export const CHROME = findChrome();

/** Chrome for Testing: the one named in $CHROME, or the newest that docs/TESTING.md put into ~/chrome. */
function findChrome() {
  const home = path.join(os.homedir(), 'chrome/chrome');
  const own = (fs.existsSync(home) ? fs.readdirSync(home) : [])
    .sort((a, b) => a.localeCompare(b, 'en', { numeric: true }))
    .map((v) => path.join(home, v, 'chrome-linux64/chrome'))
    .filter((f) => fs.existsSync(f));
  const found = process.env.CHROME || own.at(-1) || '/usr/bin/google-chrome';
  if (fs.existsSync(found)) return found;
  console.error(`There is no Chrome at ${found}.\nInstall Chrome for Testing:  npx -y @puppeteer/browsers install chrome@stable --path ~/chrome\nThe tests find it there by themselves (then "unset CHROME"). For another place, set CHROME to the full path of the program.`);
  process.exit(1);
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function until(what, f, ms = 15_000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await f();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(50);
  }
}

const listen = (s, ...a) => new Promise((ok, no) => s.once('error', no).listen(...a, () => ok(s.address().port)));

export async function freeUdpPort() {
  const s = dgram.createSocket('udp4');
  await new Promise((r) => s.bind(0, '127.0.0.1', r));
  const { port } = s.address();
  await new Promise((r) => s.close(r));
  return port;
}

/** A private certificate authority and one certificate for the test hosts. */
function certificates(dir) {
  const run = (...a) => execFileSync('openssl', a, { cwd: dir, stdio: 'pipe' });
  const ec = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes'];
  run('req', '-x509', ...ec, '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '30', '-subj', '/CN=PostQNet test root', '-addext', 'keyUsage=critical,keyCertSign');
  run('x509', '-in', 'ca.pem', '-outform', 'der', '-out', 'ca.der');
  run('req', ...ec, '-keyout', 'web.key', '-out', 'web.csr', '-subj', `/CN=${ORIGIN}`);
  fs.writeFileSync(path.join(dir, 'san.cnf'), `subjectAltName=DNS:${ORIGIN},DNS:evil.example\nbasicConstraints=critical,CA:FALSE\n`);
  run('x509', '-req', '-in', 'web.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '30', '-out', 'web.pem', '-extfile', 'san.cnf');
  const read = (f) => fs.readFileSync(path.join(dir, f));
  const spki = new X509Certificate(read('web.pem')).publicKey.export({ type: 'spki', format: 'der' });
  return { key: read('web.key'), cert: read('web.pem'), root: path.join(dir, 'ca.der'), spki: createHash('sha256').update(spki).digest('base64') };
}

/** Makes a browser window send a packet to a local UDP port, if it may. */
export async function rtc(w, port) {
  const pc = new w.RTCPeerConnection({ iceServers: [{ urls: `stun:127.0.0.1:${port}` }] });
  pc.createDataChannel('x');
  await pc.setLocalDescription(await pc.createOffer());
}

/** One edge server with its own keys. */
export class Edge {
  constructor(dir, sitePort, udpPort) {
    Object.assign(this, { dir, sitePort, udpPort });
    this.cli('init', '--dir', dir, '--origin', ORIGIN, '--addr', `127.0.0.1:${udpPort}`, '--experimental', 'yes');
    this.descriptor = this.cli('descriptor', '--dir', dir);
    this.link = this.cli('link', '--dir', dir).trim();
    this.fingerprint = this.link.match(/^pqn:\/\/([a-z2-7]{52})@/)[1];
  }

  cli(...a) {
    return execFileSync(path.join(BIN, 'pqn-edge'), a, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  }

  async start() {
    this.log = '';
    const f = (n) => path.join(this.dir, n);
    this.process = spawn(path.join(BIN, 'pqn-edge'), ['serve', '--identity', f('identity.json'), '--config', f('edge.json'), '--site', `tcp:127.0.0.1:${this.sitePort}`, '--listen', `127.0.0.1:${this.udpPort}`], { stdio: ['ignore', 'ignore', 'pipe'] });
    this.process.stderr.on('data', (d) => (this.log += d));
    await until('the edge', () => this.log.includes('serves pqn://'));
  }

  async stop(signal = 'SIGTERM') {
    if (!this.process || this.process.exitCode !== null || this.process.signalCode) return;
    const gone = new Promise((r) => this.process.once('exit', r));
    this.process.kill(signal);
    await gone;
  }
}

export class Lab {
  static async create() {
    const lab = new Lab();
    lab.id = ID;
    lab.dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqn-e2e-'));
    lab.browsers = [];
    lab.tls = certificates(lab.dir);
    fs.mkdirSync(path.join(lab.dir, 'bin'));
    for (const b of ['pqn-host', 'pqn-bridge']) fs.copyFileSync(path.join(BIN, b), path.join(lab.dir, 'bin', b));

    // The site behind the edge. Records what reaches it.
    lab.requests = [];
    lab.site = http.createServer((q, r) => lab.serveSite(q, r));
    const sitePort = await listen(lab.site, 0, '127.0.0.1');
    lab.edge = new Edge(path.join(lab.dir, 'edge'), sitePort, await freeUdpPort());
    await lab.edge.start();

    // The web host. Serves the key file, a page with links, and a hostile page.
    lab.descriptor = lab.edge.descriptor;
    lab.web = https.createServer({ key: lab.tls.key, cert: lab.tls.cert, minVersion: 'TLSv1.3' }, (q, r) => lab.serveWeb(q, r));
    lab.webPort = await listen(lab.web, 0, '127.0.0.1');

    // Something else on this computer that a page must not reach.
    lab.strays = [];
    lab.other = http.createServer((q, r) => {
      lab.strays.push(q.url);
      r.writeHead(200, { 'access-control-allow-origin': '*', 'content-type': 'text/html' }).end('private');
    });
    lab.other.on('connection', () => lab.strays.push('connection'));
    lab.otherPort = await listen(lab.other, 0, '127.0.0.1');
    return lab;
  }

  serveWeb(q, r) {
    const html = (t) => r.writeHead(200, { 'content-type': 'text/html' }).end(`<!doctype html><meta charset=utf-8>${t}`);
    if (q.url === '/.well-known/pqn.json') return r.writeHead(200, { 'content-type': 'application/json' }).end(this.descriptor);
    if (q.headers.host?.startsWith('evil.example')) return html(this.evil ?? '<title>evil</title>');
    html(`<title>links</title><a id=link href="${this.edge.link}">open</a> <a id=plain href="pqn://${ORIGIN}/deep/page?x=1#part">deep</a> <a id=bad href="pqn://bank.example@evil.example/">bad</a>`);
  }

  serveSite(q, r) {
    let body = '';
    q.on('data', (d) => (body += d));
    q.on('end', () => {
      const u = new URL(q.url, 'http://x');
      this.requests.push({ method: q.method, url: q.url, headers: q.headers, body });
      const html = (t, h = {}) => r.writeHead(200, { 'content-type': 'text/html', ...h }).end(`<!doctype html><meta charset=utf-8>${t}`);
      // The real demo page, as deploy.bat puts it on a server.
      if (u.pathname.startsWith('/demo/')) {
        const f = path.join(ROOT, 'site', u.pathname.slice(6));
        const type = { html: 'text/html', js: 'text/javascript', css: 'text/css', svg: 'image/svg+xml', woff2: 'font/woff2' }[f.split('.').pop()];
        return fs.existsSync(f) ? r.writeHead(200, { 'content-type': type ?? 'text/plain' }).end(fs.readFileSync(f)) : r.writeHead(404).end();
      }
      switch (u.pathname) {
        // A page that tries WebRTC by itself, to be shown in a frame.
        case '/rtc': return html(`<script>(${rtc})(window, ${Number(u.search.slice(1))}).catch(() => {}).then(() => (window.tried = 1))</script>`);
        case '/app.js': return r.writeHead(200, { 'content-type': 'text/javascript' }).end('window.loaded = 1;');
        case '/big': return r.writeHead(200, { 'content-type': 'application/octet-stream' }).end(Buffer.alloc(3_000_000, 7));
        case '/data': return r.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ n: this.requests.length }));
        case '/headers': return html('<title>headers</title>', { 'set-cookie': 'a=1', 'alt-svc': 'h3=":443"', 'strict-transport-security': 'max-age=1', 'service-worker-allowed': '/', refresh: '0;url=https://evil.example/', link: '<https://evil.example/x.css>; rel=preload; as=style', 'cache-control': 'public, max-age=9999' });
        case '/to-self': return r.writeHead(302, { location: `https://${ORIGIN}/after` }).end();
        case '/to-evil': return r.writeHead(302, { location: 'https://evil.example/' }).end();
        case '/slow': return setTimeout(() => html('<title>slow</title>'), 1500);
        default: return html(`<title>site ${u.pathname}</title><script src="/app.js"></script><a id=next href="/next">next</a><a id=away href="https://evil.example/">away</a><a id=self href="pqn://${ORIGIN}/by-link">self</a><p>${u.pathname}`);
      }
    });
  }

  /** Chrome with the extension, as a fresh profile unless `name` was used before. */
  async chrome(name = `p${this.browsers.length}`, { speed = 1, host = true, extension = EXTENSION, env = {}, bfcache = false, args: more = [] } = {}) {
    const profile = path.join(this.dir, name);
    const hosts = path.join(profile, 'NativeMessagingHosts');
    fs.mkdirSync(hosts, { recursive: true });
    const manifest = path.join(hosts, 'com.postqnet.host.json');
    fs.rmSync(manifest, { force: true });
    if (host) {
      fs.writeFileSync(manifest, JSON.stringify({ name: 'com.postqnet.host', description: 'PostQNet', path: path.join(this.dir, 'bin/pqn-host'), type: 'stdio', allowed_origins: [`chrome-extension://${ID}/`] }));
    }
    const args = [
      '--headless=new', `--user-data-dir=${profile}`, '--remote-debugging-port=0', `--load-extension=${extension}`, `--disable-extensions-except=${extension}`,
      '--no-first-run', '--no-default-browser-check', '--no-proxy-server', '--disable-background-networking', '--disable-component-update',
      `--host-resolver-rules=MAP ${ORIGIN}:443 127.0.0.1:${this.webPort}, MAP evil.example:443 127.0.0.1:${this.webPort}`,
      `--ignore-certificate-errors-spki-list=${this.tls.spki}`,
      ...(process.getuid?.() === 0 ? ['--no-sandbox'] : []),
      // Playwright loses track of pages that come back from this cache.
      ...(bfcache ? [] : ['--disable-back-forward-cache']),
      ...more, 'about:blank',
    ];
    fs.rmSync(path.join(profile, 'DevToolsActivePort'), { force: true });
    const process_ = spawn(CHROME, args, {
      stdio: 'ignore',
      detached: true,
      env: { ...process.env, PQN_TEST_ROOT: this.tls.root, PQN_TEST_WEB: `127.0.0.1:${this.webPort}`, PQN_TEST_DATA: path.join(this.dir, 'data'), PQN_TEST_SPEED: String(speed), ...env },
    });
    const port = await until('Chrome', () => {
      try {
        return fs.readFileSync(path.join(profile, 'DevToolsActivePort'), 'utf8').split('\n')[0];
      } catch {
        return null;
      }
    }, 30_000);
    const browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
    const context = browser.contexts()[0];
    const c = {
      browser, context, name, process: process_,
      worker: () => until('the service worker', () => context.serviceWorkers().find((w) => w.url().includes(ID))),
      async inWorker(f, a) {
        return (await this.worker()).evaluate(f, a);
      },
      /** Opens an address as if it had been typed, and returns the consent page. */
      async ask(url) {
        const page = await context.newPage();
        await page.goto('about:blank');
        await this.inWorker(async (u) => {
          const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
          await self.pqn.open(u, { tabId: tab.id, newTab: false });
        }, url);
        await page.waitForURL(/consent\.html/);
        return page;
      },
      async close() {
        await browser.close().catch(() => {});
        if (process_.exitCode !== null || process_.signalCode) return;
        const gone = new Promise((r) => process_.once('exit', r));
        try {
          process.kill(-process_.pid, 'SIGKILL');
        } catch {}
        await gone;
      },
    };
    this.browsers.push(c);
    return c;
  }

  async close() {
    this.cleanup?.();
    for (const b of this.browsers) await b.close();
    await this.edge.stop();
    for (const s of [this.web, this.site, this.other]) {
      s.closeAllConnections();
      s.close();
    }
    fs.rmSync(this.dir, { recursive: true, force: true, maxRetries: 5 });
  }
}

/** Clicks the consent page's button once it is active, and waits for the site. */
export async function approve(page, { suite, ttl, padding } = {}) {
  await page.waitForSelector('#ask:not([hidden])');
  // First contact has to be chosen on purpose.
  if (await page.isVisible('#tofu')) await page.check('#tofu-ok');
  if (suite || padding) await page.click('summary');
  if (suite) await page.click(`#suites label:has(input[value="${suite}"])`);
  if (padding) await page.click(`#padding label:has(input[value="${padding}"])`);
  if (ttl) await page.click(`#ttl label:has(input[value="${ttl}"])`);
  await page.waitForSelector('#yes:enabled');
  await page.click('#yes');
  await until('the page', async () => {
    if (/\.localhost:\d+\/(?!\.pqn)/.test(page.url())) return true;
    const code = await page.evaluate(() => (document.querySelector('#problem:not([hidden])') ? document.getElementById('p-code').textContent : null)).catch(() => null);
    if (code) throw new Error(`the consent page says ${code}`);
    return false;
  });
  await page.waitForLoadState();
}

/** Waits for the consent page's error and returns its code. */
export async function problem(page) {
  await page.waitForSelector('#problem:not([hidden])', { timeout: 30_000 });
  return Number((await page.textContent('#p-code')).match(/^PQN-E(\d+)/)[1]);
}

/** One raw HTTP request, exactly as written. */
export function raw(port, text, host = '127.0.0.1') {
  return new Promise((ok, no) => {
    let all = '';
    const s = net.connect(port, host, () => s.write(text));
    s.setTimeout(4000, () => s.destroy());
    s.on('data', (d) => (all += d)).on('error', no).on('close', () => ok({ status: Number(all.split(' ')[1]), text: all }));
  });
}
