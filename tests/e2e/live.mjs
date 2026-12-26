// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

// The hand checks of docs/TESTING.md (part 5) against the real website and the
// real server, in a Chrome for Testing with a fresh profile:
//
//   node live.mjs                 the checks, about five minutes
//   node live.mjs --quick         without the four minutes for the new keys
//   node live.mjs --mitm HOST     what a visitor sees during the drill (E103)
//
// PQN_BIN is the folder with release builds of pqn-host and pqn-bridge. Chrome
// for Testing is found in ~/chrome, or named in CHROME.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { chromium } from 'playwright-core';
import { BIN, CHROME, ORIGIN, ROOT, approve, problem, sleep, until } from './lab.mjs';

const at = process.argv.indexOf('--mitm');
const mitm = at > 0 ? process.argv[at + 1] : null;
const quick = process.argv.includes('--quick');
const extension = path.join(ROOT, 'extension');
const id = fs.readFileSync(path.join(extension, 'ID'), 'utf8').trim();
const home = `https://${ORIGIN}/`;

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqn-live-'));
const profile = path.join(dir, 'profile');
const hosts = path.join(profile, 'NativeMessagingHosts');
fs.mkdirSync(hosts, { recursive: true });
fs.writeFileSync(path.join(hosts, 'com.postqnet.host.json'), JSON.stringify({ name: 'com.postqnet.host', description: 'PostQNet', path: path.join(BIN, 'pqn-host'), type: 'stdio', allowed_origins: [`chrome-extension://${id}/`] }));
const chrome_ = spawn(CHROME, [
  '--headless=new', `--user-data-dir=${profile}`, '--remote-debugging-port=0', `--load-extension=${extension}`, `--disable-extensions-except=${extension}`,
  '--no-first-run', '--no-default-browser-check', '--disable-back-forward-cache', 'about:blank',
], { stdio: 'ignore', detached: true, env: { ...process.env, XDG_DATA_HOME: path.join(dir, 'data') } });

let failed = 0;
const check = async (name, f) => {
  try {
    const said = await f();
    console.log(`OK: ${name}${said ? ` (${said})` : ''}`);
  } catch (e) {
    failed++;
    console.log(`PROBLEM: ${name}: ${e.message.split('\n')[0]}`);
  }
};

try {
  const port = await until('Chrome', () => {
    try {
      return fs.readFileSync(path.join(profile, 'DevToolsActivePort'), 'utf8').split('\n')[0];
    } catch {
      return null;
    }
  }, 30_000);
  const browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
  const context = browser.contexts()[0];
  const worker = await until('the extension', () => context.serviceWorkers().find((w) => w.url().includes(id)));

  /** Approves, or says at once why the consent page refuses. */
  const open = async (page) => {
    await page.waitForSelector('#ask:not([hidden]), #problem:not([hidden])');
    if (await page.isVisible('#problem')) throw new Error(`${(await page.textContent('#p-code')).trim()}: ${(await page.textContent('#p-title')).trim()}`);
    await approve(page);
  };
  /** The toolbar button's window for a page. */
  const button = async (page) => {
    await page.bringToFront();
    const tab = await worker.evaluate(async () => (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))[0].id);
    const p = await context.newPage();
    await p.goto(`chrome-extension://${id}/popup.html?tab=${tab}`);
    await sleep(800);
    return p;
  };
  /** Types an address into it, on a fresh tab. */
  const type = async (host, strict) => {
    const page = await context.newPage();
    const p = await button(page);
    if (strict) await p.check('#strict');
    await p.fill('#address', host);
    await p.click('#go button').catch(() => {});
    await page.waitForURL(/consent\.html/);
    return page;
  };
  const sign = async () => {
    const page = await context.newPage();
    await page.goto(home);
    await page.waitForSelector('#demo[href*="@"]');
    await page.click('#demo');
    await page.waitForURL(/consent\.html/);
    await open(page);
    return page;
  };
  const forget = async (page) => {
    const p = await button(page);
    await p.click('#forget');
    await p.click('#forget').catch(() => {});
    await sleep(800);
  };

  if (mitm) {
    await check('a visitor is stopped by the interception page', async () => {
      const page = await type(mitm);
      await approve(page).then(() => assert.fail('the site opened'), (e) => assert.match(e.message, /PQN-E103/));
      assert.equal(await problem(page), 103);
      assert.match(await page.textContent('#p-title'), /Stopped: your connection is being intercepted/);
      assert.equal(await page.isVisible('#again'), false, '"Try again" is there');
      assert.ok(await page.isVisible('#caught-copy'), 'no "Copy the report"');
      return (await page.textContent('#caught-what')).trim();
    });
  } else {
    let demo;
    await check('the website serves the key file', async () => {
      const page = await context.newPage();
      const r = await page.goto(`${home}.well-known/pqn.json`);
      const d = await r.json();
      assert.equal(d.origin, ORIGIN);
      await page.close();
    });
    await check('a normal visit: the sign opens the demo through the tunnel', async () => {
      demo = await sign();
      return demo.title();
    });
    if (demo) {
      await check('the demo page finds every way out blocked', async () => {
        await demo.waitForFunction(() => document.getElementById('sum').textContent, null, { timeout: 15_000 }).catch(() => {});
        const lines = await demo.$$eval('#tries span', (all) => all.map((l) => l.textContent));
        assert.deepEqual(lines, Array(6).fill('Blocked'), `it says: ${lines.join(', ')}`);
      });
    }
    if (demo && !quick) {
      await check('new keys: set 1 at first, set 3 after four minutes', async () => {
        const read = async () => {
          const p = await button(demo);
          const t = await p.textContent('#keys');
          await p.close();
          return t;
        };
        const first = await read();
        assert.match(first, /^Set 1,/);
        console.log('    waiting four minutes for new keys...');
        await sleep(238_000);
        const last = await read();
        assert.match(last, /^Set 3,/);
        return `${first}, then ${last}`;
      });
    }
    if (demo) await forget(demo).catch(() => {});
    await check('first contact is a choice', async () => {
      const page = await type(ORIGIN);
      await page.waitForSelector('#ask:not([hidden]), #problem:not([hidden])');
      if (await page.isVisible('#problem')) await open(page);
      await sleep(900);
      assert.ok(await page.isVisible('#tofu'), 'no box to tick');
      assert.ok(await page.isDisabled('#yes'), 'it opens without the tick');
      await open(page);
      await forget(page);
    });
    await check('fingerprint links only: the bare address is refused', async () => {
      const page = await type(ORIGIN, true);
      const code = await problem(page);
      assert.equal(code, 210, `it says PQN-E${code} instead of PQN-E210`);
      return 'PQN-E210';
    });
    await check('fingerprint links only: the sign still opens', async () => {
      await sign();
    });
  }
} catch (e) {
  failed++;
  console.log(`PROBLEM: ${e.message.split('\n')[0]}`);
} finally {
  try {
    process.kill(-chrome_.pid, 'SIGKILL');
  } catch {}
  await sleep(300);
  fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
}
console.log(failed ? `${failed} failed` : 'all passed');
process.exit(failed ? 1 : 0);
