// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

// Round trips of control messages: extension, Chrome, pqn-host, pqn-bridge and
// back, and the same without Chrome. Prints one line of JSON for run.py.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

process.env.PQN_BIN ??= path.resolve(import.meta.dirname, '../target/release');
const { Lab, ROOT } = await import('../tests/e2e/lab.mjs');
const n = Number(process.argv[2] ?? 1000);
const sizes = [100, 1024, 16_384, 60_000];
const lab = await Lab.create();
const env = { XDG_DATA_HOME: path.join(lab.dir, 'xdg') };
const out = [];

const c = await lab.chrome('bench', { env });
await c.inWorker(() => self.pqn.connect());
for (const size of sizes) {
  const ms = await c.inWorker(async ([size, n]) => {
    const pad = 'x'.repeat(size);
    const t = [];
    for (let i = 0; i < n + 50; i++) {
      const a = performance.now();
      await self.pqn.request('ping', { pad });
      if (i >= 50) t.push(performance.now() - a);
    }
    return t;
  }, [size, n]);
  out.push({ path: 'chrome', size, ms });
}
await c.close();

const id = fs.readFileSync(path.join(ROOT, 'extension/ID'), 'utf8').trim();
const version = JSON.parse(fs.readFileSync(path.join(ROOT, 'extension/manifest.json'))).version;
const host = spawn(path.join(process.env.PQN_BIN, 'pqn-host'), [`chrome-extension://${id}/`], { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'inherit'] });
let buffer = Buffer.alloc(0);
let done;
host.stdout.on('data', (d) => {
  buffer = buffer.length ? Buffer.concat([buffer, d]) : d;
  while (buffer.length >= 4 && buffer.length >= 4 + buffer.readUInt32LE(0)) {
    buffer = buffer.subarray(4 + buffer.readUInt32LE(0));
    done();
  }
});
let next = 1;
const ask = (type, body) =>
  new Promise((r) => {
    done = r;
    const m = Buffer.from(JSON.stringify({ v: 1, id: next++, type, body }));
    const h = Buffer.alloc(4);
    h.writeUInt32LE(m.length);
    host.stdin.write(Buffer.concat([h, m]));
  });
await ask('hello', { ext_version: version, profile_id: Buffer.alloc(32, 9).toString('base64url') });
for (const size of sizes) {
  const pad = 'x'.repeat(size);
  const ms = [];
  for (let i = 0; i < n + 50; i++) {
    const a = process.hrtime.bigint();
    await ask('ping', { pad });
    if (i >= 50) ms.push(Number(process.hrtime.bigint() - a) / 1e6);
  }
  out.push({ path: 'pipe', size, ms });
}
host.stdin.end();
await lab.close();
// Leave only when everything is written: this is a long line.
process.stdout.write(`${JSON.stringify(out)}\n`, () => process.exit(0));
