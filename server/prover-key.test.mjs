import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ProverKey, isolationHeaders } from './prover-key.mjs';

const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const file = (name, content) => ({ name, bytes: content.length, sha256: sha256(content) });

describe('ProverKey', () => {
  let tmp, source, module;
  const files = { circuit: file('circuit.cs', 'circuit'), provingKey: file('proving.key', 'points') };
  // Stands in for the WebAssembly module: joins the two files.
  const fake = `
    export default async () => {};
    export const buildKey = (a, b) => Buffer.concat([a, b]);`;
  const key = (o = {}) => new ProverKey({ source, dir: path.join(tmp, 'keys'), module, files, expected: { sha256: sha256('circuitpoints') }, log: () => {}, ...o });
  const left = (k) => fs.readdirSync(k.dir);

  beforeEach(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'prover-key-'));
    source = path.join(tmp, 'source');
    module = path.join(tmp, 'module');
    fs.mkdirSync(source);
    fs.mkdirSync(module);
    fs.writeFileSync(path.join(source, 'circuit.cs'), 'circuit');
    fs.writeFileSync(path.join(source, 'proving.key'), 'points');
    fs.writeFileSync(path.join(module, 'package.json'), '{"type":"module"}');
    fs.writeFileSync(path.join(module, 'qbtc_prover.js'), fake);
    fs.writeFileSync(path.join(module, 'qbtc_prover_bg.wasm'), '');
  });
  afterEach(() => fs.rmSync(tmp, { recursive: true, force: true }));

  it('builds the key, keeps only the result, and reuses it', async () => {
    const k = key();
    await k.prepare();
    expect(fs.readFileSync(k.file, 'utf8')).toBe('circuitpoints');
    expect(left(k)).toEqual([path.basename(k.file)]);
    fs.rmSync(source, { recursive: true });
    await key().prepare();
  });
  it('builds again when the stored key is damaged', async () => {
    const k = key();
    await k.prepare();
    fs.writeFileSync(k.file, 'damaged');
    await k.prepare();
    expect(fs.readFileSync(k.file, 'utf8')).toBe('circuitpoints');
  });
  it('refuses a source file with another hash or size', async () => {
    fs.writeFileSync(path.join(source, 'proving.key'), 'Points');
    await expect(key().prepare()).rejects.toThrow(/proving.key has SHA-256/);
    fs.writeFileSync(path.join(source, 'proving.key'), 'points and more');
    const k = key();
    await expect(k.prepare()).rejects.toThrow(/larger than/);
    expect(left(k)).toEqual([]);
  });
  it('refuses a result with another hash', async () => {
    const k = key({ expected: { sha256: sha256('other') } });
    await expect(k.prepare()).rejects.toThrow(/compressed key has SHA-256/);
    expect(left(k)).toEqual([]);
  });
  it('downloads from a URL, and answers 503 until the key is ready', async () => {
    const files = http.createServer((req, res) => fs.createReadStream(path.join(source, path.basename(req.url))).pipe(res));
    const k = key();
    const site = http.createServer((req, res) => k.handle(req, res));
    const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(`http://127.0.0.1:${s.address().port}`)));
    try {
      k.source = await listen(files);
      const url = await listen(site);
      const early = await fetch(url);
      expect(early.status).toBe(503);
      expect(await early.json()).toMatchObject({ state: 'preparing' });
      await k.prepare();
      const res = await fetch(url);
      expect(res.headers.get('content-length')).toBe('13');
      expect(await res.text()).toBe('circuitpoints');
    } finally {
      files.close();
      site.close();
    }
  });
});

describe('isolationHeaders', () => {
  it('isolates prove.html only', () => {
    expect(isolationHeaders('/')).toEqual({});
    expect(isolationHeaders('/index.html')).toEqual({});
    expect(isolationHeaders('/prove.html')).toHaveProperty('cross-origin-opener-policy', 'same-origin');
    expect(isolationHeaders('/assets/worker.js')).toHaveProperty('cross-origin-embedder-policy', 'require-corp');
  });
});
