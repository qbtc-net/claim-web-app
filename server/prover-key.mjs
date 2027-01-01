// Prepares the prover key that browsers download, and serves it.
//
// The chain's setup is published as two files of 169 MB together. Browsers get
// the same content as one file of 76 MB. This module downloads the two files,
// checks their hashes, builds the small one, checks that too, and keeps it on
// disk for the next start. No dependencies, Node 20.19+.
//
// For a static host, write the file into the site instead of running a server:
//   node server/prover-key.mjs dist/prover/claim.key
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import { PROVER_KEY, SETUP_URL } from './prover-key-hash.mjs';

/** What `zkprover setup` writes for the claim circuit, from the Hermez ceremony. */
const SETUP_FILES = {
  circuit: {
    name: 'circuit.cs',
    bytes: 34_963_288,
    sha256: 'a59581b485494ed1b1c4d02b52ab31c55912b79455b4c6874148fb03b2031ef1',
  },
  provingKey: {
    name: 'proving.key',
    bytes: 134_252_216,
    sha256: '1920f40e3d1c8073a07cdbaf96f5dc8208f69c93aaacf6c82c908904ec00d912',
  },
};

const here = path.dirname(fileURLToPath(import.meta.url));
export const KEY_PATH = '/prover/claim.key';

/** SHA-256 of a file, or undefined if it does not exist. */
async function hashFile(file) {
  const hash = createHash('sha256');
  try {
    await pipeline(fs.createReadStream(file), hash);
  } catch (e) {
    if (e.code === 'ENOENT') return undefined;
    throw e;
  }
  return hash.digest('hex');
}

export class ProverKey {
  /**
   * @param {object} options
   * @param {string} [options.source] URL or directory with the two setup files
   * @param {string} [options.dir] where the finished key is kept
   * @param {string} options.module directory of the prover's simd build
   * @param {object} [options.files] the setup files, for tests
   * @param {{sha256: string}} [options.expected] the finished key, for tests
   * @param {(line: string) => void} [options.log]
   */
  constructor({ source, dir, module, files = SETUP_FILES, expected = PROVER_KEY, log = console.log }) {
    this.source = (source || SETUP_URL).replace(/\/+$/, '');
    this.dir = dir || path.join(here, '..', '.prover-key');
    this.module = module;
    this.files = files;
    this.expected = expected;
    this.log = log;
    /** What the server is doing now, for the page. */
    this.status = { state: 'preparing', message: 'The server is starting' };
  }

  /** Path of the finished key. */
  get file() {
    return path.join(this.dir, `claim-${this.expected.sha256.slice(0, 16)}.key`);
  }

  /** Prepares the key in the background and tries again after a failure. Calling it twice is fine. */
  start() {
    this.running ??= (async () => {
      for (let delay = 10_000; ; delay = Math.min(delay * 2, 10 * 60_000)) {
        try {
          await this.prepare();
          return;
        } catch (e) {
          this.status = { state: 'failed', message: e.message };
          this.log(`Prover key: ${e.message}. Proving in the browser is off; next try in ${delay / 1000} s.`);
        }
        await new Promise((r) => setTimeout(r, delay).unref());
      }
    })();
  }

  #step(message) {
    this.status = { state: 'preparing', message };
    this.log(`Prover key: ${message}`);
  }

  /** Makes sure the finished key is on disk and has the pinned hash. */
  async prepare() {
    this.#step('checking the stored key');
    if ((await hashFile(this.file)) !== this.expected.sha256) {
      fs.mkdirSync(this.dir, { recursive: true });
      const work = fs.mkdtempSync(path.join(this.dir, 'tmp-'));
      try {
        const circuit = await this.#fetch(this.files.circuit, work);
        const provingKey = await this.#fetch(this.files.provingKey, work);
        this.#step('compressing the key');
        const out = path.join(work, 'claim.key');
        await this.#build({ module: this.module, circuit, provingKey, out });
        const hash = await hashFile(out);
        if (hash !== this.expected.sha256) throw new Error(`the compressed key has SHA-256 ${hash}, not ${this.expected.sha256}`);
        fs.renameSync(out, this.file);
      } finally {
        fs.rmSync(work, { recursive: true, force: true });
      }
    }
    this.size = fs.statSync(this.file).size;
    this.status = { state: 'ready', message: '' };
    this.log(`Prover key: ready (${Math.round(this.size / 1e6)} MB)`);
  }

  /** Copies one setup file into `dir` and checks it. */
  async #fetch({ name, bytes, sha256 }, dir) {
    const from = `${this.source}/${name}`;
    const to = path.join(dir, name);
    this.#step(`downloading ${name} (${Math.round(bytes / 1e6)} MB)`);
    let input;
    if (/^https?:/.test(this.source)) {
      let res;
      try {
        res = await fetch(from);
      } catch (e) {
        throw new Error(`${from} could not be reached (${e.cause?.code ?? e.message})`);
      }
      if (!res.ok) throw new Error(`${from} answered HTTP ${res.status}`);
      input = Readable.fromWeb(res.body);
    } else {
      input = fs.createReadStream(from);
    }
    const hash = createHash('sha256');
    let size = 0;
    const check = new Transform({
      transform(chunk, _, done) {
        size += chunk.length;
        hash.update(chunk);
        done(size > bytes ? new Error(`${from} is larger than the expected ${bytes} bytes`) : null, chunk);
      },
    });
    await pipeline(input, check, fs.createWriteStream(to));
    const got = hash.digest('hex');
    if (got !== sha256) throw new Error(`${from} has SHA-256 ${got}, not ${sha256}`);
    return to;
  }

  /** Builds in a thread, so that the server keeps answering. */
  #build(workerData) {
    return new Promise((resolve, reject) => {
      const worker = new Worker(new URL('./build-prover-key.mjs', import.meta.url), { workerData });
      worker.once('error', reject);
      worker.once('exit', (code) => (code === 0 ? resolve() : reject(new Error(`building the key failed (exit code ${code})`))));
    });
  }

  /** Answers a request for the key: the file, or 503 and why it is not there yet. */
  handle(req, res) {
    if (req.method !== 'GET' && req.method !== 'HEAD') return res.writeHead(405).end();
    if (this.status.state !== 'ready') {
      res.writeHead(503, { 'content-type': 'application/json', 'cache-control': 'no-store', 'retry-after': '5' });
      return res.end(req.method === 'HEAD' ? undefined : JSON.stringify(this.status));
    }
    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-length': this.size,
      // The page asks for a URL that names the hash.
      'cache-control': 'public, max-age=31536000, immutable',
    });
    if (req.method === 'HEAD') return res.end();
    pipeline(fs.createReadStream(this.file), res).catch(() => res.destroy());
  }
}

/**
 * Headers that let prove.html use threads. A browser shares memory between
 * threads only on a page that is isolated from other sites. Only that page asks
 * for it: isolation would break the Trezor and Ledger pages index.html opens.
 */
export function isolationHeaders(pathname) {
  const page = pathname.endsWith('/') || pathname.endsWith('.html');
  if (page && !pathname.endsWith('/prove.html')) return {};
  return {
    // also on scripts, since a worker needs it on its own
    'cross-origin-embedder-policy': 'require-corp',
    'cross-origin-resource-policy': 'same-origin',
    ...(page && { 'cross-origin-opener-policy': 'same-origin' }),
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const out = process.argv[2];
  if (!out) {
    console.error('usage: node server/prover-key.mjs <output file>');
    process.exit(2);
  }
  const key = new ProverKey({
    source: process.env.PROVER_KEY_SOURCE,
    dir: process.env.PROVER_KEY_DIR,
    module: path.join(here, '..', 'public', 'prover', 'simd'),
  });
  await key.prepare();
  fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
  fs.copyFileSync(key.file, out);
  console.log(`Wrote ${out}`);
}
