// Makes the proof. Runs in a worker because every call into the prover blocks.
import type { ProveJob, WorkerMessage } from './protocol';

interface KeyLoader {
  readonly pointer: number;
  advance(bytes: number): void;
  finish(sha256: string): { prove(claimJson: string, onStep: (name: string) => void): Uint8Array };
}

/** The JavaScript that wasm-bindgen writes for prover/src/wasm.rs. */
interface ProverModule {
  default(options: { module_or_path: URL }): Promise<{ memory: WebAssembly.Memory }>;
  initThreadPool(threads: number): Promise<void>;
  isSupported(): boolean;
  warmUp(): number;
  KeyLoader: new (length: number) => KeyLoader;
}

const CACHE = 'qbtc-prover-key';
// Each thread costs memory, and more than this many gain little.
const MAX_THREADS = 32;

// A module with one function that uses f64x2.relaxed_madd.
const RELAXED_SIMD_MODULE = Uint8Array.of(
  0, 97, 115, 109, 1, 0, 0, 0, 1, 8, 1, 96, 3, 123, 123, 123, 1, 123, 3, 2, 1, 0, 10, 13, 1, 11, 0, 32, 0, 32, 1, 32, 2, 253, 135, 2, 11,
);

const send = (m: WorkerMessage) => postMessage(m);
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

self.onmessage = async (e: MessageEvent<ProveJob>) => {
  try {
    const proof = await prove(e.data);
    send({ type: 'done', proof });
  } catch (err) {
    send({ type: 'error', message: err instanceof Error ? err.message : String(err) });
  }
};

async function prove({ base, key, witness }: ProveJob): Promise<Uint8Array> {
  send({ type: 'step', id: 'start' });
  const { module, memory } = await loadModule(base);
  await module.initThreadPool(Math.min(navigator.hardwareConcurrency || 4, MAX_THREADS));

  const loader = new module.KeyLoader(key.bytes);
  await loadKey(base, key, loader, memory);

  send({ type: 'step', id: 'warm-up' });
  await warmUp(module);

  send({ type: 'step', id: 'prepare' });
  let prover;
  try {
    prover = loader.finish(key.sha256);
  } catch (e) {
    // a damaged copy must not be used again
    await (await openCache())?.delete(keyUrl(base, key));
    throw e;
  }
  return prover.prove(JSON.stringify(witness), (id) => send({ type: 'step', id: id as never }));
}

/** The fast build where the browser and the processor have what it needs, else the other one. */
async function loadModule(base: string): Promise<{ module: ProverModule; memory: WebAssembly.Memory }> {
  const load = async (build: string) => {
    const module = (await import(/* @vite-ignore */ new URL(`${build}/qbtc_prover.js`, base).href)) as ProverModule;
    const { memory } = await module.default({ module_or_path: new URL(`${build}/qbtc_prover_bg.wasm`, base) });
    return { module, memory };
  };
  if (WebAssembly.validate(RELAXED_SIMD_MODULE)) {
    const fast = await load('relaxed');
    if (fast.module.isSupported()) return fast;
  }
  return load('simd');
}

/** The hash in the address keeps an old key in any cache from being used. */
const keyUrl = (base: string, key: ProveJob['key']) => new URL(`claim.key?${key.sha256.slice(0, 16)}`, base).href;

/** Gets the key from this browser's cache or the server, decoding it as it arrives. */
async function loadKey(base: string, key: ProveJob['key'], loader: KeyLoader, memory: WebAssembly.Memory): Promise<void> {
  const url = keyUrl(base, key);
  const cache = await openCache();
  const cached = await cache?.match(url);
  send({ type: 'step', id: 'download', title: cached && 'Loading the proving key' });

  const res = cached ?? (await fetchKey(url));
  if (!res.body) throw new Error('The proving key could not be downloaded.');
  // Served pages that answer everything with index.html would otherwise look like a broken key.
  if (res.headers.get('content-type')?.startsWith('text/html')) throw new Error('This server has no proving key.');

  const megabytes = (n: number) => Math.round(n / 1e6);
  const received: BlobPart[] = [];
  const reader = res.body.getReader();
  const start = loader.pointer;
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (size + value.length > key.bytes) throw new Error('The proving key from the server is not the expected one.');
    // Decoding grows the memory, which replaces its buffer, so look it up each time.
    new Uint8Array(memory.buffer).set(value, start + size);
    size += value.length;
    if (!cached && cache) received.push(value);
    loader.advance(size);
    send({ type: 'progress', done: size / key.bytes, detail: `${megabytes(size)} of ${megabytes(key.bytes)} MB` });
  }
  if (size !== key.bytes) {
    await cache?.delete(url);
    throw new Error('The download of the proving key was cut short.');
  }
  if (!cached && cache) {
    // Keys of earlier versions are of no use any more.
    for (const old of await cache.keys()) await cache.delete(old);
    // A full disk only costs the next visit a download.
    await cache.put(url, new Response(new Blob(received))).catch(() => {});
  }
}

/** Cache Storage is missing in some private windows. */
async function openCache(): Promise<Cache | undefined> {
  try {
    return await caches.open(CACHE);
  } catch {
    return undefined;
  }
}

/** Asks for the key, and waits while a server that has just started prepares it. */
async function fetchKey(url: string): Promise<Response> {
  const giveUp = performance.now() + 5 * 60_000;
  for (;;) {
    const res = await fetch(url);
    if (res.ok) return res;
    if (res.status !== 503) throw new Error(`The proving key could not be downloaded (HTTP ${res.status}).`);
    const { state, message } = (await res.json().catch(() => ({}))) as { state?: string; message?: string };
    if (state !== 'preparing' || performance.now() > giveUp) throw new Error('The server could not prepare the proving key.');
    send({ type: 'progress', done: 0, detail: `The server is still preparing it: ${message}` });
    await pause(2000);
  }
}

/**
 * Makes small proofs until they stop getting faster. Browsers run new code
 * unoptimised and improve it on spare processor cores. The real proof leaves
 * none spare, and without this step it can take ten times as long.
 */
async function warmUp(module: ProverModule): Promise<void> {
  const MIN_ROUNDS = 6;
  const MAX_MS = 15_000;
  const start = performance.now();
  let best = Infinity;
  let settled = 0;
  for (let round = 1; performance.now() - start < MAX_MS; round++) {
    const ms = module.warmUp();
    settled = ms > best * 0.9 ? settled + 1 : 0;
    best = Math.min(best, ms);
    if (round >= MIN_ROUNDS && settled >= 3) return;
    // leave the cores to the browser's compiler
    await pause(100);
  }
}
