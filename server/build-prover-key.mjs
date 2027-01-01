// Worker thread: turns gnark's setup files into the prover key, with the same
// WebAssembly module the page proves with. Takes about 10 s and 800 MB.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { workerData } from 'node:worker_threads';

const { module, circuit, provingKey, out } = workerData;
// The module's thread helper listens for messages on a browser worker's global.
globalThis.self ??= { addEventListener() {} };
const prover = await import(pathToFileURL(path.join(module, 'qbtc_prover.js')).href);
await prover.default({ module_or_path: fs.readFileSync(path.join(module, 'qbtc_prover_bg.wasm')) });
fs.writeFileSync(out, prover.buildKey(fs.readFileSync(circuit), fs.readFileSync(provingKey)));
