// Serves the built page (dist/, or SITE_DIR) on http://localhost:<PORT> and
// forwards /proof-service/* to PROOF_SERVICE and, when LCD_PROXY is set,
// /lcd/* to that qbtc REST node, for back ends that send no CORS headers.
// On start it also prepares the key for proving in the browser, see
// server/prover-key.mjs. Node 20.19+, no dependencies.
//   PROOF_SERVICE=http://<host>:8090 node serve.mjs
//   PROOF_SERVICE=http://<host>:8090 LCD_PROXY=http://<host>:1317 node serve.mjs
//   PORT=8000 SITE_DIR=./site PROOF_SERVICE=http://<host>:8090 node serve.mjs
//   PROVER_KEY_SOURCE=<URL or folder with circuit.cs and proving.key> node serve.mjs
//   PROVER_KEY_DIR=/var/cache/qbtc node serve.mjs   where the finished key is kept
import http from 'http';
import https from 'https';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { KEY_PATH, ProverKey, isolationHeaders } from './server/prover-key.mjs';

const PORT = Number(process.env.PORT || 5180);
const PROOF_SERVICE = new URL(process.env.PROOF_SERVICE || 'http://localhost:8090');
const LCD = process.env.LCD_PROXY ? new URL(process.env.LCD_PROXY) : undefined;
// Path prefix on this server -> upstream base URL.
const ROUTES = [
  ['/proof-service', PROOF_SERVICE],
  ['/lcd', LCD],
];
const SITE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), process.env.SITE_DIR || 'dist');
const TYPES = {
  '.html': 'text/html',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.wasm': 'application/wasm',
};

const proverKey = new ProverKey({
  source: process.env.PROVER_KEY_SOURCE,
  dir: process.env.PROVER_KEY_DIR,
  module: path.join(SITE, 'prover', 'simd'),
});
proverKey.start();

function proxy(req, res, target, upstreamPath) {
  const secure = target.protocol === 'https:';
  const headers = { 'content-type': req.headers['content-type'] || 'application/json' };
  if (req.headers['content-length']) headers['content-length'] = req.headers['content-length'];
  const up = (secure ? https : http).request(
    {
      hostname: target.hostname,
      port: target.port || (secure ? 443 : 80),
      // Keep a path in the upstream URL, such as https://host/testnet.
      path: target.pathname.replace(/\/+$/, '') + upstreamPath,
      method: req.method,
      headers,
      timeout: 10 * 60 * 1000,
    },
    (upRes) => {
      res.writeHead(upRes.statusCode, { 'content-type': upRes.headers['content-type'] || 'application/json' });
      upRes.pipe(res);
    },
  );
  up.on('timeout', () => up.destroy(new Error('timed out')));
  up.on('error', (e) => {
    if (!res.headersSent) res.writeHead(502, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'proxy error: ' + e.message }));
  });
  req.pipe(up);
}

http
  .createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    for (const [prefix, target] of ROUTES) {
      if (target && url.pathname.startsWith(prefix + '/')) {
        return proxy(req, res, target, url.pathname.slice(prefix.length) + url.search);
      }
    }
    for (const [name, value] of Object.entries(isolationHeaders(url.pathname))) res.setHeader(name, value);
    if (url.pathname === KEY_PATH) return proverKey.handle(req, res);
    let file = path.normalize(path.join(SITE, decodeURIComponent(url.pathname)));
    if (file !== SITE && !file.startsWith(SITE + path.sep)) return res.writeHead(403).end();
    if (url.pathname.endsWith('/')) file = path.join(file, 'index.html');
    fs.readFile(file, (err, data) => {
      if (err) return res.writeHead(404).end('not found');
      res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream' }).end(data);
    });
  })
  .listen(PORT, '127.0.0.1', () => {
    console.log('Claim page: http://localhost:' + PORT + '/  (proof-service: ' + PROOF_SERVICE.href + (LCD ? ', lcd: ' + LCD.href : '') + ')');
  });
