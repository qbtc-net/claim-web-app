// Serves the built page (dist/, or SITE_DIR) on http://localhost:<PORT> and
// forwards /proof-service/* to PROOF_SERVICE, for a proof-service that sends no
// CORS headers. Plain Node 14+, no dependencies.
//   PROOF_SERVICE=http://<host>:8090 node serve.mjs
//   PORT=8000 SITE_DIR=./site PROOF_SERVICE=http://<host>:8090 node serve.mjs
import http from 'http';
import https from 'https';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const PORT = Number(process.env.PORT || 5180);
const PROOF_SERVICE = new URL(process.env.PROOF_SERVICE || 'http://localhost:8090');
const SITE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), process.env.SITE_DIR || 'dist');
const TYPES = {
  '.html': 'text/html',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

function proxy(req, res, upstreamPath) {
  const secure = PROOF_SERVICE.protocol === 'https:';
  const headers = { 'content-type': req.headers['content-type'] || 'application/json' };
  if (req.headers['content-length']) headers['content-length'] = req.headers['content-length'];
  const up = (secure ? https : http).request(
    {
      hostname: PROOF_SERVICE.hostname,
      port: PROOF_SERVICE.port || (secure ? 443 : 80),
      path: upstreamPath,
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
    if (url.pathname.startsWith('/proof-service/')) {
      return proxy(req, res, url.pathname.slice('/proof-service'.length) + url.search);
    }
    let file = path.normalize(path.join(SITE, decodeURIComponent(url.pathname)));
    if (file !== SITE && !file.startsWith(SITE + path.sep)) return res.writeHead(403).end();
    if (url.pathname.endsWith('/')) file = path.join(file, 'index.html');
    fs.readFile(file, (err, data) => {
      if (err) return res.writeHead(404).end('not found');
      res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream' }).end(data);
    });
  })
  .listen(PORT, '127.0.0.1', () => {
    console.log('Claim page: http://localhost:' + PORT + '/  (proof-service: ' + PROOF_SERVICE.origin + ')');
  });
