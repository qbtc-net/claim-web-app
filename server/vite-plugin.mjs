// Gives the Vite dev and preview servers what serve.mjs has for proving in the
// browser: the isolation headers and the prover key. The key is prepared when
// the page first asks for it.
import fs from 'node:fs';
import path from 'node:path';
import { KEY_PATH, ProverKey, isolationHeaders } from './prover-key.mjs';

/** @param {{source?: string, dir?: string}} options */
export function proverPlugin({ source, dir }) {
  const pkg = path.resolve('public/prover');
  const proverKey = new ProverKey({ source, dir, module: path.join(pkg, 'simd') });
  const handle = (/** @type {any} */ req, /** @type {any} */ res, /** @type {() => void} */ next) => {
    const { pathname } = new URL(req.url, 'http://localhost');
    for (const [name, value] of Object.entries(isolationHeaders(pathname))) res.setHeader(name, value);
    if (pathname === KEY_PATH) {
      proverKey.start();
      return proverKey.handle(req, res);
    }
    // Vite refuses to serve scripts in public/ as modules.
    if (/^\/prover\/[\w./-]+\.js$/.test(pathname) && !pathname.includes('..')) {
      return fs.readFile(path.join(pkg, pathname.slice('/prover/'.length)), (err, data) => {
        if (err) return next();
        res.setHeader('content-type', 'text/javascript');
        res.end(data);
      });
    }
    next();
  };
  return {
    name: 'qbtc-prover',
    configureServer: (/** @type {any} */ server) => void server.middlewares.use(handle),
    configurePreviewServer: (/** @type {any} */ server) => void server.middlewares.use(handle),
  };
}
