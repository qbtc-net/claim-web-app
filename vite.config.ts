import { defineConfig, loadEnv } from 'vite';
import { nodePolyfills } from 'vite-plugin-node-polyfills';
import { proverPlugin } from './server/vite-plugin.mjs';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', '');
  // For back ends that send no CORS headers, the dev and preview servers can
  // forward to them:
  //   PROOF_SERVICE_PROXY=http://host:port  serves that proof-service at /proof-service
  //   LCD_PROXY=http://host:port            serves that qbtc REST node at /lcd
  const forward = (prefix: string, target: string | undefined) =>
    target ? { [prefix]: { target, changeOrigin: true, rewrite: (p: string) => p.slice(prefix.length) } } : {};
  const proxy = { ...forward('/proof-service', env.PROOF_SERVICE_PROXY), ...forward('/lcd', env.LCD_PROXY) };
  return {
    // Relative asset paths, so dist/ can be served from any sub-path.
    base: './',
    // The Ledger libraries expect Node's Buffer.
    plugins: [
      nodePolyfills({ include: ['buffer'], globals: { Buffer: true } }),
      proverPlugin({ source: env.PROVER_KEY_SOURCE, dir: env.PROVER_KEY_DIR }),
    ],
    build: { target: 'es2022', chunkSizeWarningLimit: 1500, rollupOptions: { input: ['index.html', 'prove.html'] } },
    worker: { format: 'es' },
    server: { port: 5173, proxy },
    preview: { proxy },
  };
});
