import { defineConfig, loadEnv } from 'vite';
import { nodePolyfills } from 'vite-plugin-node-polyfills';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', '');
  // PROOF_SERVICE_PROXY=http://host:port serves that proof-service at
  // /proof-service on the dev and preview servers, for a service that sends
  // no CORS headers.
  const proxy = env.PROOF_SERVICE_PROXY
    ? {
        '/proof-service': {
          target: env.PROOF_SERVICE_PROXY,
          changeOrigin: true,
          rewrite: (p: string) => p.replace(/^\/proof-service/, ''),
        },
      }
    : undefined;
  return {
    // Relative asset paths, so dist/ can be served from any sub-path.
    base: './',
    // The Ledger libraries expect Node's Buffer.
    plugins: [nodePolyfills({ include: ['buffer'], globals: { Buffer: true } })],
    build: { target: 'es2022', chunkSizeWarningLimit: 1500 },
    server: { port: 5173, proxy },
    preview: { proxy },
  };
});
