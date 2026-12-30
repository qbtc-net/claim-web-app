// Runtime configuration, read from config.json next to index.html so an
// operator can point the page at their own services without rebuilding.
// A URL may be a path (e.g. "/proof-service") served through a proxy.
export interface Config {
  /** proof-service base URL (POST /prove, POST /broadcast). Needs cors_allowed_origins for this page's origin. */
  proofServiceUrl: string;
  /** qbtc REST (LCD) base URL. Needs CORS ([api] enabled-unsafe-cors or a proxy). */
  lcdUrl: string;
  /** Esplora-compatible Bitcoin API (mempool.space, blockstream.info) used to list an address's UTXOs. */
  btcApiUrl: string;
  /**
   * Chain ID for the claim message. The page stops if the LCD node reports
   * another network. Empty: taken from the node, for local development.
   */
  chainId: string;
  /** bech32 prefix of qbtc account addresses. */
  addressPrefix: string;
  /** Optional transaction link template; {hash} is replaced by the tx hash. */
  txExplorerUrl: string;
  /** Contact email Trezor Connect requires in its manifest. Trezor signing is off while empty. */
  trezorManifestEmail: string;
  /**
   * Broadcast with POST /prove {"broadcast": true} instead of POST /broadcast,
   * for proof-service builds that have no /broadcast endpoint.
   */
  broadcastWithProve: boolean;
}

const defaults: Config = {
  proofServiceUrl: '',
  lcdUrl: '',
  btcApiUrl: 'https://mempool.space/api',
  chainId: '',
  addressPrefix: 'qbtc',
  txExplorerUrl: '',
  trezorManifestEmail: '',
  broadcastWithProve: false,
};

export async function loadConfig(): Promise<Config> {
  // VITE_CLAIM_CONFIG picks another file, e.g. a local config for one environment.
  const name = import.meta.env.VITE_CLAIM_CONFIG || 'config.json';
  const res = await fetch(new URL(name, document.baseURI), { cache: 'no-cache' });
  if (!res.ok) throw new Error(`${name}: HTTP ${res.status}`);
  const cfg = { ...defaults, ...(await res.json()) } as Config;
  for (const k of ['proofServiceUrl', 'lcdUrl', 'btcApiUrl'] as const) cfg[k] = cfg[k].replace(/\/+$/, '');
  return cfg;
}
