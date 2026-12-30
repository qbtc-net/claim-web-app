# qbtc claim web app

A static single-page app that takes a Bitcoin holder through a QBTC claim,
whatever wallet holds their coins. The chain and the proof-service live in
[btcq-org/qbtc](https://github.com/btcq-org/qbtc).

1. **Bitcoin address**: from a browser extension, a Ledger or Trezor, or typed
   in. Only P2PKH (`1…`) and P2WPKH (short `bc1q…`) addresses can claim;
   other types are refused, with the reason shown.
2. **Outputs**: an Esplora API lists the address's unspent outputs, and each
   one is checked on the qbtc chain (entitlement, confirmations), as described
   in qbtc's `docs/UTXO_CLAIMABILITY.md`. When every claimable output fits in
   one claim, the page selects them all and goes on to step 3; the table is
   shown only when there is something to choose or to read first.
3. **Destination**: the qbtc address that receives the QBTC, and an optional
   referrer. The referrer field is behind an "Add a referrer" link, unless the
   page was opened with `?ref=<qbtc address>`, which fills it in.
4. **Signature**: the user signs the claim message
   `qbtc-claim-v1|<chain-id>|<btc address>|<destination>[|<referrer>]`. The
   page recovers the key from the signature and checks it against the address
   before anything is sent.
5. **Claim**: `POST /prove` on the proof-service, which also submits the
   claim (`"broadcast": true`). The service's own key submits it, so the user
   pays no fee and needs no qbtc balance. With `broadcastWithProve` off, the
   page calls `POST /prove` and then `POST /broadcast`; if broadcasting
   fails, the user can download the claim JSON and submit it later.

## Wallets

| Wallet | How it signs |
|---|---|
| UniSat | Extension, `signMessage(msg, 'ecdsa')` |
| OKX Wallet | Extension, `okxwallet.bitcoin.signMessage(msg, 'ecdsa')` |
| Xverse | Extension, `signMessage` with `protocol: 'ECDSA'`. Its default payment address (`3…`) cannot claim; the user must switch to Native SegWit |
| Vultisig | Extension, `vultisig.bitcoin.signMessage(msg, 'ecdsa')`. Also gives the qbtc address for step 3 (below) |
| Ledger | WebHID (Chrome, Edge, Brave) with `@ledgerhq/hw-app-btc`; reads the first 10 receive and 5 change addresses |
| Trezor | Trezor Connect popup; same address scan. Needs `trezorManifestEmail` |
| Sparrow, Electrum, Trezor Suite, Coldcard, Bitcoin Core, custodians | Copy the message, sign elsewhere, paste the signature or the whole armored block |

The chain accepts only BIP-137 ("legacy" / ECDSA) message signatures. Wallets
that sign only with BIP-322 (MetaMask's Bitcoin accounts, for example) cannot
be used; the page recognises such a signature and says so.

Vultisig can fill in the destination, because the same vault can hold a qbtc
address. After connecting it in step 1, step 3 fills in the vault's address by
itself; with any other wallet, step 3 has a "Connect Vultisig" button. A vault
has a qbtc address only if it has a post-quantum (ML-DSA) key, and the page
says so when it has none. The extension connects a site to one vault at a
time. If another vault is chosen for the destination, the page asks for the
vault that holds the Bitcoin address again before signing. "Change" in step 1
disconnects Vultisig, so another vault can be chosen.

Browsers enable Ledger (WebHID) and the Copy button only on pages served over
HTTPS or from `localhost`. Deploy the page behind HTTPS.

## Configuration

`public/config.json` is copied to `dist/config.json` and read at runtime, so
a deployment can change it without rebuilding. The file in this repo points at
qbtc mainnet, so a fresh clone or deploy works as it is:

| Network | File | `lcdUrl` | `proofServiceUrl` | `chainId` |
|---|---|---|---|---|
| Mainnet | `config.json` | `https://rest.qbtc.net` | `https://proof-service.qbtc.net` | `qbtc-1` |
| Testnet | `config.testnet.json` | `https://rest.qbtc.net/testnet` | `https://proof-service.qbtc.net/testnet` | `qbtc` |

Both networks' endpoints allow any origin, so the browser calls them directly
and no proxy is needed. To use testnet, build or run with
`VITE_CLAIM_CONFIG=config.testnet.json`.

The keys:

| Key | Meaning |
|---|---|
| `proofServiceUrl` | proof-service base URL, or a path such as `/proof-service` behind a proxy |
| `lcdUrl` | qbtc REST (LCD) base URL |
| `btcApiUrl` | Esplora-compatible API, such as `https://mempool.space/api` or a self-hosted Esplora |
| `chainId` | Chain ID for the claim message. The page stops if the LCD node reports another network. Empty takes it from the node, which the page then says next to the network name; use that only for local development |
| `addressPrefix` | bech32 prefix of qbtc addresses (`qbtc`) |
| `txExplorerUrl` | Optional link for the tx hash, with `{hash}` as placeholder |
| `trezorManifestEmail` | Contact email Trezor Connect requires; Trezor is off while empty |
| `broadcastWithProve` | `true` submits with `POST /prove {"broadcast": true}`, for proof-service builds without `/broadcast` |

The public proof-service has no `/broadcast` endpoint, so both shipped configs
set `broadcastWithProve` to `true`.

To keep a config of your own, for a local node for example, save it as
`public/config.<name>.local.json` (ignored by git) and build or run with
`VITE_CLAIM_CONFIG=config.<name>.local.json`:

```json
{
  "proofServiceUrl": "http://localhost:8090",
  "lcdUrl": "http://localhost:1317",
  "chainId": "",
  "broadcastWithProve": true
}
```

Keys left out keep their defaults. The page calls both back ends from the
browser, so your own services must allow its origin:

- proof-service: `"cors_allowed_origins": ["https://<claim page origin>"]`, or
  serve it through a proxy (below);
- qbtc REST: `[api] enabled-unsafe-cors = true` in `app.toml`, or a reverse
  proxy that adds the CORS headers.

mempool.space allows any origin. It refuses to list addresses with more than
500 unspent outputs; to support those, point `btcApiUrl` at a self-hosted
Esplora.

## Development

Node 20.19 or newer.

```bash
npm ci
npm run dev        # Vite dev server on http://localhost:5173
npm test           # vitest: claim message, digest, address and signature checks
npm run build      # static site in dist/
```

### Back ends without CORS headers

The dev and preview servers can forward to a back end that sends no CORS
headers. Set the URL in the config to the path, and name the real service in
an environment variable:

| Config | Variable | Served at |
|---|---|---|
| `"proofServiceUrl": "/proof-service"` | `PROOF_SERVICE_PROXY` | `/proof-service` |
| `"lcdUrl": "/lcd"` | `LCD_PROXY` | `/lcd` |

```bash
PROOF_SERVICE_PROXY=http://<host>:8090 LCD_PROXY=http://<host>:1317 npm run dev
```

### Dev mode

Open the dev server with `?dev` in the URL (`http://localhost:5173/?dev`) to
try all five steps without a Bitcoin wallet or claimable coins:

- **Step 1** offers "Use a throwaway key": a new random key, kept only in the
  page's memory, with a `bc1q…` address. In step 4 it signs the claim message
  for real, so the page's normal signature check runs.
- **Step 2** adds a fake output, labelled as such, when the address has
  nothing to claim.
- **Step 3** can fill a random qbtc address.
- **Step 5** sends nothing to the proof-service while the fake output is
  selected. A menu picks what to simulate: success, a busy prover, a failed
  proof, or a failed submit.

The page still reads the config, the REST node and the Bitcoin explorer as
usual, so those must be reachable. Dev mode exists only on the Vite dev
server (`npm run dev`). A production build contains none of its code, and
`?dev` does nothing there.

The test fixtures in `src/claim.test.ts` were made with qbtc's Go `x/qbtc/zk`
package, so the browser checks are tested against the code the chain runs.

### Look

The colours and fonts in `src/style.css` follow [qbtc.net](https://qbtc.net)
(`btcq-org/website-landing`, `src/styles/journey.css`): dark only, Geist for
text and Geist Mono for addresses and numbers. The fonts come from the
`@fontsource-variable` packages and are built into `dist/`, so the page loads
nothing from a font host. Green for success is this page's own; the site has
no colour for it.

The wordmark (`public/qbtc-wordmark.svg`) and the icons (`public/favicon.*`,
`public/apple-icon.png`) are copies of the site's. Copy them again if the
site's change.

## Running a build without Vite

`serve.mjs` serves `dist/` on `http://localhost:5180` and forwards
`/proof-service/*` to `PROOF_SERVICE`. With `LCD_PROXY` set, it also forwards
`/lcd/*` to that qbtc REST node. It is plain Node 14+ with no dependencies, so
a built `dist/` and this file are all a machine needs:

```bash
PROOF_SERVICE=http://<host>:8090 node serve.mjs
PROOF_SERVICE=http://<host>:8090 LCD_PROXY=http://<host>:1317 node serve.mjs
```

`PORT` and `SITE_DIR` change the port and the folder it serves. It listens on
`127.0.0.1` only. For a public deployment, use a web server with HTTPS.

## Privacy

The explorer sees the Bitcoin address that is looked up. The proof-service
sees the Bitcoin public key, which it recovers from the signature; the chain
never does. Users who do not want to share their public key can make the proof
themselves with qbtc's `zkprover` and submit it with `POST /broadcast`.
