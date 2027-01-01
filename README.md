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
5. **Claim**: the proof is made in one of three ways, and the claim is
   submitted by the proof-service's own key, so the user pays no fee and needs
   no qbtc balance. See [Making the proof](#making-the-proof).

## Making the proof

| Way | Where the proof is made | Who sees the signature and public key |
|---|---|---|
| In this browser (default) | In the page, with the Rust prover in [`prover/`](prover/README.md) compiled to WebAssembly | Nobody |
| Proof service | `POST /prove` | The proof-service |
| Make it yourself | The user runs qbtc's `zkprover` with the command the page shows, and pastes or uploads `claim.json` | Nobody |

Proving in the browser needs a computer with 8 GB of memory (it uses about
2.3 GB) and a current browser; it was tested in Chrome and Firefox. The
first time it downloads a key of 76 MB, which the browser then keeps. On an
18-core MacBook the proof takes 5 to 10 seconds, on an 8-core server about 45.
A progress circle names each step. On phones, on computers with too little
memory and on chains other than `qbtc-1` the page says why it cannot prove and
offers the other ways. If proving fails, it never sends the signature to the
proof-service on its own; the user has to choose that.

The first and last way end with `POST /broadcast` on the proof-service. The page
asks for that endpoint first. Where it is missing (HTTP 404), proving in the
browser is off and the proof service is the default. If submitting fails, the
user can retry or download the claim.

Step 5 is a page of its own, `prove.html`. Threads need a page that is isolated
from other sites, and isolation would break the Trezor popup in steps 1 to 4.
The signed claim moves to it in the tab's `sessionStorage` and is removed once
it is submitted.

### The proving key

The public setup of `qbtc-1` is two files, `circuit.cs` and `proving.key`,
169 MB together. When `serve.mjs` starts, it

1. downloads both and checks their SHA-256,
2. packs them into the 76 MB key that the browser needs,
3. checks that key's SHA-256 and keeps it on disk for the next start,
4. serves it at `/prover/claim.key`.

All three hashes are in the code ([`server/prover-key-hash.mjs`](server/prover-key-hash.mjs),
[`server/prover-key.mjs`](server/prover-key.mjs)). The page checks the key once
more, against the hash it was built with. This takes about 20 seconds and 1 GB of
memory on the first start, and a second later. Meanwhile the page works, and
proving in the browser waits. If a download fails or a hash is wrong, the
server logs it, tries again later, and the other two ways go on working.

| Variable | Meaning |
|---|---|
| `PROVER_KEY_SOURCE` | URL or folder with `circuit.cs` and `proving.key`. Default: `https://sgp1.vultrobjects.com/genesis/zk` |
| `PROVER_KEY_DIR` | Where the finished key is kept. Default: `.prover-key/` |

The Vite dev and preview servers do the same when the page first asks for the key.

## Wallets

| Wallet | How it signs |
|---|---|
| UniSat | Extension, `signMessage(msg, 'ecdsa')` |
| OKX Wallet | Extension, `okxwallet.bitcoin.signMessage(msg, 'ecdsa')` |
| Xverse | Extension, `signMessage` with `protocol: 'ECDSA'`. Its default payment address (`3…`) cannot claim; the user must switch to Native SegWit |
| Ledger | WebHID (Chrome, Edge, Brave) with `@ledgerhq/hw-app-btc`; reads the first 10 receive and 5 change addresses |
| Trezor | Trezor Connect popup; same address scan. Needs `trezorManifestEmail` |
| Sparrow, Electrum, Trezor Suite, Coldcard, Bitcoin Core, custodians | Copy the message, sign elsewhere, paste the signature or the whole armored block |

The chain accepts only BIP-137 ("legacy" / ECDSA) message signatures. Wallets
that sign only with BIP-322 (MetaMask's Bitcoin accounts, for example) cannot
be used; the page recognises such a signature and says so.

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
| `broadcastWithProve` | For the "Proof service" way only. `true` proves and submits with one `POST /prove {"broadcast": true}`, which also works with proof-service builds without `/broadcast` |

The public proof-service has no `/broadcast` endpoint yet, so both shipped
configs set `broadcastWithProve` to `true`, and proving in the browser stays off
there until it has one.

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
npm run serve      # serves dist/ and prepares the proving key
```

CI (`.github/workflows/ci.yml`) runs the build and the tests. It also builds
`public/prover` again from `prover/` and fails if the committed WebAssembly
differs from it by one byte.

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
  proof, or a failed submit. Proving in the browser is not simulated: it makes a
  real proof, and only submitting it is.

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

`serve.mjs` serves `dist/` on `http://localhost:5180`, prepares
[the proving key](#the-proving-key), and forwards `/proof-service/*` to
`PROOF_SERVICE`. With `LCD_PROXY` set, it also forwards `/lcd/*` to that qbtc
REST node. It is plain Node 20.19+ with no dependencies, so a built `dist/`, this
file and `server/` are all a machine needs:

```bash
PROOF_SERVICE=http://<host>:8090 node serve.mjs
PROOF_SERVICE=http://<host>:8090 LCD_PROXY=http://<host>:1317 node serve.mjs
```

`PORT` and `SITE_DIR` change the port and the folder it serves. It listens on
`127.0.0.1` only. For a public deployment, use a web server with HTTPS.

### On a static host

Proving in the browser needs two more things from the host:

- The key. Write it into the site after the build:
  `npm run prover-key -- dist/prover/claim.key`
- Headers:

| Files | Header |
|---|---|
| `prove.html` | `Cross-Origin-Opener-Policy: same-origin` |
| `prove.html` and all `.js` files | `Cross-Origin-Embedder-Policy: require-corp` |

Do not send `Cross-Origin-Opener-Policy` for `index.html`: it breaks the Trezor
popup. Without these headers the page says that it cannot prove here, and the
other two ways work.

## Privacy

The explorer sees the Bitcoin address that is looked up. The Bitcoin signature
and public key stay in the browser, unless the user chooses the proof service,
which then sees both. The chain never does: it sees the address, the proof, and
a hash of the public key.
