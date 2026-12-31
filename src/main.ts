import './style.css';
import {
  type BroadcastResponse,
  type BtcUtxo,
  type ClaimContext,
  type ClaimMsg,
  type UtxoStatus,
  ServiceError,
  broadcast,
  btcAddressBalance,
  checkUtxo,
  fetchChainId,
  fetchClaimContext,
  fetchReferralPool,
  listBtcUtxos,
  mapLimit,
  prove,
} from './api';
import {
  MAX_UTXOS_PER_CLAIM,
  bitcoinSignedMessageDigest,
  canSkipOutputSelection,
  checkBtcAddress,
  checkQbtcAddress,
  checkSignature,
  claimMessageText,
  extractSignature,
  formatBtc,
} from './claim';
import { type Config, loadConfig } from './config';
import type { MockOutcome } from './dev';
import { referralLink, referralQrPng, referralRewardText } from './referral';
import { extensions } from './wallets/extension';
import { type ScriptKind, scriptKinds } from './wallets/hardware';
import type { SigningWallet } from './wallets/types';

// ---------------------------------------------------------------------------
// DOM helper

type Child = Node | string | false | null | undefined;
type Attrs = Record<string, string | boolean | number | EventListener | undefined>;

function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Attrs = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = String(v);
    else if (k === 'value') (el as HTMLInputElement).value = String(v);
    else if (k === 'checked' || k === 'disabled') (el as HTMLInputElement)[k] = Boolean(v);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children) if (c) el.append(c);
  return el;
}

const $ = (id: string) => document.getElementById(id)!;

function errorText(e: unknown): string {
  if (e instanceof ServiceError) return [e.message, e.code && `(${e.code})`, e.details && `: ${e.details}`].filter(Boolean).join(' ');
  if (e instanceof Error) return e.message;
  return String(e);
}

const note = (kind: 'info' | 'warn' | 'error' | 'ok', ...children: Child[]) => h('div', { class: `note ${kind}` }, ...children);

/** Detail a step can do without on screen, folded behind "Learn more". */
const more = (...children: Child[]) => h('details', { class: 'more' }, h('summary', {}, 'Learn more'), h('p', {}, ...children));

// ---------------------------------------------------------------------------
// State

type Method = 'extension' | 'hardware' | 'paste';

interface Row extends BtcUtxo {
  status?: UtxoStatus;
  /** Dev mode only: a fake output that exists on no chain. */
  placeholder?: boolean;
}

/** The dev-mode helpers. Set only on the Vite dev server with ?dev in the URL, see loadDevMode. */
let dev: typeof import('./dev') | undefined;

const state = {
  cfg: undefined as unknown as Config,
  chainId: '',
  /** True when chainId came from the node because config.json does not pin one. */
  chainIdFromNode: false,
  ctx: undefined as ClaimContext | undefined,
  method: 'extension' as Method,
  wallet: undefined as SigningWallet | undefined,
  /** Address list offered by a connected wallet, for step 1. */
  offered: undefined as SigningWallet['addresses'] | undefined,
  btc: undefined as { address: string; hash160: Uint8Array } | undefined,
  rows: [] as Row[],
  selected: new Set<string>(),
  destination: '',
  referrer: new URLSearchParams(location.search).get('ref') ?? '',
  signature: '',
  busy: false,
};

/** True when the page was opened with ?ref=. Step 3 then shows the referrer field from the start. */
const openedWithReferrer = state.referrer !== '';

const key = (u: { txid: string; vout: number }) => `${u.txid}:${u.vout}`;
const step = (n: number) => $(`step${n}`);

function setStep(n: number, ...content: Child[]) {
  const body = step(n).querySelector('.body')!;
  body.replaceChildren(...content.filter((c): c is Node | string => !!c));
}

function activate(n: number, scroll = true) {
  for (let i = 1; i <= 5; i++) {
    step(i).classList.toggle('active', i === n);
    step(i).classList.toggle('done', i < n);
    step(i).classList.toggle('todo', i > n);
    if (i > n) setStep(i);
  }
  if (scroll) step(n).scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ---------------------------------------------------------------------------
// Referrals

let referralReward = 'Checking referral rewards…';

async function loadReferralReward() {
  try {
    referralReward = referralRewardText(await fetchReferralPool(state.cfg));
  } catch {
    referralReward = referralRewardText();
  }
  for (const line of document.querySelectorAll('.referral-reward')) line.textContent = referralReward;
}

function renderReferralNotice() {
  const slot = $('referral-notice');
  slot.replaceChildren();
  if (!openedWithReferrer || !state.referrer) return;

  const r = checkQbtcAddress(state.referrer, state.cfg.addressPrefix);
  if (!r.ok) {
    slot.append(note('warn', 'This referral link contains an invalid QBTC address. You can correct or remove it in step 3.'));
    return;
  }
  state.referrer = r.address;
  slot.append(h('div', { class: 'referral-notice' },
    h('div', { class: 'referral-by' }, h('strong', {}, 'Referred by'), h('code', {}, r.address)),
    h('p', { class: 'muted small' }, 'This address will be included in your claim message. You can change or remove it before signing.'),
  ));
}

function referralLinkPanel(address: string, id: string): Node {
  const url = referralLink(location.href, address);
  let qr: string | undefined;
  try {
    qr = referralQrPng(url);
  } catch {
    // A link can still be shared when it is too long to encode or the browser cannot render a QR image.
  }
  const value = h('textarea', { id, class: 'referral-link-value', rows: 3, readonly: true, spellcheck: 'false', value: url });
  const status = h('div', { class: 'referral-copy-status small', role: 'status' });
  const copy = h('button', { type: 'button', class: 'primary', onclick: async () => {
    try {
      await navigator.clipboard.writeText(url);
      status.classList.add('copied');
      status.textContent = 'Referral link copied.';
    } catch {
      value.focus();
      value.select();
      status.classList.remove('copied');
      status.textContent = 'Link selected. Copy it using your browser or keyboard.';
    }
  } }, 'Copy link');

  return h('div', { class: qr ? 'referral-result' : 'referral-result no-qr', role: 'region', 'aria-labelledby': `${id}-title` },
    h('div', { class: 'referral-share-heading' },
      h('label', { id: `${id}-title`, for: id, class: 'referral-result-title' }, 'Your referral link'),
      h('p', { class: 'muted small' }, 'Anyone who opens your link will have your QBTC address prefilled as their referrer.'),
    ),
    qr && h('figure', { class: 'referral-qr' },
      h('img', { src: qr, alt: 'QR code for your referral link', width: 184, height: 184 }),
      h('figcaption', { class: 'muted small' }, 'Scan to open the link'),
    ),
    h('div', { class: 'referral-share-controls' },
      value,
      h('div', { class: 'referral-share-actions' },
        copy,
        qr && h('a', { class: 'referral-download', href: qr, download: 'qbtc-referral-qr.png', 'aria-label': 'Download QR code' }, 'Download QR'),
      ),
      status,
      !qr && h('p', { class: 'muted small' }, 'QR code unavailable. You can still copy and share the link.'),
    ),
    h('p', { class: 'referral-reward muted small', role: 'status' }, referralReward),
  );
}

function renderReferralEntry() {
  const address = h('input', {
    id: 'referral-address', type: 'text', placeholder: `${state.cfg.addressPrefix}1…`, autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false',
    'aria-describedby': 'referral-address-error',
  });
  const error = h('div', { id: 'referral-address-error', class: 'referral-field-error small', role: 'alert' });
  const result = h('div', { class: 'referral-form-result' });
  const clear = () => {
    address.removeAttribute('aria-invalid');
    error.textContent = '';
    result.replaceChildren();
  };
  address.addEventListener('input', clear);
  const form = h('form', { class: 'referral-form', onsubmit: (e: Event) => {
    e.preventDefault();
    clear();
    const r = checkQbtcAddress(address.value, state.cfg.addressPrefix);
    if (!r.ok) {
      address.setAttribute('aria-invalid', 'true');
      error.textContent = r.reason;
      address.focus();
      return;
    }
    address.value = r.address;
    result.append(referralLinkPanel(r.address, 'standalone-referral-link'));
    form.classList.add('has-result');
    result.querySelector('button')?.focus();
  } },
    h('div', { class: 'referral-form-fields' },
      h('label', { for: 'referral-address', class: 'referral-link-label' }, 'Your QBTC receiving address'),
      h('div', { class: 'referral-link-row' }, address, h('button', { type: 'submit' }, 'Generate link')),
      error,
    ),
    result,
  );

  $('referral-entry').replaceChildren(h('details', { class: 'referral-entry' },
    h('summary', {},
      h('span', {}, h('strong', {}, 'Get a referral link'), h('span', { class: 'muted small' }, 'Share QBTC with others, even if you have nothing to claim.')),
      h('span', { class: 'referral-chevron', 'aria-hidden': 'true' }),
    ),
    h('div', { class: 'referral-entry-body' }, form),
  ));
}

// ---------------------------------------------------------------------------
// Step 1: Bitcoin address

function renderStep1(scroll = true) {
  activate(1, scroll);
  const tabs = h(
    'div',
    { class: 'tabs', role: 'tablist' },
    ...(
      [
        ['extension', 'Browser wallet'],
        ['hardware', 'Hardware wallet'],
        ['paste', 'Any other wallet'],
      ] as const
    ).map(([m, label]) =>
      h('button', {
        class: state.method === m ? 'tab selected' : 'tab',
        role: 'tab',
        'aria-selected': String(state.method === m),
        onclick: () => {
          state.method = m;
          state.offered = undefined;
          state.wallet = undefined;
          renderStep1();
        },
      }, label),
    ),
  );
  const panel =
    state.offered
      ? addressPicker(state.offered)
      : state.method === 'extension'
        ? extensionPanel()
        : state.method === 'hardware'
          ? hardwarePanel()
          : pastePanel();
  setStep(1, dev && devWalletPanel(), tabs, panel);
}

function devWalletPanel(): Node {
  return note('warn',
    'Dev mode: skip the wallet and use a key that exists only in this page. ',
    h('button', { class: 'small', onclick: () => connected(dev!.devWallet()) }, 'Use a throwaway key'),
  );
}

function extensionPanel(): Node {
  const status = h('div');
  const list = h(
    'div',
    { class: 'wallet-grid' },
    ...extensions.map((ext) =>
      ext.installed()
        ? h(
            'button',
            {
              class: 'wallet',
              onclick: async () => {
                status.replaceChildren(note('info', `Connecting to ${ext.name}…`));
                try {
                  connected(await ext.connect());
                } catch (e) {
                  status.replaceChildren(note('error', `${ext.name}: ${errorText(e)}`));
                }
              },
            },
            h('strong', {}, ext.name),
            ext.note && h('small', {}, ext.note),
          )
        : h('a', { class: 'wallet missing', href: ext.installUrl, target: '_blank', rel: 'noopener' }, h('strong', {}, ext.name), h('small', {}, 'Not detected. Install it, then reload this page.')),
    ),
  );
  return h(
    'div',
    {},
    list,
    status,
    more('Using a different extension? Use “Any other wallet” and paste a signature. The wallet must be able to make a standard (BIP-137 / ECDSA) message signature. Wallets that sign only with BIP-322 do not work.'),
  );
}

function hardwarePanel(): Node {
  const status = h('div');
  const kind = h('select', { id: 'hw-kind' }, ...scriptKinds.map((k) => h('option', { value: k.id }, k.label)));
  const account = h('input', { id: 'hw-account', type: 'number', min: 0, value: 0, class: 'narrow' });
  const opts = () => ({ kind: kind.value as ScriptKind, account: Math.max(0, Number(account.value) || 0) });

  const ledgerBtn = h('button', {
    class: 'wallet',
    onclick: async () => {
      const { connectLedger, ledgerSupported } = await import('./wallets/ledger');
      if (!window.isSecureContext) {
        status.replaceChildren(note('error', 'Browsers allow Ledger (WebHID) only on pages served over HTTPS or from localhost. Open this page over HTTPS, or sign in Sparrow or Electrum and use “Any other wallet”.'));
        return;
      }
      if (!ledgerSupported()) {
        status.replaceChildren(note('error', 'Your browser has no WebHID. Use Chrome, Edge or Brave, or sign in Sparrow or Electrum and use “Any other wallet”.'));
        return;
      }
      status.replaceChildren(note('info', 'Connect and unlock your Ledger and open the Bitcoin app…'));
      try {
        const { kind: k, account: a } = opts();
        connected(await connectLedger(k, a, (d, t) => status.replaceChildren(note('info', `Reading addresses from Ledger… ${d}/${t}`))));
      } catch (e) {
        status.replaceChildren(note('error', `Ledger: ${errorText(e)}`));
      }
    },
  }, h('strong', {}, 'Ledger'), h('small', {}, 'USB, Chrome / Edge / Brave'));

  const trezorBtn = h('button', {
    class: 'wallet',
    disabled: !state.cfg.trezorManifestEmail,
    onclick: async () => {
      status.replaceChildren(note('info', 'Opening Trezor Connect…'));
      try {
        const { connectTrezor } = await import('./wallets/trezor');
        const { kind: k, account: a } = opts();
        connected(await connectTrezor(state.cfg.trezorManifestEmail, k, a));
      } catch (e) {
        status.replaceChildren(note('error', `Trezor: ${errorText(e)}`));
      }
    },
  }, h('strong', {}, 'Trezor'), h('small', {}, state.cfg.trezorManifestEmail ? 'Via Trezor Connect' : 'Not enabled on this site'));

  return h(
    'div',
    {},
    h('div', { class: 'row' }, h('label', {}, 'Address type ', kind), h('label', {}, 'Account # ', account)),
    h('div', { class: 'wallet-grid' }, ledgerBtn, trezorBtn),
    status,
    more('The page reads the first 10 receive and 5 change addresses of the account. For Coldcard, Keystone, Passport, BitBox or another device, use “Any other wallet” and sign with the device’s companion app.'),
  );
}

function pastePanel(): Node {
  const input = h('input', { type: 'text', placeholder: 'bc1q… or 1…', autocomplete: 'off', spellcheck: 'false' });
  const status = h('div');
  const go = () => {
    const r = checkBtcAddress(input.value);
    if (!r.ok) {
      status.replaceChildren(note('error', r.reason));
      return;
    }
    state.wallet = undefined;
    chooseAddress(r.address, r.hash160);
  };
  input.addEventListener('keydown', (e) => e.key === 'Enter' && go());
  return h(
    'div',
    {},
    h('label', { class: 'field' }, 'Bitcoin address that holds the coins', input),
    status,
    h('button', { class: 'primary', onclick: go }, 'Continue'),
    h('p', { class: 'muted' }, 'You will sign a short message in your own wallet and paste the signature here.'),
  );
}

function connected(wallet: SigningWallet) {
  state.wallet = wallet;
  state.offered = wallet.addresses;
  if (wallet.addresses.length === 1) {
    const r = checkBtcAddress(wallet.addresses[0].address);
    if (r.ok) return chooseAddress(r.address, r.hash160);
  }
  renderStep1();
  // Hardware wallets list many addresses: show which ones hold coins.
  if (wallet.addresses.length > 1) void loadBalances(wallet.addresses);
}

async function loadBalances(list: SigningWallet['addresses']) {
  await mapLimit(list, 4, async (a) => {
    if (!checkBtcAddress(a.address).ok) return;
    try {
      a.balance = (await btcAddressBalance(state.cfg, a.address)).balance;
    } catch {
      return;
    }
    if (state.offered === list) renderStep1();
  });
}

function addressPicker(list: SigningWallet['addresses']): Node {
  const sorted = [...list].sort((a, b) => (b.balance ?? -1) - (a.balance ?? -1));
  return h(
    'div',
    {},
    note('ok', `Connected to ${state.wallet?.name}. Choose the address that holds the coins.`),
    h(
      'ul',
      { class: 'addresses' },
      ...sorted.map((a) => {
        const r = checkBtcAddress(a.address);
        return h(
          'li',
          {},
          h('button', { class: 'addr', disabled: !r.ok, onclick: () => r.ok && chooseAddress(r.address, r.hash160) },
            h('code', {}, a.address),
            h('span', { class: 'meta' }, [a.label, a.balance !== undefined && `${formatBtc(a.balance)} BTC`].filter(Boolean).join(' · ')),
            !r.ok && h('small', { class: 'bad' }, r.reason),
          ),
        );
      }),
    ),
    h('button', { class: 'link', onclick: () => { state.offered = undefined; state.wallet = undefined; renderStep1(); } }, '← Use another wallet'),
  );
}

function chooseAddress(address: string, hash160: Uint8Array) {
  state.btc = { address, hash160 };
  state.signature = '';
  setStep(
    1,
    h('div', { class: 'summary' },
      h('code', {}, address),
      state.wallet && h('span', { class: 'meta' }, `via ${state.wallet.name}`),
      h('button', { class: 'link', onclick: () => { state.btc = undefined; state.offered = undefined; renderStep1(); } }, 'Change'),
    ),
  );
  void renderStep2();
}

// ---------------------------------------------------------------------------
// Step 2: UTXOs

async function renderStep2() {
  activate(2);
  setStep(2, note('info', 'Looking up the outputs of this address…'));
  const address = state.btc!.address;
  let utxos: BtcUtxo[];
  try {
    [utxos, state.ctx] = await Promise.all([listBtcUtxos(state.cfg, address), fetchClaimContext(state.cfg)]);
  } catch (e) {
    setStep(2, note('error', `Could not look up outputs: ${errorText(e)}`), h('button', { onclick: () => void renderStep2() }, 'Retry'));
    return;
  }
  if (state.btc?.address !== address) return;
  state.rows = utxos;
  state.selected.clear();
  const ctx = state.ctx!;
  let checked = 0;
  await mapLimit(state.rows, 6, async (row) => {
    row.status = await checkUtxo(state.cfg, row, address, ctx);
    if (state.btc?.address !== address) return;
    if (row.status.state === 'claimable' && state.selected.size < MAX_UTXOS_PER_CLAIM) state.selected.add(key(row));
    setStep(2, note('info', `Checking outputs on the qbtc chain… ${++checked} of ${state.rows.length}`));
  });
  if (state.btc?.address !== address) return;
  // Dev mode: an address with nothing to claim gets a fake output, so the later steps can be reached.
  if (dev && !state.rows.some((r) => r.status?.state === 'claimable')) {
    const fake: Row = dev.placeholderUtxo();
    state.rows.unshift(fake);
    state.selected.add(key(fake));
  }
  // The common case needs no table: everything claimable is selected, so go on to step 3.
  if (canSkipOutputSelection(state.rows.map((r) => r.status), ctx.claimsDisabled)) renderStep3();
  else drawUtxos();
}

function statusCell(s: UtxoStatus | undefined): Node {
  if (!s) return h('span', { class: 'pill' }, 'not checked');
  const blocks = (n: number) => `about ${n} blocks (~${n >= 6 ? `${Math.round(n / 6)} h` : `${n * 10} min`})`;
  switch (s.state) {
    case 'claimable':
      return h('span', { class: 'pill ok' }, 'claimable');
    case 'waiting':
      return h('span', { class: 'pill wait', title: 'Needs more confirmations' }, `in ${blocks(s.blocksRemaining)}`);
    case 'claimed':
      return h('span', { class: 'pill muted' }, 'already claimed');
    case 'not-indexed':
      return h('span', { class: 'pill wait', title: 'The chain has not applied this Bitcoin block yet' },
        s.blocksRemaining === undefined ? 'unconfirmed' : s.blocksRemaining > 0 ? `in ${blocks(s.blocksRemaining)}` : 'not indexed yet');
    case 'other-address':
      return h('span', { class: 'pill bad' }, 'different address on chain');
    case 'error':
      return h('span', { class: 'pill bad', title: s.message }, 'check failed');
  }
}

function drawUtxos() {
  const ctx = state.ctx!;
  const rows = state.rows;
  const claimable = rows.filter((r) => r.status?.state === 'claimable');
  const selectedRows = rows.filter((r) => state.selected.has(key(r)));
  const total = selectedRows.reduce((n, r) => n + (r.status?.state === 'claimable' ? r.status.entitled : 0n), 0n);

  const table = rows.length
    ? h(
        'table',
        { class: 'utxos' },
        h('thead', {}, h('tr', {}, h('th', {}, ''), h('th', {}, 'Output'), h('th', { class: 'num' }, 'BTC'), h('th', { class: 'num' }, 'Claimable QBTC'), h('th', {}, 'Status'))),
        h(
          'tbody',
          {},
          ...rows.map((r) => {
            const ok = r.status?.state === 'claimable';
            const k = key(r);
            return h(
              'tr',
              { class: ok ? '' : 'dim' },
              h('td', {}, h('input', {
                type: 'checkbox',
                disabled: !ok || (!state.selected.has(k) && state.selected.size >= MAX_UTXOS_PER_CLAIM),
                checked: state.selected.has(k),
                'aria-label': `Select ${k}`,
                onchange: (e: Event) => {
                  if ((e.target as HTMLInputElement).checked) state.selected.add(k);
                  else state.selected.delete(k);
                  drawUtxos();
                },
              })),
              h('td', {}, dev && r.placeholder ? h('strong', {}, 'Fake output') : h('code', { title: k }, `${r.txid.slice(0, 10)}…:${r.vout}`)),
              h('td', { class: 'num' }, formatBtc(r.value)),
              h('td', { class: 'num' }, r.status && 'entitled' in r.status ? formatBtc(r.status.entitled) : '–'),
              h('td', {}, dev && r.placeholder ? h('span', { class: 'pill wait' }, 'dev mode only') : statusCell(r.status)),
            );
          }),
        ),
      )
    : note('warn', 'The explorer lists no unspent outputs at this address. Only coins still unspent on Bitcoin can be claimed.');

  setStep(
    2,
    ctx.claimsDisabled && note('warn', 'Claims are not open on the network yet. You can prepare, but the final step will be refused until governance enables claims.'),
    dev && rows.some((r) => r.placeholder) && note('warn', 'Dev mode: this address has nothing to claim, so a fake output was added. It exists on no chain, and claiming it is simulated.'),
    table,
    claimable.length > MAX_UTXOS_PER_CLAIM && note('info', `One claim can include at most ${MAX_UTXOS_PER_CLAIM} outputs. Claim the rest afterwards with a second claim.`),
    h('div', { class: 'actions' },
      h('div', { class: 'total' }, `${selectedRows.length} selected · ${formatBtc(total)} QBTC`),
      h('button', { class: 'primary', disabled: selectedRows.length === 0, onclick: () => renderStep3() }, 'Continue'),
    ),
    more(`New outputs need ${ctx.minConfirmations} Bitcoin confirmations before they can be claimed. The chain has processed Bitcoin block ${ctx.lastProcessedBlock.toLocaleString('en-US')}.`),
  );
}

// ---------------------------------------------------------------------------
// Step 3: destination

/** Step 2 as one line: what will be claimed, with a link to the table. */
function outputsSummary(): Node {
  const chosen = state.rows.filter((r) => state.selected.has(key(r)));
  const total = chosen.reduce((n, r) => n + (r.status?.state === 'claimable' ? r.status.entitled : 0n), 0n);
  const others = state.rows.length - chosen.length;
  return h('div', { class: 'summary' },
    `${chosen.length} output${chosen.length === 1 ? '' : 's'} · ${formatBtc(total)} QBTC`,
    dev && chosen.some((r) => r.placeholder) && h('span', { class: 'pill wait' }, 'fake, dev mode only'),
    others > 0 && h('span', { class: 'meta' }, `${others} more not included`),
    h('button', { class: 'link', onclick: () => { activate(2); drawUtxos(); } }, 'Change'),
  );
}

function renderStep3() {
  setStep(2, outputsSummary());
  activate(3);
  const dest = h('input', { type: 'text', value: state.destination, placeholder: `${state.cfg.addressPrefix}1…`, autocomplete: 'off', spellcheck: 'false' });
  const ref = h('input', { type: 'text', value: state.referrer, placeholder: 'optional', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', 'aria-describedby': 'referrer-hint' });
  // Most users have no referrer, so the field stays behind a link unless one is already known.
  const refSlot = h('div', { class: 'optional' });
  const addRef = h('button', { class: 'link', onclick: () => { showRef(); ref.focus(); } }, 'Add a referrer');
  const showRef = () => refSlot.replaceChildren(
    h('label', { class: 'field' }, 'Referrer (optional)', ref),
    h('div', { class: 'referrer-hint' },
      h('span', { id: 'referrer-hint', class: 'meta' }, 'Included in the message you sign.'),
      h('button', { class: 'link small', onclick: () => {
        ref.value = '';
        refSlot.replaceChildren(addRef);
        addRef.focus();
      } }, 'Remove referrer'),
    ),
  );
  if (state.referrer) showRef();
  else refSlot.append(addRef);
  const status = h('div');
  const go = () => {
    const d = checkQbtcAddress(dest.value, state.cfg.addressPrefix);
    if (!d.ok) return status.replaceChildren(note('error', `Receiving address: ${d.reason}`));
    let referrer = '';
    if (ref.value.trim()) {
      const r = checkQbtcAddress(ref.value, state.cfg.addressPrefix);
      if (!r.ok) return status.replaceChildren(note('error', `Referrer: ${r.reason}`));
      if (r.address === d.address) return status.replaceChildren(note('error', 'The referrer cannot be your own receiving address.'));
      referrer = r.address;
    }
    state.destination = d.address;
    state.referrer = referrer;
    renderReferralNotice();
    state.signature = '';
    setStep(3, h('div', { class: 'summary' }, h('code', {}, d.address), referrer && h('span', { class: 'meta' }, `referred by ${referrer}`), h('button', { class: 'link', onclick: () => renderStep3() }, 'Change')));
    renderStep4();
  };
  setStep(
    3,
    h('label', { class: 'field' }, 'qbtc address to receive the QBTC', dest),
    dev && h('button', { class: 'small', onclick: () => { dest.value = dev!.sampleQbtcAddress(state.cfg.addressPrefix); } }, 'Dev mode: fill a random address'),
    more('Create the address in a qbtc wallet (for example Vultisig, or “qbtcd keys add”). It must be a post-quantum ML-DSA account, and it needs no funds.'),
    refSlot,
    status,
    h('button', { class: 'primary', onclick: go }, 'Continue'),
  );
}

// ---------------------------------------------------------------------------
// Step 4: sign

const pasteGuides: [string, string[]][] = [
  ['Sparrow (also Ledger, Trezor, Coldcard, Keystone, Passport through Sparrow)', [
    'Tools → Sign/Verify Message.',
    'Choose the address above, paste the message, keep the “Standard (Electrum)” or “BIP137” format (not BIP-322).',
    'Click Sign Message, approve on the device if asked, and copy the signature.',
  ]],
  ['Electrum', [
    'Addresses tab → right-click the address → Sign/verify message.',
    'Paste the message, click Sign, and copy the signature.',
  ]],
  ['Trezor Suite', [
    'Open the account → ⋯ menu → Sign & verify.',
    'Choose the address, paste the message, sign on the Trezor, and copy the signature.',
  ]],
  ['Coldcard (air-gapped, microSD)', [
    'Save the message as the first line of a .txt file on the card. Put the derivation path of the address (for example m/84h/0h/0h/0/0) on the second line.',
    'On the Coldcard: Advanced/Tools → File Management → Sign Text File, then choose the file.',
    'Paste the whole contents of the signed file it writes (“-----BEGIN BITCOIN SIGNED MESSAGE-----” …) below.',
  ]],
  ['Bitcoin Core (legacy 1… addresses only)', [
    'bitcoin-cli signmessage "<address>" "<message>"',
    'Bitcoin Core cannot sign messages with bc1q addresses. Use Sparrow or Electrum for those.',
  ]],
  ['Custodian, MPC or TSS signer', [
    'Sign the BIP-137 digest shown under “Advanced” with the address’s key.',
    'Return a 65-byte compact signature (header 31–34 + r + s) as base64.',
  ]],
];

function renderStep4() {
  activate(4);
  const message = claimMessageText(state.chainId, state.btc!.address, state.destination, state.referrer);
  const status = h('div');
  const pasted = h('textarea', { rows: 3, placeholder: 'Paste the signature (base64) or the whole signed-message block', spellcheck: 'false' });

  const accept = (raw: string) => {
    const sig = extractSignature(raw);
    if (!sig) return status.replaceChildren(note('error', 'No signature found in what you pasted.'));
    const r = checkSignature(sig, message, state.btc!.hash160);
    if (!r.ok) return status.replaceChildren(note('error', r.reason));
    state.signature = r.signature;
    setStep(4, h('div', { class: 'summary' }, '✓ Message signed', h('button', { class: 'link', onclick: () => renderStep4() }, 'Sign again')));
    renderStep5();
  };

  const signBtn =
    state.wallet &&
    h('button', {
      class: 'primary',
      onclick: async () => {
        status.replaceChildren(note('info', state.wallet!.confirmHint));
        try {
          accept(await state.wallet!.sign(state.btc!.address, message));
        } catch (e) {
          status.replaceChildren(note('error', `${state.wallet!.name}: ${errorText(e)}`));
        }
      },
    }, `Sign with ${state.wallet.name}`);

  const messageCode = h('code', {}, message);
  const copyBtn = h('button', {
    class: 'small',
    onclick: async () => {
      try {
        // navigator.clipboard exists only on HTTPS or localhost.
        await navigator.clipboard.writeText(message);
        copyBtn.textContent = 'Copied';
      } catch {
        window.getSelection()?.selectAllChildren(messageCode);
        copyBtn.textContent = 'Selected: press Ctrl+C';
      }
      setTimeout(() => (copyBtn.textContent = 'Copy'), 2500);
    },
  }, 'Copy');

  const digestHex = Array.from(bitcoinSignedMessageDigest(message), (b) => b.toString(16).padStart(2, '0')).join('');

  setStep(
    4,
    h('p', {}, 'Sign this exact message with ', h('code', {}, state.btc!.address), '.'),
    h('div', { class: 'message' }, messageCode, copyBtn),
    signBtn && h('div', { class: 'actions left' }, signBtn),
    h('details', { open: !state.wallet },
      h('summary', {}, state.wallet ? 'Or sign elsewhere and paste the signature' : 'How to sign in your wallet'),
      h('div', { class: 'guides' }, ...pasteGuides.map(([name, steps]) => h('details', {}, h('summary', {}, name), h('ol', {}, ...steps.map((s) => h('li', {}, s)))))),
      h('label', { class: 'field' }, 'Signature', pasted),
      h('button', { class: state.wallet ? '' : 'primary', onclick: () => accept(pasted.value) }, 'Use this signature'),
      h('details', { class: 'advanced' }, h('summary', {}, 'Advanced'),
        h('p', { class: 'muted' }, 'BIP-137 digest (SHA256d of the Bitcoin Signed Message envelope), for raw signers:'),
        h('code', { class: 'block' }, digestHex),
        h('p', { class: 'muted' }, `Chain ID: ${state.chainId}${state.chainIdFromNode ? ' (reported by the node, not set in config.json)' : ''}`),
      ),
    ),
    status,
  );
}

// ---------------------------------------------------------------------------
// Step 5: prove and submit

function renderStep5() {
  activate(5);
  const utxos = state.rows.filter((r) => state.selected.has(key(r))).map((r) => ({ txid: r.txid, vout: r.vout }));
  const request = {
    signature: state.signature,
    bitcoin_address: state.btc!.address,
    utxos,
    claimer_address: state.destination,
    referrer_address: state.referrer || undefined,
    chain_id: state.chainId,
  };
  const log = h('div', { class: 'progress' });
  const claimBtn = h('button', { class: 'primary', onclick: () => void run() }, 'Generate proof and claim');
  // Dev mode: a fake output cannot be proved, so the proof-service is replaced by a mock.
  const mocked = dev && state.rows.some((r) => r.placeholder && state.selected.has(key(r))) ? dev : undefined;
  const outcome = mocked && h('select', {}, ...mocked.mockOutcomes.map(([value, label]) => h('option', { value }, label)));
  const service = mocked && outcome ? mocked.mockProofService(() => outcome.value as MockOutcome) : { prove, broadcast };
  setStep(
    5,
    outcome && note('warn', 'Dev mode: a fake output is selected, so nothing is sent to the proof-service. ', h('label', {}, 'Simulate: ', outcome)),
    h('p', {}, 'Making the proof takes about 20–60 seconds. No fee is charged.'),
    more('The proof-service turns your signature into a zero-knowledge proof and submits the claim. It sees your Bitcoin public key, but the chain never does. To keep the key private, run zkprover yourself.'),
    h('div', { class: 'actions left' }, claimBtn),
    log,
  );

  let claim: ClaimMsg | undefined;

  async function run() {
    if (state.busy) return;
    state.busy = true;
    claimBtn.disabled = true;
    try {
      if (state.cfg.broadcastWithProve) {
        // The service proves and submits in one call; nothing to keep for a retry.
        const proved = await proveWithRetry(true);
        if (!proved.txHash) throw new Error('The proof-service did not return a transaction hash.');
        done({ tx_hash: proved.txHash, destination: proved.claim.claimer, claimable_utxos: utxos });
        return;
      }
      if (!claim) claim = (await proveWithRetry(false)).claim;
      log.append(note('info', 'Submitting the claim to the qbtc network…'));
      done(await service.broadcast(state.cfg, claim));
    } catch (e) {
      log.append(note('error', `Claim failed: ${errorText(e)}`), claim ? downloadLink(claim) : '');
      claimBtn.textContent = claim ? 'Retry submitting' : 'Try again';
      claimBtn.disabled = false;
    } finally {
      state.busy = false;
    }
  }

  async function proveWithRetry(submit: boolean): Promise<{ claim: ClaimMsg; txHash?: string }> {
    const label = submit ? 'Generating proof and submitting the claim…' : 'Generating proof…';
    const line = note('info', label);
    log.append(line);
    const started = Date.now();
    const timer = setInterval(() => (line.textContent = `${label} ${Math.round((Date.now() - started) / 1000)} s`), 1000);
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          const res = await service.prove(state.cfg, {
            ...request,
            broadcast: submit || undefined,
          });
          line.className = 'note ok';
          line.textContent = `Proof generated in ${Math.round((Date.now() - started) / 1000)} s.`;
          return {
            claim: {
              claimer: request.claimer_address,
              bitcoin_address: request.bitcoin_address,
              utxos,
              proof: res.proof,
              pub_key_hash_sha256: res.pub_key_hash_sha256,
              referrer: request.referrer_address,
            },
            txHash: res.tx_hash,
          };
        } catch (e) {
          // 503: every proving slot is busy. Wait and try again for a while.
          if (e instanceof ServiceError && e.status === 503 && attempt < 30) {
            line.textContent = 'The prover is busy, waiting for a free slot…';
            await new Promise((r) => setTimeout(r, 10_000));
            continue;
          }
          throw e;
        }
      }
    } finally {
      clearInterval(timer);
    }
  }

  function done(res: Pick<BroadcastResponse, 'tx_hash' | 'destination' | 'claimable_utxos'>) {
    const link = state.cfg.txExplorerUrl ? state.cfg.txExplorerUrl.replace('{hash}', res.tx_hash) : '';
    if (!log.isConnected) return;
    setStep(5,
      mocked && note('warn', 'Dev mode: this claim was simulated. No transaction was sent.'),
      note('ok',
        h('strong', {}, 'Claim submitted. '),
        `${res.claimable_utxos.length} output${res.claimable_utxos.length === 1 ? '' : 's'} will be credited to `,
        h('code', {}, res.destination),
        ' once the transaction is included in a block (a few seconds).',
      ),
      h('p', {}, 'Transaction: ', link ? h('a', { href: link, target: '_blank', rel: 'noopener' }, res.tx_hash) : h('code', {}, res.tx_hash)),
      referralLinkPanel(res.destination, 'claim-referral-link'),
      h('button', { onclick: () => location.reload() }, 'Claim another address'),
    );
  }
}

function downloadLink(claim: ClaimMsg): Node {
  const url = URL.createObjectURL(new Blob([JSON.stringify(claim, null, 2)], { type: 'application/json' }));
  return h('p', { class: 'muted' },
    'Your proof is still valid. ',
    h('a', { href: url, download: `qbtc-claim-${claim.bitcoin_address}.json` }, 'Download the claim'),
    ' to submit it later (POST /broadcast).',
  );
}

// ---------------------------------------------------------------------------
// Boot

/**
 * Turns dev mode on: only on the Vite dev server, and only with ?dev in the
 * URL. import.meta.env.DEV is the constant false in a production build, so the
 * bundler drops this import and dist/ has no dev-mode code.
 */
async function loadDevMode() {
  if (import.meta.env.DEV && new URLSearchParams(location.search).has('dev')) {
    dev = await import('./dev');
    document.querySelector('header')!.append(note('warn', 'Dev mode is on: a throwaway wallet, fake outputs and a simulated claim are available. Remove ?dev from the URL to turn it off.'));
  }
}

async function main() {
  await loadDevMode();
  try {
    state.cfg = await loadConfig();
    const chain = await fetchChainId(state.cfg);
    state.chainId = chain.chainId;
    state.chainIdFromNode = chain.source === 'node';
  } catch (e) {
    $('boot').replaceChildren(note('error', `This page is not set up correctly: ${errorText(e)}. Check config.json.`));
    return;
  }
  $('boot').replaceChildren();
  $('chain').textContent = state.chainId;
  if (state.chainIdFromNode) {
    const node = new URL(state.cfg.lcdUrl, location.href).host;
    $('chain').after(` (reported by the node at ${node}, not set in config.json)`);
  }
  renderReferralNotice();
  renderReferralEntry();
  void loadReferralReward();
  renderStep1(false);
}

void main();
