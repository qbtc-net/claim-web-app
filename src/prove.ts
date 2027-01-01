// Step 5, on its own page (see session.ts): make the proof and submit the claim.
import './style.css';
import { PROVER_KEY, SETUP_URL } from '../server/prover-key-hash.mjs';
import { type BroadcastResponse, type ClaimMsg, ServiceError, broadcast, canBroadcast, prove } from './api';
import { claimMessageText, claimWitness, formatBtc } from './claim';
import { type Config, loadConfig } from './config';
import type { MockOutcome } from './dev';
import { $, type Child, copyButton, errorText, h, more, note } from './dom';
import { parseClaim, zkproverCommand } from './manual';
import { proveOnDevice, proverKeyMegabytes } from './prover/client';
import { type ProgressCircle, progressCircle } from './prover/progress';
import { thisDevice, whyUnsupported } from './prover/support';
import { type ClaimSession, clearSession, loadSession } from './session';

type Method = 'device' | 'service' | 'manual';

/** The page for steps 1 to 4, with the same ?ref= or ?dev. */
const startPage = `./${location.search}`;
const body = document.querySelector('#step5 .body')!;

function summary(n: number, ...content: Child[]) {
  document.querySelector(`#step${n} .body`)!.replaceChildren(h('div', { class: 'summary' }, ...content));
}

async function main() {
  const session = loadSession();
  let cfg: Config;
  try {
    cfg = await loadConfig();
  } catch (e) {
    return $('boot').replaceChildren(note('error', `This page is not set up correctly: ${errorText(e)}. Check config.json.`));
  }
  if (!session) {
    return $('boot').replaceChildren(note('info', 'There is no signed claim in this tab. ', h('a', { href: startPage }, 'Start a claim')));
  }
  $('chain').textContent = session.chainId;
  const count = session.utxos.length;
  summary(1, h('code', {}, session.address));
  summary(2, `${count} output${count === 1 ? '' : 's'} · ${formatBtc(BigInt(session.total))} QBTC`);
  summary(3, h('code', {}, session.destination), session.referrer && h('span', { class: 'meta' }, `referred by ${session.referrer}`));
  summary(4, '✓ Message signed', h('a', { class: 'meta', href: startPage }, 'Start over'));

  // Dev mode: a fake output is on no chain, so a mock stands in for the
  // proof-service. import.meta.env.DEV is false in a build, which drops this.
  const dev = import.meta.env.DEV && session.mocked ? await import('./dev') : undefined;
  const submits = dev ? true : await canBroadcast(cfg);
  $('boot').replaceChildren();
  $('steps').hidden = false;
  renderStep5(cfg, session, submits, dev);
}

function renderStep5(cfg: Config, session: ClaimSession, submits: boolean, devMode: typeof import('./dev') | undefined) {
  const dev = import.meta.env.DEV ? devMode : undefined;
  const { witness, pubKeyHash } = claimWitness(
    session.signature,
    claimMessageText(session.chainId, session.address, session.destination, session.referrer),
  );
  const outcome = dev && h('select', {}, ...dev.mockOutcomes.map(([value, label]) => h('option', { value }, label)));
  const service = dev && outcome ? dev.mockProofService(() => outcome.value as MockOutcome) : { prove, broadcast };

  const noSubmit = !submits && 'The proof service of this network does not accept finished proofs yet.';
  const noDevice = whyUnsupported(session.chainId, thisDevice()) || noSubmit;
  let method: Method = noDevice ? 'service' : 'device';
  /** A finished claim that was not submitted yet. */
  let claim: ClaimMsg | undefined;
  let proofTime = '';

  const choice = (value: Method, title: string, tag: string, text: string, unavailable: string | false = false) =>
    h('label', { class: unavailable ? 'method off' : 'method' },
      h('input', {
        type: 'radio',
        name: 'method',
        value,
        checked: method === value,
        disabled: !!unavailable,
        onchange: () => {
          method = value;
          showAction();
        },
      }),
      h('span', {},
        h('strong', {}, title), ' ', tag && h('span', { class: 'pill wait' }, tag),
        h('span', { class: 'meta' }, text),
        unavailable && h('span', { class: 'meta why' }, `Not available: ${unavailable}`),
      ),
    );
  const methods = h('fieldset', { class: 'methods' },
    h('legend', {}, 'Choose where the proof is made'),
    choice('device', 'In this browser', 'Recommended',
      'Private: your signature and public key stay on this computer. Needs a computer with 8 GB of memory and a current Chrome, Edge, Brave or Firefox. ' +
      `Downloads ${proverKeyMegabytes} MB the first time, then takes about 10 seconds on a fast laptop and a minute or more on an old one.`,
      noDevice),
    choice('service', 'Proof service', '',
      'Works on any device, phones included, and takes 20–60 seconds. The service sees your signature and Bitcoin public key; the chain does not.'),
    choice('manual', 'Make it yourself', '',
      'For advanced users: run the zkprover program on your own computer and paste the result here.'),
  );
  const action = h('div');
  const log = h('div', { class: 'progress', 'aria-live': 'polite' });
  const parts: Child[] = [
    outcome && note('warn', 'Dev mode: a fake output is selected, so nothing is sent to the proof-service. ', h('label', {}, 'Simulate: ', outcome)),
    session.claimsDisabled && note('warn', 'Claims are not open on the network yet, so the chain will refuse this claim for now.'),
    h('p', {}, 'A zero-knowledge proof shows the chain that you own the address, without your signature or public key. No fee is charged.'),
    methods, action, log,
  ];
  body.replaceChildren(...parts.filter((c): c is Node | string => !!c));
  showAction();

  function showAction() {
    log.replaceChildren();
    if (method === 'manual') return action.replaceChildren(manualPanel());
    const text = method === 'device' ? 'Make the proof and claim' : 'Send to the proof service and claim';
    action.replaceChildren(
      h('div', { class: 'actions left' }, h('button', { class: 'primary', onclick: () => void run(method === 'device' ? onDevice : withService) }, text)),
      method === 'device'
        ? more('The page downloads the public proving key and checks it against a fingerprint built into the page. Your browser then makes the proof. Only the finished proof is sent, to the service that submits it. Keep this tab open and in front while it works, and close heavy programs if memory is short.')
        : more('The proof service makes the proof from your signature and submits the claim. Your signature can claim only for the address you chose, so the service cannot redirect your QBTC.'),
    );
  }

  function manualPanel(): Node {
    const command = h('code', {}, zkproverCommand(session));
    const pasted = h('textarea', { rows: 4, placeholder: '{"claimer": "…", "proof": "…"}', spellcheck: 'false' });
    const status = h('div');
    const file = h('input', {
      type: 'file',
      accept: '.json,application/json',
      onchange: async () => {
        pasted.value = (await file.files?.[0]?.text()) ?? '';
      },
    });
    const files = (name: string) => h('a', { href: `${SETUP_URL}/${name}` }, name);
    return h('div', { class: 'manual' },
      h('ol', {},
        h('li', {}, 'Build zkprover from the ', h('a', { href: 'https://github.com/qbtc-net/qbtc', target: '_blank', rel: 'noopener' }, 'qbtc source'), ' with ', h('code', {}, 'make build-prover'), '. It writes ', h('code', {}, 'build/zkprover'), '.'),
        session.chainId === PROVER_KEY.chainId && h('li', {}, 'Put ', files('circuit.cs'), ' and ', files('proving.key'), ' in a folder named ', h('code', {}, 'zk-setup'), ' (170 MB).'),
        h('li', {}, 'Run this command:', h('div', { class: 'message command' }, command, copyButton(command))),
        submits
          ? h('li', {}, h('label', { class: 'field' }, 'Paste the contents of claim.json, or choose the file', pasted), file)
          : h('li', {}, 'Submit claim.json with ', h('code', {}, 'qbtcd tx qbtc claim-with-proof claim.json --from <key>'), '. ', noSubmit),
      ),
      submits && h('div', { class: 'actions left' }, h('button', {
        class: 'primary',
        onclick: () => {
          const r = parseClaim(pasted.value, session, pubKeyHash);
          if (!r.ok) return status.replaceChildren(note('error', r.reason));
          status.replaceChildren();
          claim = r.claim;
          void run(submit);
        },
      }, 'Submit the claim')),
      status,
    );
  }

  /** Runs one way to claim, with the progress circle in place of the buttons. */
  async function run(how: (circle: ProgressCircle, signal: AbortSignal) => Promise<Submitted>) {
    const cancel = new AbortController();
    const circle = progressCircle();
    const stay = (e: BeforeUnloadEvent) => e.preventDefault();
    addEventListener('beforeunload', stay);
    methods.hidden = action.hidden = true;
    log.replaceChildren(circle.el, how === onDevice ? h('button', { class: 'link cancel', onclick: () => cancel.abort() }, 'Cancel') : '');
    try {
      const res = await how(circle, cancel.signal);
      clearSession();
      showDone(res);
    } catch (e) {
      if (claim) {
        log.replaceChildren(
          note('error', `The claim was not submitted: ${errorText(e)}`),
          downloadLink(claim),
          h('div', { class: 'actions left' },
            h('button', { class: 'primary', onclick: () => void run(submit) }, 'Retry submitting'),
            h('button', { class: 'link', onclick: () => { claim = undefined; methods.hidden = action.hidden = false; showAction(); } }, 'Make a new proof'),
          ),
        );
        return;
      }
      methods.hidden = action.hidden = false;
      showAction();
      if (!cancel.signal.aborted) {
        log.replaceChildren(note('error', `Claim failed: ${errorText(e)}`, method === 'device' && ' Nothing was sent. Try again, or choose another way above.'));
      }
    } finally {
      circle.stop();
      removeEventListener('beforeunload', stay);
    }
  }

  async function onDevice(circle: ProgressCircle, signal: AbortSignal): Promise<Submitted> {
    const started = performance.now();
    const times: { step: string; ms: number }[] = [];
    let last = started;
    const proof = await proveOnDevice(witness, (m) => {
      if (m.type === 'progress') return circle.progress(m.done, m.detail);
      const now = performance.now();
      if (times.length) times[times.length - 1].ms = Math.round(now - last);
      times.push({ step: m.title ?? m.id, ms: 0 });
      last = now;
      circle.step(m.id, m.title);
    }, signal);
    const end = performance.now();
    if (times.length) times[times.length - 1].ms = Math.round(end - last);
    proofTime = `The proof was made in this browser in ${Math.round((end - started) / 100) / 10} s.`;
    if (import.meta.env.DEV) console.table(times);
    claim = toClaim(Array.from(proof, (b) => b.toString(16).padStart(2, '0')).join(''), pubKeyHash);
    return submit(circle);
  }

  async function withService(circle: ProgressCircle): Promise<Submitted> {
    const alsoSubmit = cfg.broadcastWithProve;
    const title = alsoSubmit ? 'The proof service is making the proof and submitting your claim' : 'The proof service is making the proof';
    circle.wait(title, 'This takes 20–60 seconds');
    for (let attempt = 0; ; attempt++) {
      try {
        const res = await service.prove(cfg, {
          signature: session.signature,
          bitcoin_address: session.address,
          utxos: session.utxos,
          claimer_address: session.destination,
          referrer_address: session.referrer || undefined,
          chain_id: session.chainId,
          broadcast: alsoSubmit || undefined,
        });
        if (!alsoSubmit) {
          claim = toClaim(res.proof, res.pub_key_hash_sha256);
          return submit(circle);
        }
        if (!res.tx_hash) throw new Error('The proof service did not return a transaction hash.');
        return { tx_hash: res.tx_hash, destination: session.destination, claimable_utxos: session.utxos };
      } catch (e) {
        // 503: every proving slot is busy. Wait and try again for a while.
        if (claim || !(e instanceof ServiceError) || e.status !== 503 || attempt >= 30) throw e;
        circle.wait('Waiting for a free place at the proof service', 'It is busy with other claims');
        await new Promise((r) => setTimeout(r, 10_000));
        circle.wait(title, 'This takes 20–60 seconds');
      }
    }
  }

  async function submit(circle: ProgressCircle): Promise<Submitted> {
    circle.wait('Submitting your claim', 'The proof is ready');
    return service.broadcast(cfg, claim!);
  }

  const toClaim = (proof: string, hash: string): ClaimMsg => ({
    claimer: session.destination,
    bitcoin_address: session.address,
    utxos: session.utxos,
    proof,
    pub_key_hash_sha256: hash,
    referrer: session.referrer || undefined,
  });

  function showDone(res: Submitted) {
    const link = cfg.txExplorerUrl ? cfg.txExplorerUrl.replace('{hash}', res.tx_hash) : '';
    const count = res.claimable_utxos.length;
    log.replaceChildren(
      note('ok',
        h('strong', {}, 'Claim submitted. '),
        `${count} output${count === 1 ? '' : 's'} will be credited to `,
        h('code', {}, res.destination),
        ' once the transaction is included in a block (a few seconds).',
      ),
      proofTime && h('p', { class: 'muted' }, proofTime),
      h('p', {}, 'Transaction: ', link ? h('a', { href: link, target: '_blank', rel: 'noopener' }, res.tx_hash) : h('code', {}, res.tx_hash)),
      h('button', { onclick: () => location.assign(startPage) }, 'Claim another address'),
    );
  }
}

type Submitted = Pick<BroadcastResponse, 'tx_hash' | 'destination' | 'claimable_utxos'>;

function downloadLink(claim: ClaimMsg): Node {
  const url = URL.createObjectURL(new Blob([JSON.stringify(claim, null, 2)], { type: 'application/json' }));
  return h('p', { class: 'muted' },
    'Your proof is still valid. ',
    h('a', { href: url, download: `qbtc-claim-${claim.bitcoin_address}.json` }, 'Download the claim'),
    ' to submit it later (POST /broadcast).',
  );
}

void main();
