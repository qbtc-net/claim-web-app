// Network calls: the Bitcoin explorer, the qbtc REST API and the proof-service.
// Claimability follows docs/UTXO_CLAIMABILITY.md.
import type { Config } from './config';

export interface UtxoRef {
  txid: string;
  vout: number;
}

export interface BtcUtxo extends UtxoRef {
  value: number;
  /** Bitcoin block height, undefined while unconfirmed. */
  blockHeight?: number;
}

export type UtxoStatus =
  | { state: 'claimable'; entitled: bigint }
  | { state: 'waiting'; entitled: bigint; blocksRemaining: number }
  | { state: 'claimed' }
  | { state: 'not-indexed'; blocksRemaining?: number }
  | { state: 'other-address'; address: string }
  | { state: 'error'; message: string };

export interface ClaimContext {
  lastProcessedBlock: number;
  minConfirmations: number;
  claimsDisabled: boolean;
}

/** An error from a service, with the proof-service's error code when it sent one. */
export class ServiceError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code = '',
    readonly details = '',
  ) {
    super(message);
  }
}

async function request<T>(url: string, init?: RequestInit, timeoutMs = 30_000): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
  } catch (e) {
    const why = e instanceof DOMException && e.name === 'TimeoutError' ? 'timed out' : 'could not be reached (network or CORS)';
    throw new ServiceError(`${new URL(url, location.href).host} ${why}`, 0);
  }
  const text = await res.text();
  let body: unknown;
  try {
    body = text ? JSON.parse(text) : undefined;
  } catch {
    body = undefined;
  }
  if (!res.ok) {
    const b = (body ?? {}) as { error?: string; message?: string; code?: string | number; details?: string };
    throw new ServiceError(b.error ?? b.message ?? (text.slice(0, 200) || `HTTP ${res.status}`), res.status, String(b.code ?? ''), b.details ?? '');
  }
  return body as T;
}

// ---------------------------------------------------------------------------
// Bitcoin explorer (Esplora API)

interface EsploraUtxo {
  txid: string;
  vout: number;
  value: number;
  status: { confirmed: boolean; block_height?: number };
}

export async function listBtcUtxos(cfg: Config, address: string): Promise<BtcUtxo[]> {
  const utxos = await request<EsploraUtxo[]>(`${cfg.btcApiUrl}/address/${address}/utxo`);
  return utxos
    .map((u) => ({ txid: u.txid, vout: u.vout, value: u.value, blockHeight: u.status.confirmed ? u.status.block_height : undefined }))
    .sort((a, b) => b.value - a.value);
}

interface EsploraAddress {
  chain_stats: { funded_txo_sum: number; spent_txo_sum: number; tx_count: number };
  mempool_stats: { funded_txo_sum: number; spent_txo_sum: number; tx_count: number };
}

/** Confirmed balance in sats and whether the address was ever used. */
export async function btcAddressBalance(cfg: Config, address: string): Promise<{ balance: number; used: boolean }> {
  const a = await request<EsploraAddress>(`${cfg.btcApiUrl}/address/${address}`);
  return {
    balance: a.chain_stats.funded_txo_sum - a.chain_stats.spent_txo_sum,
    used: a.chain_stats.tx_count + a.mempool_stats.tx_count > 0,
  };
}

// ---------------------------------------------------------------------------
// qbtc REST

export interface ChainId {
  chainId: string;
  /** 'config': pinned in config.json and confirmed by the node. 'node': taken from the node. */
  source: 'config' | 'node';
}

/**
 * The chain ID that goes into the claim message. The node is always asked for
 * its network: a chain ID pinned in config.json must match it, so a wrong
 * lcdUrl cannot make the user sign a claim for another chain.
 */
export async function fetchChainId(cfg: Config): Promise<ChainId> {
  const info = await request<{ default_node_info?: { network?: string } }>(`${cfg.lcdUrl}/cosmos/base/tendermint/v1beta1/node_info`);
  const reported = info?.default_node_info?.network ?? '';
  const node = new URL(cfg.lcdUrl, globalThis.location?.href).host;
  if (!reported) throw new Error(`the node at ${node} did not report its network`);
  if (!cfg.chainId) return { chainId: reported, source: 'node' };
  if (reported !== cfg.chainId) {
    throw new Error(`the node at ${node} is on network "${reported}", but chainId is set to "${cfg.chainId}"`);
  }
  return { chainId: cfg.chainId, source: 'config' };
}

async function param(cfg: Config, key: string): Promise<number> {
  const r = await request<{ param?: { value?: string } }>(`${cfg.lcdUrl}/qbtc/v1/params/${key}`);
  return Number(r.param?.value ?? 0);
}

export async function fetchClaimContext(cfg: Config): Promise<ClaimContext> {
  const [last, minConfirmations, disabled] = await Promise.all([
    request<{ height?: string }>(`${cfg.lcdUrl}/qbtc/v1/last_processed_block`),
    param(cfg, 'MinUtxoConfirmationBlocks'),
    param(cfg, 'ClaimWithProofDisabled'),
  ]);
  return { lastProcessedBlock: Number(last.height ?? 0), minConfirmations, claimsDisabled: disabled > 0 };
}

export interface ReferralPool {
  balance: bigint;
  referrerRewardBps: number;
}

export async function fetchReferralPool(cfg: Config): Promise<ReferralPool> {
  const r = await request<{ balance: string; referrer_reward_bps: string }>(`${cfg.lcdUrl}/qbtc/v1/referral_pool`);
  if (!r || !/^\d+$/.test(r.balance) || !/^\d+$/.test(r.referrer_reward_bps)) throw new Error('Invalid referral pool data.');
  const balance = BigInt(r.balance);
  const referrerRewardBps = Number(r.referrer_reward_bps);
  if (!Number.isInteger(referrerRewardBps) || referrerRewardBps > 10_000) {
    throw new Error('Invalid referral pool data.');
  }
  return { balance, referrerRewardBps };
}

interface ChainUtxo {
  entitled_amount?: string;
  block_height?: string;
  script_pub_key?: { address?: string };
}

/** Checks one UTXO against chain state. */
export async function checkUtxo(cfg: Config, utxo: BtcUtxo, address: string, ctx: ClaimContext): Promise<UtxoStatus> {
  const waitFrom = (height: number) => Math.max(0, height + ctx.minConfirmations - ctx.lastProcessedBlock);
  let u: ChainUtxo;
  try {
    u = (await request<{ utxo: ChainUtxo }>(`${cfg.lcdUrl}/qbtc/v1/utxo/${utxo.txid}/${utxo.vout}`)).utxo;
  } catch (e) {
    if (e instanceof ServiceError && e.status === 404) {
      return { state: 'not-indexed', blocksRemaining: utxo.blockHeight ? waitFrom(utxo.blockHeight) : undefined };
    }
    return { state: 'error', message: e instanceof Error ? e.message : String(e) };
  }
  const onChainAddress = u.script_pub_key?.address ?? '';
  if (onChainAddress !== address) return { state: 'other-address', address: onChainAddress };
  const entitled = BigInt(u.entitled_amount ?? 0);
  if (entitled === 0n) return { state: 'claimed' };
  const height = Number(u.block_height ?? 0);
  if (ctx.minConfirmations <= 0 || height === 0) return { state: 'claimable', entitled };
  const remaining = waitFrom(height);
  return remaining === 0 ? { state: 'claimable', entitled } : { state: 'waiting', entitled, blocksRemaining: remaining };
}

/** Runs fn over items with at most `limit` in flight, keeping order. */
export async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

// ---------------------------------------------------------------------------
// proof-service

export interface ProveRequest {
  signature: string;
  /** Ask the service to submit the claim itself; the response then has tx_hash. */
  broadcast?: boolean;
  bitcoin_address: string;
  utxos: UtxoRef[];
  claimer_address: string;
  referrer_address?: string;
  chain_id: string;
}

export interface ProveResponse {
  proof: string;
  pub_key_hash_sha256: string;
  message_text: string;
  tx_hash?: string;
}

/** MsgClaimWithProof as POST /broadcast and 'zkprover prove' use it. */
export interface ClaimMsg {
  claimer: string;
  bitcoin_address: string;
  utxos: UtxoRef[];
  proof: string;
  pub_key_hash_sha256: string;
  referrer?: string;
}

export interface BroadcastResponse {
  tx_hash: string;
  broadcaster: string;
  destination: string;
  claimable_utxos: UtxoRef[];
}

export function prove(cfg: Config, req: ProveRequest): Promise<ProveResponse> {
  return request<ProveResponse>(
    `${cfg.proofServiceUrl}/prove`,
    { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(req) },
    10 * 60_000,
  );
}

export function broadcast(cfg: Config, msg: ClaimMsg): Promise<BroadcastResponse> {
  return request<BroadcastResponse>(
    `${cfg.proofServiceUrl}/broadcast`,
    { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(msg) },
    2 * 60_000,
  );
}
