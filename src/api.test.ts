import { afterEach, describe, expect, it, vi } from 'vitest';
import { fetchChainId, fetchReferralPool } from './api';
import type { Config } from './config';

const cfg = (chainId: string): Config => ({
  proofServiceUrl: 'https://proof.example',
  lcdUrl: 'https://rest.example',
  btcApiUrl: 'https://btc.example',
  chainId,
  addressPrefix: 'qbtc',
  txExplorerUrl: '',
  trezorManifestEmail: '',
  broadcastWithProve: false,
});

/** Makes fetch answer node_info with the given body, and returns the mock. */
function nodeAnswers(body: unknown, status = 200) {
  const mock = vi.fn(async (_url: string) => new Response(JSON.stringify(body), { status }));
  vi.stubGlobal('fetch', mock);
  return mock;
}

const nodeInfo = (network: string) => ({ default_node_info: { network } });

describe('fetchChainId', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('accepts a pinned chain ID the node agrees with', async () => {
    const mock = nodeAnswers(nodeInfo('qbtc-1'));
    expect(await fetchChainId(cfg('qbtc-1'))).toEqual({ chainId: 'qbtc-1', source: 'config' });
    expect(mock).toHaveBeenCalledOnce();
    expect(mock.mock.calls[0][0]).toBe('https://rest.example/cosmos/base/tendermint/v1beta1/node_info');
  });

  it('refuses a node on another network than the pinned chain ID', async () => {
    nodeAnswers(nodeInfo('qbtc'));
    await expect(fetchChainId(cfg('qbtc-1'))).rejects.toThrow('the node at rest.example is on network "qbtc", but chainId is set to "qbtc-1"');
  });

  it('takes the chain ID from the node when none is pinned, and says so', async () => {
    nodeAnswers(nodeInfo('qbtc-local'));
    expect(await fetchChainId(cfg(''))).toEqual({ chainId: 'qbtc-local', source: 'node' });
  });

  it('refuses a node that reports no network, pinned or not', async () => {
    nodeAnswers({});
    await expect(fetchChainId(cfg(''))).rejects.toThrow('did not report its network');
    await expect(fetchChainId(cfg('qbtc-1'))).rejects.toThrow('did not report its network');
  });

  it('fails when the node cannot be asked, even with a pinned chain ID', async () => {
    nodeAnswers({ message: 'bad gateway' }, 502);
    await expect(fetchChainId(cfg('qbtc-1'))).rejects.toThrow('bad gateway');
  });
});

describe('fetchReferralPool', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('reads the current network reward rate and pool balance', async () => {
    const mock = nodeAnswers({ balance: '9007199254740993', referrer_reward_bps: '500' });
    expect(await fetchReferralPool(cfg('qbtc-1'))).toEqual({ balance: 9007199254740993n, referrerRewardBps: 500 });
    expect(mock.mock.calls[0][0]).toBe('https://rest.example/qbtc/v1/referral_pool');
  });

  it.each([{ balance: '0' }, { balance: '0', referrer_reward_bps: '10001' }, { balance: '-1', referrer_reward_bps: '500' }])('rejects invalid pool data: %j', async (body) => {
    nodeAnswers(body);
    await expect(fetchReferralPool(cfg('qbtc-1'))).rejects.toThrow('Invalid referral pool data.');
  });
});
