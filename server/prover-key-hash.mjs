// The prover key of qbtc-1, pinned. A manipulated key cannot make a false
// claim pass, but it could make proofs reveal the signature and public key
// they are meant to hide, so the server refuses to serve any other key and the
// page refuses to use one.
//
// The key belongs to the chain's verifying key (SHA-256 1f940803…c9701484),
// which is fixed at genesis. It changes only for another chain, or when the
// key format in prover/src/key.rs does; `qbtc-prove key` prints the new hash.
export const PROVER_KEY = {
  chainId: 'qbtc-1',
  sha256: '3f9f8cca55065ff194b0341d8739f6f09e7250dea4c2750b960a28bf4626f177',
  bytes: 76_397_489,
};

/** Where circuit.cs and proving.key of that chain are published. Any copy will do: their hashes are pinned too. */
export const SETUP_URL = 'https://sgp1.vultrobjects.com/genesis/zk';
