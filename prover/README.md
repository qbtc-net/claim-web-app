# qbtc-prover

Rust prover for the qbtc claim circuit (`BTCPubKeyOwnershipCircuit` in
[qbtc](https://github.com/qbtc-net/qbtc), `x/qbtc/zk`). It uses the same
circuit, proving key and proof format as gnark, so its proofs pass the verifier
the chain runs today. Nothing changes on chain.

The claim page runs it in the browser, as multi-threaded WebAssembly. The page's
server uses the same module to build the key that browsers download. It also runs
natively, for tests.

**Not audited.** The chain's verifier refuses false claims whatever this prover
does. What the prover alone is responsible for is privacy: a mistake in the
blinding could reveal the signature or public key the proof is meant to hide.

## Build for the browser

```sh
./build-wasm.sh        # writes ../public/prover/relaxed and ../public/prover/simd
```

The result is committed, so the page builds without Rust. Run this again after
every change here. The script names the nightly toolchain and the
`wasm-bindgen-cli` it needs; with those the output is the same byte for byte on
any machine. CI builds it again and fails if the committed files differ.

`relaxed/` is the fast build. It needs relaxed SIMD with a fused multiply-add;
`isSupported()` tells whether the processor has one. `simd/` is for everything
else. `../src/prover/worker.ts` shows how to use them: start the threads, feed
the key to `KeyLoader` while it downloads, warm up, `finish` with the pinned
hash, `prove`.

The warm-up is not optional. Browsers start with unoptimised code and improve it
on spare cores; once every core proves, there are none. On an 18-core MacBook
with an earlier version of the key, a proof took 8 s with it and 70 s without.

## The key

`zkprover setup` writes `circuit.cs` (35 MB) and `proving.key` (134 MB). This
prover needs only part of that: the circuit, and the setup points in Lagrange
form. `buildKey` packs them, compressed, into one file of 76 MB. The same input
always gives the same file, whose SHA-256 is pinned in
`../server/prover-key-hash.mjs`. By hand:

```sh
cargo run --release -- key circuit.cs proving.key claim.key     # prints the SHA-256
```

It refuses circuits with instructions or hints the solver does not know, or with
more than one commitment.

After a change to the circuit, the setup or the format in `src/key.rs`, update
the hashes in `../server/prover-key-hash.mjs` and `../server/prover-key.mjs`.

## How it works

| File | Content |
|---|---|
| `src/gnark.rs` | Reads gnark's `circuit.cs` and `proving.key`, and builds the key |
| `src/key.rs` | Key format, and decoding it while it downloads |
| `src/solver.rs`, `hints.rs`, `lattice.rs` | Witness solver: gnark's 5 constraint instructions and the 18 hints this circuit uses |
| `src/prover.rs` | The PLONK rounds |
| `src/proof.rs`, `transcript.rs` | Proof encoding, Fiat-Shamir transcript, and a verifier the prover runs on its own output |
| `src/msm.rs`, `fft.rs` | Multi-scalar multiplication and FFT |
| `src/mul.rs`, `pair.rs`, `fma51.rs` | Field multiplication: x86 assembly, plain SIMD, and fused multiply-add SIMD |
| `src/synthetic.rs` | A small circuit for tests and for warming up the browser's compiler |
| `src/wasm.rs` | What JavaScript can call |
| `tools/` | Go: sample claims, gnark's reference solution, and the chain's verifier |

arkworks provides the field and curve types, inversions and pairings, rayon the threads.

Where it does less work than gnark: the quotient uses 3 cosets instead of 4 (2 for the gate constraints), polynomials are interpolated once, and the commitment to the linearised polynomial is combined from known commitments instead of computed. Commitments use the Lagrange form of the setup only, which costs 5 more FFTs and halves the key.

## Test

```sh
cargo test --release     # kernels against arkworks, prover on a synthetic circuit
```

Blinding has its own tests: every random value of a proof is in one struct,
a proof with the same values is the same proof, and each value changes the
commitment it hides.

Against gnark, with the two setup files at hand:

```sh
(cd tools && go build -o qbtc-prover-tools .)
mkdir -p fixtures
cargo run --release -- key circuit.cs proving.key fixtures/claim.key
./tools/qbtc-prover-tools claim -out fixtures/claim.json                 # a signed sample claim
./tools/qbtc-prover-tools solve -ccs circuit.cs -claim fixtures/claim.json -out fixtures/lro.bin
QBTC_FIXTURES=$PWD/fixtures cargo test --release                         # every wire against gnark's solver

cargo run --release -- prove fixtures/claim.key fixtures/claim.json proof.bin
./tools/qbtc-prover-tools verify -vk verifying.key -claim fixtures/claim.json -proof proof.bin
```

`verify` runs the chain's own verifier, and also says whether the verifying key
comes from the Hermez ceremony, as genesis validation requires.
