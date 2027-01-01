//! A small made-up circuit with a key whose setup secret is known. It serves
//! tests, and warms up the browser's compiler: WebAssembly engines start with
//! slow code and optimise functions once they have run for a while.

use crate::key::{Key, VerifyingKey};
use crate::msm::Aff;
use crate::mul::from_ark;
#[cfg(test)]
use crate::prover::Blinding;
use crate::prover::Prover;
use ark_bn254::{Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{AdditiveGroup, Field, One};
use rayon::prelude::*;

const PUBLIC: u32 = 3;
const SECRET: u32 = 2;

/// Public inputs 5, 6, 7; secret inputs 1 (a bit) and 9.
pub fn witness() -> Vec<Fr> {
    [5u64, 6, 7, 1, 9].map(Fr::from).to_vec()
}

/// Prover for a circuit that fills a domain of 2^log_n rows and uses every kind
/// of instruction.
pub fn prover(log_n: u32) -> Result<Prover, String> {
    let n = 1usize << log_n;
    // leave some rows unused, as real circuits do
    let constraints = (n - n / 8) as u32 - PUBLIC;
    let coeffs = [Fr::ZERO, Fr::one(), Fr::from(2u64), -Fr::one(), Fr::from(77u64)];

    let mut p: Vec<u32> = Vec::new();
    let mut committed = Vec::new();
    let mut wire = PUBLIC + SECRET;
    let mut fresh = || {
        wire += 1;
        wire - 1
    };
    let (mut a, mut b) = (0, 1);
    let mut i = 0;
    // wires to commit to, one row each: -w + Pi = 0
    for w in 0..PUBLIC {
        p.extend([0, w, 0, 0, 3, 0, 0, 0, 0, 1]);
        committed.push(i);
        i += 1;
    }
    let challenge = fresh();
    p.extend([5, 1, challenge, 1, 1 + PUBLIC, 1, 1, u32::MAX]); // input 0 is the constant 1
    for w in 0..PUBLIC {
        p.extend([1, 1, w]);
    }
    let commitment_index = i;
    p.extend([0, challenge, 0, 0, 3, 0, 0, 0, 0, 2]);
    i += 1;
    let inverse = fresh();
    p.extend([4, inverse, 1, 2, 1, challenge, 4, 1]); // 1 / (challenge + 77 * wire 1)
    while i < constraints {
        let w = match i % 8 {
            0 => {
                p.extend([3, PUBLIC, 1, 3]); // bit - bit^2 = 0
                inverse
            }
            1 => {
                // generic, solved for c: a + 77 b + 2 a b - c + 77 = 0
                let c = fresh();
                p.extend([0, a, b, c, 1, 4, 3, 2, 4, 0]);
                c
            }
            2 => {
                // generic, solved for a: 2 c + b = 0
                let c = fresh();
                p.extend([0, c, b, 0, 2, 1, 0, 0, 0, 0]);
                c
            }
            3 => {
                let c = fresh();
                p.extend([5, 0, c, 1, 1, 1, 1, a]); // hint: 1 / a, constrained next
                p.extend([0, c, a, 0, 0, 0, 0, 1, 3, 0]);
                c
            }
            k => {
                let c = fresh();
                if k % 2 == 0 {
                    p.extend([1, a, b, c, 4])
                } else {
                    p.extend([2, a, b, c, 1, 2, 4])
                }
                c
            }
        };
        (a, b) = (b, w);
        i += 1;
    }

    // the setup, for a fixed secret
    let tau = Fr::from(0x1234_5678_9abc_def1u64).pow([12345u64]);
    let omega = crate::fft::root_of_unity(log_n);
    let zh = (tau.pow([n as u64]) - Fr::one()) * Fr::from(n as u64).inverse().unwrap();
    let g = G1Affine::generator();
    let points: Vec<G1Projective> = (0..n as u64)
        .into_par_iter()
        .map(|i| {
            let w = omega.pow([i]);
            g * (zh * w * (tau - w).inverse().unwrap())
        })
        .collect();
    let power = |i: usize| (g * tau.pow([i as u64])).into_affine();
    let g2 = G2Affine::generator();
    let key = Key {
        public: PUBLIC as usize,
        secret: SECRET as usize,
        wires: wire as usize,
        constraints: constraints as usize,
        log_n,
        commitment_index: commitment_index as usize,
        // the commitments are filled in below
        vk: VerifyingKey {
            s: [g; 3],
            ql: g,
            qr: g,
            qm: g,
            qo: g,
            qk: g,
            qcp: g,
            g1: g,
            g2: [g2, (g2 * tau).into_affine()],
        },
        coefficients: coeffs.iter().map(from_ark).collect(),
        committed,
        program: p,
        low: [power(0), power(1), power(2)],
        high: [power(n), power(n + 1), power(n + 2)],
        lagrange: G1Projective::normalize_batch(&points).iter().map(Aff::from_ark).collect(),
    };
    key.check()?;
    let mut prover = Prover::new(key)?;
    let [s1, s2, s3, ql, qr, qm, qo, qk, qcp] = prover.circuit_polynomials().map(|p| prover.commit(p));
    let vk = prover.verifying_key_mut();
    (vk.s, vk.ql, vk.qr, vk.qm, vk.qo, vk.qk, vk.qcp) = ([s1, s2, s3], ql, qr, qm, qo, qk, qcp);
    Ok(prover)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof::Proof;

    #[test]
    fn proofs_verify_and_bind() {
        for log_n in [6, 9, 12] {
            let prover = prover(log_n).unwrap();
            let w = witness();
            let public = &w[..PUBLIC as usize];
            // proving checks the proof, this checks the checker
            let proof = prover.prove(&w, &|_| {}).unwrap();
            let verify = |p: &Proof, public: &[Fr]| p.verify(prover.key(), public);
            assert!(verify(&proof, public).is_ok());

            let mut other = public.to_vec();
            other[1] += Fr::one();
            assert!(verify(&proof, &other).is_err());
            assert!(verify(&proof, &public[1..]).is_err());
            let g = G1Affine::generator();
            let changes: [fn(&mut Proof, G1Affine); 13] = [
                |p, g| p.lro[0] = (p.lro[0] + g).into_affine(),
                |p, g| p.lro[1] = (p.lro[1] + g).into_affine(),
                |p, g| p.lro[2] = (p.lro[2] + g).into_affine(),
                |p, g| p.z = (p.z + g).into_affine(),
                |p, g| p.h[0] = (p.h[0] + g).into_affine(),
                |p, g| p.h[2] = (p.h[2] + g).into_affine(),
                |p, g| p.batch = (p.batch + g).into_affine(),
                |p, g| p.z_shifted = (p.z_shifted + g).into_affine(),
                |p, g| p.commitment = (p.commitment + g).into_affine(),
                |p, _| p.values[0] += Fr::one(),
                |p, _| p.values[3] += Fr::one(),
                |p, _| p.values[6] += Fr::one(),
                |p, _| p.z_shifted_value += Fr::one(),
            ];
            for (i, change) in changes.iter().enumerate() {
                let mut bad = proof.clone();
                change(&mut bad, g);
                assert!(verify(&bad, public).is_err(), "change {i} went unnoticed");
            }
        }
    }

    #[test]
    fn proofs_are_blinded() {
        let prover = prover(6).unwrap();
        let (a, b) = (prover.prove(&witness(), &|_| {}).unwrap(), prover.prove(&witness(), &|_| {}).unwrap());
        for (x, y) in
            a.lro.iter().zip(&b.lro).chain(a.h.iter().zip(&b.h)).chain([(&a.z, &b.z), (&a.commitment, &b.commitment)])
        {
            assert_ne!(x, y);
        }
        assert!(a.values.iter().zip(&b.values).all(|(x, y)| x != y));
    }

    fn blinding() -> Blinding {
        let mut k = 0u64;
        let mut next = || {
            k += 1;
            Fr::from(1000 + k)
        };
        Blinding {
            lro: [[next(), next()], [next(), next()], [next(), next()]],
            z: [next(), next(), next()],
            commitment: [next(), next()],
            quotient: [next(), next()],
        }
    }

    /// With its blinding fixed, a proof is always the same: no randomness
    /// reaches it by another way.
    #[test]
    fn blinding_is_the_only_randomness() {
        let prover = prover(9).unwrap();
        let prove = || prover.prove_blinded(&witness(), &blinding(), &|_| {}).unwrap().to_bytes();
        assert_eq!(prove(), prove());
    }

    /// Each blinding value reaches the commitment it hides and leaves alone the
    /// ones made before it. Every proof here checks itself.
    #[test]
    fn every_blinding_value_is_used() {
        let prover = prover(9).unwrap();
        let w = witness();
        let base = prover.prove_blinded(&w, &blinding(), &|_| {}).unwrap();
        // the order in which the prover commits
        let commitments = |p: &Proof| [p.commitment, p.lro[0], p.lro[1], p.lro[2], p.z, p.h[0]];
        type Change = (usize, fn(&mut Blinding));
        let changes: [Change; 11] = [
            (0, |b| b.commitment[0] += Fr::one()),
            (0, |b| b.commitment[1] += Fr::one()),
            (1, |b| b.lro[0][0] += Fr::one()),
            (1, |b| b.lro[0][1] += Fr::one()),
            (2, |b| b.lro[1][0] += Fr::one()),
            (2, |b| b.lro[1][1] += Fr::one()),
            (3, |b| b.lro[2][0] += Fr::one()),
            (3, |b| b.lro[2][1] += Fr::one()),
            (4, |b| b.z[0] += Fr::one()),
            (4, |b| b.z[2] += Fr::one()),
            (5, |b| b.quotient[0] += Fr::one()),
        ];
        for (i, (hidden, change)) in changes.iter().enumerate() {
            let mut blind = blinding();
            change(&mut blind);
            let p = commitments(&prover.prove_blinded(&w, &blind, &|_| {}).unwrap());
            let b = commitments(&base);
            assert_ne!(p[*hidden], b[*hidden], "change {i}");
            assert_eq!(p[..*hidden], b[..*hidden], "change {i}");
            // the independent wire columns
            if (1..=3).contains(hidden) {
                for j in (1..=3).filter(|j| j != hidden) {
                    assert_eq!(p[j], b[j], "change {i}");
                }
            }
        }
        let mut blind = blinding();
        blind.quotient[1] += Fr::one();
        let p = prover.prove_blinded(&w, &blind, &|_| {}).unwrap();
        assert_eq!((p.lro, p.z, p.commitment), (base.lro, base.z, base.commitment));
        assert_eq!(p.h[0], base.h[0]);
        assert!(p.h[1] != base.h[1] && p.h[2] != base.h[2]);
    }

    #[test]
    fn wrong_witness_is_refused() {
        let prover = prover(6).unwrap();
        let mut w = witness();
        w[PUBLIC as usize] = Fr::from(2u64); // not a bit
        assert!(prover.prove(&w, &|_| {}).is_err());
        assert!(prover.prove(&w[1..], &|_| {}).is_err());
        assert!(prover.prove(&[], &|_| {}).is_err());
    }
}
