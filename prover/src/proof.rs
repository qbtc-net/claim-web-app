//! The proof, its gnark encoding, and a verifier.

use crate::key::{Key, VerifyingKey};
use crate::transcript::{fr_bytes, g1_compressed, hash_commitment, Transcript};
use ark_bn254::{Bn254, Fr, G1Affine, G1Projective};
use ark_ec::{pairing::Pairing, CurveGroup};
use ark_ff::{AdditiveGroup, Field, One, PrimeField, Zero};

/// Coset shift of the permutation argument, gnark's multiplicative generator.
pub const SHIFT: u64 = 5;

#[derive(Clone, Debug)]
pub struct Proof {
    pub lro: [G1Affine; 3],
    pub z: G1Affine,
    pub h: [G1Affine; 3],
    /// Opening at zeta of the linearised polynomial, L, R, O, S1, S2 and Qcp.
    pub batch: G1Affine,
    pub values: [Fr; 7],
    /// Opening of Z at omega * zeta.
    pub z_shifted: G1Affine,
    pub z_shifted_value: Fr,
    pub commitment: G1Affine,
}

/// Challenges derived from the proof and the public inputs.
pub struct Challenges {
    pub gamma: Fr,
    pub beta: Fr,
    pub alpha: Fr,
    pub zeta: Fr,
}

pub fn gamma_beta(t: &mut Transcript, vk: &VerifyingKey, public: &[Fr], lro: &[G1Affine; 3]) -> (Fr, Fr) {
    for p in vk.s.iter().chain([&vk.ql, &vk.qr, &vk.qm, &vk.qo, &vk.qk, &vk.qcp]) {
        t.g1(p);
    }
    public.iter().for_each(|v| t.fr(v));
    lro.iter().for_each(|p| t.g1(p));
    (t.challenge("gamma"), t.challenge("beta"))
}

pub fn alpha(t: &mut Transcript, commitment: &G1Affine, z: &G1Affine) -> Fr {
    t.g1(commitment);
    t.g1(z);
    t.challenge("alpha")
}

pub fn zeta(t: &mut Transcript, h: &[G1Affine; 3]) -> Fr {
    h.iter().for_each(|p| t.g1(p));
    t.challenge("zeta")
}

/// Coefficients of the linearised polynomial.
pub struct Linear {
    pub s3: Fr,
    pub z: Fr,
    pub ql: Fr,
    pub qr: Fr,
    pub qm: Fr,
    pub qo: Fr,
    pub pi: Fr,
    pub h: [Fr; 3],
}

/// `values` are the openings of (unused), L, R, O, S1, S2, Qcp at zeta.
pub fn linear(c: &Challenges, n: usize, values: &[Fr; 7], z_shifted: Fr) -> Linear {
    let [_, l, r, o, s1, s2, qcp] = *values;
    let (a, b, g, x) = (c.alpha, c.beta, c.gamma, c.zeta);
    let u = Fr::from(SHIFT);
    let xn = x.pow([n as u64]);
    let zh = xn - Fr::one();
    let lagrange0 = zh / (Fr::from(n as u64) * (x - Fr::one()));
    let x2 = xn * x * x;
    Linear {
        s3: a * (l + b * s1 + g) * (r + b * s2 + g) * b * z_shifted,
        z: a * a * lagrange0 - a * (l + b * x + g) * (r + b * u * x + g) * (o + b * u * u * x + g),
        ql: l,
        qr: r,
        qm: l * r,
        qo: o,
        pi: qcp,
        h: [-zh, -zh * x2, -zh * x2 * x2],
    }
}

/// The digest of the linearised polynomial follows from known commitments.
pub fn linear_digest(
    lin: &Linear,
    vk: &VerifyingKey,
    commitment: &G1Affine,
    z: &G1Affine,
    h: &[G1Affine; 3],
) -> G1Affine {
    (vk.s[2] * lin.s3
        + *z * lin.z
        + vk.ql * lin.ql
        + vk.qr * lin.qr
        + vk.qm * lin.qm
        + vk.qo * lin.qo
        + vk.qk
        + *commitment * lin.pi
        + h[0] * lin.h[0]
        + h[1] * lin.h[1]
        + h[2] * lin.h[2])
        .into_affine()
}

/// Challenge that folds the seven openings at zeta.
pub fn folding(zeta: Fr, digests: &[G1Affine; 7], values: &[Fr; 7], z_shifted: Fr) -> Fr {
    let mut t = Transcript::default();
    t.fr(&zeta);
    digests.iter().for_each(|d| t.g1(d));
    values.iter().for_each(|v| t.fr(v));
    t.fr(&z_shifted);
    t.challenge("gamma")
}

impl Proof {
    /// The encoding of gnark's `Proof.WriteTo`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(584);
        for p in self.lro.iter().chain([&self.z]).chain(&self.h).chain([&self.batch]) {
            b.extend(g1_compressed(p));
        }
        b.extend((self.values.len() as u32).to_be_bytes());
        self.values.iter().for_each(|v| b.extend(fr_bytes(v)));
        b.extend(g1_compressed(&self.z_shifted));
        b.extend(fr_bytes(&self.z_shifted_value));
        b.extend(1u32.to_be_bytes());
        b.extend(g1_compressed(&self.commitment));
        b
    }

    /// Checks the proof the way gnark does. The prover runs this on its own
    /// output; the verifier that counts is the chain's.
    pub fn verify(&self, key: &Key, public: &[Fr]) -> Result<(), &'static str> {
        let vk = &key.vk;
        let n = key.n();
        if public.len() != key.public {
            return Err("wrong number of public inputs");
        }
        let points = self.lro.iter().chain(&self.h).chain([&self.z, &self.batch, &self.z_shifted, &self.commitment]);
        if points.into_iter().any(|p| !p.is_on_curve()) {
            return Err("point is not on the curve");
        }
        let mut t = Transcript::default();
        let (gamma, beta) = gamma_beta(&mut t, vk, public, &self.lro);
        let alpha = alpha(&mut t, &self.commitment, &self.z);
        let zeta = zeta(&mut t, &self.h);
        let c = Challenges { gamma, beta, alpha, zeta };

        let omega = crate::fft::root_of_unity(key.log_n);
        let zh = zeta.pow([n as u64]) - Fr::one();
        // L_i(zeta) = zh * w^i / (n * (zeta - w^i))
        let lagrange = |i: usize| -> Option<Fr> {
            let w = omega.pow([i as u64]);
            Some(zh * w * (Fr::from(n as u64) * (zeta - w)).inverse()?)
        };
        let mut pi = Fr::ZERO;
        for (i, v) in public.iter().enumerate() {
            pi += *v * lagrange(i).ok_or("zeta is in the domain")?;
        }
        pi += hash_commitment(&self.commitment)
            * lagrange(key.public + key.commitment_index).ok_or("zeta is in the domain")?;

        let [lin_value, l, r, o, s1, s2, _] = self.values;
        let perm = alpha * (l + beta * s1 + gamma) * (r + beta * s2 + gamma) * (o + gamma) * self.z_shifted_value;
        if lin_value != -(pi - alpha * alpha * lagrange(0).ok_or("zeta is in the domain")? + perm) {
            return Err("algebraic relation does not hold");
        }

        let lin = linear(&c, n, &self.values, self.z_shifted_value);
        let digest = linear_digest(&lin, vk, &self.commitment, &self.z, &self.h);
        let digests = [digest, self.lro[0], self.lro[1], self.lro[2], vk.s[0], vk.s[1], vk.qcp];
        let v = folding(zeta, &digests, &self.values, self.z_shifted_value);
        let (mut folded, mut value, mut pow) = (G1Projective::ZERO, Fr::ZERO, Fr::one());
        for (d, e) in digests.iter().zip(&self.values) {
            folded += *d * pow;
            value += pow * e;
            pow *= v;
        }
        // Check both openings with one pairing, weighted by a hash of everything.
        let mut w = Transcript::default();
        [self.batch, self.z_shifted, folded.into_affine()].iter().for_each(|p| w.g1(p));
        w.fr(&self.z_shifted_value);
        let w = w.challenge("weight");
        let quotients = self.batch + self.z_shifted * w;
        let left = folded + self.z * w - vk.g1 * (value + w * self.z_shifted_value)
            + self.batch * zeta
            + self.z_shifted * (w * zeta * omega);
        let check = Bn254::multi_pairing([left.into_affine(), (-quotients).into_affine()], vk.g2);
        if check.is_zero() {
            Ok(())
        } else {
            Err("opening proof does not verify")
        }
    }
}

pub(crate) fn random_fr() -> Result<Fr, String> {
    let mut b = [0u8; 64];
    getrandom::getrandom(&mut b).map_err(|e| format!("no randomness: {e}"))?;
    Ok(Fr::from_le_bytes_mod_order(&b))
}
