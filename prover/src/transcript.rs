//! gnark's Fiat-Shamir transcript and hash-to-field, both on SHA-256.

use ark_bn254::{Fr, G1Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use sha2::{Digest, Sha256};

pub fn fr_bytes(v: &Fr) -> [u8; 32] {
    v.into_bigint().to_bytes_be().try_into().unwrap()
}

/// gnark-crypto's uncompressed encoding: x, y big endian.
pub fn g1_bytes(p: &G1Affine) -> [u8; 64] {
    let mut out = [0; 64];
    match p.xy() {
        Some((x, y)) => {
            out[..32].copy_from_slice(&x.into_bigint().to_bytes_be());
            out[32..].copy_from_slice(&y.into_bigint().to_bytes_be());
        }
        None => out[0] = 0b01 << 6,
    }
    out
}

/// gnark-crypto's compressed encoding: x with the sign of y in the top bits.
pub fn g1_compressed(p: &G1Affine) -> [u8; 32] {
    let Some((x, y)) = p.xy() else {
        let mut out = [0; 32];
        out[0] = 0b01 << 6;
        return out;
    };
    let mut out: [u8; 32] = x.into_bigint().to_bytes_be().try_into().unwrap();
    out[0] |= if y.into_bigint() > (-y).into_bigint() { 0b11 << 6 } else { 0b10 << 6 };
    out
}

/// Challenges are H(name || previous challenge || bound values).
#[derive(Default)]
pub struct Transcript {
    previous: Option<[u8; 32]>,
    bound: Vec<u8>,
}

impl Transcript {
    pub fn g1(&mut self, p: &G1Affine) {
        self.bound.extend(g1_bytes(p));
    }
    pub fn fr(&mut self, v: &Fr) {
        self.bound.extend(fr_bytes(v));
    }
    pub fn challenge(&mut self, name: &str) -> Fr {
        let mut h = Sha256::new();
        h.update(name);
        if let Some(p) = self.previous {
            h.update(p);
        }
        h.update(&self.bound);
        self.bound.clear();
        let d: [u8; 32] = h.finalize().into();
        self.previous = Some(d);
        Fr::from_be_bytes_mod_order(&d)
    }
}

/// The value of the commitment wire: RFC 9380 expand_message_xmd of the
/// commitment, 48 bytes reduced mod r.
pub fn hash_commitment(p: &G1Affine) -> Fr {
    const DST: &[u8] = b"BSB22-Plonk\x0b";
    let sha = |parts: &[&[u8]]| -> [u8; 32] {
        let mut h = Sha256::new();
        parts.iter().for_each(|p| h.update(p));
        h.finalize().into()
    };
    let b0 = sha(&[&[0; 64], &g1_bytes(p), &[0, 48, 0], DST]);
    let b1 = sha(&[&b0, &[1], DST]);
    let x: [u8; 32] = std::array::from_fn(|i| b0[i] ^ b1[i]);
    let b2 = sha(&[&x, &[2], DST]);
    Fr::from_be_bytes_mod_order(&[&b1[..], &b2[..16]].concat())
}
