//! The prover key: everything derived from the circuit and the trusted setup.
//!
//! `gnark.rs` builds it from gnark's constraint system and proving key:
//!
//! ```text
//! "QBTCPRV2"
//! u32 little endian: public, secret, internal wires, constraints, log2(domain),
//!     coefficients, program words, committed, commitment index, circuit bytes
//! G1, x and y in 32 big-endian bytes: S1 S2 S3 Ql Qr Qm Qo Qk Qcp, KZG [1],
//!     [tau^i] for i = 0, 1, 2, n, n + 1, n + 2
//! G2, x.c0 x.c1 y.c0 y.c1 likewise: KZG [1], [tau]
//! circuit, compressed with DEFLATE: coefficients (32 bytes, little endian),
//!     committed constraint indices (u32), solver program (u32, see solver.rs)
//! SRS in Lagrange form: n points in gnark's 32-byte compressed encoding
//! ```
//!
//! The key is public, but its contents must be right: a manipulated key cannot
//! make a false claim verify, yet it could make proofs reveal the witness. An
//! application must pin the SHA-256 of the key it expects and pass it to
//! [`Loader::finish`].

use crate::msm::Aff;
use crate::mul::{add, canonical, from_ark, mul2, sub, to_int2, Field4, V, W, ZERO};
use crate::par::{ranges, Ptr};
use ark_bn254::{Fq, Fq2, FqConfig as Q, Fr, FrConfig, G1Affine, G2Affine};
use ark_ff::{BigInt, MontConfig, PrimeField};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) const MAGIC: &[u8; 8] = b"QBTCPRV2";
pub(crate) const COUNTS: usize = 10;
const G1_POINTS: usize = 16;
/// Bytes before the circuit.
const HEADER: usize = 8 + 4 * COUNTS + 64 * G1_POINTS + 2 * 128;

/// Commitments of the verifying key.
#[derive(Clone)]
pub struct VerifyingKey {
    pub s: [G1Affine; 3],
    pub ql: G1Affine,
    pub qr: G1Affine,
    pub qm: G1Affine,
    pub qo: G1Affine,
    pub qk: G1Affine,
    pub qcp: G1Affine,
    pub g1: G1Affine,
    pub g2: [G2Affine; 2],
}

pub struct Key {
    pub public: usize,
    pub secret: usize,
    /// All wires: public, secret, internal.
    pub wires: usize,
    pub constraints: usize,
    pub log_n: u32,
    pub commitment_index: usize,
    pub vk: VerifyingKey,
    pub(crate) coefficients: Vec<W>,
    pub(crate) committed: Vec<u32>,
    pub(crate) program: Vec<u32>,
    /// `[tau^i]` for i < 3, and for n <= i < n + 3.
    pub(crate) low: [G1Affine; 3],
    pub(crate) high: [G1Affine; 3],
    /// `[L_i(tau)]` for every row of the domain.
    pub(crate) lagrange: Vec<Aff>,
}

impl Key {
    pub fn n(&self) -> usize {
        1 << self.log_n
    }
    /// Rows in use: public inputs, then constraints.
    pub fn rows(&self) -> usize {
        self.public + self.constraints
    }
    pub fn coefficients(&self) -> &[W] {
        &self.coefficients
    }
    pub fn committed(&self) -> &[u32] {
        &self.committed
    }
    pub fn program(&self) -> &[u32] {
        &self.program
    }
    pub fn lagrange(&self) -> &[Aff] {
        &self.lagrange
    }

    pub(crate) fn check(&self) -> Result<(), String> {
        let ok = (3..=28).contains(&self.log_n)
            && self.public > 0
            && self.rows() <= self.n()
            && self.commitment_index < self.constraints
            && self.coefficients.len() > COEFF_MINUS_ONE as usize
            && self.lagrange.len() == self.n()
            && self.committed.iter().all(|&c| (c as usize) < self.constraints)
            // the two rows that blind the committed values: distinct, and
            // holding no committed value
            && self.commitment_index + 1 < self.constraints
            && self.committed.iter().all(|&c| c as usize != self.commitment_index && c as usize + 1 != self.constraints);
        ok.then_some(()).ok_or("prover key is inconsistent".into())
    }

    /// Reads a key file. Compare `sha256` of a key from elsewhere.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn read(path: &std::path::Path, sha256: Option<[u8; 32]>) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut loader = Loader::new(bytes.len());
        loader.bytes_mut().copy_from_slice(&bytes);
        drop(bytes);
        loader.advance(loader.len())?;
        loader.finish(sha256)
    }
}

/// Decodes a key while it arrives: write the bytes into place and report
/// progress with [`Loader::advance`], so that most of the work is done by the
/// time a download ends.
pub struct Loader {
    buf: Vec<u8>,
    arrived: usize,
    hashed: usize,
    hash: Sha256,
    header: Option<Header>,
    lagrange: Vec<Aff>,
}

struct Header {
    counts: [usize; COUNTS],
    /// Where the points start.
    points: usize,
}

/// Points decoded at a time.
const BLOCK: usize = 1 << 15;

impl Loader {
    pub fn new(len: usize) -> Self {
        Self { buf: vec![0; len], arrived: 0, hashed: 0, hash: Sha256::new(), header: None, lagrange: Vec::new() }
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    /// Tells how many bytes are in place by now, and decodes what it can.
    pub fn advance(&mut self, arrived: usize) -> Result<(), String> {
        if arrived < self.arrived || arrived > self.buf.len() {
            return Err("wrong key length".into());
        }
        self.arrived = arrived;
        if self.header.is_none() && arrived >= HEADER {
            if &self.buf[..8] != MAGIC {
                return Err("not a qbtc prover key".into());
            }
            let counts: [usize; COUNTS] =
                std::array::from_fn(|i| u32::from_le_bytes(self.buf[8 + 4 * i..][..4].try_into().unwrap()) as usize);
            let (log_n, circuit) = (counts[4], counts[9]);
            let points = HEADER + circuit;
            if !(3..=28).contains(&log_n) || self.buf.len() != points + (32 << log_n) {
                return Err("prover key has the wrong length".into());
            }
            self.lagrange.reserve_exact(1 << log_n);
            self.header = Some(Header { counts, points });
        }
        if let Some(h) = &self.header {
            let ready = arrived.saturating_sub(h.points) / 32;
            let total = 1 << h.counts[4];
            while self.lagrange.len() < ready && (ready - self.lagrange.len() >= BLOCK || ready == total) {
                let at = self.lagrange.len();
                let count = (ready - at).min(BLOCK);
                decompress(&self.buf[h.points + 32 * at..][..32 * count], &mut self.lagrange)?;
            }
        }
        // the hash is sequential; spread it over the calls
        self.hash.update(&self.buf[self.hashed..arrived]);
        self.hashed = arrived;
        Ok(())
    }

    /// The key, once all bytes arrived. Fails if the SHA-256 differs from the
    /// expected one.
    pub fn finish(self, sha256: Option<[u8; 32]>) -> Result<Key, String> {
        let Some(Header { counts, points }) = self.header.filter(|_| self.arrived == self.buf.len()) else {
            return Err("prover key is incomplete".into());
        };
        let hash: [u8; 32] = self.hash.finalize().into();
        if sha256.is_some_and(|want| want != hash) {
            return Err("prover key does not have the expected SHA-256".into());
        }
        let [public, secret, internal, constraints, log_n, n_coeffs, n_program, n_committed, commitment_index, _] =
            counts;

        let field = |i: usize| -> Result<Fq, String> {
            let b = &self.buf[8 + 4 * COUNTS + 32 * i..][..32];
            Fq::from_bigint(BigInt(words_be(b))).ok_or("coordinate is not reduced".into())
        };
        let off_curve = || "key point is not on the curve".to_string();
        let g1 = |i: usize| -> Result<G1Affine, String> {
            let p = G1Affine::new_unchecked(field(2 * i)?, field(2 * i + 1)?);
            p.is_on_curve().then_some(p).ok_or_else(off_curve)
        };
        let g2 = |i: usize| -> Result<G2Affine, String> {
            let at = 2 * G1_POINTS + 4 * i;
            let p =
                G2Affine::new_unchecked(Fq2::new(field(at)?, field(at + 1)?), Fq2::new(field(at + 2)?, field(at + 3)?));
            (p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()).then_some(p).ok_or_else(off_curve)
        };
        let vk = VerifyingKey {
            s: [g1(0)?, g1(1)?, g1(2)?],
            ql: g1(3)?,
            qr: g1(4)?,
            qm: g1(5)?,
            qo: g1(6)?,
            qk: g1(7)?,
            qcp: g1(8)?,
            g1: g1(9)?,
            g2: [g2(0)?, g2(1)?],
        };

        let size = 32 * n_coeffs + 4 * (n_committed + n_program);
        let mut circuit = Vec::with_capacity(size);
        // read one byte more than expected to notice a longer stream
        flate2::read::DeflateDecoder::new(&self.buf[HEADER..points])
            .take(size as u64 + 1)
            .read_to_end(&mut circuit)
            .map_err(|e| format!("circuit does not decompress: {e}"))?;
        if circuit.len() != size {
            return Err("circuit has the wrong size".into());
        }
        let (coefficients, ids) = circuit.split_at(32 * n_coeffs);
        let coefficients = coefficients
            .chunks_exact(32)
            .map(|b| {
                let w = std::array::from_fn(|i| u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap()));
                Fr::from_bigint(BigInt(w)).map(|v| from_ark(&v)).ok_or("coefficient is not reduced")
            })
            .collect::<Result<_, _>>()?;
        let mut ids = ids.chunks_exact(4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        let key = Key {
            public,
            secret,
            wires: public + secret + internal,
            constraints,
            log_n: log_n as u32,
            commitment_index,
            vk,
            coefficients,
            committed: ids.by_ref().take(n_committed).collect(),
            program: ids.collect(),
            low: [g1(10)?, g1(11)?, g1(12)?],
            high: [g1(13)?, g1(14)?, g1(15)?],
            lagrange: self.lagrange,
        };
        key.check()?;
        Ok(key)
    }
}

/// Words of a 32-byte big-endian number, least significant first.
fn words_be(b: &[u8]) -> W {
    std::array::from_fn(|i| u64::from_be_bytes(b[24 - 8 * i..32 - 8 * i].try_into().unwrap()))
}

/// Appends points from gnark's compressed encoding: x, with the two top bits
/// telling which of the two y it is.
fn decompress(bytes: &[u8], out: &mut Vec<Aff>) -> Result<(), String> {
    let count = bytes.len() / 32;
    let start = out.len();
    out.reserve(count);
    let p = Ptr::new(out.as_mut_ptr());
    let ok = AtomicBool::new(true);
    let half = {
        let m = Q::MODULUS.0; // (p - 1) / 2
        [(m[0] >> 1) | (m[1] << 63), (m[1] >> 1) | (m[2] << 63), (m[2] >> 1) | (m[3] << 63), m[3] >> 1]
    };
    let r2 = Q::R2.0;
    let three = from_ark(&Fq::from(3u64));
    let greater = |a: &W, b: &W| a.iter().rev().cmp(b.iter().rev()).is_gt();
    ranges(count, |r| {
        for i in r.clone().step_by(2) {
            // the last point may be its own partner
            let j = (i + 1).min(r.end - 1);
            let read = |k: usize| {
                let mut x = words_be(&bytes[32 * k..][..32]);
                let flags = x[3] >> 62;
                x[3] &= u64::MAX >> 2;
                (x, flags)
            };
            let ((x0, f0), (x1, f1)) = (read(i), read(j));
            let (x0, x1) = mul2::<Q>(&x0, &x1, &r2, &r2);
            let (s0, s1) = mul2::<Q>(&x0, &x1, &x0, &x1);
            let (c0, c1) = mul2::<Q>(&s0, &s1, &x0, &x1);
            let (c0, c1) = (add::<Q>(&c0, &three), add::<Q>(&c1, &three));
            let (y0, y1) = square_root(&c0, &c1);
            let (t0, t1) = mul2::<Q>(&y0, &y1, &y0, &y1);
            let (n0, n1) = to_int2::<Q>(&y0, &y1);
            for (k, x, y, c, t, n, f) in [(i, x0, y0, c0, t0, n0, f0), (j, x1, y1, c1, t1, n1, f1)] {
                // 0b10: the smaller y, 0b11: the larger one
                if f < 2 || canonical::<Q>(&t) != canonical::<Q>(&c) {
                    ok.store(false, Ordering::Relaxed);
                }
                let y = if greater(&n, &half) == (f == 3) { y } else { sub::<Q>(&ZERO, &y) };
                let point = Aff { x: canonical::<Q>(&x), y: canonical::<Q>(&y) };
                // SAFETY: room was reserved, ranges are disjoint.
                unsafe { p.add(start + k).write(point) };
            }
        }
    });
    if !ok.into_inner() {
        return Err("SRS point is not on the curve".into());
    }
    // SAFETY: all `count` points were written.
    unsafe { out.set_len(start + count) };
    Ok(())
}

/// Square roots for p = 3 mod 4: a^((p + 1) / 4), wrong if a is not a square.
fn square_root(a: &W, b: &W) -> (W, W) {
    const E: W = {
        let p = <Q as Field4>::P;
        // (p + 1) / 4 = floor(p / 4) + 1 for p = 3 mod 4
        let q = [(p[0] >> 2) | (p[1] << 62), (p[1] >> 2) | (p[2] << 62), (p[2] >> 2) | (p[3] << 62), p[3] >> 2];
        [q[0] + 1, q[1], q[2], q[3]]
    };
    let x = V::<Q>::load(a, b);
    let mut table = [x; 15];
    for i in 1..15 {
        table[i] = table[i - 1].mul(&x);
    }
    let digit = |i: usize| (E[i / 16] >> (4 * (i % 16)) & 15) as usize;
    // 252 bits: the top digit is the 63rd
    let mut acc = table[digit(62) - 1];
    for i in (0..62).rev() {
        for _ in 0..4 {
            acc = acc.mul(&acc);
        }
        if digit(i) != 0 {
            acc = acc.mul(&table[digit(i) - 1]);
        }
    }
    acc.reduce::<1>().pack()
}

/// Coefficient ids gnark reserves.
pub const COEFF_ZERO: u32 = 0;
pub const COEFF_ONE: u32 = 1;
pub const COEFF_TWO: u32 = 2;
pub const COEFF_MINUS_ONE: u32 = 3;

pub(crate) fn fr(w: &W) -> Fr {
    crate::mul::to_ark::<FrConfig>(w)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transcript::g1_compressed;
    use ark_ec::{AffineRepr, CurveGroup};

    #[test]
    fn decompression_inverts_compression() {
        assert!(Q::MODULUS.0[0] % 4 == 3 && Q::MODULUS.0[3] >> 60 == 3);
        let g = G1Affine::generator();
        for count in [1, 2, 7, 3001] {
            let points: Vec<G1Affine> = (1..=count).map(|i| (g * Fr::from(i as u64 * 7919)).into_affine()).collect();
            let bytes: Vec<u8> = points.iter().flat_map(g1_compressed).collect();
            let mut out = Vec::new();
            decompress(&bytes, &mut out).unwrap();
            assert!(out.iter().zip(&points).all(|(a, b)| a.to_ark() == *b) && out.len() == points.len());

            let mut bad = bytes.clone();
            bad[0] &= 0x3f; // no flags
            assert!(decompress(&bad, &mut Vec::new()).is_err());
            // some x nearby is not on the curve
            assert!((0..20).any(|d| {
                let mut bad = bytes.clone();
                bad[31] = bad[31].wrapping_add(d);
                decompress(&bad, &mut Vec::new()).is_err()
            }));
        }
    }
}
