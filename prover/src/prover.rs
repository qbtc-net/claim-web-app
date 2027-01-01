//! PLONK prover producing proofs for gnark's BN254 verifier.
//!
//! The protocol, and so the proof, is gnark's. The way there differs in a few
//! places that save work:
//!
//! - the quotient is evaluated on 3 cosets of size n, not 4. It has 3n + 6
//!   coefficients; the last 6 follow from the leading coefficients of its factors;
//! - the gate constraints make up a part of the quotient with 2n + 2 coefficients,
//!   so their 7 polynomials are evaluated on 2 of the 3 cosets;
//! - every polynomial is interpolated once, not once per coset;
//! - the commitment to the linearised polynomial is combined from commitments
//!   that are known already, which saves a full-size multi-scalar multiplication;
//! - every commitment uses the SRS in Lagrange form, if need be after an FFT, so
//!   the key holds n setup points and not 2n.

use crate::fft::{bit_reverse, evaluate, Domain, Twiddles};
use crate::key::Key;
use crate::msm::msm;
use crate::mul::{add, from_ark, mul, mul2, sub, to_ark, W, ZERO};
use crate::par::{map_ranges, ranges, Ptr};
use crate::proof::*;
use crate::solver::{for_each_row, solve};
use crate::transcript::{hash_commitment, Transcript};
use ark_bn254::{Fr, FrConfig as C, G1Affine, G1Projective};
use ark_ec::CurveGroup;
use ark_ff::{AdditiveGroup, Field, One};

/// Everything that does not depend on the witness.
pub struct Prover {
    key: Key,
    domain: Domain,
    /// Wires of each constraint.
    wires: Vec<[u32; 3]>,
    /// For position i of L|R|O, the position holding the same wire before it.
    permutation: Vec<u32>,
    // circuit polynomials, by coefficients
    ql: Vec<W>,
    qr: Vec<W>,
    qm: Vec<W>,
    qo: Vec<W>,
    qk: Vec<W>,
    qcp: Vec<W>,
    s: [Vec<W>; 3],
}

/// Receives the name of each step as it starts.
pub type Progress<'a> = &'a dyn Fn(&'static str);

/// Every random value of a proof; with them fixed, proving is deterministic.
/// They are what hides the witness, as in gnark with its
/// `WithStatisticalZeroKnowledge` option:
///
/// - L, R and O get b(X) (X^n - 1) with b of degree 1: each is opened once;
/// - Z gets one with b of degree 2: it is opened at zeta and at omega zeta;
/// - the committed values get two random values on rows where Qcp is zero;
/// - the quotient's three parts get r0 X^(n+2) - r0 and r1 X^(n+2) - r1 across
///   their seams, so that their commitments are random too.
#[derive(Clone)]
pub(crate) struct Blinding {
    pub lro: [[Fr; 2]; 3],
    pub z: [Fr; 3],
    pub commitment: [Fr; 2],
    pub quotient: [Fr; 2],
}

impl Blinding {
    pub fn random() -> Result<Self, String> {
        let r = || random_fr();
        Ok(Self {
            lro: [[r()?, r()?], [r()?, r()?], [r()?, r()?]],
            z: [r()?, r()?, r()?],
            commitment: [r()?, r()?],
            quotient: [r()?, r()?],
        })
    }
}

/// Applies `f(i, &mut a[i], &mut a[i + 1])` to pairs, in parallel.
fn pairs(a: &mut [W], f: impl Fn(usize, &mut W, &mut W) + Sync + Send) {
    assert!(a.len().is_multiple_of(2));
    let p = Ptr::new(a.as_mut_ptr());
    ranges(a.len(), |r| {
        for i in r.step_by(2) {
            // SAFETY: disjoint pairs within bounds.
            unsafe { f(i, p.at(i), p.at(i + 1)) };
        }
    });
}

/// a[i] = a[i] * b[i]
fn mul_assign(a: &mut [W], b: &[W]) {
    pairs(a, |i, x, y| (*x, *y) = mul2::<C>(x, y, &b[i], &b[i + 1]));
}

/// a[i] += b[i] * c[i]
fn add_product(a: &mut [W], b: &[W], c: &[W]) {
    pairs(a, |i, x, y| {
        let (p, q) = mul2::<C>(&b[i], &b[i + 1], &c[i], &c[i + 1]);
        (*x, *y) = (add::<C>(x, &p), add::<C>(y, &q));
    });
}

/// a[i] += b[i] * k
fn add_scaled(a: &mut [W], b: &[W], k: &Fr) {
    let k = from_ark(k);
    pairs(&mut a[..b.len() & !1], |i, x, y| {
        let (p, q) = mul2::<C>(&b[i], &b[i + 1], &k, &k);
        (*x, *y) = (add::<C>(x, &p), add::<C>(y, &q));
    });
    if b.len() % 2 == 1 {
        let i = b.len() - 1;
        a[i] = add::<C>(&a[i], &mul::<C>(&b[i], &k));
    }
}

fn add_to(a: &mut W, v: Fr) {
    *a = add::<C>(a, &from_ark(&v));
}

impl Prover {
    pub fn new(key: Key) -> Result<Self, String> {
        let n = key.n();
        let domain = Domain::new(key.log_n);
        let public = key.public;
        let mut wires = Vec::with_capacity(key.constraints);
        let zero = || vec![ZERO; n];
        let (mut ql, mut qr, mut qm, mut qo, mut qk, mut qcp) = (zero(), zero(), zero(), zero(), zero(), zero());
        // public rows: -1 * input + Qk = 0, with Qk filled in per proof
        ql[..public].fill(from_ark(&-Fr::one()));
        let q = key.coefficients();
        for_each_row(&key, |i, r| {
            let at = public + i;
            ql[at] = q[r.ql as usize];
            qr[at] = q[r.qr as usize];
            qm[at] = q[r.qm as usize];
            qo[at] = q[r.qo as usize];
            qk[at] = q[r.qk as usize];
            wires.push(r.wires);
        })?;
        for &c in key.committed() {
            qcp[public + c as usize] = from_ark(&Fr::one());
        }

        let permutation = permutation(&key, &wires);
        // S maps position j*n + i to u^j w^i of the position it points to
        let mut powers = zero();
        let w = from_ark(&domain.omega);
        let p = Ptr::new(powers.as_mut_ptr());
        ranges(n, |r| {
            let mut x = from_ark(&domain.omega.pow([r.start as u64]));
            for i in r {
                unsafe { p.add(i).write(x) };
                x = mul::<C>(&x, &w);
            }
        });
        let u = Fr::from(SHIFT);
        let shifts = [Fr::one(), u, u * u].map(|s| from_ark(&s));
        let mut s = [zero(), zero(), zero()];
        for (j, s) in s.iter_mut().enumerate() {
            let perm = &permutation[j * n..(j + 1) * n];
            pairs(s, |i, x, y| {
                let (a, b) = (perm[i] as usize, perm[i + 1] as usize);
                (*x, *y) = mul2::<C>(&powers[a % n], &powers[b % n], &shifts[a / n], &shifts[b / n]);
            });
        }
        drop(powers);
        for p in [&mut ql, &mut qr, &mut qm, &mut qo, &mut qk, &mut qcp].into_iter().chain(&mut s) {
            domain.interpolate(p);
        }
        Ok(Self { key, domain, wires, permutation, ql, qr, qm, qo, qk, qcp, s })
    }

    pub fn key(&self) -> &Key {
        &self.key
    }

    /// S1, S2, S3, Ql, Qr, Qm, Qo, Qk and Qcp by coefficients.
    pub(crate) fn circuit_polynomials(&self) -> [&[W]; 9] {
        [&self.s[0], &self.s[1], &self.s[2], &self.ql, &self.qr, &self.qm, &self.qo, &self.qk, &self.qcp]
    }

    pub(crate) fn verifying_key_mut(&mut self) -> &mut crate::key::VerifyingKey {
        &mut self.key.vk
    }

    /// Proves the statement for a full witness (public, then secret inputs).
    /// The proof is checked before it is returned.
    pub fn prove(&self, witness: &[Fr], progress: Progress) -> Result<Proof, String> {
        self.prove_blinded(witness, &Blinding::random()?, progress)
    }

    pub(crate) fn prove_blinded(&self, witness: &[Fr], blind: &Blinding, progress: Progress) -> Result<Proof, String> {
        let key = &self.key;
        let n = key.n();
        if witness.len() != key.public + key.secret {
            return Err(format!("witness has {} values, want {}", witness.len(), key.public + key.secret));
        }
        let public = &witness[..key.public];

        progress("witness");
        let mut committed = Vec::new();
        let mut commitment = G1Affine::default();
        let wires = solve(key, witness, |values| {
            if values.len() != key.committed().len() {
                return Err("wrong number of committed values".into());
            }
            committed = vec![ZERO; n];
            for (v, &c) in values.iter().zip(key.committed()) {
                committed[key.public + c as usize] = from_ark(v);
            }
            // rows where Qcp is zero: these two values blind the commitment
            committed[key.public + key.commitment_index] = from_ark(&blind.commitment[0]);
            committed[key.rows() - 1] = from_ark(&blind.commitment[1]);
            commitment = msm(key.lagrange(), &committed[..key.rows()]).into_affine();
            Ok(hash_commitment(&commitment))
        })?;
        let lro = self.columns(&wires);
        drop(wires);

        progress("commit to wires");
        let mut lro_digests = [G1Affine::default(); 3];
        for j in 0..3 {
            lro_digests[j] = self.commit_column(&lro[j], public[0], j == 0, &blind.lro[j]);
        }

        progress("permutation");
        let mut t = Transcript::default();
        let (gamma, beta) = gamma_beta(&mut t, &key.vk, public, &lro_digests);
        let mut z = self.grand_product(&lro, beta, gamma);
        let z_digest = (msm(key.lagrange(), &z) + self.blinding(&blind.z)).into_affine();
        self.domain.interpolate(&mut z);
        blind_coefficients(&mut z, n, &blind.z);
        let alpha = alpha(&mut t, &commitment, &z_digest);

        progress("interpolate");
        let mut lro = lro;
        for (p, b) in lro.iter_mut().zip(&blind.lro) {
            self.domain.interpolate(p);
            blind_coefficients(p, n, b);
        }
        let mut qk = vec![ZERO; n];
        for (q, v) in qk.iter_mut().zip(public) {
            *q = from_ark(v);
        }
        qk[key.public + key.commitment_index] = from_ark(&hash_commitment(&commitment));
        self.domain.interpolate(&mut qk);
        add_scaled(&mut qk, &self.qk, &Fr::one());
        self.domain.interpolate(&mut committed);
        let pi = committed;

        progress("quotient");
        let h = self.quotient(&lro, &z, &qk, &pi, alpha, beta, gamma);
        drop(qk);
        progress("commit to quotient");
        let parts: Vec<&[W]> = h.chunks_exact(n + 2).collect();
        // The parts are h[..n+2] + r0 X^(n+2), h[n+2..2n+4] - r0 + r1 X^(n+2)
        // and h[2n+4..] - r1; their sum with X^(n+2) and X^(2n+4) stays h.
        let [r0, r1] = blind.quotient;
        let (one, top) = (G1Projective::from(key.low[0]), G1Projective::from(key.high[2]));
        let h_digests = [
            self.commit(parts[0]) + top * r0,
            self.commit(parts[1]) - one * r0 + top * r1,
            self.commit(parts[2]) - one * r1,
        ];
        let h_digests = G1Projective::normalize_batch(&h_digests).try_into().expect("three points");
        let zeta = zeta(&mut t, &h_digests);

        progress("open");
        let c = Challenges { gamma, beta, alpha, zeta };
        let shifted = zeta * self.domain.omega;
        let z_shifted_value = evaluate(&z, shifted);
        let mut values = [
            Fr::ZERO,
            evaluate(&lro[0], zeta),
            evaluate(&lro[1], zeta),
            evaluate(&lro[2], zeta),
            evaluate(&self.s[0], zeta),
            evaluate(&self.s[1], zeta),
            evaluate(&self.qcp, zeta),
        ];
        let lin = linear(&c, n, &values, z_shifted_value);
        let mut folded = vec![ZERO; n + 3];
        add_scaled(&mut folded, &z, &lin.z);
        for (p, k) in [
            (&self.s[2], lin.s3),
            (&self.ql, lin.ql),
            (&self.qr, lin.qr),
            (&self.qm, lin.qm),
            (&self.qo, lin.qo),
            (&self.qk, Fr::one()),
            (&pi, lin.pi),
        ] {
            add_scaled(&mut folded, p, &k);
        }
        for (p, k) in parts.iter().zip(&lin.h) {
            add_scaled(&mut folded, p, k);
        }
        add_to(&mut folded[n + 2], lin.h[0] * r0 + lin.h[1] * r1);
        add_to(&mut folded[0], -(lin.h[1] * r0 + lin.h[2] * r1));
        drop(h);
        drop(pi);
        values[0] = evaluate(&folded, zeta);

        let vk = &key.vk;
        let lin_digest = linear_digest(&lin, vk, &commitment, &z_digest, &h_digests);
        let digests = [lin_digest, lro_digests[0], lro_digests[1], lro_digests[2], vk.s[0], vk.s[1], vk.qcp];
        let v = folding(zeta, &digests, &values, z_shifted_value);
        let mut pow = v;
        for p in [&lro[0], &lro[1], &lro[2], &self.s[0], &self.s[1], &self.qcp] {
            add_scaled(&mut folded, p, &pow);
            pow *= v;
        }
        drop(lro);
        divide_by_linear(&mut folded, zeta);
        let batch = self.commit(&folded[..n + 2]);
        drop(folded);
        divide_by_linear(&mut z, shifted);
        let z_shifted = self.commit(&z[..n + 2]);

        progress("check");
        let proof = Proof {
            lro: lro_digests,
            z: z_digest,
            h: h_digests,
            batch,
            values,
            z_shifted,
            z_shifted_value,
            commitment,
        };
        proof.verify(key, public).map_err(|e| format!("internal error, the proof is invalid: {e}"))?;
        Ok(proof)
    }

    /// Commits to a polynomial of up to n + 3 coefficients: X^n and above with
    /// the monomial points, the rest by its values on the domain.
    pub(crate) fn commit(&self, coefficients: &[W]) -> G1Affine {
        let n = self.key.n();
        let (low, high) = coefficients.split_at(n);
        let mut values = low.to_vec();
        self.domain.evaluate(&mut values);
        let mut sum = msm(self.key.lagrange(), &values);
        for (p, c) in self.key.high.iter().zip(high) {
            sum += *p * to_ark::<C>(c);
        }
        sum.into_affine()
    }

    /// Commitment to b(X) * (X^n - 1).
    fn blinding(&self, b: &[Fr]) -> G1Projective {
        assert!(b.len() <= 3);
        let points = self.key.high.iter().zip(&self.key.low);
        points.zip(b).map(|((h, l), b)| (G1Projective::from(*h) - l) * b).sum()
    }

    /// L, R and O. Unused rows, and R and O of public rows, hold wire 0.
    fn columns(&self, wires: &[Fr]) -> [Vec<W>; 3] {
        let (n, public) = (self.key.n(), self.key.public);
        let first = from_ark(&wires[0]);
        std::array::from_fn(|j| {
            let mut col = vec![first; n];
            if j == 0 {
                col[..public].iter_mut().zip(wires).for_each(|(c, w)| *c = from_ark(w));
            }
            let p = Ptr::new(col.as_mut_ptr());
            ranges(self.wires.len(), |r| {
                for i in r {
                    unsafe { *p.at(public + i) = from_ark(&wires[self.wires[i][j] as usize]) };
                }
            });
            col
        })
    }

    /// Commits to a wire column plus blinding. All Lagrange polynomials sum to
    /// 1, so subtracting wire 0 everywhere zeroes the unused rows and costs one
    /// scalar multiplication to undo.
    fn commit_column(&self, col: &[W], first: Fr, is_l: bool, blind: &[Fr]) -> G1Affine {
        let rows = self.key.rows();
        let skip = if is_l { 0 } else { self.key.public };
        let f = from_ark(&first);
        let mut d = vec![ZERO; rows - skip];
        let p = Ptr::new(d.as_mut_ptr());
        ranges(d.len(), |r| {
            for i in r {
                unsafe { *p.at(i) = sub::<C>(&col[skip + i], &f) };
            }
        });
        let sum = msm(&self.key.lagrange()[skip..], &d) + self.key.low[0] * first + self.blinding(blind);
        sum.into_affine()
    }

    /// Z in Lagrange form: Z(w^i) = prod_{k<i} num_k / den_k.
    fn grand_product(&self, lro: &[Vec<W>; 3], beta: Fr, gamma: Fr) -> Vec<W> {
        let n = self.key.n();
        let u = Fr::from(SHIFT);
        let omega = self.domain.omega;
        let g = from_ark(&gamma);
        let ids = [beta, beta * u, beta * u * u].map(|s| from_ark(&s));
        // beta * support[i] for every position is needed at permuted places too
        let mut support = vec![ZERO; n];
        let p = Ptr::new(support.as_mut_ptr());
        let w = from_ark(&omega);
        ranges(n, |r| {
            let mut x = from_ark(&omega.pow([r.start as u64]));
            for i in r {
                unsafe { p.add(i).write(x) };
                x = mul::<C>(&x, &w);
            }
        });
        // ratio[i] = num_i * (prefix of den) and den kept apart; each range is
        // inverted on its own, then ranges are chained.
        let mut z = vec![ZERO; n];
        let zp = Ptr::new(z.as_mut_ptr());
        let perm = &self.permutation;
        let parts = map_ranges(n, |r| {
            let len = r.len();
            let mut den = Vec::with_capacity(len);
            let one = from_ark(&Fr::one());
            let mut acc_den = one;
            let mut acc_num = one;
            for i in r.clone() {
                let x = &support[i];
                let q = |j: usize| perm[j * n + i] as usize;
                let (q0, q1, q2) = (q(0), q(1), q(2));
                let (n0, n1) = mul2::<C>(x, x, &ids[0], &ids[1]);
                let (n2, d0) = mul2::<C>(x, &support[q0 % n], &ids[2], &ids[q0 / n]);
                let (d1, d2) = mul2::<C>(&support[q1 % n], &support[q2 % n], &ids[q1 / n], &ids[q2 / n]);
                let (a, b, c) = (add::<C>(&lro[0][i], &g), add::<C>(&lro[1][i], &g), add::<C>(&lro[2][i], &g));
                let (nx, dx) =
                    mul2::<C>(&add::<C>(&a, &n0), &add::<C>(&a, &d0), &add::<C>(&b, &n1), &add::<C>(&b, &d1));
                let (nx, dx) = mul2::<C>(&nx, &dx, &add::<C>(&c, &n2), &add::<C>(&c, &d2));
                // z[i] temporarily holds the product of numerators before i
                unsafe { *zp.at(i) = acc_num };
                let (an, ad) = mul2::<C>(&acc_num, &acc_den, &nx, &dx);
                (acc_num, acc_den) = (an, ad);
                den.push(dx);
            }
            // walk back: inv = 1 / (product of denominators before i)
            let mut inv = from_ark(&to_ark::<C>(&acc_den).inverse().expect("denominators are random"));
            let total = to_ark::<C>(&mul::<C>(&acc_num, &inv));
            for (k, i) in r.clone().enumerate().rev() {
                inv = mul::<C>(&inv, &den[k]);
                unsafe { *zp.at(i) = mul::<C>(zp.at(i), &inv) };
            }
            (r, total)
        });
        let mut acc = Fr::one();
        let starts: Vec<_> = parts
            .into_iter()
            .map(|(r, total)| {
                let s = acc;
                acc *= total;
                (r, from_ark(&s))
            })
            .collect();
        use rayon::prelude::*;
        starts.into_par_iter().for_each(|(r, s)| {
            for i in r {
                unsafe { *zp.at(i) = mul::<C>(zp.at(i), &s) };
            }
        });
        z
    }

    /// Coefficients of the quotient (3n + 6 of them).
    #[allow(clippy::too_many_arguments)]
    fn quotient(&self, lro: &[Vec<W>; 3], z: &[W], qk: &[W], pi: &[W], alpha: Fr, beta: Fr, gamma: Fr) -> Vec<W> {
        let n = self.key.n();
        let d = &self.domain;
        // cosets g_k<w> with g_k^n = T, -T, iT
        let g = Fr::from(SHIFT);
        let root = crate::fft::root_of_unity(d.log_n + 2);
        let shifts = [g, g * root * root, g * root];
        let big_t = g.pow([n as u64]);
        let i_unit = root.pow([n as u64]);

        let mut h = vec![ZERO; 3 * n + 6];
        let (main, top) = h.split_at_mut(3 * n);
        let mut gates = Vec::with_capacity(2);
        for (k, out) in main.chunks_exact_mut(n).enumerate() {
            let gate = self.quotient_on_coset(out, shifts[k], lro, z, (k < 2).then_some((qk, pi)), alpha, beta, gamma);
            d.inverse(out);
            if let Some(mut g) = gate {
                d.inverse(&mut g);
                gates.push(g);
            }
        }
        top.copy_from_slice(&quotient_top(lro, &self.s, z, n, d.omega, alpha, beta));
        let gate_top = gate_top(&self.qm, lro, n);

        // out_k holds n * g_k^i * (h0 + t h1 + t^2 h2 + t^3 h3)[i], t = g_k^n,
        // where out_2 misses the gate part. gates_k holds the same for the gate
        // part e of degree 2n + 1, times t - 1.
        let (o0, rest) = main.split_at_mut(n);
        let (o1, o2) = rest.split_at_mut(n);
        let (p0, p1, p2) = (Ptr::new(o0.as_mut_ptr()), Ptr::new(o1.as_mut_ptr()), Ptr::new(o2.as_mut_ptr()));
        let half = Fr::from(2u64).inverse().unwrap();
        let t_inv = big_t.inverse().unwrap();
        let inv = shifts.map(|s| s.inverse().unwrap());
        // constants folded into the running powers of g_k^-1
        let k0 = d.n_inv * half;
        let k2 = d.n_inv * half;
        let c_h1 = from_ark(&t_inv);
        let c_i = from_ark(&i_unit);
        let c_half = from_ark(&half);
        let c_i_half = from_ark(&(half * i_unit));
        let c_h2 = from_ark(&(t_inv * t_inv));
        let gate_scale = [big_t, -big_t].map(|t| (t - Fr::one()).inverse().unwrap());
        let gates: [Vec<W>; 2] = gates.try_into().expect("two cosets");
        let top: Vec<W> = top.to_vec();
        ranges(n, |r| {
            let e = [r.start as u64];
            let mut f = [k0 * inv[0].pow(e), k0 * inv[1].pow(e), k2 * inv[2].pow(e)].map(|v| from_ark(&v));
            let step = inv.map(|v| from_ark(&v));
            let mut fg = [0, 1].map(|k| from_ark(&(gate_scale[k] * to_ark::<C>(&f[k]))));
            for i in r {
                // SAFETY: each i touches its own three elements.
                let (a, b, c) = unsafe { (p0.at(i), p1.at(i), p2.at(i)) };
                let (mut v0, mut v1) = mul2::<C>(a, b, &f[0], &f[1]);
                let (mut v2, f2) = mul2::<C>(c, &f[2], &f[2], &step[2]);
                // e0 + T^2 e2 and T e1, halved like everything here; on the
                // third coset they make e0 + iT e1 - T^2 e2
                let (e0, e1) = mul2::<C>(&gates[0][i], &gates[1][i], &fg[0], &fg[1]);
                let (g0, g1) = mul2::<C>(&fg[0], &fg[1], &step[0], &step[1]);
                fg = [g0, g1];
                let (e, e_odd) = (add::<C>(&e0, &e1), sub::<C>(&e0, &e1));
                let (e, e_odd) = mul2::<C>(&e, &e_odd, &c_half, &c_i_half);
                v2 = add::<C>(&v2, &add::<C>(&e, &e_odd));
                if i < 2 {
                    v2 = sub::<C>(&v2, &from_ark(&(big_t * big_t * gate_top[i])));
                }
                let (f0, f1) = mul2::<C>(&f[0], &f[1], &step[0], &step[1]);
                f = [f0, f1, f2];
                if i < 6 {
                    // remove t^3 h3 (already halved like the rest)
                    let t3 = big_t * big_t * big_t * half * to_ark::<C>(&top[i]);
                    v0 = sub::<C>(&v0, &from_ark(&t3));
                    v1 = add::<C>(&v1, &from_ark(&t3));
                    // (iT)^3 = -i T^3
                    v2 = add::<C>(&v2, &from_ark(&(i_unit * t3)));
                }
                // v0 = (h0 + T h1 + T^2 h2)/2, v1 with -T, v2 with iT
                let even = add::<C>(&v0, &v1); // h0 + T^2 h2
                let odd = sub::<C>(&v0, &v1); // T h1
                let (h1, i_odd) = mul2::<C>(&odd, &odd, &c_h1, &c_i);
                // h0 - T^2 h2 = 2 v2 - i T h1
                let diff = sub::<C>(&add::<C>(&v2, &v2), &i_odd);
                let (h0, h2) = mul2::<C>(&add::<C>(&even, &diff), &sub::<C>(&even, &diff), &c_half, &c_half);
                *a = h0;
                *b = h1;
                *c = mul::<C>(&h2, &c_h2);
            }
        });
        h
    }

    /// Quotient evaluations on the coset `shift * <w>`, bit-reversed. With
    /// `gates` = (Qk, Pi), includes the gate part and returns its numerator.
    #[allow(clippy::too_many_arguments)]
    fn quotient_on_coset(
        &self,
        out: &mut [W],
        shift: Fr,
        lro: &[Vec<W>; 3],
        z: &[W],
        gates: Option<(&[W], &[W])>,
        alpha: Fr,
        beta: Fr,
        gamma: Fr,
    ) -> Option<Vec<W>> {
        let n = self.key.n();
        let d = &self.domain;
        let tw = d.twiddles(shift);
        let t = shift.pow([n as u64]);
        // Evaluate into a buffer. Coefficients from n on wrap around with X^n = t.
        let eval = |buf: &mut Vec<W>, p: &[W]| {
            buf.clear();
            buf.extend_from_slice(&p[..n]);
            for (i, c) in p[n..].iter().enumerate() {
                add_to(&mut buf[i], t * to_ark::<C>(c));
            }
            d.forward(buf, &tw);
        };
        let buffer = |p: &[W]| {
            let mut b = Vec::with_capacity(n);
            eval(&mut b, p);
            b
        };
        let (l, r, o) = (buffer(&lro[0]), buffer(&lro[1]), buffer(&lro[2]));

        let mut tmp = Vec::with_capacity(n);
        let mut perm = Vec::with_capacity(n);
        // (qm l + qr) r + ql l + qo o + qk + qcp pi
        let gate = gates.map(|(qk, pi)| {
            let mut gate = buffer(&self.qm);
            eval(&mut tmp, &self.qr);
            pairs(&mut gate, |i, x, y| {
                let (a, b) = mul2::<C>(x, y, &l[i], &l[i + 1]);
                (*x, *y) = mul2::<C>(&add::<C>(&a, &tmp[i]), &add::<C>(&b, &tmp[i + 1]), &r[i], &r[i + 1]);
            });
            eval(&mut tmp, &self.ql);
            add_product(&mut gate, &tmp, &l);
            eval(&mut tmp, &self.qo);
            add_product(&mut gate, &tmp, &o);
            eval(&mut tmp, qk);
            pairs(&mut gate, |i, x, y| (*x, *y) = (add::<C>(x, &tmp[i]), add::<C>(y, &tmp[i + 1])));
            eval(&mut tmp, &self.qcp);
            eval(&mut perm, pi);
            add_product(&mut gate, &tmp, &perm);
            gate
        });

        // permutation: (l + b s1 + g)(r + b s2 + g)(o + b s3 + g)
        let (b, g) = (from_ark(&beta), from_ark(&gamma));
        for (j, col) in [&l, &r, &o].into_iter().enumerate() {
            eval(&mut tmp, &self.s[j]);
            pairs(&mut tmp, |i, x, y| {
                let (p, q) = mul2::<C>(x, y, &b, &b);
                (*x, *y) = (add::<C>(&add::<C>(&p, &col[i]), &g), add::<C>(&add::<C>(&q, &col[i + 1]), &g));
            });
            if j == 0 {
                std::mem::swap(&mut perm, &mut tmp);
            } else {
                mul_assign(&mut perm, &tmp);
            }
        }
        let zs = {
            eval(&mut tmp, z);
            tmp
        };

        self.combine(out, &tw, t, [&l, &r, &o], gate.as_deref(), &perm, &zs, alpha, beta, gamma);
        gate
    }

    #[allow(clippy::too_many_arguments)]
    fn combine(
        &self,
        out: &mut [W],
        tw: &Twiddles,
        t: Fr,
        lro: [&[W]; 3],
        gate: Option<&[W]>,
        perm: &[W],
        z: &[W],
        alpha: Fr,
        beta: Fr,
        gamma: Fr,
    ) {
        let d = &self.domain;
        let (n, log_n) = (d.n, d.log_n);
        let u = Fr::from(SHIFT);
        let zh_inv = (t - Fr::one()).inverse().unwrap();
        let g = from_ark(&gamma);
        let ids = [beta, beta * u, beta * u * u].map(|s| from_ark(&s));
        let one = from_ark(&Fr::one());
        let k_gate = from_ark(&zh_inv);
        let k_perm = from_ark(&(alpha * zh_inv));
        let k_first = from_ark(&(alpha * alpha * d.n_inv));
        let [l, r, o] = lro;
        let op = Ptr::new(out.as_mut_ptr());
        ranges(n, |range| {
            // Positions 2k and 2k + 1 hold x and -x. One inversion per range
            // gives 1/(x^2 - 1), from which both 1/(x - 1) and 1/(-x - 1) follow.
            let xs: Vec<W> = range.clone().step_by(2).map(|i| d.point(tw, i)).collect();
            let mut prefix = Vec::with_capacity(xs.len());
            let mut acc = one;
            let dens: Vec<W> = xs.iter().map(|x| sub::<C>(&mul::<C>(x, x), &one)).collect();
            for v in &dens {
                prefix.push(acc);
                acc = mul::<C>(&acc, v);
            }
            let mut inv = from_ark(&to_ark::<C>(&acc).inverse().expect("coset avoids the domain"));
            for (k, i) in range.clone().step_by(2).enumerate().rev() {
                let (den, next) = mul2::<C>(&inv, &inv, &prefix[k], &dens[k]);
                inv = next;
                let x = &xs[k];
                // 1/(x - 1) = (x + 1) den, 1/(-x - 1) = (1 - x) den
                let (i0, i1) = mul2::<C>(&add::<C>(x, &one), &sub::<C>(&one, x), &den, &den);

                // (l + b x + g)(r + b u x + g)(o + b u^2 x + g) z at x and -x
                let (b0, b1) = mul2::<C>(x, x, &ids[0], &ids[1]);
                let b2 = mul::<C>(x, &ids[2]);
                let sum = |a: &W, b: &W| add::<C>(&add::<C>(a, b), &g);
                let dif = |a: &W, b: &W| add::<C>(&sub::<C>(a, b), &g);
                let j = i + 1;
                let (p, q) = mul2::<C>(&sum(&l[i], &b0), &dif(&l[j], &b0), &sum(&r[i], &b1), &dif(&r[j], &b1));
                let (p, q) = mul2::<C>(&p, &q, &sum(&o[i], &b2), &dif(&o[j], &b2));
                let (p, q) = mul2::<C>(&p, &q, &z[i], &z[j]);
                // the other product times Z(w x)
                let next = |i: usize| bit_reverse((bit_reverse(i, log_n) + 1) % n, log_n);
                let (s, t) = mul2::<C>(&perm[i], &perm[j], &z[next(i)], &z[next(j)]);
                let (p, q) = mul2::<C>(&sub::<C>(&s, &p), &sub::<C>(&t, &q), &k_perm, &k_perm);
                let (p, q) = match gate {
                    Some(gate) => {
                        let (a, b) = mul2::<C>(&gate[i], &gate[j], &k_gate, &k_gate);
                        (add::<C>(&a, &p), add::<C>(&b, &q))
                    }
                    None => (p, q),
                };
                // alpha^2 (Z - 1) / (n (x - 1))
                let (e, f) = mul2::<C>(&sub::<C>(&z[i], &one), &sub::<C>(&z[j], &one), &i0, &i1);
                let (e, f) = mul2::<C>(&e, &f, &k_first, &k_first);
                // SAFETY: disjoint pairs.
                unsafe {
                    *op.at(i) = add::<C>(&p, &e);
                    *op.at(j) = add::<C>(&q, &f);
                }
            }
        });
    }
}

/// Coefficients 3n..3n + 6 of the quotient. Above degree 4n only the
/// permutation part of the numerator contributes,
/// `prod(w_j + beta s_j + gamma) Z(wX) - prod(w_j + beta u^j X + gamma) Z(X)`,
/// and there the numerator is X^n times the quotient.
fn quotient_top(lro: &[Vec<W>; 3], s: &[Vec<W>; 3], z: &[W], n: usize, omega: Fr, alpha: Fr, beta: Fr) -> [W; 6] {
    // six leading coefficients, highest first; products need no others
    type Top = [Fr; 6];
    let top = |p: &[W]| -> Top { std::array::from_fn(|i| to_ark::<C>(&p[p.len() - 1 - i])) };
    let times = |a: &Top, b: &Top| -> Top { std::array::from_fn(|k| (0..=k).map(|i| a[i] * b[k - i]).sum()) };
    let product = |f: [Top; 3]| times(&times(&f[0], &f[1]), &f[2]);
    let wires: [Top; 3] = std::array::from_fn(|j| top(&lro[j]));
    // s_j has degree n - 1, the blinded wires n + 1
    let shifted: [Top; 3] = std::array::from_fn(|j| {
        std::array::from_fn(|i| wires[j][i] + if i < 2 { Fr::ZERO } else { beta * to_ark::<C>(&s[j][n + 1 - i]) })
    });
    let z = top(z);
    let z_next: Top = std::array::from_fn(|i| z[i] * omega.pow([(n + 2 - i) as u64]));
    let (a, b) = (times(&product(shifted), &z_next), times(&product(wires), &z));
    std::array::from_fn(|i| from_ark(&(alpha * (a[5 - i] - b[5 - i]))))
}

/// Coefficients 2n and 2n + 1 of the gate part of the quotient. Only Qm L R
/// reaches degree 3n.
fn gate_top(qm: &[W], lro: &[Vec<W>; 3], n: usize) -> [Fr; 2] {
    let f = |p: &[W], i: usize| to_ark::<C>(&p[i]);
    let (l, r) = (&lro[0], &lro[1]);
    let lr = f(l, n + 1) * f(r, n + 1);
    let lr_next = f(l, n + 1) * f(r, n) + f(l, n) * f(r, n + 1);
    [f(qm, n - 1) * lr_next + f(qm, n - 2) * lr, f(qm, n - 1) * lr]
}

/// p += b(X) * (X^n - 1)
fn blind_coefficients(p: &mut Vec<W>, n: usize, b: &[Fr]) {
    debug_assert_eq!(p.len(), n);
    for (i, b) in b.iter().enumerate() {
        add_to(&mut p[i], -*b);
        p.push(from_ark(b));
    }
}

/// p <- (p - p(a)) / (X - a), dropping the last (zero) coefficient's meaning:
/// the quotient is p[..len - 1].
fn divide_by_linear(p: &mut [W], a: Fr) {
    let n = p.len();
    let ptr = Ptr::new(p.as_mut_ptr());
    // value of each range as a polynomial of its own
    let parts = {
        let p = &*p;
        map_ranges(n, |r| {
            let v = evaluate_seq(&p[r.clone()], a);
            (r, v)
        })
    };
    // carry into a range = sum of everything above it, shifted to its end
    let mut carry = Fr::ZERO;
    let mut jobs = Vec::with_capacity(parts.len());
    for (r, v) in parts.into_iter().rev() {
        jobs.push((r.clone(), carry));
        carry = v + carry * a.pow([r.len() as u64]);
    }
    use rayon::prelude::*;
    let aw = from_ark(&a);
    jobs.into_par_iter().for_each(|(r, carry)| {
        let mut c = from_ark(&carry);
        for i in r.rev() {
            // SAFETY: ranges are disjoint.
            let x = unsafe { ptr.at(i) };
            let v = add::<C>(x, &mul::<C>(&c, &aw));
            *x = c;
            c = v;
        }
    });
}

fn evaluate_seq(p: &[W], a: Fr) -> Fr {
    let a = from_ark(&a);
    to_ark::<C>(&p.iter().rev().fold(ZERO, |s, c| add::<C>(&mul::<C>(&s, &a), c)))
}

/// gnark's permutation: every position points to the previous position that
/// holds the same wire, the first one to the last.
fn permutation(key: &Key, wires: &[[u32; 3]]) -> Vec<u32> {
    let (n, public) = (key.n(), key.public);
    let wire = |i: usize| -> usize {
        let (col, row) = (i / n, i % n);
        if row < public {
            if col == 0 {
                row
            } else {
                0
            }
        } else {
            wires.get(row - public).map_or(0, |w| w[col] as usize)
        }
    };
    const NONE: u32 = u32::MAX;
    let mut perm = vec![NONE; 3 * n];
    let mut last = vec![NONE; key.wires];
    for (i, p) in perm.iter_mut().enumerate() {
        let w = wire(i);
        *p = last[w];
        last[w] = i as u32;
    }
    for (i, p) in perm.iter_mut().enumerate() {
        if *p == NONE {
            *p = last[wire(i)];
        }
    }
    perm
}
