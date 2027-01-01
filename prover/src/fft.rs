//! Radix-2^k FFT over the BN254 scalar field.
//!
//! The forward transform takes coefficients in natural order and returns the
//! evaluations on a coset `c * <w>` in bit-reversed order; the inverse undoes
//! it. Each block of a level has a single twiddle, the coset shift is folded
//! into the twiddle table, and no bit-reversal is needed in between.

use crate::mul::{add, from_ark, mul, mul2, sub, W, ZERO};

type V = crate::mul::V<C>;
use crate::par::{ranges, Ptr};
use ark_bn254::{Fr, FrConfig as C};
use ark_ff::{Field, Zero};

/// Generator of the 2^28-th roots of unity, as in gnark-crypto.
const ROOT: &str = "19103219067921713944291392827692070036145651957329286315305642004821462161904";

pub struct Domain {
    pub log_n: u32,
    pub n: usize,
    /// Generator of the domain.
    pub omega: Fr,
    pub n_inv: Fr,
    /// `inv[k]` is the inverse twiddle of block `k`, for every level.
    inv: Vec<W>,
}

/// Twiddles of a forward transform: level `l` block `k` is at `2^l + k`.
pub struct Twiddles(Vec<W>);

/// The primitive 2^log_n-th root of unity gnark uses.
pub fn root_of_unity(log_n: u32) -> Fr {
    let root: Fr = ROOT.parse().expect("constant");
    root.pow([1u64 << (28 - log_n)])
}

#[inline(always)]
pub fn bit_reverse(i: usize, log_n: u32) -> usize {
    ((i as u32).reverse_bits() >> (32 - log_n)) as usize
}

/// `t[k] = root^(bitrev(k))` over `log` bits as prepared factors, built by
/// doubling.
fn bitrev_powers(root: Fr, log: u32, t: &mut [W]) {
    t[0] = V::twiddle(&from_ark(&Fr::ONE));
    // bit j of k contributes root^(2^(log-1-j))
    for j in 0..log {
        let f = from_ark(&root.pow([1u64 << (log - 1 - j)]));
        let (lo, hi) = t.split_at_mut(1 << j);
        let lo = &lo[..];
        let hi = Ptr::new(hi.as_mut_ptr());
        ranges(1 << j, |r| {
            for k in r {
                unsafe { *hi.at(k) = mul::<C>(&lo[k], &f) };
            }
        });
    }
}

impl Domain {
    pub fn new(log_n: u32) -> Self {
        let n = 1 << log_n;
        let omega = root_of_unity(log_n);
        let mut inv = vec![ZERO; n / 2];
        bitrev_powers(omega.inverse().unwrap(), log_n - 1, &mut inv);
        Self { log_n, n, omega, n_inv: Fr::from(n as u64).inverse().unwrap(), inv }
    }

    /// Twiddles for evaluating on the coset `c * <omega>`.
    pub fn twiddles(&self, c: Fr) -> Twiddles {
        let mut t = vec![ZERO; self.n];
        let (head, last) = t.split_at_mut(self.n / 2);
        bitrev_powers(self.omega, self.log_n - 1, last);
        // level l uses c^(n / 2^(l+1)) * last[k]
        for l in 0..self.log_n - 1 {
            let f = from_ark(&c.pow([(self.n >> (l + 1)) as u64]));
            let dst = Ptr::new(head.as_mut_ptr());
            let src = &last[..];
            ranges(1 << l, |r| {
                for k in r {
                    unsafe { *dst.at((1 << l) + k) = mul::<C>(&src[k], &f) };
                }
            });
        }
        let f = from_ark(&c);
        let p = Ptr::new(last.as_mut_ptr());
        ranges(self.n / 2, |r| {
            for k in r {
                unsafe { *p.at(k) = mul::<C>(p.at(k), &f) };
            }
        });
        Twiddles(t)
    }

    /// Coefficients (natural order) to evaluations (bit-reversed order).
    pub fn forward(&self, a: &mut [W], tw: &Twiddles) {
        assert_eq!(a.len(), self.n);
        forward(a, 0, 0, &tw.0);
    }

    /// Evaluations on `<omega>` (bit-reversed order) to coefficients, times n.
    /// For evaluations on a coset the caller still has to scale by c^-i.
    pub fn inverse(&self, a: &mut [W]) {
        assert_eq!(a.len(), self.n);
        inverse(a, 0, &self.inv);
    }

    /// Lagrange basis (natural order) to coefficients (natural order).
    pub fn interpolate(&self, a: &mut [W]) {
        self.permute(a);
        self.inverse(a);
        let s = from_ark(&self.n_inv);
        let p = Ptr::new(a.as_mut_ptr());
        ranges(self.n, |r| {
            for i in r.step_by(2) {
                unsafe { (*p.at(i), *p.at(i + 1)) = mul2::<C>(p.at(i), p.at(i + 1), &s, &s) };
            }
        });
    }

    /// Coefficients (natural order) to Lagrange basis (natural order).
    pub fn evaluate(&self, a: &mut [W]) {
        // The inverse transform without its scaling evaluates at w^-i.
        self.permute(a);
        self.inverse(a);
        let (n, p) = (self.n, Ptr::new(a.as_mut_ptr()));
        ranges(n / 2 - 1, |r| {
            for i in r {
                // SAFETY: the pairs {i + 1, n - 1 - i} are disjoint.
                unsafe { std::ptr::swap(p.add(i + 1), p.add(n - 1 - i)) };
            }
        });
    }

    /// Bit-reversal permutation.
    pub fn permute(&self, a: &mut [W]) {
        let p = Ptr::new(a.as_mut_ptr());
        ranges(self.n, |r| {
            for i in r {
                let j = bit_reverse(i, self.log_n);
                if i < j {
                    // SAFETY: each pair {i, j} is swapped by the thread owning min(i, j).
                    unsafe { std::ptr::swap(p.add(i), p.add(j)) };
                }
            }
        });
    }

    /// `X` at every position of a forward transform on the coset of `tw`.
    #[inline(always)]
    pub fn point(&self, tw: &Twiddles, i: usize) -> W {
        let x = V::from_twiddle(&tw.0[self.n / 2 + i / 2]);
        if i.is_multiple_of(2) {
            x
        } else {
            sub::<C>(&ZERO, &x)
        }
    }
}

/// Blocks at least this large split their work over threads.
const PAR: usize = 1 << 13;

/// Runs a butterfly pass over `0..q`, on threads if the block is large.
fn pass(q: usize, f: impl Fn(std::ops::Range<usize>) + Sync + Send) {
    if 4 * q >= PAR {
        ranges(q, f)
    } else {
        f(0..q)
    }
}

/// Runs `f` on the four quarters of a block.
fn quarters(a: &mut [W], f: impl Fn(usize, &mut [W]) + Sync + Send) {
    let q = a.len() / 4;
    if a.len() >= PAR {
        let (lo, hi) = a.split_at_mut(2 * q);
        let ((a0, a1), (a2, a3)) = (lo.split_at_mut(q), hi.split_at_mut(q));
        rayon::join(|| rayon::join(|| f(0, a0), || f(1, a1)), || rayon::join(|| f(2, a2), || f(3, a3)));
    } else {
        a.chunks_exact_mut(q).enumerate().for_each(|(j, b)| f(j, b));
    }
}

/// Elements i and i + 1 behind p.
///
/// # Safety
/// Both are in bounds and not accessed by other threads.
#[inline(always)]
unsafe fn load(p: Ptr<W>, i: usize) -> V {
    V::load(p.at(i), p.at(i + 1))
}
#[inline(always)]
unsafe fn store(p: Ptr<W>, i: usize, v: V) {
    (*p.at(i), *p.at(i + 1)) = v.pack();
}

fn both(w: &W) -> V {
    V::load(w, w)
}

/// Two levels at a time. `k` is the index of this block in its level.
fn forward(a: &mut [W], level: u32, k: usize, tw: &[W]) {
    let m = a.len();
    let q = m / 4;
    let p = Ptr::new(a.as_mut_ptr());
    let t0 = &tw[(1 << level) + k..];
    match m {
        0 | 1 => return,
        2 => {
            let (x, _) = both(&a[1]).mul_twiddle(&both(&t0[0])).pack();
            (a[0], a[1]) = (add::<C>(&a[0], &x), sub::<C>(&a[0], &x));
            return;
        }
        _ => {}
    }
    let t1 = &tw[(2 << level) + 2 * k..];
    if q == 1 {
        let (x2, x3) = V::load(&a[2], &a[3]).mul_twiddle(&both(&t0[0])).pack();
        let (b0, b2) = (add::<C>(&a[0], &x2), sub::<C>(&a[0], &x2));
        let (b1, b3) = (add::<C>(&a[1], &x3), sub::<C>(&a[1], &x3));
        let (y1, y3) = V::load(&b1, &b3).mul_twiddle(&V::load(&t1[0], &t1[1])).pack();
        a[0] = add::<C>(&b0, &y1);
        a[1] = sub::<C>(&b0, &y1);
        a[2] = add::<C>(&b2, &y3);
        a[3] = sub::<C>(&b2, &y3);
        return;
    }
    let (t, u0, u1) = (both(&t0[0]), both(&t1[0]), both(&t1[1]));
    pass(q, |r| {
        for i in r.step_by(2) {
            // SAFETY: each pair i, i + 1 touches its own eight elements.
            unsafe {
                let (a0, a1) = (load(p, i), load(p, i + q));
                let x2 = load(p, i + 2 * q).mul_twiddle(&t);
                let x3 = load(p, i + 3 * q).mul_twiddle(&t);
                let (b0, b2) = (a0.add(&x2), a0.sub(&x2));
                let y1 = a1.add(&x3).carry_minus_2p().mul_twiddle(&u0);
                let y3 = a1.sub(&x3).mul_twiddle(&u1);
                store(p, i, b0.add(&y1).reduce::<1>());
                store(p, i + q, b0.sub(&y1).reduce::<3>());
                store(p, i + 2 * q, b2.add(&y3).reduce::<4>());
                store(p, i + 3 * q, b2.sub(&y3).reduce::<4>());
            }
        }
    });
    if q == 2 {
        // the last level, two blocks at a time
        let t = &tw[(4 << level) + 4 * k..];
        for j in [0, 2] {
            let i = 2 * j;
            let x = V::load(&a[i + 1], &a[i + 3]).mul_twiddle(&V::load(&t[j], &t[j + 1]));
            let y = V::load(&a[i], &a[i + 2]);
            (a[i], a[i + 2]) = y.add(&x).reduce::<1>().pack();
            (a[i + 1], a[i + 3]) = y.sub(&x).reduce::<3>().pack();
        }
        return;
    }
    quarters(a, |j, b| forward(b, level + 2, 4 * k + j, tw));
}

fn inverse(a: &mut [W], k: usize, tw: &[W]) {
    let m = a.len();
    let q = m / 4;
    match m {
        0 | 1 => return,
        2 => {
            let d = sub::<C>(&a[0], &a[1]);
            (a[0], a[1]) = (add::<C>(&a[0], &a[1]), both(&d).mul_twiddle(&both(&tw[k])).pack().0);
            return;
        }
        _ => {}
    }
    if q == 1 {
        let (b0, d0) = (add::<C>(&a[0], &a[1]), sub::<C>(&a[0], &a[1]));
        let (b2, d1) = (add::<C>(&a[2], &a[3]), sub::<C>(&a[2], &a[3]));
        let (b1, b3) = V::load(&d0, &d1).mul_twiddle(&V::load(&tw[2 * k], &tw[2 * k + 1])).pack();
        a[0] = add::<C>(&b0, &b2);
        a[1] = add::<C>(&b1, &b3);
        (a[2], a[3]) = V::load(&sub::<C>(&b0, &b2), &sub::<C>(&b1, &b3)).mul_twiddle(&both(&tw[k])).pack();
        return;
    }
    if q == 2 {
        for j in [0, 2] {
            let i = 2 * j;
            let (x, y) = (V::load(&a[i], &a[i + 2]), V::load(&a[i + 1], &a[i + 3]));
            (a[i], a[i + 2]) = x.add(&y).reduce::<1>().pack();
            let t = V::load(&tw[4 * k + j], &tw[4 * k + j + 1]);
            (a[i + 1], a[i + 3]) = x.sub(&y).mul_twiddle(&t).reduce::<1>().pack();
        }
    } else {
        quarters(a, |j, b| inverse(b, 4 * k + j, tw));
    }
    let (t, u0, u1) = (both(&tw[k]), both(&tw[2 * k]), both(&tw[2 * k + 1]));
    let p = Ptr::new(a.as_mut_ptr());
    pass(q, |r| {
        for i in r.step_by(2) {
            // SAFETY: each pair i, i + 1 touches its own eight elements.
            unsafe {
                let (a0, a1, a2, a3) = (load(p, i), load(p, i + q), load(p, i + 2 * q), load(p, i + 3 * q));
                let (b0, b2) = (a0.add(&a1), a2.add(&a3));
                let b1 = a0.sub(&a1).mul_twiddle(&u0);
                let b3 = a2.sub(&a3).mul_twiddle(&u1);
                store(p, i, b0.add(&b2).reduce::<0>());
                store(p, i + q, b1.add(&b3).reduce::<2>());
                store(p, i + 2 * q, b0.sub(&b2).fold().mul_twiddle(&t).reduce::<1>());
                store(p, i + 3 * q, b1.sub(&b3).mul_twiddle(&t).reduce::<1>());
            }
        }
    });
}

/// Evaluates a polynomial given by loose coefficients.
pub fn evaluate(a: &[W], x: Fr) -> Fr {
    let xw = from_ark(&x);
    let x2 = from_ark(&x.square());
    let parts = crate::par::map_ranges(a.len(), |r| {
        // even and odd coefficients, two Horner chains at once
        let (mut e, mut o) = (ZERO, ZERO);
        let c = &a[r.clone()];
        let tail = c.len() % 2;
        if tail == 1 {
            e = c[c.len() - 1];
        }
        for p in c[..c.len() - tail].rchunks_exact(2) {
            (e, o) = mul2::<C>(&e, &o, &x2, &x2);
            e = add::<C>(&e, &p[0]);
            o = add::<C>(&o, &p[1]);
        }
        let v = add::<C>(&e, &mul::<C>(&o, &xw));
        (r.start, crate::mul::to_ark::<C>(&v))
    });
    parts.into_iter().fold(Fr::zero(), |s, (i, v)| s + v * x.pow([i as u64]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mul::to_ark;
    use ark_ff::One;

    fn poly(n: usize) -> Vec<Fr> {
        let mut x = Fr::from(3u64);
        (0..n)
            .map(|i| {
                x = x.square() + Fr::from(i as u64);
                x
            })
            .collect()
    }
    fn eval(a: &[Fr], x: Fr) -> Fr {
        a.iter().rev().fold(Fr::zero(), |s, c| s * x + c)
    }

    #[test]
    fn transforms_match_evaluation() {
        for log_n in [3u32, 4, 7, 14] {
            let d = Domain::new(log_n);
            assert_eq!(d.omega.pow([d.n as u64]), Fr::one());
            let a = poly(d.n);
            for c in [Fr::one(), Fr::from(5u64)] {
                let tw = d.twiddles(c);
                let mut w: Vec<W> = a.iter().map(from_ark).collect();
                d.forward(&mut w, &tw);
                for i in (0..d.n).step_by(1 + d.n / 50) {
                    let x = c * d.omega.pow([bit_reverse(i, log_n) as u64]);
                    assert_eq!(to_ark(&d.point(&tw, i)), x);
                    assert_eq!(to_ark(&w[i]), eval(&a, x));
                }
                d.inverse(&mut w);
                let (mut s, ci) = (d.n_inv, c.inverse().unwrap());
                for i in 0..d.n {
                    assert_eq!(to_ark::<C>(&w[i]) * s, a[i]);
                    s *= ci;
                }
            }
            // natural-order interpolation
            let mut w: Vec<W> = (0..d.n)
                .map(|i| if log_n < 14 { from_ark(&eval(&a, d.omega.pow([i as u64]))) } else { ZERO })
                .collect();
            if log_n < 14 {
                d.interpolate(&mut w);
                assert!(w.iter().zip(&a).all(|(x, y)| to_ark::<C>(x) == *y));
                d.evaluate(&mut w);
                assert!((0..d.n).all(|i| to_ark::<C>(&w[i]) == eval(&a, d.omega.pow([i as u64]))));
            }
            let x = Fr::from(987654321u64);
            let w: Vec<W> = a.iter().map(from_ark).collect();
            assert_eq!(evaluate(&w, x), eval(&a, x));
            assert_eq!(evaluate(&w[..d.n - 1], x), eval(&a[..d.n - 1], x));
        }
    }
}
