//! Multi-scalar multiplication on BN254 G1.
//!
//! Pippenger with signed digits. Within a window the points are sorted by
//! bucket and every bucket is summed as a tree of affine additions that share
//! one field inversion per round, which costs about 6 multiplications per
//! point. Sorting first means no conflict handling and no bad cases when many
//! scalars share a digit, as the witness polynomials do.

use crate::mul::{add, from_ark, is_zero, mul, mul2, sub, to_ark, to_int2, V, W, ZERO};
use crate::par::Ptr;
use ark_bn254::{Fq, FqConfig as Q, FrConfig as R, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{AdditiveGroup, Field, MontConfig};
use rayon::prelude::*;

/// Affine point, loose coordinates. (0, 0) is the point at infinity, which is
/// not on the curve otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Aff {
    pub x: W,
    pub y: W,
}

pub const INF: Aff = Aff { x: ZERO, y: ZERO };

impl Aff {
    fn is_inf(&self) -> bool {
        is_zero::<Q>(&self.x) && is_zero::<Q>(&self.y)
    }
    pub fn to_ark(&self) -> G1Affine {
        if self.is_inf() {
            G1Affine::identity()
        } else {
            G1Affine::new_unchecked(to_ark(&self.x), to_ark(&self.y))
        }
    }
    pub fn from_ark(p: &G1Affine) -> Self {
        if p.is_zero() {
            INF
        } else {
            Aff { x: from_ark(&p.x), y: from_ark(&p.y) }
        }
    }
}

/// Extended Jacobian accumulator: x = X/ZZ, y = Y/ZZZ.
#[derive(Clone, Copy)]
struct Xyzz {
    x: W,
    y: W,
    zz: W,
    zzz: W,
}

impl Xyzz {
    const INF: Self = Xyzz { x: ZERO, y: ZERO, zz: ZERO, zzz: ZERO };

    #[inline(always)]
    fn is_inf(&self) -> bool {
        is_zero::<Q>(&self.zz)
    }

    fn from_aff(p: &Aff) -> Self {
        let one = from_ark(&Fq::ONE);
        Xyzz { x: p.x, y: p.y, zz: one, zzz: one }
    }

    fn double(&self) -> Self {
        if self.is_inf() {
            return *self;
        }
        let u = add::<Q>(&self.y, &self.y);
        let (v, xx) = mul2::<Q>(&u, &self.x, &u, &self.x);
        let (w, s) = mul2::<Q>(&u, &self.x, &v, &v);
        let m = add::<Q>(&add::<Q>(&xx, &xx), &xx);
        let x = sub::<Q>(&sub::<Q>(&mul::<Q>(&m, &m), &s), &s);
        let (a, b) = mul2::<Q>(&m, &w, &sub::<Q>(&s, &x), &self.y);
        let (zz, zzz) = mul2::<Q>(&v, &w, &self.zz, &self.zzz);
        Xyzz { x, y: sub::<Q>(&a, &b), zz, zzz }
    }

    /// Adds an affine point.
    fn add_aff(&mut self, p: &Aff) {
        if p.is_inf() {
            return;
        }
        if self.is_inf() {
            *self = Self::from_aff(p);
            return;
        }
        let (u2, s2) = mul2::<Q>(&p.x, &p.y, &self.zz, &self.zzz);
        let pp = sub::<Q>(&u2, &self.x);
        let r = sub::<Q>(&s2, &self.y);
        if is_zero::<Q>(&pp) {
            *self = if is_zero::<Q>(&r) { self.double() } else { Self::INF };
            return;
        }
        let (p2, r2) = mul2::<Q>(&pp, &r, &pp, &r);
        let (p3, q) = mul2::<Q>(&pp, &self.x, &p2, &p2);
        let x = sub::<Q>(&sub::<Q>(&sub::<Q>(&r2, &p3), &q), &q);
        let (a, b) = mul2::<Q>(&r, &self.y, &sub::<Q>(&q, &x), &p3);
        let (zz, zzz) = mul2::<Q>(&self.zz, &self.zzz, &p2, &p3);
        *self = Xyzz { x, y: sub::<Q>(&a, &b), zz, zzz };
    }

    fn add(&mut self, o: &Self) {
        if o.is_inf() {
            return;
        }
        if self.is_inf() {
            *self = *o;
            return;
        }
        let (u1, u2) = mul2::<Q>(&self.x, &o.x, &o.zz, &self.zz);
        let (s1, s2) = mul2::<Q>(&self.y, &o.y, &o.zzz, &self.zzz);
        let pp = sub::<Q>(&u2, &u1);
        let r = sub::<Q>(&s2, &s1);
        if is_zero::<Q>(&pp) {
            *self = if is_zero::<Q>(&r) { self.double() } else { Self::INF };
            return;
        }
        let (p2, r2) = mul2::<Q>(&pp, &r, &pp, &r);
        let (p3, q) = mul2::<Q>(&pp, &u1, &p2, &p2);
        let x = sub::<Q>(&sub::<Q>(&sub::<Q>(&r2, &p3), &q), &q);
        let (a, b) = mul2::<Q>(&r, &s1, &sub::<Q>(&q, &x), &p3);
        let (zz, zzz) = mul2::<Q>(&self.zz, &self.zzz, &o.zz, &o.zzz);
        let (zz, zzz) = mul2::<Q>(&zz, &zzz, &p2, &p3);
        *self = Xyzz { x, y: sub::<Q>(&a, &b), zz, zzz };
    }

    fn to_projective(self) -> G1Projective {
        if self.is_inf() {
            return G1Projective::ZERO;
        }
        // Jacobian with Z = ZZZ/ZZ: X/ZZ = X'/Z^2 with X' = X*ZZ, Y' = Y*ZZZ, Z = ZZ
        // since ZZ^3 = ZZZ^2.
        let (x, y) = mul2::<Q>(&self.x, &self.y, &self.zz, &self.zzz);
        G1Projective::new_unchecked(to_ark(&x), to_ark(&y), to_ark(&self.zz))
    }
}

const SIGN: u64 = 1 << 63;

/// Scalars as sign and magnitude below p/2, plus half a bucket range in every
/// window but the last, so that each signed digit can be read on its own.
struct Digits {
    v: Vec<W>,
    c: u32,
    windows: u32,
    /// Windows above this one are zero for every scalar.
    used: u32,
}

impl Digits {
    fn new(scalars: &[W], c: u32) -> Self {
        let windows = 254u32.div_ceil(c);
        let mut offset = ZERO;
        for w in 0..windows - 1 {
            let bit = w * c + c - 1;
            offset[bit as usize / 64] |= 1 << (bit % 64);
        }
        let n = scalars.len();
        let mut v: Vec<W> = Vec::with_capacity(n);
        let out = Ptr::new(v.as_mut_ptr());
        let max = crate::par::map_ranges(n, |r| {
            let mut max = 0u32;
            for i in r.clone().step_by(2) {
                let j = (i + 1).min(r.end - 1);
                let (a, b) = to_int2::<R>(&scalars[i], &scalars[j]);
                for (k, mut s) in [(i, a), (j, b)] {
                    let mut sign = 0;
                    if gt(&s, &HALF) {
                        s = wrapping_sub(&R::MODULUS.0, &s);
                        sign = SIGN;
                    }
                    max = max.max(bits(&s));
                    s = wrapping_add(&s, &offset);
                    s[3] |= sign;
                    // SAFETY: ranges are disjoint and v has room for n.
                    unsafe { out.add(k).write(s) };
                }
            }
            max
        });
        unsafe { v.set_len(n) };
        // the offset must not carry out of the last window in use
        let used = ((max.into_iter().max().unwrap_or(0) + 1) / c + 1).min(windows);
        Digits { v, c, windows, used }
    }

    /// Digit as (bucket, negative); bucket 0 means no contribution.
    #[inline(always)]
    fn get(&self, i: usize, w: u32) -> (usize, bool) {
        let v = &self.v[i];
        let bit = w * self.c;
        let (k, s) = (bit as usize / 64, bit % 64);
        let mut d = v[k] >> s;
        if s + self.c > 64 && k < 3 {
            d |= v[k + 1] << (64 - s);
        }
        let neg = v[3] & SIGN != 0;
        if w == self.windows - 1 {
            debug_assert_eq!(k, 3);
            return (((v[3] & !SIGN) >> s) as usize, neg);
        }
        let d = (d & ((1 << self.c) - 1)) as i64 - (1i64 << (self.c - 1));
        (d.unsigned_abs() as usize, neg != (d < 0))
    }
}

const HALF: W = {
    let m = R::MODULUS.0;
    [(m[0] >> 1) | (m[1] << 63), (m[1] >> 1) | (m[2] << 63), (m[2] >> 1) | (m[3] << 63), m[3] >> 1]
};

fn gt(a: &W, b: &W) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    false
}

fn bits(a: &W) -> u32 {
    (0..4).rev().find(|&i| a[i] != 0).map_or(0, |i| 64 * i as u32 + 64 - a[i].leading_zeros())
}

fn wrapping_sub(a: &W, b: &W) -> W {
    let mut borrow = 0;
    core::array::from_fn(|i| {
        let (d, b1) = a[i].overflowing_sub(b[i]);
        let (d, b2) = d.overflowing_sub(borrow);
        borrow = (b1 | b2) as u64;
        d
    })
}

fn wrapping_add(a: &W, b: &W) -> W {
    let mut carry = 0;
    core::array::from_fn(|i| {
        let (d, b1) = a[i].overflowing_add(b[i]);
        let (d, b2) = d.overflowing_add(carry);
        carry = (b1 | b2) as u64;
        d
    })
}

/// Window size for n points.
fn window(n: usize) -> u32 {
    match n {
        0..=31 => 4,
        32..=255 => 6,
        256..=2047 => 8,
        2048..=16383 => 10,
        16384..=131071 => 13,
        131072..=524287 => 15,
        _ => 16,
    }
}

/// Points summed per batch. Sized so that the working set stays in L2.
const BATCH: usize = 1 << 12;

/// `sum scalars[i] * points[i]`, scalars loose and in Montgomery form.
pub fn msm(points: &[Aff], scalars: &[W]) -> G1Projective {
    assert!(points.len() >= scalars.len(), "not enough points");
    if scalars.is_empty() {
        return G1Projective::ZERO;
    }
    let c = window(scalars.len());
    let digits = Digits::new(scalars, c);
    let sums: Vec<G1Projective> = (0..digits.used).into_par_iter().map(|w| window_sum(points, &digits, w)).collect();
    sums.iter().rev().fold(G1Projective::ZERO, |mut acc, s| {
        for _ in 0..c {
            acc.double_in_place();
        }
        acc + s
    })
}

fn window_sum(points: &[Aff], digits: &Digits, w: u32) -> G1Projective {
    let n = digits.v.len();
    let buckets = 1usize << (digits.c - 1);
    // start[b] = first position of bucket b in the sorted index; bucket 0 is dropped
    let mut start = vec![0u32; buckets + 2];
    for i in 0..n {
        start[digits.get(i, w).0] += 1;
    }
    start[0] = 0;
    let mut sum = 0;
    for s in start.iter_mut() {
        let k = *s;
        *s = sum;
        sum += k;
    }
    let total = sum as usize;
    if total == 0 {
        return G1Projective::ZERO;
    }
    let mut index = vec![0u32; total];
    let mut next = start.clone();
    for i in 0..n {
        let (b, neg) = digits.get(i, w);
        if b != 0 {
            index[next[b] as usize] = (i as u32) << 1 | neg as u32;
            next[b] += 1;
        }
    }
    drop(next);

    // Split the buckets into tasks of similar work: additions plus a fixed
    // cost per bucket for the running sums.
    let work = total + 4 * buckets;
    let tasks = (work / (1 << 16)).max(1);
    let mut cuts = vec![1usize];
    for b in 1..=buckets {
        if start[b + 1] as usize + 4 * b >= cuts.len() * work / tasks && cuts.len() < tasks {
            cuts.push(b + 1);
        }
    }
    cuts.push(buckets + 1);
    cuts.par_windows(2)
        .map(|c| bucket_range(points, &index, &start, c[0], c[1]))
        .reduce(|| G1Projective::ZERO, |a, b| a + b)
}

/// `sum b * bucket[b]` for b in lo..hi.
fn bucket_range(points: &[Aff], index: &[u32], start: &[u32], lo: usize, hi: usize) -> G1Projective {
    if lo >= hi {
        return G1Projective::ZERO;
    }
    let mut batch = Batch::default();
    let mut running = Xyzz::INF;
    let mut weighted = Xyzz::INF;
    // Groups of whole buckets from the top down, each of at most BATCH points.
    let mut end = hi;
    while end > lo {
        let mut first = end - 1;
        while first > lo && (start[end] - start[first - 1]) as usize <= BATCH {
            first -= 1;
        }
        batch.sum(points, index, &start[first..=end]);
        for b in (0..end - first).rev() {
            running.add_aff(&batch.out[b]);
            weighted.add(&running);
        }
        end = first;
    }
    // buckets were weighted 1, 2, ... from `lo`; add the missing (lo - 1) * running
    let mut extra = Xyzz::INF;
    let k = lo - 1;
    for bit in (0..usize::BITS - k.leading_zeros()).rev() {
        extra = extra.double();
        if k >> bit & 1 == 1 {
            extra.add(&running);
        }
    }
    weighted.add(&extra);
    weighted.to_projective()
}

/// Scratch space for summing many buckets at once with affine additions.
#[derive(Default)]
struct Batch {
    cur: Vec<Aff>,
    next: Vec<Aff>,
    len: Vec<u32>,
    /// Input and output position of every addition in a round.
    pairs: Vec<(u32, u32)>,
    /// Slope denominators of two additions, and the products of the ones before
    /// them in their chains.
    den: Vec<(V<Q>, V<Q>)>,
    /// One sum per bucket.
    out: Vec<Aff>,
}

/// How far ahead points are prefetched; they are read in random order.
const AHEAD: usize = 12;

#[inline(always)]
fn prefetch(p: &Aff) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: a prefetch of a valid reference has no effect but on the cache.
    unsafe {
        use core::arch::x86_64::{_mm_prefetch, _MM_HINT_T0};
        _mm_prefetch::<_MM_HINT_T0>(p as *const Aff as *const i8);
    }
    let _ = p;
}

impl Batch {
    fn load(&mut self, points: &[Aff], index: &[u32]) {
        self.cur.clear();
        self.cur.extend(index.iter().enumerate().map(|(i, &e)| {
            if let Some(&f) = index.get(i + AHEAD) {
                prefetch(&points[(f >> 1) as usize]);
            }
            let p = &points[(e >> 1) as usize];
            if e & 1 == 0 {
                *p
            } else {
                Aff { x: p.x, y: sub::<Q>(&ZERO, &p.y) }
            }
        }));
    }

    /// Sums buckets whose index ranges are `start[i]..start[i + 1]`.
    fn sum(&mut self, points: &[Aff], index: &[u32], start: &[u32]) {
        let buckets = start.len() - 1;
        let (first, last) = (start[0] as usize, start[buckets] as usize);
        self.len.clear();
        if last - first > BATCH {
            // a single heavy bucket: reduce it piece by piece
            debug_assert_eq!(buckets, 1);
            let mut acc = Xyzz::INF;
            for piece in index[first..last].chunks(BATCH) {
                self.load(points, piece);
                self.len.clear();
                self.len.push(piece.len() as u32);
                self.reduce();
                acc.add_aff(&self.cur[0]);
            }
            self.out.clear();
            self.out.push(Aff::from_ark(&acc.to_projective().into_affine()));
            return;
        }
        self.load(points, &index[first..last]);
        self.len.extend(start.windows(2).map(|s| s[1] - s[0]));
        self.reduce();
        self.out.clear();
        let mut it = self.cur.iter();
        self.out.extend(self.len.iter().map(|&l| if l == 0 { INF } else { *it.next().unwrap() }));
    }

    /// Halves every bucket in `cur` until each has at most one point.
    fn reduce(&mut self) {
        while self.len.iter().any(|&l| l > 1) {
            self.round();
            std::mem::swap(&mut self.cur, &mut self.next);
        }
    }

    fn round(&mut self) {
        let Batch { cur, next, len, pairs, den, .. } = self;
        pairs.clear();
        next.clear();
        let mut pos = 0;
        for l in len.iter_mut() {
            for j in 0..*l / 2 {
                pairs.push((pos + 2 * j, next.len() as u32));
                next.push(INF);
            }
            if *l % 2 == 1 {
                next.push(cur[(pos + *l - 1) as usize]);
            }
            pos += *l;
            *l = l.div_ceil(2);
        }
        let count = pairs.len();
        if count % 2 == 1 {
            // complete the last pair of additions with one that is thrown away
            pairs.push((pairs[count - 1].0, next.len() as u32));
            next.push(INF);
        }

        // Denominators and their prefix products, in two interleaved chains so
        // that multiplications come in pairs.
        let one = from_ark(&Fq::ONE);
        let mut acc = V::load(&one, &one);
        let mut plain = true;
        den.clear();
        for c in pairs.chunks_exact(2) {
            let (i, j) = (c[0].0 as usize, c[1].0 as usize);
            let (p0, q0, p1, q1) = (&cur[i], &cur[i + 1], &cur[j], &cur[j + 1]);
            let d = if may_be_special(p0, q0) | may_be_special(p1, q1) {
                plain = false;
                V::load(&denominator(p0, q0), &denominator(p1, q1))
            } else {
                V::load(&q0.x, &q1.x).sub(&V::load(&p0.x, &p1.x))
            };
            den.push((d, acc));
            acc = acc.mul(&d);
        }
        let (a0, a1) = acc.reduce::<1>().pack();
        let inv = to_ark::<Q>(&mul::<Q>(&a0, &a1)).inverse().expect("denominators are never zero");
        let inv = from_ark(&inv);
        let mut inv = V::load(&inv, &inv).mul(&V::load(&a1, &a0));

        // Backward: peel off each inverse and finish the additions.
        for (c, (d, prefix)) in pairs.chunks_exact(2).zip(den.iter()).rev() {
            let r = inv.mul(prefix);
            inv = inv.mul(d);
            let (i, j) = (c[0].0 as usize, c[1].0 as usize);
            let (p0, q0, p1, q1) = (&cur[i], &cur[i + 1], &cur[j], &cur[j + 1]);
            let (s0, s1) = if plain {
                let (px, py) = (V::load(&p0.x, &p1.x), V::load(&p0.y, &p1.y));
                let slope = V::load(&q0.y, &q1.y).sub(&py).mul(&r);
                chord(&px, &py, &V::load(&q0.x, &q1.x), &slope)
            } else {
                let (r0, r1) = r.reduce::<1>().pack();
                (special_add(p0, q0, &r0), special_add(p1, q1, &r1))
            };
            next[c[0].1 as usize] = s0;
            next[c[1].1 as usize] = s1;
        }
        if count % 2 == 1 {
            next.pop();
        }
    }
}

/// False only if p + q can use the chord formula. Looks at the low words
/// alone: loose coordinates are equal mod p if they differ by 0 or p, and zero
/// if they are 0 or p.
#[inline(always)]
fn may_be_special(p: &Aff, q: &Aff) -> bool {
    let m = Q::MODULUS.0[0];
    let d = q.x[0].wrapping_sub(p.x[0]);
    (d == 0) | (d == m) | (d == m.wrapping_neg()) | (p.x[0] == 0) | (p.x[0] == m) | (q.x[0] == 0) | (q.x[0] == m)
}

/// Denominator of the slope of p + q, never zero.
#[cold]
fn denominator(p: &Aff, q: &Aff) -> W {
    let one = from_ark(&Fq::ONE);
    if p.is_inf() || q.is_inf() {
        return one;
    }
    let dx = sub::<Q>(&q.x, &p.x);
    if !is_zero::<Q>(&dx) {
        dx
    } else if is_zero::<Q>(&sub::<Q>(&p.y, &q.y)) {
        add::<Q>(&p.y, &p.y) // doubling; no point of order 2 on BN254
    } else {
        one
    }
}

/// Two chord additions, given p, the x coordinates of q and the slopes.
#[inline(always)]
fn chord(px: &V<Q>, py: &V<Q>, qx: &V<Q>, slope: &V<Q>) -> (Aff, Aff) {
    let x = slope.mul(slope).sub(px).sub(qx).reduce::<5>();
    let y = slope.mul(&px.sub(&x)).sub(py).reduce::<3>();
    let ((x0, x1), (y0, y1)) = (x.pack(), y.pack());
    (Aff { x: x0, y: y0 }, Aff { x: x1, y: y1 })
}

/// Any addition, given the inverse of [`denominator`].
#[cold]
fn special_add(p: &Aff, q: &Aff, inv: &W) -> Aff {
    if p.is_inf() {
        return *q;
    }
    if q.is_inf() {
        return *p;
    }
    let slope = if !is_zero::<Q>(&sub::<Q>(&q.x, &p.x)) {
        mul::<Q>(&sub::<Q>(&q.y, &p.y), inv)
    } else if is_zero::<Q>(&sub::<Q>(&q.y, &p.y)) {
        let xx = mul::<Q>(&p.x, &p.x);
        mul::<Q>(&add::<Q>(&add::<Q>(&xx, &xx), &xx), inv)
    } else {
        return INF;
    };
    let both = |w: &W| V::load(w, w);
    chord(&both(&p.x), &both(&p.y), &both(&q.x), &both(&slope)).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Fr;
    use ark_ec::VariableBaseMSM;

    fn points(n: usize) -> Vec<G1Affine> {
        let g = G1Affine::generator();
        let mut acc = g * Fr::from(12345u64);
        let v: Vec<G1Projective> = (0..n)
            .map(|_| {
                acc = acc.double() + g;
                acc
            })
            .collect();
        G1Projective::normalize_batch(&v)
    }

    fn check(p: &[G1Affine], s: &[Fr]) {
        let a: Vec<Aff> = p.iter().map(Aff::from_ark).collect();
        let w: Vec<W> = s.iter().map(from_ark).collect();
        assert_eq!(msm(&a, &w), G1Projective::msm(&p[..s.len()], s).unwrap(), "n = {}", s.len());
    }

    #[test]
    fn matches_arkworks() {
        let p = points(40000);
        let mut x = Fr::from(3u64);
        let random: Vec<Fr> = (0..p.len())
            .map(|i| {
                x = x.square() + Fr::from(i as u64);
                x
            })
            .collect();
        for n in [1, 2, 3, 31, 100, 1000, 5001, 40000] {
            check(&p, &random[..n]);
        }
        // the shapes that occur in the prover
        let small: Vec<Fr> = (0..p.len()).map(|i| Fr::from((i % 3) as u64) - Fr::from((i % 2) as u64)).collect();
        check(&p, &small);
        check(&p, &vec![Fr::ZERO; 5000]);
        check(&p, &vec![-Fr::ONE; 20001]); // one bucket holds everything
        let limbs: Vec<Fr> = (0..p.len()).map(|i| Fr::from(u64::MAX - i as u64)).collect();
        check(&p, &limbs);
        let half = Fr::from(2u64).inverse().unwrap();
        check(&p, &[half, -half, half + Fr::ONE, Fr::ZERO, -Fr::ONE, Fr::ONE]);
    }

    #[test]
    fn repeated_opposite_and_infinite_points() {
        let g = points(4);
        let mut p = vec![g[0]; 3000];
        for i in 0..1000 {
            p[3 * i] = -g[0];
            p[i] = if i % 5 == 0 { G1Affine::identity() } else { g[i % 4] };
        }
        let s: Vec<Fr> = (0..p.len()).map(|i| Fr::from((i % 4) as u64)).collect();
        check(&p, &s);
        check(&p, &vec![Fr::ONE; p.len()]);
    }
}
