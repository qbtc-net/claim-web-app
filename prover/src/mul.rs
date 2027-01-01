//! Field multiplication kernels.
//!
//! Everything in this crate stores field elements the way arkworks and gnark
//! do: four 64-bit words in Montgomery form with R = 2^256. Natively that is
//! also the fastest shape to multiply. WebAssembly has no 64x64 -> 128 bit
//! multiplication, so there the hot loops go through [`mul2`], which multiplies
//! two independent pairs at once with SIMD and splits the words into smaller
//! limbs on the fly.
//!
//! Values are "loose" between kernels: below 2p, not always below p.

use ark_ff::{Fp, MontBackend, MontConfig};

pub type Mont<C> = Fp<MontBackend<C, 4>, 4>;

/// Constants a kernel needs, derived from the arkworks field configuration.
pub trait Field4: MontConfig<4> {
    const P: [u64; 4] = Self::MODULUS.0;
    /// 2p, the bound of loose values.
    const P2: [u64; 4] = double(Self::MODULUS.0);
}
impl<C: MontConfig<4>> Field4 for C {}

pub(crate) const fn double(a: [u64; 4]) -> [u64; 4] {
    [a[0] << 1, (a[1] << 1) | (a[0] >> 63), (a[2] << 1) | (a[1] >> 63), (a[3] << 1) | (a[2] >> 63)]
}

/// -p^-1 mod 2^bits.
pub const fn neg_inv(p0: u64, bits: u32) -> u64 {
    let mut inv = 1u64;
    let mut i = 0;
    while i < 6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(p0.wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg() & ((1u64 << bits) - 1)
}

/// Split `p` into `N` limbs of `bits` bits.
pub const fn limbs<const N: usize>(p: [u64; 4], bits: u32) -> [u64; N] {
    let mask = (1u64 << bits) - 1;
    let mut out = [0u64; N];
    let mut i = 0;
    while i < N {
        let bit = i as u32 * bits;
        let (w, s) = ((bit / 64) as usize, bit % 64);
        if w < 4 {
            let mut v = p[w] >> s;
            if s != 0 && w + 1 < 4 {
                v |= p[w + 1] << (64 - s);
            }
            out[i] = v & mask;
        }
        i += 1;
    }
    out
}

/// Reference: arkworks' own multiplication.
#[inline(always)]
pub fn mul_ark<C: MontConfig<4>>(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let a = Mont::<C>::new_unchecked(ark_ff::BigInt(*a));
    let b = Mont::<C>::new_unchecked(ark_ff::BigInt(*b));
    (a * b).0 .0
}

/// Scalar Montgomery multiplication on nine 29-bit limbs held in u64. Partial
/// products are 58 bits, so a column never needs a carry before the end.
#[inline(always)]
pub fn mul_scalar29<C: Field4>(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    const M: u64 = (1 << 29) - 1;
    struct K<C>(core::marker::PhantomData<C>);
    impl<C: Field4> K<C> {
        const P: [u64; 9] = limbs::<9>(C::P, 29);
        const INV: u64 = neg_inv(C::P[0], 29);
    }
    let p = &K::<C>::P;
    // a is shifted left by 5 bits: reducing by 2^261 then divides by 2^256 net.
    let x = [
        (a[0] << 5) & M,
        (a[0] >> 24) & M,
        ((a[0] >> 53) | (a[1] << 11)) & M,
        (a[1] >> 18) & M,
        ((a[1] >> 47) | (a[2] << 17)) & M,
        (a[2] >> 12) & M,
        ((a[2] >> 41) | (a[3] << 23)) & M,
        (a[3] >> 6) & M,
        a[3] >> 35,
    ];
    let y = [
        b[0] & M,
        (b[0] >> 29) & M,
        ((b[0] >> 58) | (b[1] << 6)) & M,
        (b[1] >> 23) & M,
        ((b[1] >> 52) | (b[2] << 12)) & M,
        (b[2] >> 17) & M,
        ((b[2] >> 46) | (b[3] << 18)) & M,
        (b[3] >> 11) & M,
        b[3] >> 40,
    ];
    let mut t = [0u64; 9];
    macro_rules! round {
        ($i:expr) => {{
            let xi = x[$i];
            let t0 = t[0] + xi * y[0];
            let q = ((t0 as u32).wrapping_mul(K::<C>::INV as u32) as u64) & M;
            let c = (t0 + q * p[0]) >> 29;
            t[0] = t[1] + xi * y[1] + q * p[1] + c;
            t[1] = t[2] + xi * y[2] + q * p[2];
            t[2] = t[3] + xi * y[3] + q * p[3];
            t[3] = t[4] + xi * y[4] + q * p[4];
            t[4] = t[5] + xi * y[5] + q * p[5];
            t[5] = t[6] + xi * y[6] + q * p[6];
            t[6] = t[7] + xi * y[7] + q * p[7];
            t[7] = xi * y[8] + q * p[8];
        }};
    }
    round!(0);
    round!(1);
    round!(2);
    round!(3);
    round!(4);
    round!(5);
    round!(6);
    round!(7);
    round!(8);
    let mut c = 0u64;
    for v in t.iter_mut() {
        *v += c;
        c = *v >> 29;
        *v &= M;
    }
    [
        t[0] | (t[1] << 29) | (t[2] << 58),
        (t[2] >> 6) | (t[3] << 23) | (t[4] << 52),
        (t[4] >> 12) | (t[5] << 17) | (t[6] << 46),
        (t[6] >> 18) | (t[7] << 11) | (t[8] << 40),
    ]
}

#[cfg(target_arch = "wasm32")]
pub mod simd29 {
    use super::*;
    use core::arch::wasm32::*;

    struct K<C>(core::marker::PhantomData<C>);
    impl<C: Field4> K<C> {
        const P: [u64; 9] = limbs::<9>(C::P, 29);
        const INV: u64 = neg_inv(C::P[0], 29);
    }

    /// Put limb pairs from 64-bit lanes into the two low 32-bit lanes.
    #[inline(always)]
    fn narrow(v: v128) -> v128 {
        u32x4_shuffle::<0, 2, 0, 2>(v, v)
    }

    /// `(a0*b0, a1*b1)`, both below 2p for inputs below 2p.
    #[inline(always)]
    pub fn mul2<C: Field4>(a0: &[u64; 4], a1: &[u64; 4], b0: &[u64; 4], b1: &[u64; 4]) -> ([u64; 4], [u64; 4]) {
        let m = u64x2_splat((1 << 29) - 1);
        let w = [u64x2(a0[0], a1[0]), u64x2(a0[1], a1[1]), u64x2(a0[2], a1[2]), u64x2(a0[3], a1[3])];
        let and = |v| narrow(v128_and(v, m));
        let x = [
            and(u64x2_shl(w[0], 5)),
            and(u64x2_shr(w[0], 24)),
            and(v128_or(u64x2_shr(w[0], 53), u64x2_shl(w[1], 11))),
            and(u64x2_shr(w[1], 18)),
            and(v128_or(u64x2_shr(w[1], 47), u64x2_shl(w[2], 17))),
            and(u64x2_shr(w[2], 12)),
            and(v128_or(u64x2_shr(w[2], 41), u64x2_shl(w[3], 23))),
            and(u64x2_shr(w[3], 6)),
            narrow(u64x2_shr(w[3], 35)),
        ];
        let w = [u64x2(b0[0], b1[0]), u64x2(b0[1], b1[1]), u64x2(b0[2], b1[2]), u64x2(b0[3], b1[3])];
        let y = [
            and(w[0]),
            and(u64x2_shr(w[0], 29)),
            and(v128_or(u64x2_shr(w[0], 58), u64x2_shl(w[1], 6))),
            and(u64x2_shr(w[1], 23)),
            and(v128_or(u64x2_shr(w[1], 52), u64x2_shl(w[2], 12))),
            and(u64x2_shr(w[2], 17)),
            and(v128_or(u64x2_shr(w[2], 46), u64x2_shl(w[3], 18))),
            and(u64x2_shr(w[3], 11)),
            narrow(u64x2_shr(w[3], 40)),
        ];
        let p: [v128; 9] = core::array::from_fn(|i| u32x4_splat(K::<C>::P[i] as u32));
        let inv = u32x4_splat(K::<C>::INV as u32);
        let m32 = u32x4_splat((1 << 29) - 1);
        let mul = |a, b| u64x2_extmul_low_u32x4(a, b);
        let add = |a, b| u64x2_add(a, b);
        let mut t = [u64x2_splat(0); 8];
        macro_rules! round {
            ($i:expr) => {{
                let xi = x[$i];
                let t0 = add(t[0], mul(xi, y[0]));
                let q = v128_and(u32x4_mul(narrow(t0), inv), m32);
                let c = u64x2_shr(add(t0, mul(q, p[0])), 29);
                t[0] = add(add(add(t[1], mul(xi, y[1])), mul(q, p[1])), c);
                t[1] = add(add(t[2], mul(xi, y[2])), mul(q, p[2]));
                t[2] = add(add(t[3], mul(xi, y[3])), mul(q, p[3]));
                t[3] = add(add(t[4], mul(xi, y[4])), mul(q, p[4]));
                t[4] = add(add(t[5], mul(xi, y[5])), mul(q, p[5]));
                t[5] = add(add(t[6], mul(xi, y[6])), mul(q, p[6]));
                t[6] = add(add(t[7], mul(xi, y[7])), mul(q, p[7]));
                t[7] = add(mul(xi, y[8]), mul(q, p[8]));
            }};
        }
        round!(0);
        round!(1);
        round!(2);
        round!(3);
        round!(4);
        round!(5);
        round!(6);
        round!(7);
        round!(8);
        let mut c = u64x2_splat(0);
        let mut r = [u64x2_splat(0); 9];
        for i in 0..8 {
            let v = add(t[i], c);
            c = u64x2_shr(v, 29);
            r[i] = v128_and(v, m);
        }
        r[8] = c;
        let or3 = |a, b, c| v128_or(a, v128_or(b, c));
        let o = [
            or3(r[0], u64x2_shl(r[1], 29), u64x2_shl(r[2], 58)),
            or3(u64x2_shr(r[2], 6), u64x2_shl(r[3], 23), u64x2_shl(r[4], 52)),
            or3(u64x2_shr(r[4], 12), u64x2_shl(r[5], 17), u64x2_shl(r[6], 46)),
            or3(u64x2_shr(r[6], 18), u64x2_shl(r[7], 11), u64x2_shl(r[8], 40)),
        ];
        (
            core::array::from_fn(|i| u64x2_extract_lane::<0>(o[i])),
            core::array::from_fn(|i| u64x2_extract_lane::<1>(o[i])),
        )
    }
}

/// A field element as raw Montgomery words, possibly loose.
pub type W = [u64; 4];

pub const ZERO: W = [0; 4];

/// Montgomery multiplication with the two x86 carry chains. It leaves out the
/// final subtraction: 4p < 2^256, so loose inputs give a loose output.
#[cfg(all(target_arch = "x86_64", target_feature = "bmi2", target_feature = "adx"))]
#[inline(always)]
pub fn mul_adx<C: Field4>(a: &W, b: &W) -> W {
    let (t0, t1, t2, t3): (u64, u64, u64, u64);
    // SAFETY: reads 32 bytes behind each pointer, clobbers only what it declares.
    unsafe {
        core::arch::asm!(
            // round 0
            "xor eax, eax",
            "mov rdx, qword ptr [{a}]",
            "mulx {t1}, {t0}, qword ptr [{b}]",
            "mulx {t2}, rax, qword ptr [{b} + 8]",
            "adox {t1}, rax",
            "mulx {t3}, rax, qword ptr [{b} + 16]",
            "adox {t2}, rax",
            "mulx {h}, rax, qword ptr [{b} + 24]",
            "adox {t3}, rax",
            "mov eax, 0",
            "adox {h}, rax",
            "mov rdx, {inv}",
            "imul rdx, {t0}",
            "xor eax, eax",
            "mulx {c}, rax, qword ptr [{p}]",
            "adcx rax, {t0}",
            "mov {t0}, {c}",
            "adcx {t0}, {t1}",
            "mulx {t1}, rax, qword ptr [{p} + 8]",
            "adox {t0}, rax",
            "adcx {t1}, {t2}",
            "mulx {t2}, rax, qword ptr [{p} + 16]",
            "adox {t1}, rax",
            "adcx {t2}, {t3}",
            "mulx {t3}, rax, qword ptr [{p} + 24]",
            "adox {t2}, rax",
            "mov eax, 0",
            "adcx {t3}, rax",
            "adox {t3}, {h}",
            // round 1
            "xor eax, eax",
            "mov rdx, qword ptr [{a} + 8]",
            "mulx {h}, rax, qword ptr [{b}]",
            "adox {t0}, rax",
            "adcx {t1}, {h}",
            "mulx {h}, rax, qword ptr [{b} + 8]",
            "adox {t1}, rax",
            "adcx {t2}, {h}",
            "mulx {h}, rax, qword ptr [{b} + 16]",
            "adox {t2}, rax",
            "adcx {t3}, {h}",
            "mulx {h}, rax, qword ptr [{b} + 24]",
            "adox {t3}, rax",
            "mov eax, 0",
            "adcx {h}, rax",
            "adox {h}, rax",
            "mov rdx, {inv}",
            "imul rdx, {t0}",
            "xor eax, eax",
            "mulx {c}, rax, qword ptr [{p}]",
            "adcx rax, {t0}",
            "mov {t0}, {c}",
            "adcx {t0}, {t1}",
            "mulx {t1}, rax, qword ptr [{p} + 8]",
            "adox {t0}, rax",
            "adcx {t1}, {t2}",
            "mulx {t2}, rax, qword ptr [{p} + 16]",
            "adox {t1}, rax",
            "adcx {t2}, {t3}",
            "mulx {t3}, rax, qword ptr [{p} + 24]",
            "adox {t2}, rax",
            "mov eax, 0",
            "adcx {t3}, rax",
            "adox {t3}, {h}",
            // round 2
            "xor eax, eax",
            "mov rdx, qword ptr [{a} + 16]",
            "mulx {h}, rax, qword ptr [{b}]",
            "adox {t0}, rax",
            "adcx {t1}, {h}",
            "mulx {h}, rax, qword ptr [{b} + 8]",
            "adox {t1}, rax",
            "adcx {t2}, {h}",
            "mulx {h}, rax, qword ptr [{b} + 16]",
            "adox {t2}, rax",
            "adcx {t3}, {h}",
            "mulx {h}, rax, qword ptr [{b} + 24]",
            "adox {t3}, rax",
            "mov eax, 0",
            "adcx {h}, rax",
            "adox {h}, rax",
            "mov rdx, {inv}",
            "imul rdx, {t0}",
            "xor eax, eax",
            "mulx {c}, rax, qword ptr [{p}]",
            "adcx rax, {t0}",
            "mov {t0}, {c}",
            "adcx {t0}, {t1}",
            "mulx {t1}, rax, qword ptr [{p} + 8]",
            "adox {t0}, rax",
            "adcx {t1}, {t2}",
            "mulx {t2}, rax, qword ptr [{p} + 16]",
            "adox {t1}, rax",
            "adcx {t2}, {t3}",
            "mulx {t3}, rax, qword ptr [{p} + 24]",
            "adox {t2}, rax",
            "mov eax, 0",
            "adcx {t3}, rax",
            "adox {t3}, {h}",
            // round 3
            "xor eax, eax",
            "mov rdx, qword ptr [{a} + 24]",
            "mulx {h}, rax, qword ptr [{b}]",
            "adox {t0}, rax",
            "adcx {t1}, {h}",
            "mulx {h}, rax, qword ptr [{b} + 8]",
            "adox {t1}, rax",
            "adcx {t2}, {h}",
            "mulx {h}, rax, qword ptr [{b} + 16]",
            "adox {t2}, rax",
            "adcx {t3}, {h}",
            "mulx {h}, rax, qword ptr [{b} + 24]",
            "adox {t3}, rax",
            "mov eax, 0",
            "adcx {h}, rax",
            "adox {h}, rax",
            "mov rdx, {inv}",
            "imul rdx, {t0}",
            "xor eax, eax",
            "mulx {c}, rax, qword ptr [{p}]",
            "adcx rax, {t0}",
            "mov {t0}, {c}",
            "adcx {t0}, {t1}",
            "mulx {t1}, rax, qword ptr [{p} + 8]",
            "adox {t0}, rax",
            "adcx {t1}, {t2}",
            "mulx {t2}, rax, qword ptr [{p} + 16]",
            "adox {t1}, rax",
            "adcx {t2}, {t3}",
            "mulx {t3}, rax, qword ptr [{p} + 24]",
            "adox {t2}, rax",
            "mov eax, 0",
            "adcx {t3}, rax",
            "adox {t3}, {h}",
            a = in(reg) a.as_ptr(),
            b = in(reg) b.as_ptr(),
            p = in(reg) &C::P,
            inv = in(reg) C::INV,
            t0 = out(reg) t0,
            t1 = out(reg) t1,
            t2 = out(reg) t2,
            t3 = out(reg) t3,
            h = out(reg) _,
            c = out(reg) _,
            out("rax") _,
            out("rdx") _,
            options(pure, readonly, nostack),
        );
    }
    [t0, t1, t2, t3]
}

/// Product of one pair. Loose inputs, loose output.
#[inline(always)]
pub fn mul<C: Field4>(a: &W, b: &W) -> W {
    #[cfg(all(target_arch = "x86_64", target_feature = "bmi2", target_feature = "adx"))]
    return mul_adx::<C>(a, b);
    // arkworks subtracts p at most once, which also works for loose inputs:
    // 4p^2 / 2^256 + p < 2p.
    #[cfg(not(any(
        target_arch = "wasm32",
        all(target_arch = "x86_64", target_feature = "bmi2", target_feature = "adx")
    )))]
    return mul_ark::<C>(a, b);
    #[cfg(target_arch = "wasm32")]
    return mul_scalar29::<C>(a, b);
}

/// Two independent products: the kernel every hot loop is built on.
#[inline(always)]
pub fn mul2<C: Field4>(a0: &W, a1: &W, b0: &W, b1: &W) -> (W, W) {
    #[cfg(not(target_arch = "wasm32"))]
    return (mul::<C>(a0, b0), mul::<C>(a1, b1));
    #[cfg(all(target_arch = "wasm32", feature = "relaxed-simd"))]
    return V::<C>::load(a0, a1).mul(&V::load(b0, b1)).pack();
    #[cfg(all(target_arch = "wasm32", not(feature = "relaxed-simd")))]
    return simd29::mul2::<C>(a0, a1, b0, b1);
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn sub_words(a: &W, b: &W) -> (W, bool) {
    use core::arch::x86_64::_subborrow_u64;
    let mut r = ZERO;
    // SAFETY: baseline x86-64 instructions (the block is needed by older compilers).
    #[allow(unused_unsafe)]
    let c = unsafe {
        let c = _subborrow_u64(0, a[0], b[0], &mut r[0]);
        let c = _subborrow_u64(c, a[1], b[1], &mut r[1]);
        let c = _subborrow_u64(c, a[2], b[2], &mut r[2]);
        _subborrow_u64(c, a[3], b[3], &mut r[3])
    };
    (r, c != 0)
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn add_words(a: &W, b: &W) -> W {
    use core::arch::x86_64::_addcarry_u64;
    let mut r = ZERO;
    // SAFETY: as above.
    #[allow(unused_unsafe)]
    unsafe {
        let c = _addcarry_u64(0, a[0], b[0], &mut r[0]);
        let c = _addcarry_u64(c, a[1], b[1], &mut r[1]);
        let c = _addcarry_u64(c, a[2], b[2], &mut r[2]);
        _addcarry_u64(c, a[3], b[3], &mut r[3]);
    }
    r
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
fn sub_words(a: &W, b: &W) -> (W, bool) {
    let (r0, c0) = a[0].overflowing_sub(b[0]);
    let (r1, c1) = a[1].overflowing_sub(b[1]);
    let (r1, d1) = r1.overflowing_sub(c0 as u64);
    let (r2, c2) = a[2].overflowing_sub(b[2]);
    let (r2, d2) = r2.overflowing_sub((c1 | d1) as u64);
    let (r3, c3) = a[3].overflowing_sub(b[3]);
    let (r3, d3) = r3.overflowing_sub((c2 | d2) as u64);
    ([r0, r1, r2, r3], c3 | d3)
}

/// Addition that cannot overflow 256 bits.
#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
fn add_words(a: &W, b: &W) -> W {
    let (r0, c0) = a[0].overflowing_add(b[0]);
    let (r1, c1) = a[1].overflowing_add(b[1]);
    let (r1, d1) = r1.overflowing_add(c0 as u64);
    let (r2, c2) = a[2].overflowing_add(b[2]);
    let (r2, d2) = r2.overflowing_add((c1 | d1) as u64);
    [r0, r1, r2, a[3].wrapping_add(b[3]).wrapping_add((c2 | d2) as u64)]
}

#[inline(always)]
fn select(c: bool, a: &W, b: &W) -> W {
    let m = (c as u64).wrapping_neg();
    core::array::from_fn(|i| (a[i] & m) | (b[i] & !m))
}

/// Loose addition: result below 2p.
#[inline(always)]
pub fn add<C: Field4>(a: &W, b: &W) -> W {
    let s = add_words(a, b);
    let (d, borrow) = sub_words(&s, &C::P2);
    select(borrow, &s, &d)
}

/// Loose subtraction: result below 2p.
#[inline(always)]
pub fn sub<C: Field4>(a: &W, b: &W) -> W {
    let (d, borrow) = sub_words(a, b);
    let m = (borrow as u64).wrapping_neg();
    let p2 = C::P2;
    add_words(&d, &core::array::from_fn(|i| p2[i] & m))
}

/// True for 0 and for p, the two loose forms of zero.
#[inline(always)]
pub fn is_zero<C: Field4>(a: &W) -> bool {
    (a[0] == 0 && *a == ZERO) || (a[0] == C::P[0] && *a == C::P)
}

/// Canonical form of a loose value.
#[inline(always)]
pub fn canonical<C: Field4>(a: &W) -> W {
    let (d, borrow) = sub_words(a, &C::P);
    select(borrow, a, &d)
}

#[inline(always)]
pub fn to_ark<C: Field4>(a: &W) -> Mont<C> {
    Mont::<C>::new_unchecked(ark_ff::BigInt(canonical::<C>(a)))
}

#[inline(always)]
pub fn from_ark<C: Field4>(a: &Mont<C>) -> W {
    a.0 .0
}

/// Out of Montgomery form: the canonical integer.
#[inline(always)]
pub fn to_int2<C: Field4>(a: &W, b: &W) -> (W, W) {
    const ONE: W = [1, 0, 0, 0];
    let (x, y) = mul2::<C>(a, b, &ONE, &ONE);
    (canonical::<C>(&x), canonical::<C>(&y))
}

#[cfg(all(target_arch = "wasm32", feature = "relaxed-simd"))]
pub use crate::fma51::V;
#[cfg(not(all(target_arch = "wasm32", feature = "relaxed-simd")))]
pub use crate::pair::V;

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::{Fq, FqConfig, Fr, FrConfig};
    use ark_ff::{AdditiveGroup, Field, PrimeField};

    fn samples<C: Field4>() -> Vec<W> {
        let mut x = Mont::<C>::from(7u64);
        let mut v = vec![ZERO, C::P, from_ark(&Mont::<C>::ONE), from_ark(&-Mont::<C>::ONE)];
        for i in 0..60u64 {
            x = x.square() + Mont::<C>::from(i);
            let w = from_ark(&x);
            v.push(w);
            v.push(add_words(&w, &C::P)); // the loose twin
        }
        v
    }

    fn check<C: Field4>() {
        let v = samples::<C>();
        let strict = |w: &W| to_ark::<C>(w);
        for a in &v {
            assert_eq!(is_zero::<C>(a), strict(a) == Mont::<C>::ZERO);
            for b in &v {
                let (x, y) = (strict(a), strict(b));
                for (got, want) in [
                    (mul::<C>(a, b), x * y),
                    (mul_scalar29::<C>(a, b), x * y),
                    (mul2::<C>(a, b, b, a).1, x * y),
                    (add::<C>(a, b), x + y),
                    (sub::<C>(a, b), x - y),
                ] {
                    assert!(sub_words(&got, &C::P2).1, "result is not loose");
                    assert_eq!(strict(&got), want);
                }
            }
            assert_eq!(to_int2::<C>(a, a).0, strict(a).into_bigint().0);
        }
    }

    #[test]
    fn kernels_match_arkworks() {
        check::<FqConfig>();
        check::<FrConfig>();
        let _ = (Fq::from(1u64), Fr::from(1u64));
    }
}
