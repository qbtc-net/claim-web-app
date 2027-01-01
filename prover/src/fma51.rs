//! [`V`] for WebAssembly with relaxed SIMD: two field elements side by side,
//! each as five limbs of 51 bits.
//!
//! A 51x51 bit product is split exactly into a high and a low half by two fused
//! multiply-adds on doubles (Emmart's method). That is a single instruction on
//! x86 and ARM, while WASM integer SIMD has no wide multiplication that is
//! cheap on both.
//!
//! Relaxed SIMD allows an engine to compute the multiply-add unfused, which
//! would make low halves wrong. [`supported`] tests for that; do not use this
//! build where it returns false.
//!
//! # Ranges
//!
//! Limbs are signed 64-bit integers and additions do not carry. Call a value
//! *tight* if its four low limbs are in `[0, 2^51)` and its magnitude is below
//! 2^255 = 2.64p. Then:
//!
//! - `load`, `mul`, `mul_twiddle`, `reduce`, `carry_minus_2p` and `fold` return
//!   tight values;
//! - factors of `mul` must be tight or the difference of two tight values, and
//!   below 2.64p in magnitude. The result for |a| < A p, |b| < B p is between
//!   -0.19 AB p and (0.19 AB + 1) p;
//! - `reduce::<K>` takes sums of a few tight values in `(-K p, (8 - K) p)` and
//!   returns a value in `[0, 1.6p)`, the only kind `pack` accepts besides
//!   products of non-negative values.

use crate::mul::{canonical, limbs, Field4, W};
use core::arch::wasm32::*;
use std::marker::PhantomData;

const MASK: u64 = (1 << 51) - 1;

struct K<C>(PhantomData<C>);
impl<C: Field4> K<C> {
    const P: [u64; 5] = limbs::<5>(C::P, 51);
    /// -p^-1 mod 2^255
    const INV: [u64; 5] = limbs::<5>(neg_inv_255(C::P), 51);

    /// k * p by limbs, without carrying; k is small.
    const fn times(k: u64) -> [i64; 5] {
        let p = Self::P;
        [(k * p[0]) as i64, (k * p[1]) as i64, (k * p[2]) as i64, (k * p[3]) as i64, (k * p[4]) as i64]
    }
}

/// -p^-1 mod 2^255, by Newton's iteration.
const fn neg_inv_255(p: W) -> W {
    const fn mul(a: W, b: W) -> W {
        let mut r = [0u64; 4];
        let mut i = 0;
        while i < 4 {
            let mut carry = 0u128;
            let mut j = 0;
            while i + j < 4 {
                let v = r[i + j] as u128 + a[i] as u128 * b[j] as u128 + carry;
                r[i + j] = v as u64;
                carry = v >> 64;
                j += 1;
            }
            i += 1;
        }
        r
    }
    /// c - a
    const fn from(c: u64, a: W) -> W {
        let (r0, b0) = c.overflowing_sub(a[0]);
        let mut r = [r0, 0, 0, 0];
        let mut borrow = b0;
        let mut i = 1;
        while i < 4 {
            let (v, b1) = 0u64.overflowing_sub(a[i]);
            let (v, b2) = v.overflowing_sub(borrow as u64);
            r[i] = v;
            borrow = b1 | b2;
            i += 1;
        }
        r
    }
    let mut x = [1, 0, 0, 0];
    let mut i = 0;
    while i < 8 {
        x = mul(x, from(2, mul(p, x)));
        i += 1;
    }
    let mut r = from(0, x);
    r[3] &= u64::MAX >> 1;
    r
}

/// 1.5 * 2^103: a product of magnitude below 2^102 added to it stays in the same
/// binade, where the last mantissa bit is worth 2^51.
const C1: f64 = (3u128 << 102) as f64;
/// 1.5 * 2^52: the same for integers below 2^51.
const C3: f64 = (3u64 << 51) as f64;
const C1_BITS: i64 = C1.to_bits() as i64;
const C3_BITS: i64 = C3.to_bits() as i64;

/// True if the engine's relaxed multiply-add is fused.
pub fn supported() -> bool {
    // (2^27+1)^2 - 2^54 = 2^28 + 1 exactly; an unfused product loses the 1.
    let a = std::hint::black_box(f64x2_splat(134217729.0));
    let c = std::hint::black_box(f64x2_splat(-18014398509481984.0));
    f64x2_extract_lane::<0>(f64x2_relaxed_madd(a, a, c)) == 268435457.0
}

/// Two field elements that go through the same operations.
pub struct V<C>([v128; 5], PhantomData<C>);

impl<C> Clone for V<C> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<C> Copy for V<C> {}

/// Integers in (-2^51, 2^51) to doubles.
#[inline(always)]
fn to_f(v: v128) -> v128 {
    f64x2_sub(i64x2_add(v, i64x2_splat(C3_BITS)), f64x2_splat(C3))
}

/// Carries are taken with a logical shift, as x86 has no arithmetic one for
/// 64-bit lanes: a limb first borrows LEND from the next one, which pays it
/// back as PAID.
const LEND: i64 = 1 << 60;
const PAID: i64 = LEND >> 51;

/// Removes the exponent patterns of `lo` low and `hi` high halves.
const fn patterns(lo: i64, hi: i64) -> i64 {
    0i64.wrapping_sub(lo.wrapping_mul(C3_BITS)).wrapping_sub(hi.wrapping_mul(C1_BITS))
}

/// Number of (x, y) in 0..5 with x + y = i.
const fn terms(i: i64) -> i64 {
    if i < 0 || i > 8 {
        0
    } else if i < 5 {
        i + 1
    } else {
        9 - i
    }
}

/// What columns of a * b start from: the lower five, which are carried, lend;
/// the upper five also receive q * p.
const AB: [i64; 10] = {
    let mut s = [0; 10];
    let mut i = 0;
    while i < 10 {
        let k = i as i64;
        let twice = if i < 5 { 1 } else { 2 };
        let lend = if i < 9 { LEND } else { 0 };
        let paid = if i > 0 { PAID } else { 0 };
        s[i] = patterns(twice * terms(k), twice * terms(k - 1)).wrapping_add(lend - paid);
        i += 1;
    }
    s
};

/// The same for the quotient, of which only five columns exist.
const Q: [i64; 5] = {
    let mut s = [0; 5];
    let mut i = 0;
    while i < 5 {
        let k = i as i64;
        s[i] = patterns(terms(k), terms(k - 1)).wrapping_add(LEND - if i > 0 { PAID } else { 0 });
        i += 1;
    }
    s
};

/// Columns 3 and 4 of q * p. Together they are rounded to a multiple of 2^102,
/// hence half of that in column 4.
const QP3: i64 = patterns(terms(3), terms(2)).wrapping_add(LEND);
const QP4: i64 = patterns(terms(4), terms(3)).wrapping_add(LEND - PAID + (1 << 50));

/// Constants of the multiplication, each splatted over two lanes.
#[repr(C, align(16))]
struct Table {
    c1: [f64; 2],
    c13: [f64; 2],
    mask: [u64; 2],
    c3: [f64; 2],
    two52: [f64; 2],
    paid: [i64; 2],
    p: [[f64; 2]; 5],
    inv: [[f64; 2]; 5],
    ab: [[i64; 2]; 10],
    q: [[i64; 2]; 5],
    qp3: [i64; 2],
    qp4: [i64; 2],
}

const fn splat_i<const N: usize>(v: [i64; N]) -> [[i64; 2]; N] {
    let mut r = [[0; 2]; N];
    let mut i = 0;
    while i < N {
        r[i] = [v[i]; 2];
        i += 1;
    }
    r
}

const fn splat_f<const N: usize>(v: [u64; N]) -> [[f64; 2]; N] {
    let mut r = [[0.0; 2]; N];
    let mut i = 0;
    while i < N {
        r[i] = [v[i] as f64; 2];
        i += 1;
    }
    r
}

impl<C: Field4> K<C> {
    const TABLE: &'static Table = &Table {
        c1: [C1; 2],
        c13: [C1 + C3; 2],
        mask: [MASK; 2],
        c3: [C3; 2],
        two52: [TWO52; 2],
        paid: [PAID; 2],
        p: splat_f(Self::P),
        inv: splat_f(Self::INV),
        ab: splat_i(AB),
        q: splat_i(Q),
        qp3: [QP3; 2],
        qp4: [QP4; 2],
    };
}

extern "C" {
    fn qbtc_montgomery(out: *mut [v128; 5], a: *const [v128; 5], b: *const [v128; 5], table: *const Table);
}

// The multiplication is written in assembly for one reason: the order of its
// instructions. It sums columns one after the other, so that the two current
// columns, the constants and the ten limbs just fit the 16 vector registers of
// x86. LLVM reorders the same code written with intrinsics, and a third of what
// the engine then executes is spilling registers and rebuilding constants.
//
// The quotient q = -a * b / p mod 2^255 is computed in one go and not limb by
// limb. That takes a few more multiplications, but they do not wait for each
// other.
//
// Locals: 0 out, 1 a, 2 b, 3 table, 4 C1, 5 C1 + C3, 6 mask, 7 a high half,
// 8..13 limbs x, 13..18 limbs y, 18 and 19 the current and the next column
// (they swap roles), 20 and 21 limbs 3 and 4 of the lower half of a * b, 22..27
// columns 5..10, 27..30 limbs 0..3 of the lower half.
macro_rules! get {
    ($l:literal) => {
        concat!("local.get ", $l, "\n")
    };
}
macro_rules! set {
    ($l:literal) => {
        concat!("local.set ", $l, "\n")
    };
}
/// Loads from the table or an argument.
macro_rules! load {
    ($base:literal, $offset:literal) => {
        concat!("local.get ", $base, "\nv128.load ", $offset, "\n")
    };
}
/// cur += low(x * y), next += high(x * y); x and y are code pushing a value.
macro_rules! product {
    ($x:expr, $y:expr, $cur:literal, $next:literal) => {
        concat!(
            $x,
            $y,
            get!(4),
            "f64x2.relaxed_madd\n",
            "local.tee 7\n",
            get!($next),
            "i64x2.add\n",
            set!($next),
            $x,
            $y,
            get!(5),
            get!(7),
            "f64x2.sub\n",
            "f64x2.relaxed_madd\n",
            get!($cur),
            "i64x2.add\n",
            set!($cur),
        )
    };
}
/// Only the low half.
macro_rules! product_low {
    ($x:expr, $y:expr, $cur:literal) => {
        concat!(
            $x,
            $y,
            get!(5),
            $x,
            $y,
            get!(4),
            "f64x2.relaxed_madd\n",
            "f64x2.sub\n",
            "f64x2.relaxed_madd\n",
            get!($cur),
            "i64x2.add\n",
            set!($cur),
        )
    };
}
/// Only the high half.
macro_rules! product_high {
    ($x:expr, $y:expr, $next:literal) => {
        concat!($x, $y, get!(4), "f64x2.relaxed_madd\n", get!($next), "i64x2.add\n", set!($next))
    };
}
/// next += cur >> 51
macro_rules! carry {
    ($cur:literal, $next:literal) => {
        concat!(get!($cur), "i32.const 51\n", "i64x2.shr_u\n", get!($next), "i64x2.add\n", set!($next))
    };
}
/// Pushes the double of the 51-bit integer on the stack.
macro_rules! small {
    () => {
        concat!(load!(3, 64), "v128.or\n", load!(3, 64), "f64x2.sub\n")
    };
}
/// Loads signed limb at an address as a double.
macro_rules! limb {
    ($base:literal, $offset:literal, $l:literal) => {
        concat!(load!($base, $offset), load!(3, 48), "i64x2.add\n", load!(3, 48), "f64x2.sub\n", set!($l))
    };
}
macro_rules! column_out {
    ($l:literal, $offset:literal) => {
        concat!(get!(0), get!($l), "v128.store ", $offset, "\n")
    };
}

core::arch::global_asm!(
    ".globl qbtc_montgomery",
    ".type qbtc_montgomery,@function",
    "qbtc_montgomery:",
    ".functype qbtc_montgomery (i32, i32, i32, i32) -> ()",
    ".local v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128, v128",
    load!(3, 0), set!(4), load!(3, 16), set!(5), load!(3, 32), set!(6),
    limb!(1, 0, 8), limb!(1, 16, 9), limb!(1, 32, 10), limb!(1, 48, 11), limb!(1, 64, 12),
    limb!(2, 0, 13), limb!(2, 16, 14), limb!(2, 32, 15), limb!(2, 48, 16), limb!(2, 64, 17),
    load!(3, 256), set!(18),
    // column 0 of a * b
    load!(3, 272), set!(19),
    product!(get!(8), get!(13), 18, 19),
    carry!(18, 19),
    get!(18), get!(6), "v128.and\n", set!(27),
    // column 1 of a * b
    load!(3, 288), set!(18),
    product!(get!(8), get!(14), 19, 18),
    product!(get!(9), get!(13), 19, 18),
    carry!(19, 18),
    get!(19), get!(6), "v128.and\n", set!(28),
    // column 2 of a * b
    load!(3, 304), set!(19),
    product!(get!(8), get!(15), 18, 19),
    product!(get!(9), get!(14), 18, 19),
    product!(get!(10), get!(13), 18, 19),
    carry!(18, 19),
    get!(18), get!(6), "v128.and\n", set!(29),
    // column 3 of a * b
    load!(3, 320), set!(18),
    product!(get!(8), get!(16), 19, 18),
    product!(get!(9), get!(15), 19, 18),
    product!(get!(10), get!(14), 19, 18),
    product!(get!(11), get!(13), 19, 18),
    carry!(19, 18),
    get!(19), get!(6), "v128.and\n", set!(20),
    // column 4 of a * b
    load!(3, 336), set!(22),
    product!(get!(8), get!(17), 18, 22),
    product!(get!(9), get!(16), 18, 22),
    product!(get!(10), get!(15), 18, 22),
    product!(get!(11), get!(14), 18, 22),
    product!(get!(12), get!(13), 18, 22),
    carry!(18, 22),
    get!(18), get!(6), "v128.and\n", set!(21),
    // column 5 of a * b
    load!(3, 352), set!(23),
    product!(get!(9), get!(17), 22, 23),
    product!(get!(10), get!(16), 22, 23),
    product!(get!(11), get!(15), 22, 23),
    product!(get!(12), get!(14), 22, 23),
    // column 6 of a * b
    load!(3, 368), set!(24),
    product!(get!(10), get!(17), 23, 24),
    product!(get!(11), get!(16), 23, 24),
    product!(get!(12), get!(15), 23, 24),
    // column 7 of a * b
    load!(3, 384), set!(25),
    product!(get!(11), get!(17), 24, 25),
    product!(get!(12), get!(16), 24, 25),
    // column 8 of a * b
    load!(3, 400), set!(26),
    product!(get!(12), get!(17), 25, 26),
    // the lower half as doubles
    get!(27), small!(), set!(8),
    get!(28), small!(), set!(9),
    get!(29), small!(), set!(10),
    get!(20), small!(), set!(11),
    get!(21), small!(), set!(12),
    load!(3, 416), set!(18),
    // limb 0 of q
    load!(3, 432), set!(19),
    product!(get!(8), load!(3, 176), 18, 19),
    carry!(18, 19),
    get!(18), get!(6), "v128.and\n", small!(), set!(13),
    // limb 1 of q
    load!(3, 448), set!(18),
    product!(get!(8), load!(3, 192), 19, 18),
    product!(get!(9), load!(3, 176), 19, 18),
    carry!(19, 18),
    get!(19), get!(6), "v128.and\n", small!(), set!(14),
    // limb 2 of q
    load!(3, 464), set!(19),
    product!(get!(8), load!(3, 208), 18, 19),
    product!(get!(9), load!(3, 192), 18, 19),
    product!(get!(10), load!(3, 176), 18, 19),
    carry!(18, 19),
    get!(18), get!(6), "v128.and\n", small!(), set!(15),
    // limb 3 of q
    load!(3, 480), set!(18),
    product!(get!(8), load!(3, 224), 19, 18),
    product!(get!(9), load!(3, 208), 19, 18),
    product!(get!(10), load!(3, 192), 19, 18),
    product!(get!(11), load!(3, 176), 19, 18),
    carry!(19, 18),
    get!(19), get!(6), "v128.and\n", small!(), set!(16),
    // limb 4 of q
    product_low!(get!(8), load!(3, 240), 18),
    product_low!(get!(9), load!(3, 224), 18),
    product_low!(get!(10), load!(3, 208), 18),
    product_low!(get!(11), load!(3, 192), 18),
    product_low!(get!(12), load!(3, 176), 18),
    get!(18), get!(6), "v128.and\n", small!(), set!(17),
    // Add q * p. The lower half of the sum is a multiple of 2^255, so its carry
    // can be read off columns 3 and 4 by rounding; what columns 0 to 2 would add
    // is less than 2^-40 of a unit.
    get!(20), load!(3, 496), "i64x2.add\n", set!(18),
    get!(21), load!(3, 512), "i64x2.add\n", set!(19),
    product_high!(get!(13), load!(3, 128), 18),
    product_high!(get!(14), load!(3, 112), 18),
    product_high!(get!(15), load!(3, 96), 18),
    product!(get!(13), load!(3, 144), 18, 19),
    product!(get!(14), load!(3, 128), 18, 19),
    product!(get!(15), load!(3, 112), 18, 19),
    product!(get!(16), load!(3, 96), 18, 19),
    carry!(18, 19),
    product!(get!(13), load!(3, 160), 19, 22),
    product!(get!(14), load!(3, 144), 19, 22),
    product!(get!(15), load!(3, 128), 19, 22),
    product!(get!(16), load!(3, 112), 19, 22),
    product!(get!(17), load!(3, 96), 19, 22),
    carry!(19, 22),
    get!(22), load!(3, 80), "i64x2.sub\n", set!(22),
    product!(get!(14), load!(3, 160), 22, 23),
    product!(get!(15), load!(3, 144), 22, 23),
    product!(get!(16), load!(3, 128), 22, 23),
    product!(get!(17), load!(3, 112), 22, 23),
    product!(get!(15), load!(3, 160), 23, 24),
    product!(get!(16), load!(3, 144), 23, 24),
    product!(get!(17), load!(3, 128), 23, 24),
    product!(get!(16), load!(3, 160), 24, 25),
    product!(get!(17), load!(3, 144), 24, 25),
    product!(get!(17), load!(3, 160), 25, 26),
    column_out!(22, 0),
    column_out!(23, 16),
    column_out!(24, 32),
    column_out!(25, 48),
    column_out!(26, 64),
    "end_function",
);

impl<C: Field4> V<C> {
    #[inline(always)]
    fn new(l: [v128; 5]) -> Self {
        V(l, PhantomData)
    }

    #[inline(always)]
    pub fn load(a: &W, b: &W) -> Self {
        let m = u64x2_splat(MASK);
        let w: [v128; 4] = core::array::from_fn(|i| u64x2(a[i], b[i]));
        Self::new([
            v128_and(w[0], m),
            v128_and(v128_or(u64x2_shr(w[0], 51), u64x2_shl(w[1], 13)), m),
            v128_and(v128_or(u64x2_shr(w[1], 38), u64x2_shl(w[2], 26)), m),
            v128_and(v128_or(u64x2_shr(w[2], 25), u64x2_shl(w[3], 39)), m),
            u64x2_shr(w[3], 12),
        ])
    }

    /// Back to words. The value must be tight and not negative.
    #[inline(always)]
    pub fn pack(self) -> (W, W) {
        let r = self.0;
        let o = [
            v128_or(r[0], u64x2_shl(r[1], 51)),
            v128_or(u64x2_shr(r[1], 13), u64x2_shl(r[2], 38)),
            v128_or(u64x2_shr(r[2], 26), u64x2_shl(r[3], 25)),
            v128_or(u64x2_shr(r[3], 39), u64x2_shl(r[4], 12)),
        ];
        (
            core::array::from_fn(|i| u64x2_extract_lane::<0>(o[i])),
            core::array::from_fn(|i| u64x2_extract_lane::<1>(o[i])),
        )
    }

    #[inline(always)]
    pub fn add(&self, o: &Self) -> Self {
        Self::new(core::array::from_fn(|i| i64x2_add(self.0[i], o.0[i])))
    }

    #[inline(always)]
    pub fn sub(&self, o: &Self) -> Self {
        Self::new(core::array::from_fn(|i| i64x2_sub(self.0[i], o.0[i])))
    }

    /// Columns 5..10 of (a * b + q * p), which is a * b / 2^255 mod p, with the
    /// carry out of the lower columns added.
    #[inline(always)]
    fn montgomery(&self, o: &Self) -> [v128; 5] {
        let mut out = core::mem::MaybeUninit::<[v128; 5]>::uninit();
        // SAFETY: the function reads its inputs and writes the five columns.
        unsafe {
            qbtc_montgomery(out.as_mut_ptr(), &self.0, &o.0, K::<C>::TABLE);
            out.assume_init()
        }
    }

    /// Montgomery product for R = 2^256.
    #[inline(always)]
    pub fn mul(&self, o: &Self) -> Self {
        let t = self.montgomery(o);
        // halve: add p if odd, then shift right by one
        let m = u64x2_splat(MASK);
        let odd = i64x2_sub(i64x2_splat(0), v128_and(t[0], i64x2_splat(1)));
        let mut c = i64x2_splat(0);
        let mut r = [c; 5];
        for i in 0..5 {
            let v = i64x2_add(i64x2_add(t[i], c), v128_and(odd, i64x2_splat(K::<C>::P[i] as i64)));
            if i < 4 {
                c = u64x2_shr(v, 51);
                r[i] = v128_and(v, m);
            } else {
                r[i] = v;
            }
        }
        let one = i64x2_splat(1);
        let low = |i: usize| v128_or(u64x2_shr(r[i], 1), u64x2_shl(v128_and(r[i + 1], one), 50));
        let top = i64x2_sub(u64x2_shr(i64x2_add(r[4], i64x2_splat(1 << 52)), 1), i64x2_splat(1 << 51));
        Self::new([low(0), low(1), low(2), low(3), top])
    }

    /// Product with a factor prepared by [`V::twiddle`]: saves the halving.
    #[inline(always)]
    pub fn mul_twiddle(&self, o: &Self) -> Self {
        let t = self.montgomery(o);
        let m = u64x2_splat(MASK);
        let mut c = i64x2_splat(0);
        let mut r = [c; 5];
        for i in 0..4 {
            let v = i64x2_add(t[i], c);
            c = u64x2_shr(v, 51);
            r[i] = v128_and(v, m);
        }
        r[4] = i64x2_add(t[4], c);
        Self::new(r)
    }

    /// w / 2 in canonical form.
    pub fn twiddle(w: &W) -> W {
        let w = canonical::<C>(w);
        let p = C::P;
        let odd = (w[0] & 1).wrapping_neg();
        let mut carry = 0u128;
        let s: W = core::array::from_fn(|i| {
            let v = w[i] as u128 + (p[i] & odd) as u128 + carry;
            carry = v >> 64;
            v as u64
        });
        [s[0] >> 1 | s[1] << 63, s[1] >> 1 | s[2] << 63, s[2] >> 1 | s[3] << 63, s[3] >> 1]
    }

    pub fn from_twiddle(w: &W) -> W {
        crate::mul::add::<C>(w, w)
    }

    /// Adds `c` and carries.
    #[inline(always)]
    fn carry(self, c: [i64; 5]) -> Self {
        let m = u64x2_splat(MASK);
        let mut r = self.0;
        for i in 0..4 {
            let v = i64x2_add(r[i], i64x2_splat(c[i] + LEND));
            r[i] = v128_and(v, m);
            r[i + 1] = i64x2_add(r[i + 1], i64x2_sub(u64x2_shr(v, 51), i64x2_splat(PAID)));
        }
        r[4] = i64x2_add(r[4], i64x2_splat(c[4]));
        Self::new(r)
    }

    /// See the range rules above.
    #[inline(always)]
    pub fn reduce<const N: usize>(self) -> Self {
        let mut r = self.carry(K::<C>::times(N as u64)).0;
        // Compare top limbs only, erring towards not subtracting for 4p and 2p
        // so that nothing turns negative; the last step starts from 1.5p.
        for (k, above) in [(4, 4 * K::<C>::P[4]), (2, 2 * K::<C>::P[4]), (1, K::<C>::P[4] + K::<C>::P[4] / 2)] {
            let mask = i64x2_gt(r[4], i64x2_splat(above as i64 + 8));
            let kp = K::<C>::times(k);
            for i in 0..5 {
                r[i] = i64x2_sub(r[i], v128_and(mask, i64x2_splat(kp[i])));
            }
        }
        Self::new(r).carry([0; 5])
    }

    /// Carries a sum of two non-negative tight values below 4p, minus 2p.
    #[inline(always)]
    pub fn carry_minus_2p(self) -> Self {
        let p = K::<C>::times(2);
        self.carry([-p[0], -p[1], -p[2], -p[3], -p[4]])
    }

    /// Carries a value in (-4p, 4p) into (-2p, 2p).
    #[inline(always)]
    pub fn fold(self) -> Self {
        let negative = i64x2_lt(self.0[4], i64x2_splat(0));
        let p2 = K::<C>::times(2);
        // +2p if negative, -2p otherwise
        let r = core::array::from_fn(|i| {
            let d = v128_bitselect(i64x2_splat(p2[i]), i64x2_splat(-p2[i]), negative);
            i64x2_add(self.0[i], d)
        });
        Self::new(r).carry([0; 5])
    }
}

const TWO52: f64 = (1u64 << 52) as f64;
