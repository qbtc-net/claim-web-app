//! The gnark hints the claim circuit uses. A hint computes wires that the
//! constraints then check, so a mistake here makes proving fail; it cannot
//! make a false statement provable.

use crate::lattice::rational_reconstruct_ext;
use ark_bn254::Fr;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField};
use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::{One, Signed, Zero};
use std::collections::HashMap;

pub const INV_ZERO: u32 = 0;
pub const COMMITMENT: u32 = 1;
pub const COMB_CHAIN_LAMBDA: u32 = 2;
pub const COMB_RECODE: u32 = 3;
pub const RATIONAL_RECONSTRUCT_EXT: u32 = 4;
pub const SCALAR_MUL: u32 = 5;
pub const TANGENT: u32 = 6;
pub const UNIFIED_SLOPE: u32 = 7;
pub const BATCH_DIV_BY_SUB: u32 = 8;
pub const COUNT: u32 = 9;
pub const N_BITS: u32 = 10;
pub const PARTITION: u32 = 11;
pub const DIV: u32 = 12;
pub const MUL: u32 = 13;
pub const POLY_MV: u32 = 14;
pub const AND: u32 = 15;
pub const TO_BYTES: u32 = 16;
pub const XOR: u32 = 17;
pub const DECOMPOSE: u32 = 18;

type Res<T = ()> = Result<T, String>;

pub fn run(id: u32, input: &[Fr], out: &mut [Fr]) -> Res {
    match id {
        INV_ZERO => {
            arity(input, 1, out, 1)?;
            out[0] = input[0].inverse().unwrap_or(Fr::ZERO);
        }
        BATCH_DIV_BY_SUB => batch_div_by_sub(input, out)?,
        COUNT => count(input, out)?,
        N_BITS => {
            arity(input, 1, out, out.len())?;
            let v = input[0].into_bigint();
            for (i, o) in out.iter_mut().enumerate() {
                *o = Fr::from(v.get_bit(i));
            }
        }
        PARTITION => {
            arity(input, 2, out, 2)?;
            let split = small(&input[0])? as u32;
            let v = input[1].into_bigint();
            out[0] = Fr::from_bigint(v >> split).ok_or("partition")?;
            out[1] = input[1] - out[0] * Fr::from(2u64).pow([split as u64]);
        }
        AND | XOR => {
            arity(input, 2, out, 1)?;
            let (a, b) = (input[0].into_bigint(), input[1].into_bigint());
            let v = if id == AND { a & b } else { a ^ b };
            out[0] = Fr::from_le_bytes_mod_order(&v.to_bytes_le());
        }
        TO_BYTES => {
            arity(input, 2, out, small(&input[0])?)?;
            let v = small(&input[1])? as u64;
            for (i, o) in out.iter_mut().enumerate() {
                *o = Fr::from(if i < 8 { v >> (8 * i) & 0xff } else { 0 });
            }
        }
        DECOMPOSE => {
            let (size, limb) = (small(&input[0])?, small(&input[1])?);
            if limb == 0 || limb >= 64 {
                return Err("decompose: unsupported limb size".into());
            }
            arity(input, 3, out, size.div_ceil(limb))?;
            let v = input[2].into_bigint().0;
            for (i, o) in out.iter_mut().enumerate() {
                *o = Fr::from(window(&v, i * limb, limb));
            }
        }
        DIV => div(input, out)?,
        MUL => mul(input, out)?,
        POLY_MV => poly_mv(input, out)?,
        COMB_CHAIN_LAMBDA => emulated(input, out, |f| {
            let p = f[0].modulus.clone();
            let [lam, x, xt_prev, yt_prev, xt, yt] = f[0].inputs::<6>()?;
            let y = ((xt_prev - &x) * lam - yt_prev).mod_floor(&p);
            let den = inverse(&(&xt - &x), &p).ok_or("comb chain: x-coordinate collision")?;
            f[0].out(0, ((yt - y) * den).mod_floor(&p))
        })?,
        TANGENT => emulated(input, out, |f| {
            let p = f[0].modulus.clone();
            let [x, y] = f[0].inputs::<2>()?;
            let v = tangent(&x, &y, &p).unwrap_or_default();
            f[0].out(0, v)
        })?,
        UNIFIED_SLOPE => emulated(input, out, |f| {
            let p = f[0].modulus.clone();
            let [x1, y1, x2, y2] = f[0].inputs::<4>()?;
            let v = match inverse(&(&x2 - &x1), &p) {
                Some(inv) => ((y2 - y1) * inv).mod_floor(&p),
                // equal x: the tangent, or its bare numerator at a 2-torsion point
                None => tangent(&x1, &y1, &p).unwrap_or_else(|| three_squared(&x1).mod_floor(&p)),
            };
            f[0].out(0, v)
        })?,
        COMB_RECODE => comb_recode(input, out)?,
        SCALAR_MUL => emulated(input, out, |f| {
            if f.len() != 2 || f[0].modulus != secp_modulus() {
                return Err("scalar multiplication on an unknown curve".into());
            }
            let [x, y] = f[0].inputs::<2>()?;
            let [s] = f[1].inputs::<1>()?;
            let coord = |v: BigInt| ark_secp256k1::Fq::from(v.to_biguint().unwrap());
            let point = ark_secp256k1::Affine::new_unchecked(coord(x), coord(y));
            let q = point.mul_bigint(s.to_biguint().unwrap().to_u64_digits()).into_affine();
            let (x, y) = q.xy().unwrap_or_default();
            f[0].out(0, big(x.into_bigint().into()))?;
            f[0].out(1, big(y.into_bigint().into()))
        })?,
        RATIONAL_RECONSTRUCT_EXT => rational_reconstruct(input, out)?,
        _ => return Err(format!("unknown hint {id}")),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// conversions
// ---------------------------------------------------------------------------

fn arity(input: &[Fr], nb_in: usize, out: &[Fr], nb_out: usize) -> Res {
    if input.len() == nb_in && out.len() == nb_out {
        Ok(())
    } else {
        Err(format!("hint got {} inputs and {} outputs", input.len(), out.len()))
    }
}

/// A value that must fit a machine word.
fn small(v: &Fr) -> Res<usize> {
    let w = v.into_bigint().0;
    if w[1] | w[2] | w[3] != 0 {
        return Err("hint parameter is too large".into());
    }
    Ok(usize::try_from(w[0]).map_err(|_| "hint parameter is too large")?)
}

fn big(v: BigUint) -> BigInt {
    BigInt::from_biguint(Sign::Plus, v)
}

fn from_fr(v: &Fr) -> BigInt {
    big(v.into_bigint().into())
}

fn to_fr(v: &BigInt) -> Fr {
    let m = Fr::from(v.magnitude().clone());
    if v.is_negative() {
        -m
    } else {
        m
    }
}

/// Bits `at..at + len` (len < 64) of a 256-bit integer.
fn window(v: &[u64; 4], at: usize, len: usize) -> u64 {
    let (k, s) = (at / 64, at % 64);
    if k > 3 {
        return 0;
    }
    let mut r = v[k] >> s;
    if s != 0 && k < 3 {
        r |= v[k + 1] << (64 - s);
    }
    r & ((1 << len) - 1)
}

fn recompose(limbs: &[BigInt], bits: usize) -> BigInt {
    limbs.iter().rev().fold(BigInt::zero(), |acc, l| (acc << bits) + l)
}

/// Splits a non-negative integer into limbs.
fn decompose(v: &BigInt, bits: usize, out: &mut [Fr]) -> Res<Vec<BigInt>> {
    if v.bits() as usize > out.len() * bits {
        return Err("decomposed integer does not fit".into());
    }
    let mask = (BigInt::one() << bits) - 1;
    let limbs: Vec<BigInt> = (0..out.len()).map(|i| (v >> (i * bits)) & &mask).collect();
    for (o, l) in out.iter_mut().zip(&limbs) {
        *o = to_fr(l);
    }
    Ok(limbs)
}

fn inverse(v: &BigInt, p: &BigInt) -> Option<BigInt> {
    v.mod_floor(p).to_biguint()?.modinv(&p.to_biguint()?).map(big)
}

/// 3x^2 / 2y, or None if y = 0.
fn tangent(x: &BigInt, y: &BigInt, p: &BigInt) -> Option<BigInt> {
    let inv = inverse(&(y * 2), p)?;
    Some((three_squared(x) * inv).mod_floor(p))
}

fn three_squared(x: &BigInt) -> BigInt {
    let xx: BigInt = x * x;
    xx * 3
}

fn secp_modulus() -> BigInt {
    big(ark_secp256k1::Fq::MODULUS.into())
}

// ---------------------------------------------------------------------------
// lookup arguments
// ---------------------------------------------------------------------------

/// out[i] = in[1 + i] / (in[0] - in[1 + n + i])
fn batch_div_by_sub(input: &[Fr], out: &mut [Fr]) -> Res {
    let n = out.len();
    arity(input, 1 + 2 * n, out, n)?;
    let (num, table) = input[1..].split_at(n);
    for (o, t) in out.iter_mut().zip(table) {
        *o = input[0] - t;
        if *o == Fr::ZERO {
            return Err("lookup challenge hits the table".into());
        }
    }
    ark_ff::batch_inversion(out);
    for (o, v) in out.iter_mut().zip(num) {
        *o *= v;
    }
    Ok(())
}

/// How often each table row occurs among the queries.
fn count(input: &[Fr], out: &mut [Fr]) -> Res {
    if input.len() < 3 {
        return Err("count: no input".into());
    }
    let (rows, width) = (small(&input[0])?, small(&input[1])?);
    let input = &input[2..];
    if rows != out.len() || width == 0 || input.len() < rows * width || !input.len().is_multiple_of(width) {
        return Err("count: wrong shape".into());
    }
    let (table, queries) = input.split_at(rows * width);
    let mut position = HashMap::with_capacity(rows);
    for (i, row) in table.chunks_exact(width).enumerate() {
        if position.insert(row, i).is_some() {
            return Err("count: duplicate table row".into());
        }
    }
    let mut counts = vec![0u64; rows];
    for q in queries.chunks_exact(width) {
        counts[*position.get(q).ok_or("count: query is not in the table")?] += 1;
    }
    for (o, c) in out.iter_mut().zip(counts) {
        *o = Fr::from(c);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// emulated field arithmetic
// ---------------------------------------------------------------------------

fn div(input: &[Fr], out: &mut [Fr]) -> Res {
    let [bits, limbs, den_limbs, num_limbs] = params(input)?;
    let v: Vec<BigInt> = input[4..].iter().map(from_fr).collect();
    if v.len() != limbs + num_limbs + den_limbs {
        return Err("div: wrong shape".into());
    }
    let p = recompose(&v[..limbs], bits);
    let num = recompose(&v[limbs..limbs + num_limbs], bits);
    let den = recompose(&v[limbs + num_limbs..], bits);
    let inv = inverse(&den, &p).ok_or("div: no modular inverse")?;
    decompose(&(num * inv).mod_floor(&p), bits, out).map(drop)
}

fn params<const N: usize>(input: &[Fr]) -> Res<[usize; N]> {
    if input.len() < N {
        return Err("hint has too few inputs".into());
    }
    let mut r = [0; N];
    for (r, v) in r.iter_mut().zip(input) {
        *r = small(v)?;
    }
    Ok(r)
}

fn product_len(a: usize, b: usize) -> usize {
    (a + b).saturating_sub(1)
}

fn limb_mul(a: &[BigInt], b: &[BigInt]) -> Vec<BigInt> {
    let mut r = vec![BigInt::zero(); product_len(a.len(), b.len())];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            r[i + j] += x * y;
        }
    }
    r
}

/// Carries of lhs - rhs when its columns are aligned to `bits`-bit limbs.
fn carries(lhs: &[BigInt], rhs: &[BigInt], bits: usize, out: &mut [Fr]) {
    let mut carry = BigInt::zero();
    for (i, o) in out.iter_mut().enumerate() {
        carry += lhs.get(i).cloned().unwrap_or_default();
        carry -= rhs.get(i).cloned().unwrap_or_default();
        carry >>= bits; // rounds down, like Go
        *o = to_fr(&carry);
    }
}

/// a * b = quo * p + rem, with carries.
fn mul(input: &[Fr], out: &mut [Fr]) -> Res {
    let [bits, limbs, a_len, quo_len] = params(input)?;
    let v: Vec<BigInt> = input[4..].iter().map(from_fr).collect();
    if v.len() < limbs + a_len {
        return Err("mul: wrong shape".into());
    }
    let (p, rest) = v.split_at(limbs);
    let (a, b) = rest.split_at(a_len);
    let carry_len = product_len(a_len, b.len()).max(product_len(quo_len, limbs)) - 1;
    if out.len() != quo_len + limbs + carry_len {
        return Err("mul: wrong output length".into());
    }
    let (pv, ab) = (recompose(p, bits), recompose(a, bits) * recompose(b, bits));
    let (quo, rem) = if pv.is_zero() { Default::default() } else { ab.div_rem(&pv) };
    let (quo_out, out) = out.split_at_mut(quo_len);
    let (rem_out, carry_out) = out.split_at_mut(limbs);
    let quo = decompose(&quo, bits, quo_out)?;
    let rem = decompose(&rem, bits, rem_out)?;
    let mut rhs = limb_mul(&quo, p);
    rhs.resize(rhs.len().max(rem.len()), BigInt::zero());
    for (r, v) in rhs.iter_mut().zip(rem) {
        *r += v;
    }
    carries(&limb_mul(a, b), &rhs, bits, carry_out);
    Ok(())
}

/// A multivariate polynomial evaluated modulo p: f(x) = rem ± quo * p.
fn poly_mv(input: &[Fr], out: &mut [Fr]) -> Res {
    let [bits, limbs, nb_terms, nb_vars, quo_len, rem_len, carry_len] = params(input)?;
    if out.len() != quo_len + rem_len + carry_len + 1 {
        return Err("poly: wrong output length".into());
    }
    let mut at = 7;
    let mut take = |n: usize| -> Res<&[Fr]> {
        let s = input.get(at..at + n).ok_or("poly: inputs missing")?;
        at += n;
        Ok(s)
    };
    let negative: Vec<bool> = take(nb_terms)?.iter().map(|s| *s != Fr::ZERO).collect();
    let powers: Vec<usize> = take(nb_terms * nb_vars)?.iter().map(small).collect::<Res<_>>()?;
    let coefs: Vec<BigInt> = take(nb_terms)?.iter().map(from_fr).collect();
    let p: Vec<BigInt> = take(limbs)?.iter().map(from_fr).collect();
    let mut vars = Vec::with_capacity(nb_vars);
    for _ in 0..nb_vars {
        let n = small(&take(1)?[0])?;
        vars.push(take(n)?.iter().map(from_fr).collect::<Vec<_>>());
    }
    if at != input.len() {
        return Err("poly: inputs not exhausted".into());
    }

    // the same polynomial on whole values and limb by limb
    let values: Vec<BigInt> = vars.iter().map(|v| recompose(v, bits)).collect();
    let mut full = BigInt::zero();
    let mut lhs: Vec<BigInt> = Vec::new();
    for t in 0..nb_terms {
        let mut value = coefs[t].clone();
        let mut columns = vec![coefs[t].clone()];
        for (i, &pow) in powers[t * nb_vars..(t + 1) * nb_vars].iter().enumerate() {
            for _ in 0..pow {
                value *= &values[i];
                columns = limb_mul(&columns, &vars[i]);
            }
        }
        lhs.resize(lhs.len().max(columns.len()), BigInt::zero());
        if negative[t] {
            full -= value;
            lhs.iter_mut().zip(columns).for_each(|(l, c)| *l -= c);
        } else {
            full += value;
            lhs.iter_mut().zip(columns).for_each(|(l, c)| *l += c);
        }
    }

    let pv = recompose(&p, bits);
    let (quo, rem) = if pv.is_zero() { Default::default() } else { full.div_mod_floor(&pv) };
    let quo_negative = quo.is_negative();
    let (quo_out, out) = out.split_at_mut(quo_len);
    let (rem_out, out) = out.split_at_mut(rem_len);
    let (carry_out, sign_out) = out.split_at_mut(carry_len);
    sign_out[0] = Fr::from(quo_negative);
    let quo = decompose(&quo.abs(), bits, quo_out)?;
    let rem = if rem_len > 0 {
        decompose(&rem, bits, rem_out)?
    } else if rem.is_zero() {
        vec![]
    } else {
        return Err("value asserted to be zero is not (is the signature valid?)".into());
    };
    let mut rhs = limb_mul(&quo, &p);
    if quo_negative {
        rhs.iter_mut().for_each(|v| *v = -std::mem::take(v));
    }
    rhs.resize(rhs.len().max(rem.len()), BigInt::zero());
    for (r, v) in rhs.iter_mut().zip(rem) {
        *r += v;
    }
    carries(&lhs, &rhs, bits, carry_out);
    Ok(())
}

// ---------------------------------------------------------------------------
// gnark's wrapper for hints on emulated elements
// ---------------------------------------------------------------------------

struct Emulated {
    modulus: BigInt,
    limbs: usize,
    bits: usize,
    input: Vec<BigInt>,
    output: Vec<BigInt>,
}

impl Emulated {
    /// The inputs, reduced.
    fn inputs<const N: usize>(&self) -> Res<[BigInt; N]> {
        let v: Vec<BigInt> = self.input.iter().map(|v| v.mod_floor(&self.modulus)).collect();
        v.try_into().map_err(|_| "emulated hint: wrong number of inputs".into())
    }
    fn out(&mut self, i: usize, v: BigInt) -> Res {
        *self.output.get_mut(i).ok_or("emulated hint: wrong number of outputs")? = v;
        Ok(())
    }
}

/// Splits the wrapped inputs; returns the number of native outputs and the
/// one or two emulated fields.
fn unwrap(input: &[Fr]) -> Res<(usize, Vec<Emulated>)> {
    let [native_in, native_out, in1, out1, in2, out2] = params(input)?;
    if native_in != 0 {
        return Err("emulated hint: native inputs are not supported".into());
    }
    let mut at = 6;
    let mut take = |n: usize| -> Res<&[Fr]> {
        let s = input.get(at..at + n).ok_or("emulated hint: inputs missing")?;
        at += n;
        Ok(s)
    };
    let mut fields = Vec::new();
    for (k, (nb_in, nb_out)) in [(in1, out1), (in2, out2)].into_iter().enumerate() {
        if k == 1 && nb_in + nb_out == 0 {
            break;
        }
        let (limbs, bits) = (small(&take(1)?[0])?, small(&take(1)?[0])?);
        let modulus = recompose(&take(limbs)?.iter().map(from_fr).collect::<Vec<_>>(), bits);
        if modulus.is_zero() {
            return Err("emulated hint: zero modulus".into());
        }
        let mut values = Vec::with_capacity(nb_in);
        for _ in 0..nb_in {
            let n = small(&take(1)?[0])?;
            values.push(recompose(&take(n)?.iter().map(from_fr).collect::<Vec<_>>(), bits));
        }
        fields.push(Emulated { modulus, limbs, bits, input: values, output: vec![BigInt::zero(); nb_out] });
    }
    if at != input.len() {
        return Err("emulated hint: inputs not exhausted".into());
    }
    Ok((native_out, fields))
}

/// Writes the emulated outputs after the native ones.
fn wrap(fields: &[Emulated], out: &mut [Fr]) -> Res {
    let mut at = 0;
    for f in fields {
        for v in &f.output {
            decompose(v, f.bits, out.get_mut(at..at + f.limbs).ok_or("emulated hint: outputs missing")?)?;
            at += f.limbs;
        }
    }
    if at == out.len() {
        Ok(())
    } else {
        Err("emulated hint: too many outputs".into())
    }
}

fn emulated(input: &[Fr], out: &mut [Fr], f: impl FnOnce(&mut [Emulated]) -> Res) -> Res {
    let (native_out, mut fields) = unwrap(input)?;
    if native_out != 0 {
        return Err("emulated hint: unexpected native outputs".into());
    }
    f(&mut fields)?;
    wrap(&fields, out)
}

/// Signed comb digits of a scalar: its parity, then the bits of
/// (s + 1 - parity + 2^n - 1) / 2.
fn comb_recode(input: &[Fr], out: &mut [Fr]) -> Res {
    let (native_out, fields) = unwrap(input)?;
    if native_out != out.len() || out.len() < 2 || fields.len() != 1 {
        return Err("comb recode: wrong shape".into());
    }
    let [s] = fields[0].inputs::<1>()?;
    let n = out.len() - 1;
    let odd = s.bit(0);
    let k: BigInt = if odd { s } else { s + 1 };
    let c: BigInt = ((BigInt::one() << n) - 1 + k) >> 1;
    out[0] = Fr::from(odd);
    for (i, o) in out[1..].iter_mut().enumerate() {
        *o = Fr::from(c.bit(i as u64));
    }
    Ok(())
}

/// Short (u1, u2, v1, v2) with s(v1 + λ v2) + u1 + λ u2 = 0: signs, then magnitudes.
fn rational_reconstruct(input: &[Fr], out: &mut [Fr]) -> Res {
    let (native_out, mut fields) = unwrap(input)?;
    if native_out != 4 || fields.len() != 1 || out.len() < 4 {
        return Err("rational reconstruct: wrong shape".into());
    }
    let [s, lambda] = fields[0].inputs::<2>()?;
    let r = fields[0].modulus.to_biguint().unwrap();
    let k = (-s).mod_floor(&fields[0].modulus).to_biguint().unwrap();
    let v = rational_reconstruct_ext(&k, &r, &lambda.to_biguint().unwrap()).ok_or("no short decomposition")?;
    for (i, v) in v.iter().enumerate() {
        out[i] = Fr::from(v.is_negative());
        fields[0].out(i, v.abs())?;
    }
    wrap(&fields, &mut out[4..])
}
