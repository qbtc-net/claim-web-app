//! Witness solver: runs the program `gnark.rs` made from gnark's instructions
//! and hints, in the order gnark created them.
//!
//! A program is a list of u32, each instruction an opcode and its operands
//! (wires and coefficients by id; a linear expression is a count and that many
//! coefficient-wire pairs):
//!
//! ```text
//! GENERIC        xa xb xc ql qr qo qm qc commitment
//! MUL            xa xb xc qm
//! ADD            xa xb xc ql qr qc
//! BOOL           xa ql qm
//! BATCH_INVERSE  first_output n {expression}*n
//! HINT           hint first_output outputs inputs {expression}*inputs
//! ```

use crate::hints;
use crate::key::{fr, Key, COEFF_MINUS_ONE, COEFF_ONE, COEFF_TWO, COEFF_ZERO};
use crate::mul::{canonical, W};
use ark_bn254::{Fr, FrConfig as C};
use ark_ff::{AdditiveGroup, BigInt, Field, One, Zero};

pub(crate) const GENERIC: u32 = 0;
pub(crate) const MUL: u32 = 1;
pub(crate) const ADD: u32 = 2;
pub(crate) const BOOL: u32 = 3;
pub(crate) const BATCH_INVERSE: u32 = 4;
pub(crate) const HINT: u32 = 5;
/// Wire id of a constant term.
pub(crate) const CONSTANT: u32 = u32::MAX;

/// One constraint: ql*a + qr*b + qm*a*b + qo*c + qk = 0. Wires and coefficients
/// by id.
#[derive(Clone, Copy)]
pub struct Row {
    pub wires: [u32; 3],
    pub ql: u32,
    pub qr: u32,
    pub qo: u32,
    pub qm: u32,
    pub qk: u32,
}

/// Calls `f` with every constraint, in order.
pub fn for_each_row(key: &Key, mut f: impl FnMut(usize, Row)) -> Result<(), String> {
    let p = key.program();
    let (mut at, mut i) = (0, 0);
    while at < p.len() {
        let op = p[at];
        let o = &p[at + 1..];
        let (size, row) = match op {
            GENERIC => (9, Some(Row { wires: [o[0], o[1], o[2]], ql: o[3], qr: o[4], qo: o[5], qm: o[6], qk: o[7] })),
            MUL => (4, Some(Row { wires: [o[0], o[1], o[2]], ql: 0, qr: 0, qo: COEFF_MINUS_ONE, qm: o[3], qk: 0 })),
            ADD => {
                (6, Some(Row { wires: [o[0], o[1], o[2]], ql: o[3], qr: o[4], qo: COEFF_MINUS_ONE, qm: 0, qk: o[5] }))
            }
            BOOL => (3, Some(Row { wires: [o[0], o[0], 0], ql: o[1], qr: 0, qo: 0, qm: o[2], qk: 0 })),
            BATCH_INVERSE => (2 + terms_len(&o[2..], o[1]), None),
            HINT => (4 + terms_len(&o[4..], o[3]), None),
            _ => return Err(format!("unknown instruction {op}")),
        };
        if let Some(r) = row {
            let coeffs = key.coefficients().len() as u32;
            if r.wires.iter().any(|&w| w as usize >= key.wires)
                || [r.ql, r.qr, r.qo, r.qm, r.qk].iter().any(|&q| q >= coeffs)
            {
                return Err(format!("constraint {i} is out of range"));
            }
            f(i, r);
            i += 1;
        }
        at += 1 + size;
    }
    if at == p.len() && i == key.constraints {
        Ok(())
    } else {
        Err("solver program does not match the key header".into())
    }
}

/// Words taken by `n` linear expressions.
fn terms_len(p: &[u32], n: u32) -> usize {
    (0..n).fold(0, |at, _| at + 1 + 2 * p[at] as usize)
}

#[inline(always)]
fn mul(a: &Fr, b: &Fr) -> Fr {
    // arkworks' own multiplication is the fast one natively, not in WASM
    Fr::new_unchecked(BigInt(canonical::<C>(&crate::mul::mul::<C>(&a.0 .0, &b.0 .0))))
}

struct State<'a> {
    values: Vec<Fr>,
    solved: Vec<bool>,
    coeffs: &'a [W],
}

impl State<'_> {
    fn set(&mut self, w: u32, v: Fr) -> Result<(), String> {
        let i = w as usize;
        if std::mem::replace(&mut self.solved[i], true) {
            return Err(format!("wire {w} solved twice"));
        }
        self.values[i] = v;
        Ok(())
    }

    /// coefficient * wire
    #[inline(always)]
    fn term(&self, c: u32, w: u32) -> Fr {
        match c {
            COEFF_ZERO => Fr::ZERO,
            COEFF_ONE => self.values[w as usize],
            COEFF_TWO => self.values[w as usize].double(),
            COEFF_MINUS_ONE => -self.values[w as usize],
            _ => mul(&fr(&self.coeffs[c as usize]), &self.values[w as usize]),
        }
    }

    fn coeff(&self, c: u32) -> Fr {
        fr(&self.coeffs[c as usize])
    }

    /// Reads a length-prefixed linear expression.
    #[inline(always)]
    fn linear(&self, p: &[u32], at: &mut usize) -> Fr {
        let n = p[*at] as usize;
        let terms = &p[*at + 1..*at + 1 + 2 * n];
        *at += 1 + 2 * n;
        terms
            .chunks_exact(2)
            .fold(Fr::ZERO, |s, t| s + if t[1] == CONSTANT { self.coeff(t[0]) } else { self.term(t[0], t[1]) })
    }

    fn generic(&mut self, o: &[u32]) -> Result<(), &'static str> {
        let &[xa, xb, xc, ql, qr, qo, qm, qc, commitment] = o else { unreachable!() };
        if commitment != 0 {
            return Ok(()); // the commitment hint sets these wires
        }
        let k = self.coeff(qc);
        let solve = |num: Fr, den: Fr| -> Result<Fr, &'static str> {
            if den.is_one() {
                return Ok(-num);
            }
            if (-den).is_one() {
                return Ok(num);
            }
            Ok(-mul(&num, &den.inverse().ok_or("division by 0")?))
        };
        let (wire, value) = if !self.solved[xa as usize] {
            (xa, solve(self.term(qr, xb) + self.term(qo, xc) + k, self.term(qm, xb) + self.coeff(ql))?)
        } else if !self.solved[xb as usize] {
            (xb, solve(self.term(ql, xa) + self.term(qo, xc) + k, self.term(qm, xa) + self.coeff(qr))?)
        } else {
            let mut v = self.term(ql, xa) + self.term(qr, xb) + k;
            if qm != COEFF_ZERO {
                v += mul(&self.term(qm, xa), &self.values[xb as usize]);
            }
            if self.solved[xc as usize] {
                v += self.term(qo, xc);
                return if v.is_zero() { Ok(()) } else { Err("constraint is not satisfied") };
            }
            (xc, solve(v, self.coeff(qo))?)
        };
        self.set(wire, value).map_err(|_| "wire solved twice")
    }
}

/// Solves for every wire. `commit` receives the committed values and returns
/// the commitment challenge.
pub fn solve(key: &Key, witness: &[Fr], commit: impl FnOnce(&[Fr]) -> Result<Fr, String>) -> Result<Vec<Fr>, String> {
    if witness.len() != key.public + key.secret {
        return Err(format!("witness has {} values, want {}", witness.len(), key.public + key.secret));
    }
    let mut s = State { values: vec![Fr::ZERO; key.wires], solved: vec![false; key.wires], coeffs: key.coefficients() };
    s.values[..witness.len()].copy_from_slice(witness);
    s.solved[..witness.len()].fill(true);

    let p = key.program();
    let mut commit = Some(commit);
    let mut input = Vec::new();
    let mut output = Vec::new();
    let (mut at, mut row) = (0, 0);
    while at < p.len() {
        let o = &p[at + 1..];
        let fail = |e: &str| format!("constraint {row}: {e}");
        let size = match p[at] {
            GENERIC => {
                s.generic(&o[..9]).map_err(fail)?;
                row += 1;
                9
            }
            MUL => {
                let v = mul(&s.term(o[3], o[0]), &s.values[o[1] as usize]);
                s.set(o[2], v)?;
                row += 1;
                4
            }
            ADD => {
                let mut v = s.term(o[3], o[0]) + s.term(o[4], o[1]);
                if o[5] != COEFF_ZERO {
                    v += s.coeff(o[5]);
                }
                s.set(o[2], v)?;
                row += 1;
                6
            }
            BOOL => {
                let v = s.term(o[1], o[0]) + mul(&s.term(o[2], o[0]), &s.values[o[0] as usize]);
                if !v.is_zero() {
                    return Err(fail("value is not boolean"));
                }
                row += 1;
                3
            }
            BATCH_INVERSE => {
                let mut j = 2;
                let mut v: Vec<Fr> = (0..o[1]).map(|_| s.linear(o, &mut j)).collect();
                ark_ff::batch_inversion(&mut v); // leaves zeros alone, like gnark
                for (i, v) in v.into_iter().enumerate() {
                    s.set(o[0] + i as u32, v)?;
                }
                j
            }
            HINT => {
                let mut j = 4;
                input.clear();
                input.extend((0..o[3]).map(|_| s.linear(o, &mut j)));
                output.clear();
                output.resize(o[2] as usize, Fr::ZERO);
                if o[0] == hints::COMMITMENT {
                    let commit = commit.take().ok_or("more than one commitment")?;
                    output[0] = commit(&input[1..])?;
                } else {
                    hints::run(o[0], &input, &mut output).map_err(|e| format!("before constraint {row}: {e}"))?;
                }
                for (i, v) in output.iter().enumerate() {
                    s.set(o[1] + i as u32, *v)?;
                }
                j
            }
            op => return Err(format!("unknown instruction {op}")),
        };
        at += 1 + size;
    }
    if let Some(w) = s.solved.iter().position(|s| !s) {
        return Err(format!("wire {w} was never solved"));
    }
    Ok(s.values)
}
