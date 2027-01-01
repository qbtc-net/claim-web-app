//! Port of gnark-crypto's `algebra/lattice` for the one decomposition the
//! circuit uses: k = (x + λy) / (z + λt) mod r with four values near r^(1/4).
//!
//! Any short enough solution satisfies the circuit. This follows the original
//! step by step, so that it returns the same one and wires can be compared.

#![allow(clippy::needless_range_loop)] // rows and columns read better by index

use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::{One, Signed, Zero};
use std::cmp::Ordering;

/// An exact fraction that is only normalised on request.
#[derive(Clone)]
struct Rat {
    num: BigInt,
    den: BigInt,
}

impl Rat {
    fn int(v: &BigInt) -> Self {
        Rat { num: v.clone(), den: BigInt::one() }
    }
    fn is_zero(&self) -> bool {
        self.num.is_zero()
    }
    fn add(&self, o: &Rat) -> Rat {
        Rat { num: &self.num * &o.den + &o.num * &self.den, den: &self.den * &o.den }
    }
    fn sub(&self, o: &Rat) -> Rat {
        Rat { num: &self.num * &o.den - &o.num * &self.den, den: &self.den * &o.den }
    }
    fn mul(&self, o: &Rat) -> Rat {
        Rat { num: &self.num * &o.num, den: &self.den * &o.den }
    }
    fn quo(&self, o: &Rat) -> Rat {
        let (num, den) = (&self.num * &o.den, &self.den * &o.num);
        if den.is_negative() {
            Rat { num: -num, den: -den }
        } else {
            Rat { num, den }
        }
    }
    fn normalize(mut self) -> Rat {
        let g = self.num.gcd(&self.den);
        if !g.is_zero() {
            self.num /= &g;
            self.den /= &g;
        }
        if self.den.is_negative() {
            self.num = -self.num;
            self.den = -self.den;
        }
        self
    }
    fn cmp(&self, o: &Rat) -> Ordering {
        // denominators are positive throughout
        (&self.num * &o.den).cmp(&(&o.num * &self.den))
    }
    /// Nearest integer, halves rounded up.
    fn round(&self) -> BigInt {
        let (q, r) = self.num.div_mod_floor(&self.den);
        if &r * 2 >= self.den {
            q + 1
        } else {
            q
        }
    }
}

const ROWS: usize = 7;
const COLS: usize = 4;
type Basis = [[BigInt; COLS]; ROWS];

struct GramSchmidt {
    ortho: Vec<Vec<Rat>>,
    mu: Vec<Vec<Rat>>,
    norm: Vec<Rat>,
}

impl GramSchmidt {
    fn update(&mut self, basis: &Basis, from: usize) {
        for i in from..ROWS {
            self.ortho[i] = basis[i].iter().map(Rat::int).collect();
            for j in 0..i {
                let mut mu = Rat::int(&BigInt::zero());
                if !self.norm[j].is_zero() {
                    for l in 0..COLS {
                        mu = mu.add(&Rat::int(&basis[i][l]).mul(&self.ortho[j][l]));
                    }
                    mu = mu.quo(&self.norm[j]).normalize();
                    for l in 0..COLS {
                        self.ortho[i][l] = self.ortho[i][l].sub(&mu.mul(&self.ortho[j][l]));
                    }
                }
                self.mu[i][j] = mu;
            }
            let mut norm = Rat::int(&BigInt::zero());
            for v in &self.ortho[i] {
                norm = norm.add(&v.mul(v));
            }
            self.norm[i] = norm.normalize();
            self.ortho[i] = std::mem::take(&mut self.ortho[i]).into_iter().map(Rat::normalize).collect();
        }
    }
}

/// LLL with δ = 0.99 that stops at the first row within `bound` whose last two
/// columns are not both zero.
fn reduce(basis: &mut Basis, bound: &BigInt) -> Option<usize> {
    let good = |row: &[BigInt; COLS]| (!row[2].is_zero() || !row[3].is_zero()) && row.iter().all(|v| &v.abs() <= bound);
    if let Some(i) = basis.iter().position(good) {
        return Some(i);
    }
    let zero = Rat::int(&BigInt::zero());
    let mut gs = GramSchmidt {
        ortho: vec![vec![zero.clone(); COLS]; ROWS],
        mu: vec![vec![zero.clone(); ROWS]; ROWS],
        norm: vec![zero; ROWS],
    };
    gs.update(basis, 0);
    let delta = Rat { num: 99.into(), den: 100.into() };
    let half = Rat { num: 1.into(), den: 2.into() };
    let mut k = 1;
    while k < ROWS {
        loop {
            let mut reduced = false;
            for j in (0..k).rev() {
                if gs.norm[j].is_zero() {
                    continue;
                }
                let mu = &gs.mu[k][j];
                let abs = Rat { num: mu.num.abs(), den: mu.den.clone() };
                if abs.cmp(&half) == Ordering::Greater {
                    let q = mu.round();
                    for l in 0..COLS {
                        let t = &q * &basis[j][l];
                        basis[k][l] -= t;
                    }
                    gs.update(basis, k);
                    reduced = true;
                    if good(&basis[k]) {
                        return Some(k);
                    }
                }
            }
            if !reduced {
                break;
            }
        }
        if gs.norm[k - 1].is_zero() {
            k += 1;
            continue;
        }
        let mu = &gs.mu[k][k - 1];
        let rhs = delta.sub(&mu.mul(mu)).mul(&gs.norm[k - 1]);
        if gs.norm[k].cmp(&rhs) != Ordering::Less {
            k += 1;
        } else {
            basis.swap(k, k - 1);
            gs.update(basis, k - 1);
            if good(&basis[k - 1]) {
                return Some(k - 1);
            }
            if good(&basis[k]) {
                return Some(k);
            }
            if k > 1 {
                k -= 1;
            }
        }
    }
    None
}

/// Small `[x, y, z, t]` with `x + λy = k (z + λt) mod r`.
pub fn rational_reconstruct_ext(k: &BigUint, r: &BigUint, lambda: &BigUint) -> Option<[BigInt; 4]> {
    let big = |v: &BigUint| BigInt::from_biguint(Sign::Plus, v.clone());
    let (k, rr, l) = (big(&(k % r)), big(r), big(&(lambda % r)));
    let zero = BigInt::zero;
    let one = BigInt::one;
    let mut basis: Basis = [
        [rr.clone(), zero(), zero(), zero()],
        [zero(), rr.clone(), zero(), zero()],
        [zero(), zero(), rr.clone(), zero()],
        [zero(), zero(), zero(), rr],
        [-&l, one(), zero(), zero()],
        [k, zero(), one(), zero()],
        [zero(), zero(), -l, one()],
    ];
    let bound = big(&r.sqrt().sqrt());
    let best = reduce(&mut basis, &bound).or_else(|| {
        let norm = |row: &[BigInt; COLS]| row.iter().map(|v| v.abs()).max().unwrap();
        (0..ROWS).filter(|&i| !basis[i][2].is_zero() || !basis[i][3].is_zero()).min_by_key(|&i| norm(&basis[i]))
    })?;
    Some(basis[best].clone())
}
