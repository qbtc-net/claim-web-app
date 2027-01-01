//! Builds the prover key from gnark's files: the constraint system
//! (`circuit.cs`) and the PLONK proving key (`proving.key`, compressed), as
//! `zkprover setup` writes them. See key.rs for the result.
//!
//! The result is a function of the two files alone, so its hash can be pinned.

use crate::hints;
use crate::key::{COUNTS, MAGIC};
use crate::solver::{ADD, BATCH_INVERSE, BOOL, CONSTANT, GENERIC, HINT, MUL};
use ark_bn254::{Fq, Fq2, Fr, FrConfig, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInt, BigInteger, MontConfig, PrimeField};
use std::collections::HashMap;
use std::io::Write;

type Res<T = ()> = Result<T, String>;

/// Hints the solver implements, by gnark's name.
const HINTS: [(&str, u32); 19] = [
    ("constraint/solver.InvZeroHint", hints::INV_ZERO),
    ("frontend/cs.Bsb22CommitmentComputePlaceholder", hints::COMMITMENT),
    ("std/algebra/emulated/sw_emulated.combChainLambdaHint", hints::COMB_CHAIN_LAMBDA),
    ("std/algebra/emulated/sw_emulated.combRecodeHint", hints::COMB_RECODE),
    ("std/algebra/emulated/sw_emulated.rationalReconstructExt", hints::RATIONAL_RECONSTRUCT_EXT),
    ("std/algebra/emulated/sw_emulated.scalarMulHint", hints::SCALAR_MUL),
    ("std/algebra/emulated/sw_emulated.tangentHint", hints::TANGENT),
    ("std/algebra/emulated/sw_emulated.unifiedSlopeHint", hints::UNIFIED_SLOPE),
    ("std/internal/logderivarg.batchDivBySubHint", hints::BATCH_DIV_BY_SUB),
    ("std/internal/logderivarg.countHint", hints::COUNT),
    ("std/math/bits.nBits", hints::N_BITS),
    ("std/math/bitslice.partitionHint", hints::PARTITION),
    ("std/math/emulated.DivHint", hints::DIV),
    ("std/math/emulated.mulHint", hints::MUL),
    ("std/math/emulated.polyMvHint", hints::POLY_MV),
    ("std/math/uints.andHint", hints::AND),
    ("std/math/uints.toBytes", hints::TO_BYTES),
    ("std/math/uints.xorHint", hints::XOR),
    ("std/rangecheck.DecomposeHint", hints::DECOMPOSE),
];

/// gnark's CBOR tags of the instruction kinds the solver implements, from
/// `getTagSet` in constraint/marshal.go.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Hint = 5309735,
    Generic = 5309744,
    Add = 5309745,
    Mul = 5309746,
    Bool = 5309747,
    BatchInverse = 5309750,
}
const PLONK_COMMITMENTS: u64 = 5309738;

/// Converts gnark's files to a prover key.
pub fn build_key(circuit: &[u8], proving_key: &[u8]) -> Res<Vec<u8>> {
    let c = Circuit::parse(circuit).map_err(|e| format!("circuit.cs: {e}"))?;
    let program = c.flatten().map_err(|e| format!("circuit.cs: {e}"))?;
    let rows = c.public + c.constraints;
    let log_n = rows.next_power_of_two().trailing_zeros() as usize;
    let setup =
        Setup::parse(proving_key, 1 << log_n, c.public, c.commitment_index).map_err(|e| format!("proving.key: {e}"))?;

    let mut body = Vec::with_capacity(c.coefficients.len() * 32 + 4 * (c.committed.len() + program.len()));
    for v in &c.coefficients {
        // plain integers, which are mostly small, unlike Montgomery forms
        body.extend(v.into_bigint().to_bytes_le());
    }
    for v in c.committed.iter().chain(&program) {
        body.extend(v.to_le_bytes());
    }
    let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(&body).map_err(|e| e.to_string())?;
    let body = z.finish().map_err(|e| e.to_string())?;

    let counts: [usize; COUNTS] = [
        c.public,
        c.secret,
        c.wires - c.public - c.secret,
        c.constraints,
        log_n,
        c.coefficients.len(),
        program.len(),
        c.committed.len(),
        c.commitment_index,
        body.len(),
    ];
    let mut out = MAGIC.to_vec();
    for v in counts {
        out.extend(u32::try_from(v).map_err(|_| "circuit is too large")?.to_le_bytes());
    }
    let mut field = |v: &Fq| out.extend(v.into_bigint().to_bytes_be());
    for p in &setup.g1 {
        let (x, y) = p.xy().ok_or("setup point is at infinity")?;
        field(&x);
        field(&y);
    }
    for p in &setup.g2 {
        let (x, y) = p.xy().ok_or("setup point is at infinity")?;
        [x.c0, x.c1, y.c0, y.c1].iter().for_each(&mut field);
    }
    out.extend(body);
    out.extend(setup.lagrange);
    Ok(out)
}

// ---------------------------------------------------------------------------
// circuit.cs
// ---------------------------------------------------------------------------

struct Circuit {
    public: usize,
    secret: usize,
    /// All wires.
    wires: usize,
    constraints: usize,
    /// Instruction kinds, and the first wire each may create.
    instructions: Vec<(Kind, u32)>,
    calldata: Vec<u32>,
    hints: HashMap<u32, String>,
    coefficients: Vec<Fr>,
    committed: Vec<u32>,
    commitment_index: usize,
}

impl Circuit {
    fn parse(b: &[u8]) -> Res<Self> {
        let mut r = Reader(b);
        let total = r.usize_le()?;
        r.take(3 * 8)?; // gnark version
        if r.0.len() != total {
            return Err("file is truncated".into());
        }
        let sizes: [usize; 4] = [r.usize_le()?, r.usize_le()?, r.usize_le()?, r.usize_le()?];
        r.take(sizes[0])?; // levels: only for solving in parallel
        let mut instructions = Reader(r.take(sizes[1])?);
        let mut calldata = Reader(r.take(sizes[2])?);
        let mut body = Reader(r.take(sizes[3])?);
        let body = Cbor::read(&mut body, 0)?;

        if body.get("Type")?.uint()? != 2 {
            return Err("not a PLONK constraint system".into());
        }
        if body.get("ScalarField")?.text()? != "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001" {
            return Err("not over the BN254 scalar field".into());
        }
        let kinds = body.get("Blueprints")?.list()?.iter().map(kind).collect::<Vec<_>>();
        let hints = match body.get("MHintsDependencies")? {
            Cbor::Map(m) => m.iter().map(|(k, v)| Ok((k.uint()? as u32, v.text()?.to_string()))).collect::<Res<_>>()?,
            _ => return Err("unexpected hint table".into()),
        };
        let Cbor::Tag(PLONK_COMMITMENTS, commitments) = body.get("CommitmentInfo")? else {
            return Err("unexpected commitment info".into());
        };
        let [commitment] = commitments.list()? else {
            return Err(format!(
                "the prover supports exactly one commitment, the circuit has {}",
                commitments.list()?.len()
            ));
        };

        // blueprint ids, constraint offsets (which follow from the kinds), first wires
        let ids = instructions.compressed_u32s()?;
        instructions.compressed_u32s()?;
        let first_wires = instructions.compressed_u32s()?;
        if ids.len() != first_wires.len() {
            return Err("instruction tables differ in length".into());
        }
        let instructions = ids
            .into_iter()
            .zip(first_wires)
            .map(|(id, wire)| Ok((kinds.get(id as usize).ok_or("unknown instruction kind")?.clone()?, wire)))
            .collect::<Res<_>>()?;

        let count = calldata.usize_le()?;
        let calldata = (0..count).map(|_| calldata.varint()).collect::<Res<_>>()?;
        let count = r.usize_le()?;
        let coefficients = (0..count)
            .map(|_| {
                let b = r.take(32)?;
                let w = std::array::from_fn(|i| u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap()));
                // stored in Montgomery form
                if BigInt(w) >= FrConfig::MODULUS {
                    return Err("coefficient is not reduced".into());
                }
                Ok(Fr::new_unchecked(BigInt(w)))
            })
            .collect::<Res<_>>()?;

        let (public, secret) = (body.get("Public")?.list()?.len(), body.get("Secret")?.list()?.len());
        Ok(Self {
            public,
            secret,
            wires: public + secret + body.get("NbInternalVariables")?.uint()? as usize,
            constraints: body.get("NbConstraints")?.uint()? as usize,
            instructions,
            calldata,
            hints,
            coefficients,
            committed: commitment.get("Committed")?.list()?.iter().map(|v| Ok(v.uint()? as u32)).collect::<Res<_>>()?,
            commitment_index: commitment.get("CommitmentIndex")?.uint()? as usize,
        })
    }

    /// Turns the instructions into the solver's program. Checks that running
    /// them in the order gnark created them never reads an unsolved wire, which
    /// the solver relies on.
    fn flatten(&self) -> Res<Vec<u32>> {
        let mut out = Vec::with_capacity(self.calldata.len() + self.instructions.len());
        let mut solved = vec![false; self.wires];
        solved[..self.public + self.secret].fill(true);
        let hint_ids: HashMap<u32, u32> = self
            .hints
            .iter()
            .filter_map(|(id, name)| {
                let name = name.strip_prefix("github.com/consensys/gnark/")?;
                Some((*id, HINTS.iter().find(|(n, _)| *n == name)?.1))
            })
            .collect();
        let mut rest = &self.calldata[..];
        let mut constraints = 0;
        for (i, &(kind, first_wire)) in self.instructions.iter().enumerate() {
            let fail = |e: &str| format!("instruction {i}: {e}");
            let size = match kind {
                Kind::Generic => 9,
                Kind::Mul => 4,
                Kind::Add => 6,
                Kind::Bool => 3,
                Kind::BatchInverse | Kind::Hint => *rest.first().ok_or("calldata is too short")? as usize,
            };
            if rest.len() < size {
                return Err("calldata is too short".into());
            }
            let (data, tail) = rest.split_at(size);
            rest = tail;
            let ready = |solved: &[bool], w: u32| solved.get(w as usize).copied().unwrap_or(false);
            let create = |solved: &mut [bool], first: u32, n: u32| -> Res {
                let range = solved.get_mut(first as usize..first as usize + n as usize).ok_or("wire out of range")?;
                if range.iter().any(|s| *s) {
                    return Err("wire is solved twice".into());
                }
                range.fill(true);
                Ok(())
            };
            // n length-prefixed linear expressions, and what follows them
            let linear = |solved: &[bool], data: &[u32], n: u32| -> Res<usize> {
                let mut at = 0;
                for _ in 0..n {
                    let terms = *data.get(at).ok_or("expression is cut off")? as usize;
                    let end = at + 1 + 2 * terms;
                    for t in data.get(at + 1..end).ok_or("expression is cut off")?.chunks_exact(2) {
                        if t[1] != CONSTANT && !ready(solved, t[1]) {
                            return Err("expression reads an unsolved wire".into());
                        }
                    }
                    at = end;
                }
                Ok(at)
            };
            match kind {
                Kind::Generic => {
                    out.push(GENERIC);
                    out.extend(data);
                    if data[8] == 0 {
                        // at most one wire may be open; this constraint solves it
                        let mut open = data[..3].iter().filter(|&&w| !ready(&solved, w));
                        if let Some(&w) = open.next() {
                            if open.any(|&v| v != w) {
                                return Err(fail("has two unsolved wires"));
                            }
                            create(&mut solved, w, 1).map_err(|e| fail(&e))?;
                        }
                    }
                }
                Kind::Mul | Kind::Add => {
                    out.push(if kind == Kind::Mul { MUL } else { ADD });
                    out.extend(data);
                    if !ready(&solved, data[0]) || !ready(&solved, data[1]) {
                        return Err(fail("reads an unsolved wire"));
                    }
                    create(&mut solved, data[2], 1).map_err(|e| fail(&e))?;
                }
                Kind::Bool => {
                    out.push(BOOL);
                    out.extend(data);
                    if !ready(&solved, data[0]) {
                        return Err(fail("reads an unsolved wire"));
                    }
                }
                Kind::BatchInverse => {
                    let n = *data.get(1).ok_or_else(|| fail("is cut off"))?;
                    let end = linear(&solved, &data[2..], n).map_err(|e| fail(&e))?;
                    out.extend([BATCH_INVERSE, first_wire, n]);
                    out.extend(&data[2..2 + end]);
                    create(&mut solved, first_wire, n).map_err(|e| fail(&e))?;
                }
                Kind::Hint => {
                    let &[_, id, n, ref expressions @ ..] = data else { return Err(fail("is cut off")) };
                    let hint = *hint_ids.get(&id).ok_or_else(|| {
                        fail(&format!("hint {} is not implemented", self.hints.get(&id).map_or("?", |s| s)))
                    })?;
                    let end = linear(&solved, expressions, n).map_err(|e| fail(&e))?;
                    let &[first, last] = &expressions[end..] else { return Err(fail("has the wrong length")) };
                    let count = last.checked_sub(first).ok_or_else(|| fail("has no outputs"))?;
                    out.extend([HINT, hint, first, count, n]);
                    out.extend(&expressions[..end]);
                    create(&mut solved, first, count).map_err(|e| fail(&e))?;
                }
            }
            constraints += matches!(kind, Kind::Generic | Kind::Mul | Kind::Add | Kind::Bool) as usize;
        }
        if !rest.is_empty() || constraints != self.constraints {
            return Err("instructions do not match the header".into());
        }
        if let Some(w) = solved.iter().position(|s| !s) {
            return Err(format!("wire {w} is never solved"));
        }
        Ok(out)
    }
}

fn kind(v: &Cbor) -> Res<Kind> {
    let Cbor::Tag(tag, _) = v else { return Err("unexpected instruction kind".into()) };
    [Kind::Hint, Kind::Generic, Kind::Add, Kind::Mul, Kind::Bool, Kind::BatchInverse]
        .into_iter()
        .find(|k| *k as u64 == *tag)
        .ok_or(format!("instruction kind {tag} is not implemented"))
}

// ---------------------------------------------------------------------------
// proving.key
// ---------------------------------------------------------------------------

struct Setup<'a> {
    /// S1 S2 S3 Ql Qr Qm Qo Qk Qcp, [1], then [tau^i] for i = 0, 1, 2, n, n + 1, n + 2.
    g1: [G1Affine; 16],
    /// [1], [tau]
    g2: [G2Affine; 2],
    /// n compressed points.
    lagrange: &'a [u8],
}

impl<'a> Setup<'a> {
    fn parse(b: &'a [u8], n: usize, public: usize, commitment_index: usize) -> Res<Self> {
        let mut r = Reader(b);
        if (r.u64_be()?, r.u64_be()?) != (0, 1) {
            return Err("unknown key version".into());
        }
        if r.u64_be()? != n as u64 {
            return Err("key is for another circuit size".into());
        }
        r.take(2 * 32)?; // 1/n and the domain generator follow from n
        if r.u64_be()? != public as u64 {
            return Err("key has another number of public inputs".into());
        }
        if Fr::from_be_bytes_mod_order(r.take(32)?) != Fr::from(crate::proof::SHIFT) {
            return Err("unexpected coset shift".into());
        }
        let mut g1 = Vec::with_capacity(16);
        for _ in 0..8 {
            g1.push(r.g1()?);
        }
        if r.u32_be()? != 1 {
            return Err("key does not have exactly one commitment".into());
        }
        g1.push(r.g1()?);
        g1.push(r.g1()?);
        let g2 = [r.g2()?, r.g2()?];

        // From the end: pairing lines and the commitment index, then the
        // monomial and the Lagrange points with their counts.
        let tail = 4 + 32 * (n + 3) + 4 + 32 * n;
        let split = r.0.len().checked_sub(tail).ok_or("file is truncated")?;
        let lines = r.take(split)?;
        let mut index = Reader(lines.get(split.saturating_sub(12)..).ok_or("file is truncated")?);
        if (index.u32_be()?, index.u64_be()?) != (1, commitment_index as u64) {
            return Err("key is for another circuit".into());
        }
        if r.u32_be()? as usize != n + 3 {
            return Err("unexpected number of setup points".into());
        }
        let monomial = r.take(32 * (n + 3))?;
        for i in [0, 1, 2, n, n + 1, n + 2] {
            g1.push(Reader(&monomial[32 * i..]).g1()?);
        }
        if r.u32_be()? as usize != n {
            return Err("unexpected number of setup points".into());
        }
        Ok(Self { g1: g1.try_into().expect("16 points"), g2, lagrange: r.take(32 * n)? })
    }
}

// ---------------------------------------------------------------------------
// reading
// ---------------------------------------------------------------------------

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or("file is truncated")?;
        self.0 = b;
        Ok(a)
    }
    fn array<const N: usize>(&mut self) -> Res<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn usize_le(&mut self) -> Res<usize> {
        usize::try_from(u64::from_le_bytes(self.array()?)).map_err(|_| "length is too large".into())
    }
    fn u32_be(&mut self) -> Res<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64_be(&mut self) -> Res<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// A 32-bit value in Go's varint encoding.
    fn varint(&mut self) -> Res<u32> {
        let mut v = 0u64;
        for shift in (0..35).step_by(7) {
            let b = self.array::<1>()?[0];
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return u32::try_from(v).map_err(|_| "number is too large".into());
            }
        }
        Err("number is too large".into())
    }

    /// gnark-crypto's compressed point: x, flags in the two top bits.
    fn compressed<const N: usize>(&mut self) -> Res<([u8; N], bool)> {
        let mut b: [u8; N] = self.array()?;
        let larger = match b[0] >> 6 {
            0b10 => false,
            0b11 => true,
            _ => return Err("unexpected point encoding".into()),
        };
        b[0] &= 0x3f;
        Ok((b, larger))
    }
    fn g1(&mut self) -> Res<G1Affine> {
        let (x, larger) = self.compressed::<32>()?;
        G1Affine::get_point_from_x_unchecked(fq(&x)?, larger).ok_or("point is not on the curve".into())
    }
    fn g2(&mut self) -> Res<G2Affine> {
        let (x, larger) = self.compressed::<64>()?;
        let x = Fq2::new(fq(&x[32..])?, fq(&x[..32])?);
        G2Affine::get_point_from_x_unchecked(x, larger).ok_or("point is not on the curve".into())
    }

    /// A list compressed by github.com/ronanh/intcomp: blocks of 128 deltas
    /// packed by bits, then a remainder packed by bytes.
    fn compressed_u32s(&mut self) -> Res<Vec<u32>> {
        let words = self.usize_le()?;
        let bytes = self.take(words.checked_mul(4).ok_or("length is too large")?)?;
        let words: Vec<u32> = bytes.chunks_exact(4).map(|b| u32::from_le_bytes(b.try_into().unwrap())).collect();
        let cut = || "compressed list is cut off".to_string();
        // the last word only helps to append
        let mut input = words.split_last().map_or(&[][..], |(_, w)| w);
        let mut out = Vec::new();
        while !input.is_empty() {
            let &[count, size, ..] = input else { return Err(cut()) };
            let (block, rest) = input.split_at_checked(size as usize).filter(|_| size >= 2).ok_or_else(cut)?;
            input = rest;
            if count < 128 {
                let (mut last, mut delta, mut shift) = (0u32, 0u32, 0);
                let end = out.len() + count as usize;
                for b in block[2..].iter().flat_map(|w| w.to_be_bytes()) {
                    if out.len() == end {
                        break; // padding
                    }
                    delta |= ((b & 0x7f) as u32).checked_shl(shift).ok_or_else(cut)?;
                    shift += 7;
                    if b & 0x80 == 0 {
                        last = last.wrapping_add(delta);
                        out.push(last);
                        (delta, shift) = (0, 0);
                    }
                }
                if out.len() != end {
                    return Err(cut());
                }
                continue;
            }
            let mut last = *block.get(2).ok_or_else(cut)?;
            let mut at = 3;
            for _ in 0..count / 128 {
                let header = *block.get(at).ok_or_else(cut)?;
                at += 1;
                // four groups of 32: a flag for signed deltas and a bit width each
                for h in header.to_be_bytes() {
                    let (signed, width) = (h >> 7 == 1, (h & 0x7f) as usize);
                    let group = block.get(at..at + width).filter(|_| width <= 32).ok_or_else(cut)?;
                    at += width;
                    for i in 0..32 {
                        let bit = i * width;
                        let low = group.get(bit / 32).copied().unwrap_or(0) as u64;
                        let high = group.get(bit / 32 + 1).copied().unwrap_or(0) as u64;
                        let v = ((low | high << 32) >> (bit % 32) & ((1u64 << width) - 1)) as u32;
                        last = last.wrapping_add(if signed { (v >> 1) ^ (v & 1).wrapping_neg() } else { v });
                        out.push(last);
                    }
                }
            }
        }
        Ok(out)
    }
}

fn fq(b: &[u8]) -> Res<Fq> {
    let w = std::array::from_fn(|i| u64::from_be_bytes(b[24 - 8 * i..32 - 8 * i].try_into().unwrap()));
    Fq::from_bigint(BigInt(w)).ok_or("coordinate is not reduced".into())
}

/// The part of CBOR gnark writes.
enum Cbor {
    Uint(u64),
    Text(String),
    List(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Tag(u64, Box<Cbor>),
    Other,
}

impl Cbor {
    fn read(r: &mut Reader, depth: usize) -> Res<Self> {
        if depth > 16 {
            return Err("data is nested too deeply".into());
        }
        let first = r.array::<1>()?[0];
        let n = match first & 31 {
            n @ 0..24 => n as u64,
            24 => r.array::<1>()?[0] as u64,
            25 => u16::from_be_bytes(r.array()?) as u64,
            26 => r.u32_be()? as u64,
            27 => r.u64_be()?,
            _ => return Err("unsupported CBOR".into()),
        };
        let len = || usize::try_from(n).map_err(|_| "length is too large".to_string());
        Ok(match first >> 5 {
            0 => Cbor::Uint(n),
            2 => {
                r.take(len()?)?;
                Cbor::Other
            }
            3 => Cbor::Text(String::from_utf8(r.take(len()?)?.to_vec()).map_err(|_| "text is not UTF-8")?),
            4 => Cbor::List((0..n).map(|_| Self::read(r, depth + 1)).collect::<Res<_>>()?),
            5 => Cbor::Map(
                (0..n).map(|_| Ok((Self::read(r, depth + 1)?, Self::read(r, depth + 1)?))).collect::<Res<_>>()?,
            ),
            6 => Cbor::Tag(n, Box::new(Self::read(r, depth + 1)?)),
            _ => Cbor::Other,
        })
    }

    fn get(&self, key: &str) -> Res<&Cbor> {
        let Cbor::Map(m) = self else { return Err(format!("no field {key}")) };
        let found = m.iter().find(|(k, _)| matches!(k, Cbor::Text(t) if t == key));
        found.map(|(_, v)| v).ok_or(format!("no field {key}"))
    }
    fn uint(&self) -> Res<u64> {
        if let Cbor::Uint(v) = self {
            Ok(*v)
        } else {
            Err("expected a number".into())
        }
    }
    fn text(&self) -> Res<&str> {
        if let Cbor::Text(v) = self {
            Ok(v)
        } else {
            Err("expected text".into())
        }
    }
    fn list(&self) -> Res<&[Cbor]> {
        if let Cbor::List(v) = self {
            Ok(v)
        } else {
            Err("expected a list".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_damaged_files() {
        for len in [0, 7, 8, 40, 100] {
            assert!(build_key(&vec![0; len], &[]).is_err());
            assert!(build_key(&vec![0xff; len], &[]).is_err());
        }
    }

    #[test]
    fn reads_compressed_lists() {
        // 3 values by bytes: 300, 301, 299 + 2^32 wrap; then the trailing word
        let deltas: [u32; 3] = [300, 1, 2u32.wrapping_neg()];
        let mut bytes = Vec::new();
        for mut d in deltas {
            while d >= 0x80 {
                bytes.push(d as u8 | 0x80);
                d >>= 7;
            }
            bytes.push(d as u8);
        }
        bytes.resize(bytes.len().next_multiple_of(4), 0x80);
        let mut words = vec![3u32, 2 + bytes.len() as u32 / 4];
        words.extend(bytes.chunks_exact(4).map(|b| u32::from_be_bytes(b.try_into().unwrap())));
        words.push(0);
        let mut file = (words.len() as u64).to_le_bytes().to_vec();
        words.iter().for_each(|w| file.extend(w.to_le_bytes()));
        assert_eq!(Reader(&file).compressed_u32s().unwrap(), [300, 301, 299]);

        // 128 values counting up from 7, one bit each
        let mut words = vec![128u32, 8, 6, 0x0101_0101, !0, !0, !0, !0, 0];
        let mut file = (words.len() as u64).to_le_bytes().to_vec();
        words.iter().for_each(|w| file.extend(w.to_le_bytes()));
        assert_eq!(Reader(&file).compressed_u32s().unwrap(), (7..135).collect::<Vec<_>>());
        words[1] = 9; // claims more than there is
        let mut file = (words.len() as u64).to_le_bytes().to_vec();
        words.iter().for_each(|w| file.extend(w.to_le_bytes()));
        assert!(Reader(&file).compressed_u32s().is_err());
    }
}
