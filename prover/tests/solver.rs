//! Compares the Rust solver with gnark's, wire for wire. Needs the files the
//! Go tools write (see README); set QBTC_FIXTURES to their directory.

use ark_bn254::Fr;
use qbtc_prover::{claim::Claim, key::Key, solver};
use std::path::PathBuf;

fn fixtures() -> Option<PathBuf> {
    let dir = std::env::var_os("QBTC_FIXTURES").map(PathBuf::from);
    if dir.is_none() {
        eprintln!("skipped: QBTC_FIXTURES is not set");
    }
    dir
}

#[test]
fn matches_gnark() {
    let Some(dir) = fixtures() else { return };
    let key = Key::read(&dir.join("claim.key"), None).unwrap();
    let claim = Claim::from_json(&std::fs::read_to_string(dir.join("claim.json")).unwrap()).unwrap();
    let t = std::time::Instant::now();
    // the same fixed commitment as `tools solve`
    let wires = solver::solve(&key, &claim.witness(), |_| Ok(Fr::from(123456789u64))).unwrap();
    println!("solved in {:?}", t.elapsed());

    let want = std::fs::read(dir.join("lro.bin")).unwrap();
    let n = key.n();
    assert_eq!(want.len(), 3 * n * 32);
    let gnark = |col: usize, row: usize| -> [u64; 4] {
        let at = 32 * (col * n + row);
        std::array::from_fn(|i| u64::from_le_bytes(want[at + 8 * i..at + 8 * i + 8].try_into().unwrap()))
    };
    let mut rows = 0;
    solver::for_each_row(&key, |i, r| {
        for (col, w) in r.wires.into_iter().enumerate() {
            assert_eq!(wires[w as usize].0 .0, gnark(col, key.public + i), "constraint {i}, column {col}, wire {w}");
        }
        rows += 1;
    })
    .unwrap();
    assert_eq!(rows, key.constraints);
}

#[test]
fn rejects_bad_claims() {
    let Some(dir) = fixtures() else { return };
    let key = Key::read(&dir.join("claim.key"), None).unwrap();
    let good = Claim::from_json(&std::fs::read_to_string(dir.join("claim.json")).unwrap()).unwrap();
    let solve = |c: &Claim| solver::solve(&key, &c.witness(), |_| Ok(Fr::from(123456789u64)));
    assert!(solve(&good).is_ok());
    for f in [
        |c: &mut Claim| c.message_hash[3] ^= 1,
        |c: &mut Claim| c.signature_r[30] ^= 1,
        |c: &mut Claim| c.signature_s[30] ^= 1,
        |c: &mut Claim| c.public_key_x[30] ^= 1,
        |c: &mut Claim| c.public_key_y[30] ^= 1,
    ] {
        let mut c = good.clone();
        f(&mut c);
        assert!(solve(&c).is_err());
    }
    // a public key hash that does not match the key
    let mut w = good.witness();
    w[40] += Fr::from(1u64);
    assert!(solver::solve(&key, &w, |_| Ok(Fr::from(123456789u64))).is_err());
}
