//! Command line: build a prover key, prove a claim.

use qbtc_prover::{claim::Claim, gnark, key::Key, prover::Prover};
use sha2::{Digest, Sha256};
use std::{cell::RefCell, fs, time::Instant};

const USAGE: &str = "usage:
  qbtc-prove key <circuit.cs> <proving.key> <claim.key>     build the prover key from gnark's setup
  qbtc-prove prove <claim.key> <claim.json> <proof.bin>     prove a claim";

fn read(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn write(path: &str, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("{path}: {e}"))
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["key", circuit, proving_key, out] => {
            let key = gnark::build_key(&read(circuit)?, &read(proving_key)?)?;
            write(out, &key)?;
            let hash: String = Sha256::digest(&key).iter().map(|b| format!("{b:02x}")).collect();
            println!("{out}: {} bytes, sha256 {hash}", key.len());
            Ok(())
        }
        ["prove", key, claim, out] => prove(key, claim, out),
        _ => Err(USAGE.into()),
    }
}

fn prove(key: &str, claim: &str, out: &str) -> Result<(), String> {
    let claim = String::from_utf8(read(claim)?).map_err(|_| format!("{claim}: not text"))?;
    let claim = Claim::from_json(&claim)?;
    let t = Instant::now();
    let prover = Prover::new(Key::read(key.as_ref(), None)?)?;
    println!("loaded the key in {:.2?}", t.elapsed());

    let start = Instant::now();
    let step: RefCell<Option<(&str, Instant)>> = RefCell::new(None);
    let progress = |name: &'static str| {
        if let Some((name, t)) = step.replace(Some((name, Instant::now()))) {
            println!("  {name}: {:.2?}", t.elapsed());
        }
    };
    let proof = prover.prove(&claim.witness(), &progress)?;
    progress("");
    println!("proved in {:.2?}", start.elapsed());
    write(out, &proof.to_bytes())
}
