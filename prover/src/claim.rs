//! The witness of `BTCPubKeyOwnershipCircuit`.

use ark_bn254::Fr;
use sha2::{Digest, Sha256};

/// A signed claim. Numbers are 32 big-endian bytes.
#[derive(Clone)]
pub struct Claim {
    /// BIP-137 digest of the claim message.
    pub message_hash: [u8; 32],
    pub signature_r: [u8; 32],
    pub signature_s: [u8; 32],
    pub public_key_x: [u8; 32],
    pub public_key_y: [u8; 32],
}

impl Claim {
    /// SHA-256 of the SEC-compressed public key, the circuit's second public input.
    pub fn pub_key_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([2 + (self.public_key_y[31] & 1)]);
        h.update(self.public_key_x);
        h.finalize().into()
    }

    /// Public inputs: one field element per byte of the two hashes.
    pub fn public_inputs(&self) -> Vec<Fr> {
        self.message_hash.iter().chain(&self.pub_key_hash()).map(|b| Fr::from(*b)).collect()
    }

    /// Public inputs, then r, s, x, y as four 64-bit limbs each, low limb first.
    pub fn witness(&self) -> Vec<Fr> {
        let mut w = self.public_inputs();
        for v in [&self.signature_r, &self.signature_s, &self.public_key_x, &self.public_key_y] {
            w.extend(v.rchunks_exact(8).map(|l| Fr::from(u64::from_be_bytes(l.try_into().unwrap()))));
        }
        w
    }

    /// Reads the JSON `tools claim` writes: a flat object of strings.
    pub fn from_json(s: &str) -> Result<Self, String> {
        let field = |name: &str| -> Result<[u8; 32], String> {
            let err = || format!("claim has no 32-byte hex field {name:?}");
            let rest = &s[s.find(&format!("\"{name}\"")).ok_or_else(err)? + name.len() + 2..];
            let hex = rest.split('"').nth(1).ok_or_else(err)?;
            parse_hex(hex).ok_or_else(err)
        };
        Ok(Self {
            message_hash: field("message_hash")?,
            signature_r: field("signature_r")?,
            signature_s: field("signature_s")?,
            public_key_x: field("public_key_x")?,
            public_key_y: field("public_key_y")?,
        })
    }
}

/// 32 bytes from hex.
pub fn parse_hex(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}
