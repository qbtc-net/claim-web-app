//! JavaScript bindings. The browser calls everything from a Web Worker, since
//! it blocks; the server uses [`build_key`] only.

use crate::claim::Claim;
use crate::key::Loader;
use crate::prover::Prover;
use std::cell::RefCell;
use wasm_bindgen::prelude::*;

// exported to JavaScript as initThreadPool
#[allow(unused_imports)]
pub use wasm_bindgen_rayon::init_thread_pool;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = performance)]
    fn now() -> f64;
}

fn err(e: String) -> JsError {
    JsError::new(&e)
}

/// Builds the prover key from gnark's `circuit.cs` and `proving.key`.
#[wasm_bindgen(js_name = buildKey)]
pub fn build_key(circuit: &[u8], proving_key: &[u8]) -> Result<Vec<u8>, JsError> {
    console_error_panic_hook::set_once();
    crate::gnark::build_key(circuit, proving_key).map_err(err)
}

/// False if this build gives wrong results in this browser: the relaxed-SIMD
/// build needs fused multiply-adds.
#[wasm_bindgen(js_name = isSupported)]
pub fn is_supported() -> bool {
    #[cfg(feature = "relaxed-simd")]
    return crate::fma51::supported();
    #[cfg(not(feature = "relaxed-simd"))]
    true
}

/// Makes and checks one small proof, so that the browser optimises the
/// prover's code before the real one. Returns the milliseconds it took.
#[wasm_bindgen(js_name = warmUp)]
pub fn warm_up() -> Result<f64, JsError> {
    console_error_panic_hook::set_once();
    thread_local!(static PROVER: RefCell<Option<Prover>> = const { RefCell::new(None) });
    PROVER.with(|p| {
        let mut p = p.borrow_mut();
        let prover = match &mut *p {
            Some(prover) => prover,
            none => none.insert(crate::synthetic::prover(12).map_err(err)?),
        };
        let start = now();
        prover.prove(&crate::synthetic::witness(), &|_| {}).map_err(err)?;
        Ok(now() - start)
    })
}

/// Loads the prover key while it downloads: write its bytes at `pointer`, call
/// `advance` with the number of bytes written so far, then `finish`.
#[wasm_bindgen]
pub struct KeyLoader(Loader);

#[wasm_bindgen]
impl KeyLoader {
    #[wasm_bindgen(constructor)]
    pub fn new(length: u32) -> KeyLoader {
        console_error_panic_hook::set_once();
        KeyLoader(Loader::new(length as usize))
    }
    #[wasm_bindgen(getter)]
    pub fn pointer(&mut self) -> u32 {
        self.0.bytes_mut().as_mut_ptr() as u32
    }
    /// Decodes what has arrived.
    pub fn advance(&mut self, bytes: u32) -> Result<(), JsError> {
        self.0.advance(bytes as usize).map_err(err)
    }
    /// Checks the key against its expected SHA-256 (hex) and prepares the
    /// circuit polynomials.
    pub fn finish(self, sha256: &str) -> Result<ClaimProver, JsError> {
        let hash = crate::claim::parse_hex(sha256).ok_or_else(|| err("expected hash is not 32 bytes of hex".into()))?;
        let key = self.0.finish(Some(hash)).map_err(err)?;
        Ok(ClaimProver(Prover::new(key).map_err(err)?))
    }
}

#[wasm_bindgen]
pub struct ClaimProver(Prover);

#[wasm_bindgen]
impl ClaimProver {
    /// Proves a claim given as JSON with the 32-byte hex fields message_hash,
    /// signature_r, signature_s, public_key_x and public_key_y. Calls `on_step`
    /// with the name of each step as it starts. Returns the proof as the chain
    /// expects it.
    pub fn prove(&self, claim: &str, on_step: &js_sys::Function) -> Result<Vec<u8>, JsError> {
        let claim = Claim::from_json(claim).map_err(err)?;
        let progress = |name: &'static str| {
            // what the callback throws must not stop the proof
            let _ = on_step.call1(&JsValue::NULL, &name.into());
        };
        let proof = self.0.prove(&claim.witness(), &progress).map_err(err)?;
        Ok(proof.to_bytes())
    }
}
