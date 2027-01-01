//! Prover for the qbtc claim circuit, compatible with gnark's PLONK verifier.

// The WASM build needs nightly anyway, for threads.
#![cfg_attr(all(target_arch = "wasm32", feature = "relaxed-simd"), feature(asm_experimental_arch))]

pub mod claim;
pub mod fft;
#[cfg(all(target_arch = "wasm32", feature = "relaxed-simd"))]
mod fma51;
pub mod gnark;
mod hints;
pub mod key;
mod lattice;
pub mod msm;
pub mod mul;
#[cfg(not(all(target_arch = "wasm32", feature = "relaxed-simd")))]
mod pair;
mod par;
pub mod proof;
pub mod prover;
pub mod solver;
pub mod synthetic;
mod transcript;
#[cfg(target_arch = "wasm32")]
mod wasm;
