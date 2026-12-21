//! flutter_rust_bridge bindings for `monero_multisig_core`.
//!
//! Everything secret stays in Rust behind opaque handles: Dart only ever holds
//! public keys, protocol messages and sealed records. The generated glue
//! (`frb_generated.rs`) is kept out of the core, which forbids `unsafe`.

pub mod api;
mod blocks;
mod decoys;
mod frb_generated;
pub mod native;
