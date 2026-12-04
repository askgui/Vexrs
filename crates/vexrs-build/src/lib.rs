//! # vexrs-build (protótipo pendente)
//!
//! Objetivo (spec §8 e §8.1): compilar os `.proto` preservando as options de
//! política (`protox` + `prost-reflect`), montar um
//! `vexrs_policy::PolicyModel` a partir do `DescriptorPool` e chamar
//! `vexrs_policy::validate`. Falhar o `build.rs` se houver violações.
//!
//! Armadilha conhecida: decodificar e reencodar o descriptor via `prost_types`
//! descarta as options customizadas. Mantenha o `DescriptorPool` ou os bytes
//! brutos. Veja `docs/FIRST-TASKS.md`, Dia 4.
//!
//! API alvo:
//! ```ignore
//! // build.rs
//! fn main() {
//!     vexrs_build::check(&["proto", "examples/notes/proto"]).unwrap();
//! }
//! ```
