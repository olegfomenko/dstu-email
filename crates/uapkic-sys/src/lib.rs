//! Raw bindings to `uapkic`, the cryptographic primitives library of UAPKI
//! (<https://github.com/specinfo-ua/UAPKI>, BSD-2-Clause), built from the git submodule in
//! `third_party/uapki`.
//!
//! Nothing here is safe to call without reading the C headers. Use the `uapkic` crate instead.

#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(dead_code)]
#![allow(clippy::all)]

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
