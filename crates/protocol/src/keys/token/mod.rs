//! [`backend::TokenBackend`], the key backend on a DIAMOND 2000 token through the vendor's PKCS #11
//! library, and the vendor pieces it needs that cryptoki lacks.

pub mod backend;
mod cryptoki;
