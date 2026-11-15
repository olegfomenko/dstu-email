//! Protocol layer of `docs/spec_v0.1.md`: the DER structures of sections 4, 5.3, 5.5, 5.6 and 5.9 with
//! the Ukrainian algorithm identifiers, and the operations that build and check them over the key
//! backend of the `crypto` crate.
//!
//! - [`oid`], [`algs`]: object identifiers and the exact `AlgorithmIdentifier` values of 5.12;
//! - [`keys`]: `SubjectPublicKeyInfo` with the compressed point, SKI (4.3) and UserID (4.4);
//! - [`sig`]: DSTU 4145 signatures over DER structures and their X.509 and CMS encodings (5.12.6);
//! - [`cert`], [`crl`], [`csr`], [`ext`]: the certificate profile (4.2), the CRL profile (5.4) and the
//!   certificate request (5.3.2), issuance and validation, typed extension access;
//! - [`cms`]: `ContentInfo`, `EnvelopedData` and `SignedData` restricted to the profile of 5.6;
//! - [`payload`], [`outer`]: `Payload` (5.6.4) and `OuterEnvelope` (5.6.1);
//! - [`auth`]: `AuthTBS`, `SessionToken` (5.5) and `EncKeyBinding` (5.3.2);
//! - [`kdf`]: `SharedInfo` (5.9);
//! - [`signed`], [`envelope`]: `SignedData::build`/`verify` and `EnvelopedData::seal`/`open` over a
//!   backend;
//! - [`registration`], [`auth`], [`send`], [`receive`]: the client flows of 5.3, 5.5, 5.7 and 5.8 over
//!   the structures above, with the verification order of 5.8.1.
//!
//! The DER toolkit is RustCrypto's (`der`, `spki`, `x509-cert` for names, extensions, CRLs and
//! attributes). The certificate and CMS containers are declared here, restricted to the profile, so
//! that anything outside it fails to decode; a test cross-checks their encodings against
//! RustCrypto's `cms` crate.
//!
//! Every parser is strict: a structure that deviates from the profile is an error, as 5.8.1 check 1
//! requires.

pub mod algs;
pub mod auth;
pub mod cert;
pub mod cms;
pub mod crl;
pub mod csr;
pub mod envelope;
mod error;
pub mod ext;
pub mod kdf;
pub mod keys;
pub mod oid;
pub mod outer;
pub mod payload;
pub mod receive;
pub mod registration;
pub mod send;
pub mod sig;
pub mod signed;
pub mod time;

pub use error::{Error, Result};
pub use keys::{BlobId, MessageId, UserId};
