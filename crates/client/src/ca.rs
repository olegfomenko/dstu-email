//! The CA role of 5.3 and 5.4 in local mode: `CA_root` and its key in the CA's own identity
//! directory, enrolment that drives both the CA's and the new user's key store in one process, CRL
//! issuance with the complete revocation list, and the two uploads of transport rule 6, which may
//! also be done from another machine with the files this role produces.

use std::path::{Path, PathBuf};

use crypto::backend::{KeyBackend, KeyUsage};
use crypto::soft::{FileStore, SoftBackend};
use crypto::KeyId;
use der::asn1::OctetString;
use der::Encode;
use protocol::cert::{self, Certificate, Kind, Request, TbsCertificate};
use protocol::crl::{self, Revoked};
use protocol::keys::UserId;
use protocol::registration::{Applicant, Pop, UserKeys};
use protocol::time::{self, UnixSeconds};
use uapkic::dstu4145::Curve257;
use x509_cert::crl::CertificateList;
use x509_cert::ext::pkix::CrlReason;

use api::endpoint::Endpoint;
use api::types::{UploadCertificatesResponse, UploadCrlResponse, UserCertificates};

use crate::http::{Http, Server};
use crate::state::{CaState, Profile, RevokedDer, KEYS_FILE};
use crate::{Error, Result};

/// A certificate's validity window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    pub not_before: UnixSeconds,
    pub not_after: UnixSeconds,
}

impl Validity {
    /// From `now` for `secs` seconds, with an hour of backdating for clock skew.
    pub fn from_now(secs: UnixSeconds) -> Validity {
        let now = time::now();
        Validity {
            not_before: now.saturating_sub(3600),
            not_after: now + secs,
        }
    }
}

/// The key store of an identity directory, which is created when absent.
fn open_store(dir: &Path, key: &[u8; 32]) -> Result<SoftBackend> {
    std::fs::create_dir_all(dir)?;
    Ok(SoftBackend::new(Box::new(FileStore::open(
        dir.join(KEYS_FILE),
        key,
    )?))?)
}

pub struct Ca {
    dir: PathBuf,
    backend: SoftBackend,
    state: CaState,
    key: KeyId,
    http: Option<Http>,
}

impl Ca {
    /// Creates the CA: a signing key in a new key store under `key`, the self-signed `CA_root` (4.5)
    /// with `name` as its common name, and `ca.der`. `server` is where uploads go, if from here.
    pub fn create(
        dir: &Path,
        key: &[u8; 32],
        name: &str,
        validity: Validity,
        server: Option<Server>,
    ) -> Result<Ca> {
        let mut backend = open_store(dir, key)?;
        let (ca_key, point) = backend.generate(KeyUsage::Sign)?;
        let subject = cert::ca_name(name)?;
        let serial: [u8; 16] = crypto::random::combined_array(&mut backend)?;
        let root = TbsCertificate::build(&Request {
            kind: Kind::Ca,
            serial: &serial,
            issuer: &subject,
            subject: &subject,
            not_before: validity.not_before,
            not_after: validity.not_after,
            point: &point,
            issuer_ski: &ca_key,
        })?
        .issue(&mut backend, &ca_key)?;
        let state = CaState::new(root, server.as_ref())?;
        state.save(dir)?;
        Self::assemble(dir, backend, state)
    }

    /// Opens an existing CA directory.
    pub fn open(dir: &Path, key: &[u8; 32]) -> Result<Ca> {
        let backend = open_store(dir, key)?;
        let state = CaState::load(dir)?;
        Self::assemble(dir, backend, state)
    }

    fn assemble(dir: &Path, backend: SoftBackend, state: CaState) -> Result<Ca> {
        let key = state.root.ski()?;
        let http = state.server().map(Http::new).transpose()?;
        Ok(Ca {
            dir: dir.to_path_buf(),
            backend,
            state,
            key,
            http,
        })
    }

    /// `CA_root`.
    pub fn root(&self) -> &Certificate {
        &self.state.root
    }

    /// 5.3.2 in local mode, both sides in this process: the user's keys are generated into a new key
    /// store at `user_dir` under `user_key`, the request and the `EncKeyBinding` are verified, the
    /// pair is issued, the proof of possession is run, and the user's `profile.der` is written. A
    /// failed proof leaves no certificate anywhere.
    pub fn enroll(
        &mut self,
        user_dir: &Path,
        user_key: &[u8; 32],
        display_name: &str,
        validity: Validity,
    ) -> Result<Profile> {
        let server = self.state.server().ok_or(Error::NoServer)?;
        let mut curve = Curve257::new()?;
        let mut user_backend = open_store(user_dir, user_key)?;
        let keys = UserKeys::generate(&mut user_backend)?;
        let enrolled =
            self.enroll_keys(&mut curve, &mut user_backend, &keys, display_name, validity);
        let (cert_sig, cert_enc) = match enrolled {
            Ok(pair) => pair,
            Err(e) => {
                user_backend.delete(&keys.sig_key)?;
                user_backend.delete(&keys.enc_key)?;
                return Err(e);
            }
        };
        let profile = Profile {
            user_id: keys.user_id,
            cert_sig,
            cert_enc,
            ca_root: self.state.root.clone(),
            server,
        };
        profile.save(user_dir)?;
        Ok(profile)
    }

    fn enroll_keys(
        &mut self,
        curve: &mut Curve257,
        user_backend: &mut SoftBackend,
        keys: &UserKeys,
        display_name: &str,
        validity: Validity,
    ) -> Result<(Certificate, Certificate)> {
        let request = keys.request(user_backend, display_name)?;
        let (binding, binding_sig) =
            keys.bind_enc_key(user_backend, time::generalized(time::now())?)?;
        let applicant = Applicant::verify(curve, &request, &binding, &binding_sig)?;
        let (cert_sig, cert_enc) = applicant.issue(
            &mut self.backend,
            &self.state.root,
            &self.key,
            validity.not_before,
            validity.not_after,
        )?;
        let (pop, envelope) = Pop::start(&mut self.backend, &cert_enc)?;
        let v = keys.answer_pop(user_backend, curve, &envelope)?;
        pop.check(&v)?;
        Ok((cert_sig, cert_enc))
    }

    /// 5.4: records the revocations and issues the next CRL, complete with every earlier one.
    pub fn revoke(&mut self, serials: &[Vec<u8>], reason: CrlReason) -> Result<CertificateList> {
        let now = time::now();
        for serial in serials {
            self.state.revoked.push(RevokedDer {
                serial: OctetString::new(serial.as_slice())?,
                revoked_at: time::generalized(now)?,
                reason,
            });
        }
        self.state.crl_number += 1;
        let revoked: Vec<Revoked> = self
            .state
            .revoked
            .iter()
            .map(|r| Revoked {
                serial: r.serial.as_bytes().to_vec(),
                revoked_at: time::from_generalized(&r.revoked_at),
                reason: r.reason,
            })
            .collect();
        let tbs = crl::build(&self.state.root, now, self.state.crl_number, &revoked)?;
        let list = crl::issue(&mut self.backend, &self.key, tbs)?;
        self.state.save(&self.dir)?;
        Ok(list)
    }

    fn http(&mut self) -> Result<&mut Http> {
        self.http.as_mut().ok_or(Error::NoServer)
    }

    /// *CA upload certificates*: lists the user's pair in the directory (4.6).
    pub fn upload_pair(&mut self, profile: &Profile) -> Result<()> {
        let request = UserCertificates {
            cert_sig: profile.cert_sig.clone(),
            cert_enc: profile.cert_enc.clone(),
        };
        let response: UploadCertificatesResponse = self.http()?.call(
            Endpoint::UploadCertificates,
            &request,
            None,
            api::limits::MAX_DER_BODY,
        )?;
        if response.user_id.as_bytes() != profile.user_id {
            return Err(Error::Transport("upload answered another UserID".into()));
        }
        Ok(())
    }

    /// *CA upload CRL*: returns the users the server removed.
    pub fn upload_crl(&mut self, crl: &CertificateList) -> Result<Vec<UserId>> {
        let response: UploadCrlResponse =
            self.http()?
                .call(Endpoint::UploadCrl, crl, None, api::limits::MAX_DER_BODY)?;
        response
            .removed
            .iter()
            .map(|u| Ok(protocol::keys::fixed(u, "removed userId")?))
            .collect()
    }

    /// The CRL as DER, for an upload from another machine.
    pub fn crl_der(crl: &CertificateList) -> Result<Vec<u8>> {
        Ok(crl.to_der()?)
    }
}
