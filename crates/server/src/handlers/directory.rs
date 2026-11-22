//! *Lookup certificates*, *CA upload certificates*, *CA upload CRL* (4.6, 5.4).

use axum::extract::State;
use axum::response::Response;
use protocol::api::types::{
    LookupCertificatesRequest, LookupCertificatesResponse, UploadCertificatesResponse,
    UploadCrlResponse, UserCertificates,
};
use protocol::pki::cert::Kind;
use protocol::{keys, pki::crl};
use uapkic::dstu4145::Curve257;
use x509_cert::crl::CertificateList;

use crate::app::SharedState;
use crate::error::{Fail, Result};
use crate::http::{der_ok, Anonymous, Der, Session};
use crate::store::{self, UserRecord};

/// `POST /v1/certificates/lookup`. Failure: `400 rejected` on a repeated `userId`.
pub async fn lookup(
    State(state): State<SharedState>,
    Session(_caller): Session,
    req: Der<LookupCertificatesRequest>,
) -> Result<Response> {
    let ids = req.value.check()?;
    let now = state.now();
    let mut found = Vec::with_capacity(ids.len());
    for id in &ids {
        if let Some(r) = store::get_listed_user(state.store.get_pool(), id, now).await? {
            found.push(UserCertificates {
                cert_sig: r.cert_sig,
                cert_enc: r.cert_enc,
            });
        }
    }
    der_ok(&LookupCertificatesResponse { found })
}

/// `POST /v1/ca/certificates`. Failures in order: `400 invalid`, `409 certificateRevoked`,
/// `409 duplicate`. An upload of the pair already listed is answered like the first.
pub async fn upload_certificates(
    _: Anonymous,
    State(state): State<SharedState>,
    req: Der<UserCertificates>,
) -> Result<Response> {
    let pair = req.value;
    let now = state.now();
    let (user_id, display_name) = {
        let mut curve = Curve257::new().map_err(|_| Fail::unknown_status())?;
        pair.cert_sig
            .validate_issued(&mut curve, Kind::UserSig, &state.ca_root, now)
            .map_err(|_| Fail::invalid())?;
        pair.cert_enc
            .validate_issued(&mut curve, Kind::UserEnc, &state.ca_root, now)
            .map_err(|_| Fail::invalid())?;
        let subject = pair.cert_sig.user_subject().map_err(|_| Fail::invalid())?;
        let user_id = keys::user_id(&pair.cert_sig.tbs_certificate.subject_public_key_info)
            .map_err(|_| Fail::invalid())?;
        if subject.user_id != user_id
            || pair.cert_sig.tbs_certificate.subject != pair.cert_enc.tbs_certificate.subject
        {
            return Err(Fail::invalid());
        }
        (user_id, subject.display_name)
    };
    let serials = [
        pair.cert_sig
            .tbs_certificate
            .serial_number
            .as_bytes()
            .to_vec(),
        pair.cert_enc
            .tbs_certificate
            .serial_number
            .as_bytes()
            .to_vec(),
    ];
    let ski_enc = pair.cert_enc.ski()?;
    let record = UserRecord {
        cert_sig: pair.cert_sig,
        cert_enc: pair.cert_enc,
        display_name,
    };
    let mut tx = state.store.begin_tx().await?;
    // a CRL being applied finishes first, so its serials are seen here
    store::lock_directory(&mut *tx).await?;
    if store::is_serial_revoked(&mut *tx, &serials).await? {
        return Err(Fail::certificate_revoked());
    }
    if !store::insert_user(&mut *tx, &user_id, &record, &serials, &ski_enc).await? {
        let existing = store::get_user_row(&mut *tx, &user_id)
            .await?
            .ok_or_else(Fail::unknown_status)?;
        if existing.revoked {
            return Err(Fail::certificate_revoked());
        }
        if existing.record != record {
            return Err(Fail::duplicate());
        }
    }
    tx.commit().await?;
    der_ok(&UploadCertificatesResponse::new(&user_id).map_err(|_| Fail::unknown_status())?)
}

/// `POST /v1/ca/crl`. Failures in order: `400 invalid`, `409 staleCrl`.
pub async fn upload_crl(
    _: Anonymous,
    State(state): State<SharedState>,
    req: Der<CertificateList, { protocol::api::MAX_CRL_BODY }>,
) -> Result<Response> {
    let now = state.now();
    let info = {
        let mut curve = Curve257::new().map_err(|_| Fail::unknown_status())?;
        crl::verify(&mut curve, &req.value, &state.ca_root, now).map_err(|_| Fail::invalid())?
    };
    let serials: Vec<Vec<u8>> = info.revoked.iter().map(|r| r.serial.clone()).collect();
    let mut tx = state.store.begin_tx().await?;
    // CRL uploads run one at a time, so numbers strictly increase whatever the commit order
    store::lock_directory(&mut *tx).await?;
    if !store::insert_crl(&mut *tx, info.number, now).await? {
        return Err(Fail::stale_crl());
    }
    let removed = store::revoke_users(&mut *tx, &serials, info.number).await?;
    store::insert_revoked_serials(&mut *tx, &serials, info.number).await?;
    tx.commit().await?;
    der_ok(&UploadCrlResponse::new(info.number, &removed).map_err(|_| Fail::unknown_status())?)
}
