//! The enrolment relay (5.3): *CA register invitation*, *Submit certification requests*, *Submit
//! decrypted challenge*, *Fetch enrolments*, *CA answer certification requests* and *CA answer
//! decrypted challenge*. The server checks the outer form of each CMC message and the CA signature
//! on the CA's; the code proof, the user's signatures and the challenge are for the CA and the
//! user.

use axum::extract::State;
use axum::response::Response;
use der::{Decode, Encode};
use protocol::api::types::{
    Enrolment, EnrolmentAck, EnrolmentMessage, FetchEnrolmentsRequest, FetchEnrolmentsResponse,
    Invite,
};
use protocol::api::MAX_ENROLMENT_BODY;
use protocol::cms::ContentInfo;
use protocol::pki::algs;
use protocol::pki::cert::Certificate;
use protocol::pki::enrolment::cmc;
use protocol::pki::enrolment::{EnrolmentId, T_INVITE_SECS};
use protocol::time::SKEW_SECS;

use super::curve;
use crate::app::SharedState;
use crate::error::{Fail, Result};
use crate::http::{der_ok, Anonymous, Der};
use crate::store::{self, EnrolmentRow, NewInvite, Requested, SetOutcome, Step};

fn ack(id: &EnrolmentId) -> Result<Response> {
    der_ok(&EnrolmentAck::new(id).map_err(Fail::fault)?)
}

/// `POST /v1/invites`. Failures in order: `400 invalid` (context, signature by `CA_root`,
/// `expiresAt` after now and at most `T_invite` plus the clock skew ahead, `displayName` not
/// empty, `validityDays` positive), `409 duplicate` when the `enrolmentId` is registered with
/// another invitation.
pub async fn register_invite(
    _: Anonymous,
    State(state): State<SharedState>,
    req: Der<Invite, { MAX_ENROLMENT_BODY }>,
) -> Result<Response> {
    let invite = req.value;
    let now = state.now();
    invite
        .verify(&mut curve()?, &state.ca_root)
        .map_err(|_| Fail::invalid())?;
    let expires_at = invite.expires_at();
    // T_invite by the CA's clock, which may run ahead of the server's by the skew tolerance
    if expires_at <= now || expires_at - now > T_INVITE_SECS + SKEW_SECS {
        return Err(Fail::invalid());
    }
    let id = invite.enrolment_id().map_err(|_| Fail::invalid())?;
    let new = NewInvite {
        id: &id,
        invite: &req.raw,
        expires_at,
        display_name: &invite.body.display_name,
        validity_days: invite.body.validity_days,
        registered_at: now,
    };
    let pool = state.store.pool();
    if !store::insert_invite(pool, &new).await? {
        let same = store::get_enrolment(pool, &id)
            .await?
            .is_some_and(|row| row.invite == req.raw.as_ref());
        if !same {
            return Err(Fail::duplicate());
        }
    }
    ack(&id)
}

/// `POST /v1/enrolment/request`. `400 rejected` unless the message is a `SignedData` of
/// `id-cct-PKIData` whose controls start with `transactionId` and `senderNonce` and whose
/// `reqSequence` is `tcr` 10 and `crm` 11 with keys of the profile; then as [`relay`].
pub async fn submit_request(
    _: Anonymous,
    State(state): State<SharedState>,
    req: Der<EnrolmentMessage, { MAX_ENROLMENT_BODY }>,
) -> Result<Response> {
    relay(state, req, Step::CertificationRequest).await
}

/// `POST /v1/enrolment/pop`. `400 rejected` unless the message is a `SignedData` of
/// `id-cct-PKIData` whose controls start with `transactionId` and `senderNonce`; then as
/// [`relay`].
pub async fn submit_pop(
    _: Anonymous,
    State(state): State<SharedState>,
    req: Der<EnrolmentMessage, { MAX_ENROLMENT_BODY }>,
) -> Result<Response> {
    relay(state, req, Step::DecryptedChallenge).await
}

/// `POST /v1/enrolment/challenge`: the CA signature, then as [`relay`].
pub async fn answer_challenge(
    _: Anonymous,
    State(state): State<SharedState>,
    req: Der<EnrolmentMessage, { MAX_ENROLMENT_BODY }>,
) -> Result<Response> {
    relay(state, req, Step::Challenge).await
}

/// `POST /v1/enrolment/result`: the CA signature, then as [`relay`].
pub async fn answer_result(
    _: Anonymous,
    State(state): State<SharedState>,
    req: Der<EnrolmentMessage, { MAX_ENROLMENT_BODY }>,
) -> Result<Response> {
    relay(state, req, Step::Certificates).await
}

/// Checks the message of `step` as its handler says, then stores it or tells why not:
/// `404 notFound` when the invitation is absent or expired, `200` for the message already stored
/// (a retry), `409 duplicate` when out of turn, when another message holds the step, or when
/// another enrolment requested the same `PK_sig`.
async fn relay(
    state: SharedState,
    req: Der<EnrolmentMessage, { MAX_ENROLMENT_BODY }>,
    step: Step,
) -> Result<Response> {
    let id = req.value.enrolment_id()?;
    let message = &req.value.message;
    let requested = match step {
        Step::CertificationRequest => {
            let (user_id, ski_sig, ski_enc) =
                cmc::requested_keys(message).map_err(|_| Fail::rejected())?;
            Some(Requested {
                user_id,
                ski_sig,
                ski_enc,
            })
        }
        Step::DecryptedChallenge => {
            cmc::user_message(message).map_err(|_| Fail::rejected())?;
            None
        }
        Step::Challenge | Step::Certificates => {
            check_ca_response(&state.ca_root, message)?;
            None
        }
    };

    let now = state.now();
    let der = message.to_der().map_err(|_| Fail::rejected())?;
    let pool = state.store.pool();
    match store::set_message(pool, &id, step, &der, requested.as_ref(), now).await? {
        SetOutcome::Stored => ack(&id),
        SetOutcome::UserIdTaken => Err(Fail::duplicate()),
        SetOutcome::NotStored => {
            let row = store::get_enrolment(pool, &id)
                .await?
                .ok_or_else(Fail::not_found)?;
            if row.expires_at <= now {
                Err(Fail::not_found())
            } else if row.message(step) == Some(der.as_slice()) {
                ack(&id)
            } else {
                Err(Fail::duplicate())
            }
        }
    }
}

/// `400 invalid` unless the message is a `SignedData` of `id-cct-PKIResponse` whose signature
/// verifies with `CA_root`.
fn check_ca_response(ca_root: &Certificate, message: &ContentInfo) -> Result<()> {
    let mut curve = curve()?;
    let signed = message.signed_data().map_err(|_| Fail::invalid())?;
    let point = ca_root.point().map_err(Fail::fault)?;
    signed
        .verify_signer(&mut curve, &point, algs::ID_CCT_PKI_RESPONSE)
        .map_err(|_| Fail::invalid())?;
    Ok(())
}

/// `POST /v1/enrolment/fetch`. Failure: `400 rejected` on a count outside 1 to 100 or a repeated
/// id. The found enrolments in request order, expired ones too.
pub async fn fetch(
    _: Anonymous,
    State(state): State<SharedState>,
    req: Der<FetchEnrolmentsRequest>,
) -> Result<Response> {
    let ids = req.value.check()?;
    let rows = store::get_enrolments(state.store.pool(), &ids).await?;
    let found = ids
        .iter()
        .filter_map(|id| rows.iter().find(|r| &r.id == id))
        .map(enrolment)
        .collect::<Result<_>>()?;
    der_ok(&FetchEnrolmentsResponse { found })
}

/// A stored enrolment as the API returns it; a row that does not decode is the server's fault.
fn enrolment(row: &EnrolmentRow) -> Result<Enrolment> {
    Ok(Enrolment {
        invite: Invite::from_der(&row.invite).map_err(Fail::fault)?,
        messages: row
            .messages()
            .map(|m| ContentInfo::from_der(m).map_err(Fail::fault))
            .collect::<Result<_>>()?,
    })
}
