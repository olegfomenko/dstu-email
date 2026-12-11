use der::{Decode, Encode};
use protocol::api::types::*;
use protocol::api::{ApiError, ApiErrorReason, BodyKind, Caller, Endpoint, Error};
use protocol::auth::{SessionToken, SessionTokenBody};
use protocol::keys::backend::{KeyBackend, KeyUsage};
use protocol::keys::soft::{MemoryStore, SoftBackend};
use protocol::pki::cert::{self, Kind, Request, TbsCertificate};
use protocol::time;

const NOW: u64 = 1_800_000_000;

fn round_trip<T: Encode + for<'a> Decode<'a, Error = der::Error> + PartialEq + std::fmt::Debug>(
    v: &T,
) {
    let der = v.to_der().unwrap();
    assert_eq!(&T::from_der(&der).unwrap(), v);
}

#[test]
fn every_request_and_response_round_trips_through_der() {
    round_trip(&GetChallengeRequest::new(&[1u8; 32]).unwrap());
    let ch = GetChallengeResponse::new("mail.example", &[2u8; 32], NOW).unwrap();
    round_trip(&ch);
    let c = ch.challenge().unwrap();
    assert_eq!(c.server_id, "mail.example");
    assert_eq!(c.nonce, [2u8; 32]);
    assert_eq!(c.issued_at, NOW);
    round_trip(&AuthenticateRequest::new(&[3u8; 32], &[4u8; 64]).unwrap());
    round_trip(&LookupCertificatesRequest::new(&[[5u8; 32], [6u8; 32]]).unwrap());
    round_trip(&SubmitMessageResponse::new(&[7u8; 16], NOW).unwrap());
    round_trip(&UploadBlobResponse::new(&[8u8; 16], 1234).unwrap());
    round_trip(&ListMessagesRequest { cursor: 0 });
    round_trip(&ListMessagesResponse {
        messages: vec![MailboxEntry::new(&[9u8; 16], NOW).unwrap()],
        cursor: 42,
        more: false,
    });
    round_trip(&FetchMessageRequest::new(&[10u8; 16]).unwrap());
    round_trip(&FetchBlobRequest::new(&[11u8; 16]).unwrap());
    round_trip(&UploadCertificatesResponse::new(&[12u8; 32]).unwrap());
    round_trip(&UploadCrlResponse::new(7, &[[13u8; 32]]).unwrap());
    round_trip(&ApiError::recipient_unknown(&[[14u8; 32]]).unwrap());
    round_trip(&ApiError::blob_unknown(&[15u8; 16]).unwrap());
    round_trip(&EnrolmentAck::new(&[16u8; 16]).unwrap());
    let message = protocol::cms::ContentInfo {
        content_type: protocol::pki::algs::ID_DATA,
        content: der::asn1::Any::null(),
    };
    let m = EnrolmentMessage::new(&[17u8; 16], message).unwrap();
    round_trip(&m);
    assert_eq!(m.enrolment_id().unwrap(), [17u8; 16]);
    round_trip(&FetchEnrolmentsRequest::new(&[[18u8; 16], [19u8; 16]]).unwrap());
}

#[test]
fn fetch_enrolments_takes_one_to_one_hundred_distinct_ids() {
    let ids: Vec<[u8; 16]> = (0..=100u8).map(|i| [i; 16]).collect();
    assert!(FetchEnrolmentsRequest::new(&ids[..100])
        .unwrap()
        .check()
        .is_ok());
    for bad in [&ids[..0], &ids[..], &[[1u8; 16], [1u8; 16]][..]] {
        assert!(matches!(
            FetchEnrolmentsRequest::new(bad).unwrap().check(),
            Err(Error::Rejected(_))
        ));
    }
}

#[test]
fn error_reasons_encode_as_enumerated_and_map_to_one_status() {
    let e = ApiError::new(ApiErrorReason::UnknownStatus);
    let der = e.to_der().unwrap();
    // SEQUENCE { ENUMERATED 14, SEQUENCE {}, SEQUENCE {} }
    assert_eq!(hex::encode(&der), "30070a010e30003000");
    assert_eq!(e.status(), 503);
    let statuses: Vec<u16> = [
        ApiErrorReason::Rejected,
        ApiErrorReason::Invalid,
        ApiErrorReason::SessionInvalid,
        ApiErrorReason::ChallengeInvalid,
        ApiErrorReason::AuthenticationFailed,
        ApiErrorReason::SenderRevoked,
        ApiErrorReason::NotRecipient,
        ApiErrorReason::NotFound,
        ApiErrorReason::RecipientUnknown,
        ApiErrorReason::BlobUnknown,
        ApiErrorReason::Duplicate,
        ApiErrorReason::CertificateRevoked,
        ApiErrorReason::StaleCrl,
        ApiErrorReason::UnknownStatus,
        ApiErrorReason::QuotaExceeded,
        ApiErrorReason::AuthCooldown,
        ApiErrorReason::UserInactive,
    ]
    .iter()
    .map(|r| r.status())
    .collect();
    assert_eq!(
        statuses,
        [400, 400, 401, 401, 401, 403, 403, 404, 404, 404, 409, 409, 409, 503, 403, 403, 403]
    );
    // an unknown value is refused
    assert!(ApiError::from_der(&hex::decode("30070a011230003000").unwrap()).is_err());
}

#[test]
fn bearer_header_carries_the_session_token() {
    let k = [1u8; 32];
    let body = SessionTokenBody::new(
        &[9u8; 32],
        time::generalized(NOW).unwrap(),
        time::generalized(NOW + 3600).unwrap(),
        &[2u8; 16],
    )
    .unwrap();
    let token = SessionToken::issue(&k, body).unwrap();
    let header = protocol::api::header_value(&token).unwrap();
    assert!(header.starts_with("Bearer "));
    assert!(!header.contains('=') && !header.contains('+') && !header.contains('/'));
    let back = protocol::api::parse_header_value(&header).unwrap();
    assert_eq!(back, token);
    assert_eq!(back.verify(&k, NOW + 1).unwrap(), [9u8; 32]);
    assert!(matches!(
        protocol::api::parse_header_value("Basic abc"),
        Err(Error::Bearer)
    ));
    assert!(matches!(
        protocol::api::parse_header_value("Bearer ****"),
        Err(Error::Bearer)
    ));
    let mut padded = header.clone();
    padded.push('=');
    assert!(matches!(
        protocol::api::parse_header_value(&padded),
        Err(Error::Bearer)
    ));
}

#[test]
fn operations_table_matches_the_document() {
    assert_eq!(Endpoint::ALL.len(), 17);
    assert_eq!(Endpoint::Logout.caller(), Caller::Session);
    assert_eq!(Endpoint::UploadBlob.method(), "PUT");
    assert!(Endpoint::ALL
        .iter()
        .filter(|e| **e != Endpoint::UploadBlob)
        .all(|e| e.method() == "POST"));
    assert_eq!(Endpoint::GetChallenge.caller(), Caller::Anyone);
    assert_eq!(Endpoint::SubmitAuthResponse.caller(), Caller::Anyone);
    assert_eq!(Endpoint::UploadCertificates.caller(), Caller::Ca);
    assert_eq!(Endpoint::UploadCrl.caller(), Caller::Ca);
    for e in [
        Endpoint::RegisterInvite,
        Endpoint::AnswerCertificationRequests,
        Endpoint::AnswerDecryptedChallenge,
    ] {
        assert_eq!(e.caller(), Caller::Ca);
    }
    for e in [
        Endpoint::SubmitCertificationRequests,
        Endpoint::SubmitDecryptedChallenge,
        Endpoint::FetchEnrolments,
    ] {
        assert_eq!(e.caller(), Caller::Anyone);
    }
    let paths: std::collections::HashSet<_> = Endpoint::ALL.iter().map(|e| e.path()).collect();
    assert_eq!(paths.len(), Endpoint::ALL.len());
    assert!(!paths.iter().any(|p| p.starts_with("/v1/ca/")));
    assert_eq!(Endpoint::SubmitMessage.caller(), Caller::Session);
    assert_eq!(Endpoint::UploadBlob.request_body(), BodyKind::Blob);
    assert_eq!(Endpoint::FetchBlob.response_body(), BodyKind::Blob);
    assert_eq!(Endpoint::SubmitMessage.max_request_body(), 1 << 20);
    assert_eq!(Endpoint::UploadBlob.max_request_body(), 64 << 20);
    assert_eq!(Endpoint::ListMessages.max_request_body(), 64 << 10);
    assert!(Endpoint::ALL.iter().all(|e| e.path().starts_with("/v1/")));

    let id: [u8; 16] = core::array::from_fn(|i| (i * 17) as u8);
    let path = Endpoint::upload_blob_path(&id);
    assert_eq!(path, "/v1/blobs/00112233445566778899aabbccddeeff");
    assert_eq!(Endpoint::parse_upload_blob_path(&path), Some(id));
    assert_eq!(
        Endpoint::parse_upload_blob_path("/v1/blobs/00112233445566778899AABBCCDDEEFF"),
        None
    );
    assert_eq!(Endpoint::parse_upload_blob_path("/v1/blobs/0011"), None);
}

#[test]
fn field_rules_of_lookup_and_submit_are_enforced() {
    assert!(matches!(
        LookupCertificatesRequest::new(&[]),
        Err(Error::Rejected("userIds count"))
    ));
    let many = vec![[0u8; 32]; protocol::api::MAX_RECIPIENTS + 1];
    assert!(matches!(
        LookupCertificatesRequest::new(&many),
        Err(Error::Rejected("userIds count"))
    ));
    assert!(matches!(
        LookupCertificatesRequest::new(&[[1u8; 32], [1u8; 32]]),
        Err(Error::Rejected("userIds repeated"))
    ));
    let ok = LookupCertificatesRequest::new(&[[1u8; 32], [2u8; 32]]).unwrap();
    assert_eq!(ok.check().unwrap().len(), 2);

    // a response over the list limit
    let big = ListMessagesResponse {
        messages: (0..=protocol::api::MAX_LIST_ENTRIES)
            .map(|i| MailboxEntry::new(&[i as u8; 16], NOW).unwrap())
            .collect(),
        cursor: 1,
        more: true,
    };
    assert!(matches!(
        big.check(),
        Err(Error::Rejected("messages count"))
    ));
}

#[test]
fn user_certificates_carry_the_protocol_certificates() {
    let mut backend = SoftBackend::new(Box::new(MemoryStore::new())).unwrap();
    let (key, point) = backend.generate(KeyUsage::Sign).unwrap();
    let name = cert::ca_name("CA").unwrap();
    let serial = [1u8; 16];
    let cert = TbsCertificate::build(&Request {
        kind: Kind::Ca,
        serial: &serial,
        issuer: &name,
        subject: &name,
        not_before: NOW,
        not_after: NOW + 1,
        point: &point,
        issuer_ski: &key,
    })
    .unwrap()
    .issue(&mut backend, &key)
    .unwrap();
    let pair = UserCertificates {
        cert_sig: cert.clone(),
        cert_enc: cert,
    };
    round_trip(&pair);
}
