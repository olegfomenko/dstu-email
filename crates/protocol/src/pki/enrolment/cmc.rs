//! The CMC structures of 5.3.3 to 5.3.7 (RFC 5272, RFC 6402) and the CRMF subset of 5.3.4
//! (RFC 4211), restricted to what the enrolment uses: fields and CHOICE alternatives it does not
//! use are not declared, so a message that carries them fails to decode. Both ASN.1 modules are
//! `IMPLICIT TAGS`; a tagged `Name` stays explicit, since it is a CHOICE.

use der::asn1::{Any, ObjectIdentifier, OctetString, SetOfVec, Uint};
use der::{Choice, Decode, Encode, Sequence};
use spki::{
    AlgorithmIdentifierOwned as AlgorithmIdentifier,
    SubjectPublicKeyInfoOwned as SubjectPublicKeyInfo,
};
use x509_cert::ext::Extensions;
use x509_cert::name::Name;

use crate::asn1::decode_strict;
use crate::cms::{ContentInfo, SignedData};
use crate::error::{require, Error, Result};
use crate::keys::backend::KeyBackend;
use crate::keys::{self, random, KeyId, UserId};
use crate::pki::algs;
use crate::pki::csr::CertificationRequest;

/// `BodyPartID ::= INTEGER (0..4294967295)`.
pub type BodyPartId = u32;

// The fixed body part IDs of 5.3.3.
pub const BP_TRANSACTION_ID: BodyPartId = 1;
pub const BP_SENDER_NONCE: BodyPartId = 2;
/// `identification` in the first `PKIData`, `recipientNonce` in every later message.
pub const BP_THIRD: BodyPartId = 3;
/// `identityProofV2`, `statusInfoV2` or `decryptedPOP`.
pub const BP_FOURTH: BodyPartId = 4;
pub const BP_ENCRYPTED_POP: BodyPartId = 5;
pub const BP_TCR: BodyPartId = 10;
pub const BP_CRM: BodyPartId = 11;

/// `CMCStatus` values used (RFC 5272 §6.1.1).
pub const STATUS_SUCCESS: u8 = 0;
pub const STATUS_FAILED: u8 = 2;

/// `CMCFailInfo` (RFC 5272 §6.1.4): why the CA refused or challenged a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "ffi", derive(uniffi::Enum))]
pub enum FailInfo {
    /// A signature did not verify (5.3.5 check 4, 5.3.7).
    BadMessageCheck,
    /// The request is malformed or refused by the operator.
    BadRequest,
    /// The code proof failed (5.3.5 check 2).
    BadIdentity,
    /// Not a refusal: the CA challenges the requests (5.3.5).
    PopRequired,
    /// The decrypted challenge is wrong (5.3.7).
    PopFailed,
    /// Any other value a response may carry; read only, never sent.
    Other,
}

/// The name of RFC 5272's `CMCFailInfo` (`badIdentity` and so on).
impl std::fmt::Display for FailInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            FailInfo::BadMessageCheck => "badMessageCheck",
            FailInfo::BadRequest => "badRequest",
            FailInfo::BadIdentity => "badIdentity",
            FailInfo::PopRequired => "popRequired",
            FailInfo::PopFailed => "popFailed",
            FailInfo::Other => "other",
        })
    }
}

impl FailInfo {
    pub fn code(self) -> u8 {
        match self {
            FailInfo::BadMessageCheck => 1,
            FailInfo::BadRequest | FailInfo::Other => 2,
            FailInfo::BadIdentity => 7,
            FailInfo::PopRequired => 8,
            FailInfo::PopFailed => 9,
        }
    }

    pub fn from_code(code: u8) -> FailInfo {
        match code {
            1 => FailInfo::BadMessageCheck,
            2 => FailInfo::BadRequest,
            7 => FailInfo::BadIdentity,
            8 => FailInfo::PopRequired,
            9 => FailInfo::PopFailed,
            _ => FailInfo::Other,
        }
    }
}

/// `PKIData` (RFC 5272 §3.2.1); `cmsSequence` and `otherMsgSequence` are always empty here.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PkiData {
    pub control_sequence: Vec<TaggedAttribute>,
    pub req_sequence: Vec<TaggedRequest>,
    pub cms_sequence: Vec<Any>,
    pub other_msg_sequence: Vec<Any>,
}

/// `PKIResponse` (RFC 5272 §4.2.1); `cmsSequence` and `otherMsgSequence` are always empty here.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PkiResponse {
    pub control_sequence: Vec<TaggedAttribute>,
    pub cms_sequence: Vec<Any>,
    pub other_msg_sequence: Vec<Any>,
}

impl PkiData {
    pub fn new(control_sequence: Vec<TaggedAttribute>, req_sequence: Vec<TaggedRequest>) -> Self {
        PkiData {
            control_sequence,
            req_sequence,
            cms_sequence: Vec::new(),
            other_msg_sequence: Vec::new(),
        }
    }

    /// `cmsSequence` and `otherMsgSequence` both empty, as the profile requires.
    pub fn sequences_empty(&self) -> bool {
        self.cms_sequence.is_empty() && self.other_msg_sequence.is_empty()
    }
}

impl PkiResponse {
    pub fn new(control_sequence: Vec<TaggedAttribute>) -> Self {
        PkiResponse {
            control_sequence,
            cms_sequence: Vec::new(),
            other_msg_sequence: Vec::new(),
        }
    }

    /// `cmsSequence` and `otherMsgSequence` both empty, as the profile requires.
    pub fn sequences_empty(&self) -> bool {
        self.cms_sequence.is_empty() && self.other_msg_sequence.is_empty()
    }
}

/// `TaggedAttribute` (RFC 5272 §3.2.1.1): one control with its body part ID.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TaggedAttribute {
    pub body_part_id: BodyPartId,
    pub attr_type: ObjectIdentifier,
    pub attr_values: SetOfVec<Any>,
}

/// `TaggedRequest ::= CHOICE { tcr [0], crm [1] }`; `orm` is not used.
#[derive(Clone, Debug, Eq, PartialEq, Choice)]
pub enum TaggedRequest {
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", constructed = "true")]
    Tcr(TaggedCertificationRequest),
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", constructed = "true")]
    Crm(CertReqMsg),
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TaggedCertificationRequest {
    pub body_part_id: BodyPartId,
    pub certification_request: CertificationRequest,
}

/// `CertReqMsg` (RFC 4211 §3) without `popo` and `regInfo`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct CertReqMsg {
    pub cert_req: CertRequest,
}

/// `CertRequest` (RFC 4211 §5) without `controls`; `certReqId` is the body part ID.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct CertRequest {
    pub cert_req_id: BodyPartId,
    pub cert_template: CertTemplate,
}

/// `CertTemplate` (RFC 4211 §5) with `subject`, `publicKey` and `extensions` only.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct CertTemplate {
    #[asn1(context_specific = "5", tag_mode = "EXPLICIT")]
    pub subject: Name,
    #[asn1(context_specific = "6", tag_mode = "IMPLICIT")]
    pub public_key: SubjectPublicKeyInfo,
    #[asn1(context_specific = "9", tag_mode = "IMPLICIT")]
    pub extensions: Extensions,
}

/// `IdentifyProofV2` (RFC 6402 §2.6; RFC 5272's spelling).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct IdentifyProofV2 {
    pub proof_alg_id: AlgorithmIdentifier,
    pub mac_alg_id: AlgorithmIdentifier,
    pub witness: OctetString,
}

/// `CMCStatusInfoV2` (RFC 5272 §6.1.1) with `bodyList` of body part IDs, no `statusString`, and
/// `otherInfo` only as `failInfo`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct CmcStatusInfoV2 {
    pub cmc_status: u8,
    pub body_list: Vec<BodyPartId>,
    #[asn1(optional = "true")]
    pub fail_info: Option<u8>,
}

/// `EncryptedPOP` (RFC 5272 §6.7).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EncryptedPop {
    pub request: TaggedRequest,
    pub cms: ContentInfo,
    pub the_pop_alg_id: AlgorithmIdentifier,
    pub witness_alg_id: AlgorithmIdentifier,
    pub witness: OctetString,
}

/// `DecryptedPOP` (RFC 5272 §6.7).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct DecryptedPop {
    pub body_part_id: BodyPartId,
    pub the_pop_alg_id: AlgorithmIdentifier,
    pub the_pop: OctetString,
}

/// A control: `attrType` and its one value.
pub fn control<T: Encode>(
    body_part_id: BodyPartId,
    attr_type: ObjectIdentifier,
    value: &T,
) -> Result<TaggedAttribute> {
    let mut attr_values = SetOfVec::new();
    attr_values.insert(Any::from_der(&value.to_der()?)?)?;
    Ok(TaggedAttribute {
        body_part_id,
        attr_type,
        attr_values,
    })
}

impl TaggedAttribute {
    /// The one value of a control with this body part ID and type, in strict DER.
    pub fn value<T>(&self, body_part_id: BodyPartId, attr_type: ObjectIdentifier) -> Result<T>
    where
        T: for<'a> Decode<'a, Error = der::Error> + Encode,
    {
        require(
            self.body_part_id == body_part_id && self.attr_type == attr_type,
            "CMC control",
        )?;
        require(self.attr_values.len() == 1, "CMC control values")?;
        decode_strict(&self.attr_values.as_slice()[0].to_der()?)
    }
}

/// The CMC content of a `ContentInfo`: the `SignedData` and its `eContent` decoded as `T`, both in
/// strict DER, without verifying the signature.
pub fn open<T>(message: &ContentInfo, e_content_type: ObjectIdentifier) -> Result<(SignedData, T)>
where
    T: for<'a> Decode<'a, Error = der::Error> + Encode,
{
    let signed = message.signed_data()?;
    require(
        signed.encap_content_info.e_content_type == e_content_type,
        "eContentType",
    )?;
    let content = signed
        .encap_content_info
        .e_content
        .as_ref()
        .ok_or(Error::Profile("eContent absent"))?;
    let value = decode_strict(content.as_bytes())?;
    Ok((signed, value))
}

/// The two certification requests of 5.3.4, as `reqSequence` carries them.
#[derive(Clone, Debug)]
pub struct Requests {
    /// `tcr` (body part 10): PKCS #10 for `PK_sig`.
    pub tcr: TaggedCertificationRequest,
    /// `crm` (body part 11): CRMF for `PK_enc`, the `TaggedRequest` as encoded.
    pub crm: TaggedRequest,
    pub template: CertTemplate,
}

impl Requests {
    /// `reqSequence` exactly `[tcr 10, crm 11]`.
    pub fn of(req_sequence: &[TaggedRequest]) -> Result<Requests> {
        let [TaggedRequest::Tcr(tcr), crm @ TaggedRequest::Crm(msg)] = req_sequence else {
            return Err(Error::Profile("reqSequence"));
        };
        require(tcr.body_part_id == BP_TCR, "tcr bodyPartID")?;
        require(msg.cert_req.cert_req_id == BP_CRM, "crm certReqId")?;
        Ok(Requests {
            tcr: tcr.clone(),
            crm: crm.clone(),
            template: msg.cert_req.cert_template.clone(),
        })
    }
}

/// A user's `PKIData` as read, signature not verified: the `SignedData`, its content and the
/// exchange controls.
pub struct UserMessage {
    pub signed: SignedData,
    pub data: PkiData,
    pub exchange: Exchange,
}

/// The outer form of a user's message the server checks before storing it (5.3.4, 5.3.6): a
/// `SignedData` of `id-cct-PKIData` whose first controls are `transactionId` and `senderNonce`, so
/// the CA can always answer it, if only with a refusal.
pub fn user_message(message: &ContentInfo) -> Result<UserMessage> {
    let (signed, data) = open::<PkiData>(message, algs::ID_CCT_PKI_DATA)?;
    let exchange = Exchange::read(&data.control_sequence)?;
    Ok(UserMessage {
        signed,
        data,
        exchange,
    })
}

/// What the server reads from the `PKIData` with the certification requests (5.3.4): the
/// `UserID` (4.4) and the SKIs of both public keys (4.3). Fails unless the message passes
/// [`user_message`] and its `reqSequence` is `[tcr 10, crm 11]` with public keys of the profile;
/// the keys are not validated here.
pub fn requested_keys(message: &ContentInfo) -> Result<(UserId, KeyId, KeyId)> {
    let requests = Requests::of(&user_message(message)?.data.req_sequence)?;
    let sig_spki = &requests.tcr.certification_request.info.subject_pk_info;
    let sig_point = keys::point_from_spki(sig_spki)?;
    let enc_point = keys::point_from_spki(&requests.template.public_key)?;
    Ok((
        keys::user_id(sig_spki)?,
        keys::key_id(&sig_point)?,
        keys::key_id(&enc_point)?,
    ))
}

/// The `identification` of the first `PKIData`, control 3 (5.3.4).
pub fn named_id(controls: &[TaggedAttribute]) -> Result<String> {
    controls
        .get(2)
        .ok_or(Error::Profile("identification absent"))?
        .value(BP_THIRD, algs::ID_CMC_IDENTIFICATION)
}

/// The two controls every message starts with (5.3.3): `transactionId` and `senderNonce`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exchange {
    pub transaction_id: Uint,
    pub sender_nonce: OctetString,
}

impl Exchange {
    /// A random `senderNonce`, and a random `transactionId` unless one is given (5.3.3).
    pub fn fresh(backend: &mut dyn KeyBackend, transaction_id: Option<Uint>) -> Result<Exchange> {
        let transaction_id = match transaction_id {
            Some(t) => t,
            None => Uint::new(&random::combined_array::<16>(backend)?)?,
        };
        let nonce: [u8; 16] = random::combined_array(backend)?;
        Ok(Exchange {
            transaction_id,
            sender_nonce: OctetString::new(nonce.as_slice())?,
        })
    }

    /// `transactionId` and `senderNonce` as controls 1 and 2, then `rest`.
    pub fn controls(
        &self,
        rest: impl IntoIterator<Item = TaggedAttribute>,
    ) -> Result<Vec<TaggedAttribute>> {
        let mut controls = vec![
            control(
                BP_TRANSACTION_ID,
                algs::ID_CMC_TRANSACTION_ID,
                &self.transaction_id,
            )?,
            control(
                BP_SENDER_NONCE,
                algs::ID_CMC_SENDER_NONCE,
                &self.sender_nonce,
            )?,
        ];
        controls.extend(rest);
        Ok(controls)
    }

    /// Controls 1 and 2 of a received message.
    pub fn read(controls: &[TaggedAttribute]) -> Result<Exchange> {
        let [first, second, ..] = controls else {
            return Err(Error::Profile("controlSequence"));
        };
        let transaction_id: Uint = first.value(BP_TRANSACTION_ID, algs::ID_CMC_TRANSACTION_ID)?;
        // 16 random bytes, fewer when they start with zeros (5.3.3)
        require(
            transaction_id.as_bytes().len() <= 16,
            "transactionId length",
        )?;
        let sender_nonce: OctetString = second.value(BP_SENDER_NONCE, algs::ID_CMC_SENDER_NONCE)?;
        require(sender_nonce.as_bytes().len() == 16, "senderNonce length")?;
        Ok(Exchange {
            transaction_id,
            sender_nonce,
        })
    }
}

/// `recipientNonce` as control 3.
pub fn recipient_nonce(nonce: &OctetString) -> Result<TaggedAttribute> {
    control(BP_THIRD, algs::ID_CMC_RECIPIENT_NONCE, nonce)
}

/// `statusInfoV2` as control 4 for both requests (`bodyList` 10, 11): `success` without
/// `fail_info`, else `failed` with it.
pub fn status(fail_info: Option<FailInfo>) -> Result<TaggedAttribute> {
    control(
        BP_FOURTH,
        algs::ID_CMC_STATUS_INFO_V2,
        &CmcStatusInfoV2 {
            cmc_status: match fail_info {
                None => STATUS_SUCCESS,
                Some(_) => STATUS_FAILED,
            },
            body_list: vec![BP_TCR, BP_CRM],
            fail_info: fail_info.map(FailInfo::code),
        },
    )
}

/// A `PKIResponse` (5.3.5, 5.3.7) as read, signature not verified: the exchange controls, the
/// `recipientNonce`, the status, and the `encryptedPOP` if any.
#[derive(Clone, Debug)]
pub struct Response {
    pub exchange: Exchange,
    pub recipient_nonce: OctetString,
    pub status: CmcStatusInfoV2,
    pub encrypted_pop: Option<EncryptedPop>,
}

impl Response {
    /// Controls `1` to `4` and, only when present, `5` (5.3.3).
    pub fn read(response: &PkiResponse) -> Result<Response> {
        require(response.sequences_empty(), "PKIResponse sequences")?;
        let c = &response.control_sequence;
        require(c.len() == 4 || c.len() == 5, "controlSequence")?;
        let status: CmcStatusInfoV2 = c[3].value(BP_FOURTH, algs::ID_CMC_STATUS_INFO_V2)?;
        require(
            status.body_list == [BP_TCR, BP_CRM],
            "statusInfoV2.bodyList",
        )?;
        Ok(Response {
            exchange: Exchange::read(c)?,
            recipient_nonce: c[2].value(BP_THIRD, algs::ID_CMC_RECIPIENT_NONCE)?,
            status,
            encrypted_pop: c
                .get(4)
                .map(|a| a.value(BP_ENCRYPTED_POP, algs::ID_CMC_ENCRYPTED_POP))
                .transpose()?,
        })
    }

    /// The `encryptedPOP` of a challenge; a refusal is [`Error::Rejected`].
    pub fn challenge(&self) -> Result<&EncryptedPop> {
        match self.failure()? {
            Some(FailInfo::PopRequired) => self
                .encrypted_pop
                .as_ref()
                .ok_or(Error::Profile("encryptedPOP absent")),
            Some(info) => Err(Error::Rejected {
                info,
                why: "refused by the CA",
            }),
            None => Err(Error::Profile("success before the proof of possession")),
        }
    }

    /// `None` for `success`, else the `failInfo`: `popRequired` with an `encryptedPOP` is the
    /// challenge, anything else a refusal.
    pub fn failure(&self) -> Result<Option<FailInfo>> {
        match (self.status.cmc_status, self.status.fail_info) {
            (STATUS_SUCCESS, None) => {
                require(self.encrypted_pop.is_none(), "encryptedPOP on success")?;
                Ok(None)
            }
            (STATUS_FAILED, Some(code)) => {
                let info = FailInfo::from_code(code);
                require(
                    (info == FailInfo::PopRequired) == self.encrypted_pop.is_some(),
                    "encryptedPOP",
                )?;
                Ok(Some(info))
            }
            _ => Err(Error::Profile("statusInfoV2")),
        }
    }
}
